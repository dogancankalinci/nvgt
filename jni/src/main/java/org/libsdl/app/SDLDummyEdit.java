package org.libsdl.app;

import android.content.*;
import android.content.res.Configuration;
import android.text.Editable;
import android.text.InputType;
import android.text.Selection;
import android.text.TextWatcher;
import android.view.*;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;

import com.samtupy.nvgt.NVGTEditText;

/* This is a (mostly invisible) editor view that receives the input and defines
 * the pan&scan region. It is a real EditText -- instead of a bare View -- so
 * that accessibility services like TalkBack can see and read the text being
 * edited.
 *
 * Because it is a real EditText we let the IME edit its real text through the
 * EditText's own EditableInputConnection (see onCreateInputConnection). We then
 * observe text changes with a TextWatcher and forward the diff to the native
 * SDL side. This keeps deletion/composing/accessibility working correctly,
 * which a custom BaseInputConnection layered on top of a real EditText did not.
 */
public class SDLDummyEdit extends NVGTEditText implements View.OnKeyListener
{
    InputConnection ic;
    int input_type;

    // Text we have already forwarded to native. We diff the EditText contents
    // against this to know what to send (typed chars) or backspace (removed
    // chars) to the native side.
    protected String mCommittedText = "";

    // Set while we mutate the text programmatically, so the TextWatcher does not
    // forward those changes to native (e.g. when clearing the field on hide).
    private boolean mSuppressSync = false;

    // An input method takes a word out and puts it back, corrected or with a space behind it, in one batch of edits. Sent change by change, the
    // player heard the whole word being deleted and typed again, so only what the batch changed in the end is sent, when it ends.
    private boolean mInBatchEdit = false;
    private boolean mSyncPending = false;

    SDLDummyEdit(Context context) {
        super(context);
        setFocusableInTouchMode(true);
        setFocusable(true);
        setOnKeyListener(this);

        addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                if (mSuppressSync) {
                    return;
                }
                if (mInBatchEdit) {
                    mSyncPending = true;
                } else {
                    syncToNative();
                }
            }
        });
    }

    public void setInputType(int input_type) {
        super.setInputType(input_type);
        this.input_type = input_type;
    }

    // TextView calls these for the outermost batch only.
    @Override
    public void onBeginBatchEdit() {
        super.onBeginBatchEdit();
        mInBatchEdit = true;
    }

    @Override
    public void onEndBatchEdit() {
        super.onEndBatchEdit();
        mInBatchEdit = false;
        syncPending();
    }

    // Sends what a batch has changed so far, also for input that must come behind it.
    void syncPending() {
        if (mSyncPending) {
            mSyncPending = false;
            syncToNative();
        }
    }

    /* Clear the field without forwarding the change to native, so we don't
     * generate spurious backspaces (used when the keyboard is hidden). */
    public void clearText() {
        mSyncPending = false;
        mSuppressSync = true;
        setText("");
        mCommittedText = "";
        mSuppressSync = false;
    }

    /* Diff the current EditText contents against what we last sent to native and
     * forward the difference: backspaces for removed characters, text for added
     * ones. This is driven by the TextWatcher, so it fires for every edit path
     * (commit, composing, deletion) regardless of how the IME makes the change. */
    protected void syncToNative() {
        String text = getText().toString();
        int compareLength = Math.min(text.length(), mCommittedText.length());
        int matchLength, offset;

        /* Find the length of the common prefix */
        for (matchLength = 0; matchLength < compareLength; ) {
            int codePoint = mCommittedText.codePointAt(matchLength);
            if (codePoint != text.codePointAt(matchLength)) {
                break;
            }
            matchLength += Character.charCount(codePoint);
        }

        /* Backspace over characters that are no longer in the string */
        /* FIXME: This doesn't handle graphemes, like '🌬️' */
        for (offset = matchLength; offset < mCommittedText.length(); ) {
            int codePoint = mCommittedText.codePointAt(offset);
            SDLInputConnection.nativeGenerateScancodeForUnichar('\b');
            offset += Character.charCount(codePoint);
        }

        if (matchLength < text.length()) {
            String pendingText = text.subSequence(matchLength, text.length()).toString();
            if (!SDLActivity.dispatchingKeyEvent()) {
                for (offset = 0; offset < pendingText.length(); ) {
                    int codePoint = pendingText.codePointAt(offset);
                    if (codePoint == '\n') {
                        if (SDLActivity.onNativeSoftReturnKey()) {
                            return;
                        }
                    }
                    /* Higher code points don't generate simulated scancodes */
                    if (codePoint > 0 && codePoint < 128) {
                        SDLInputConnection.nativeGenerateScancodeForUnichar((char)codePoint);
                    }
                    offset += Character.charCount(codePoint);
                }
            }
            SDLInputConnection.nativeCommitText(pendingText, 0);
        }
        mCommittedText = text;
        trimForwardedText();
    }

    /* The field is drawn, and drawing its text converts the whole text to a String again for every run of text
     * drawn (BaseRecordingCanvas.drawTextRun), so a field holding tens of thousands of characters, such as a long
     * paste, takes seconds to draw and freezes the UI thread. Everything in it has been forwarded to native by now,
     * so once it grows past MAX_TEXT_LENGTH the oldest part is dropped and the newest KEEP_TEXT_LENGTH characters
     * stay for the IME and accessibility services. */
    private static final int MAX_TEXT_LENGTH = 8192;
    private static final int KEEP_TEXT_LENGTH = 4096;

    private void trimForwardedText() {
        Editable text = getText();
        if (text == null || text.length() <= MAX_TEXT_LENGTH) {
            return;
        }
        int cut = text.length() - KEEP_TEXT_LENGTH;
        if (Character.isLowSurrogate(text.charAt(cut)) && Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        // Leave it to a later edit while the IME is composing or the cursor is in the part that would go.
        int selection = Math.min(Selection.getSelectionStart(text), Selection.getSelectionEnd(text));
        if (BaseInputConnection.getComposingSpanStart(text) != -1 || (selection >= 0 && selection < cut)) {
            return;
        }
        mSuppressSync = true;
        try {
            text.delete(0, cut);
        } finally {
            mSuppressSync = false;
        }
        mCommittedText = text.toString();
    }

    /* A finger dragged along the field moves the cursor (Android 11 and later), each move starting from the line the cursor was on at
     * the one before. Should the text change meanwhile so that the field has only as many lines as that line's number, as when the
     * keyboard is hidden mid-drag and clearText() empties a field whose cursor was on its second line, Android 11 to 14 still take
     * that line as valid (Editor.getCurrentLineAdjustedForSlop() compares it with getLineCount() using >; >= from android-14.0.0_r29),
     * and the next move asks the layout for the end of a line that no longer exists: an IndexOutOfBoundsException that ended the app.
     * Such a move now leaves the cursor where it is, as a move that stays on the same line does, and answers as TextView answers every
     * move of a drag; the drag goes on and ends as before. Only a move that threw is handled differently. */
    @Override
    public boolean onTouchEvent(MotionEvent event) {
        if (event.getActionMasked() != MotionEvent.ACTION_MOVE) {
            return super.onTouchEvent(event);
        }
        try {
            return super.onTouchEvent(event);
        } catch (IndexOutOfBoundsException e) {
            return true;
        }
    }

    @Override
    public boolean onCheckIsTextEditor() {
        return true;
    }

    @Override
    public boolean onKey(View v, int keyCode, KeyEvent event) {
        // Backspace / forward-delete: do NOT consume these here. Let the EditText
        // edit its own (visible, TalkBack-readable) text; the TextWatcher then
        // forwards the change to native. If we consumed them via handleKeyEvent
        // the EditText would never delete and native would get a duplicate
        // backspace.
        if (keyCode == KeyEvent.KEYCODE_DEL || keyCode == KeyEvent.KEYCODE_FORWARD_DEL) {
            int len = (getText() != null) ? getText().length() : 0;
            if (len > 0) {
                // There is text to delete: let the EditText handle it natively.
                return false;
            }
            // Buffer is empty, so the EditText has nothing to delete, but the app
            // may still expect a backspace. Forward it to native directly.
            if (event.getAction() == KeyEvent.ACTION_DOWN && keyCode == KeyEvent.KEYCODE_DEL) {
                SDLInputConnection.nativeGenerateScancodeForUnichar('\b');
            }
            return true;
        }

        return SDLActivity.handleKeyEvent(v, keyCode, event, ic);
    }

    //
    @Override
    public boolean onKeyPreIme (int keyCode, KeyEvent event) {
        if (event.getAction()==KeyEvent.ACTION_UP && keyCode == KeyEvent.KEYCODE_BACK) {
            if (SDLActivity.mTextEdit != null && SDLActivity.mTextEdit.getVisibility() == View.VISIBLE) {
                SDLActivity.onNativeKeyboardFocusLost();
            }
        }
        return super.onKeyPreIme(keyCode, event);
    }

    @Override
    public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
        // Use the EditText's own (Editable) input connection so the IME edits
        // real text and accessibility services work. We only wrap it to keep
        // SDL's soft-return-key behavior; the text<->native sync is done by the
        // TextWatcher installed in the constructor.
        InputConnection target = super.onCreateInputConnection(outAttrs);

        outAttrs.inputType = input_type;
        // With an external keyboard the input method gets the keys first. One that suggests or corrects words keeps some of them as text it
        // is still composing and hands the others back as plain keys, so letters came doubled and in the wrong order, and words were changed
        // without anything a player who cannot see the screen would notice. Without suggestions it hands every key back. The on-screen
        // keyboard keeps them.
        Configuration config = getResources().getConfiguration();
        if ((input_type & InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT
                && config.keyboard == Configuration.KEYBOARD_QWERTY
                && config.hardKeyboardHidden == Configuration.HARDKEYBOARDHIDDEN_NO) {
            outAttrs.inputType = (input_type & ~(InputType.TYPE_TEXT_FLAG_AUTO_CORRECT | InputType.TYPE_TEXT_FLAG_AUTO_COMPLETE))
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        }
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_EXTRACT_UI |
                              EditorInfo.IME_FLAG_NO_FULLSCREEN /* API 11 */;

        ic = (target != null) ? new SDLInputConnection(target, true, this) : null;

        return ic;
    }
}
