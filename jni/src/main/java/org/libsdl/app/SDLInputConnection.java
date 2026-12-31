package org.libsdl.app;

import android.content.Context;
import android.text.Editable;
import android.view.KeyEvent;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputConnectionWrapper;
import android.view.inputmethod.InputMethodManager;

/* Thin wrapper around the EditText's own (Editable) input connection.
 *
 * SDLDummyEdit is a real EditText, so we let the IME edit its real text via the
 * native EditableInputConnection (super.onCreateInputConnection). That keeps the
 * editable, cursor, composing region and accessibility (TalkBack) all working
 * correctly through every delete path (deleteSurroundingText, composing shrink,
 * KEYCODE_DEL).
 *
 * The text<->native synchronization is handled by SDLDummyEdit's TextWatcher.
 * This wrapper only intercepts the soft return key and exposes the native
 * helper methods.
 */
class SDLInputConnection extends InputConnectionWrapper
{
    private final SDLDummyEdit mEdit;

    SDLInputConnection(InputConnection target, boolean mutable, SDLDummyEdit edit) {
        super(target, mutable);
        mEdit = edit;
    }

    @Override
    public boolean sendKeyEvent(KeyEvent event) {
        mEdit.syncPending(); // The key comes behind the text typed before it.

        /*
         * Return DOES still generate a key event. Rather than letting it reach
         * the editor, use it to fire SDL's soft-return logic (e.g. hide the
         * keyboard).
         */
        if (event.getKeyCode() == KeyEvent.KEYCODE_ENTER) {
            if (SDLActivity.onNativeSoftReturnKey()) {
                return true;
            }
        }

        return super.sendKeyEvent(event);
    }

    /**
     * The text of a key typed on a physical keyboard, which the input method handed back. While it was composing, commitText() put the key's
     * character in the place of the whole composition: the letters before it were lost here and came again with the input method's next
     * change. The composition is kept as it stands instead, the character goes behind it, and the input method starts afresh, as an editor
     * that reports its changes has it.
     */
    static boolean commitKeyText(InputConnection ic, String text) {
        boolean composing = false;
        if (ic instanceof SDLInputConnection) {
            Editable content = ((SDLInputConnection) ic).mEdit.getText();
            composing = content != null && BaseInputConnection.getComposingSpanStart(content) != -1;
            if (composing) {
                ic.finishComposingText();
            }
        }
        boolean result = ic.commitText(text, 1);
        if (composing && SDLActivity.mTextEdit != null) {
            InputMethodManager imm = (InputMethodManager) SDL.getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) {
                imm.restartInput(SDLActivity.mTextEdit);
            }
        }
        return result;
    }

    public static native void nativeCommitText(String text, int newCursorPosition);

    public static native void nativeGenerateScancodeForUnichar(char c);
}
