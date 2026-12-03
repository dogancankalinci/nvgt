package org.libsdl.app;

import android.content.*;
import android.os.Build;
import android.text.Editable;
import android.view.*;
import android.view.inputmethod.BaseInputConnection;
import android.widget.EditText;

class SDLInputConnection extends BaseInputConnection
{
    protected EditText mEditText;
    protected String mCommittedText = "";

    SDLInputConnection(View targetView, boolean fullEditor) {
        super(targetView, fullEditor);
        // The framework calls onCreateInputConnection on the UI thread whenever a keyboard connects, and the EditText
        // constructor runs framework code that can throw, for example when the text selection helper cannot load
        // one of the system's own resources. Uncaught that ends the process; fall back to the plain Editable
        // BaseInputConnection keeps for itself instead.
        try {
            mEditText = new EditText(SDL.getContext());
        } catch (RuntimeException e) {
            mEditText = null;
        }
    }

    @Override
    public Editable getEditable() {
        return mEditText != null ? mEditText.getEditableText() : super.getEditable();
    }

    @Override
    public boolean sendKeyEvent(final KeyEvent event) {
        /*
         * This used to handle the keycodes from soft keyboard (and IME-translated input from hardkeyboard)
         * However, as of Ice Cream Sandwich and later, almost all soft keyboard doesn't generate key presses
         * and so we need to generate them ourselves in commitText.  To avoid duplicates on the handful of keys
         * that still do, we empty this out.
         */

        /*
         * Return DOES still generate a key event, however.  So rather than using it as the 'click a button' key
         * as we do with physical keyboards, let's just use it to hide the keyboard.
         */

        if (event.getKeyCode() == KeyEvent.KEYCODE_ENTER) {
            if (SDLActivity.inputQueued()) {
                // Input that came before it still waits, see SDLActivity.queueInput(). Whether the key ends text input is decided now, as
                // SDL's check below decides it when the key comes, and the end of text input waits behind that input. A key that doesn't
                // end it goes on now, as it went on after the check, which then had no other effect: handed on later, it reached SDL after
                // keys that came after it; it reaches SDL behind the waiting input as a key.
                if (SDLActivity.nativeGetHintBoolean("SDL_RETURN_KEY_HIDES_IME", false)) {
                    SDLActivity.queueInput(new Runnable() {
                        @Override
                        public void run() {
                            // Ended also if the hint changed meanwhile, as it ended when the key came; both end it with SDL_StopTextInput().
                            if (!SDLActivity.onNativeSoftReturnKey()) {
                                SDLActivity.onNativeKeyboardFocusLost();
                            }
                        }
                    });
                    return true;
                }
            } else if (SDLActivity.onNativeSoftReturnKey()) {
                return true;
            }
        }

        return super.sendKeyEvent(event);
    }

    @Override
    public boolean commitText(CharSequence text, int newCursorPosition) {
        if (!super.commitText(text, newCursorPosition)) {
            return false;
        }
        updateText();
        return true;
    }

    @Override
    public boolean setComposingText(CharSequence text, int newCursorPosition) {
        if (!super.setComposingText(text, newCursorPosition)) {
            return false;
        }
        updateText();
        return true;
    }

    @Override
    public boolean deleteSurroundingText(int beforeLength, int afterLength) {
        // Workaround to capture backspace key. Ref: http://stackoverflow.com/questions>/14560344/android-backspace-in-webview-baseinputconnection
        // and https://bugzilla.libsdl.org/show_bug.cgi?id=2265
        if (beforeLength > 0 && afterLength == 0) {
            // backspace(s), in the input queue, see SDLActivity.queueInputSeries()
            SDLActivity.queueInputSeries(new SDLActivity.TextChange(beforeLength, null, false, false));
            return true;
       }

        if (!super.deleteSurroundingText(beforeLength, afterLength)) {
            return false;
        }
        updateText();
        return true;
    }

    // The change is sent through SDL's input queue (SDLActivity.queueInputSeries()), which sends a long one a part at a time after the
    // main thread's other messages; it is worked out here, against the text sent before it, as the next change is against this one.
    protected void updateText() {
        final Editable content = getEditable();
        if (content == null) {
            return;
        }

        final String text = content.toString();
        int compareLength = Math.min(text.length(), mCommittedText.length());
        int matchLength;

        /* Backspace over characters that are no longer in the string */
        for (matchLength = 0; matchLength < compareLength; ) {
            int codePoint = mCommittedText.codePointAt(matchLength);
            if (codePoint != text.codePointAt(matchLength)) {
                break;
            }
            matchLength += Character.charCount(codePoint);
        }
        /* FIXME: This doesn't handle graphemes, like '🌬️' */
        int backspaces = mCommittedText.codePointCount(matchLength, mCommittedText.length());

        String pendingText = null;
        boolean simulateKeys = false;
        if (matchLength < text.length()) {
            pendingText = text.subSequence(matchLength, text.length()).toString();
            simulateKeys = !SDLActivity.dispatchingKeyEvent();
        }
        // A newline that ends text input ends the change too, and the text sent stays as it was, for the next change to compare with.
        boolean stops = SDLActivity.TextChange.stopsAtNewline(pendingText, simulateKeys);
        if (!stops) {
            mCommittedText = text;
        }
        SDLActivity.queueInputSeries(new SDLActivity.TextChange(backspaces, pendingText, simulateKeys, stops));
    }

    public static native void nativeCommitText(String text, int newCursorPosition);

    public static native void nativeGenerateScancodeForUnichar(char c);
}

