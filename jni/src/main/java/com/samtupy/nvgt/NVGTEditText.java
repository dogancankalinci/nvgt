package com.samtupy.nvgt;

import android.content.Context;
import android.os.Build;
import android.text.style.SuggestionSpan;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.EditText;

/**
 * A text field that answers a screen reader without waiting for the clipboard. A screen reader asks for the focused field's node again and
 * again, and each time TextView asks the system's clipboard service whether there is something to paste. That happens on the UI thread, which
 * hung there long enough for Android to report that the app doesn't respond. TextView only asks when there is a cursor, so it isn't shown one
 * while it builds the node, and what it leaves out then is added here: the cursor's place, Paste, which is always offered now, and the
 * suggestions for a misspelled word. With selected text, for which TextView offers more, everything is left to it.
 */
public class NVGTEditText extends EditText {
	private boolean mHideCursor = false;

	public NVGTEditText(Context context) {
		super(context);
	}

	@Override
	public int getSelectionStart() {
		return mHideCursor ? -1 : super.getSelectionStart();
	}

	@Override
	public int getSelectionEnd() {
		return mHideCursor ? -1 : super.getSelectionEnd();
	}

	@Override
	public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
		final int cursor = getSelectionStart();
		if (!isFocused() || cursor < 0 || cursor != getSelectionEnd()) {
			super.onInitializeAccessibilityNodeInfo(info);
			return;
		}
		mHideCursor = true;
		try {
			super.onInitializeAccessibilityNodeInfo(info);
		} finally {
			mHideCursor = false;
		}
		if (length() > 0) info.setTextSelection(cursor, cursor);
		info.addAction(AccessibilityNodeInfo.ACTION_PASTE);
		if (Build.VERSION.SDK_INT >= 33 && hasSuggestions(cursor)) info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SHOW_TEXT_SUGGESTIONS);
	}

	private boolean hasSuggestions(int cursor) {
		if (!isSuggestionsEnabled()) return false;
		for (SuggestionSpan span : getText().getSpans(cursor, cursor, SuggestionSpan.class)) {
			if (span.getSuggestions().length > 0) return true;
		}
		return false;
	}
}
