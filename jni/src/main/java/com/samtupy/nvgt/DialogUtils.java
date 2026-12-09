package com.samtupy.nvgt;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.graphics.Typeface;
import android.text.method.ScrollingMovementMethod;
import android.text.PrecomputedText;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;
import java.util.Objects;
import java.io.StringWriter;
import java.io.PrintWriter;
import android.os.Build;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.Editable;
import android.text.Spannable;
import android.text.method.PasswordTransformationMethod;
import android.text.style.SuggestionSpan;
import android.view.accessibility.AccessibilityNodeInfo;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.graphics.Rect;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewParent;
import android.view.accessibility.AccessibilityEvent;
import java.lang.ref.WeakReference;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import org.libsdl.app.SDLActivity;

public final class DialogUtils {
	/**
	 * The answer an input or info box gives the script thread waiting for it (inputBoxSync(), infoBoxSync()): the first one given is
	 * kept, and get() waits until there is one. These were java.util.concurrent.CompletableFutures, which Android has only from 7.0 (API
	 * level 24) on, and NVGT runs from Android 5.0 (minSdkVersion 21) without library desugaring: on Android 5 and 6 every input and info
	 * box ended in a NoClassDefFoundError, an Error the callers' catch (Exception) let through, so the script got a JNI exception instead
	 * of the box. complete() and get() answer as CompletableFuture's did.
	 */
	public static final class BoxAnswer<T> {
		private boolean done = false;
		private T value;

		/** Gives the answer unless one was given already; returns whether this one was taken. */
		public synchronized boolean complete(T answer) {
			if (done) return false;
			value = answer;
			done = true;
			notifyAll();
			return true;
		}

		/** Waits for the answer and returns it. */
		public synchronized T get() throws InterruptedException {
			while (!done) wait();
			return value;
		}
	}

	public static String getExceptionInfo(Throwable t) {
		if (t == null) return "Unknown Error";
		StringWriter sw = new StringWriter();
		PrintWriter pw = new PrintWriter(sw);
		t.printStackTrace(pw);
		return sw.toString();
	}

	/**
	 * Adds what a focused TextView puts in its accessibility node, except for the clipboard query. TalkBack asks for the
	 * node whenever it moves through the views, and a focused TextView answers by calling
	 * ClipboardManager.hasPrimaryClip() over binder on the UI thread to decide whether to offer Paste; a clipboard
	 * service that is slow to reply then freezes the UI thread long enough to be reported as not responding. A view
	 * that builds its node as if unfocused skips that query and calls this to restore the rest, with the conditions
	 * TextView uses on every version from Android 5 to 16. Whether the clipboard holds anything comes from
	 * refreshClipboardState, which asks off the UI thread. Process text and smart actions are left out, as TextView
	 * only offers them for a view that has an id.
	 */
	public static void addFocusedAccessibilityActions(TextView view, AccessibilityNodeInfo info) {
		info.setFocused(true);
		info.removeAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_FOCUS);
		info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_FOCUS);
		CharSequence text = view.getText();
		boolean editable = text instanceof Editable, keys = editable && view.getKeyListener() != null;
		if (Build.VERSION.SDK_INT >= 30 && editable && view.onCheckIsTextEditor() && view.isEnabled()) {
			CharSequence label = view.getImeActionLabel();
			if (label == null) label = systemString(view, "keyboardview_keycode_enter");
			info.addAction(new AccessibilityNodeInfo.AccessibilityAction(android.R.id.accessibilityActionImeEnter, label));
		}
		boolean canCopy = !(view.getTransformationMethod() instanceof PasswordTransformationMethod) && text.length() > 0 && view.hasSelection();
		if (canCopy) info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_COPY);
		if (keys && view.getSelectionStart() >= 0 && view.getSelectionEnd() >= 0 && clipboardHasClipForNode(view)) info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_PASTE);
		if (canCopy && keys) info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CUT);
		if (Build.VERSION.SDK_INT >= 33 && canShowSuggestions(view)) {
			info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SHOW_TEXT_SUGGESTIONS);
		}
		if (Build.VERSION.SDK_INT >= 23 && canCopy && canShare(view)) {
			CharSequence label = systemString(view, "share");
			if (label != null) info.addAction(new AccessibilityNodeInfo.AccessibilityAction(ACCESSIBILITY_ACTION_SHARE, label));
		}
	}

	// Whether the clipboard holds anything, as last asked by refreshClipboardState.
	private static volatile boolean clipboardHasClip = false;
	private static final AtomicInteger clipboardRequests = new AtomicInteger();
	private static boolean clipboardListening = false; // only used by the clipboard thread
	// Signalled when a query ends. It also guards the two fields below.
	private static final Object clipboardAnswered = new Object();
	// A focused input whose node was built while a query was still running, to be refreshed once it has the answer.
	private static WeakReference<View> clipboardStaleView = null;
	// Set when a node stopped waiting for the running query, so that further nodes do not wait for it again.
	private static boolean clipboardWaitGaveUp = false;
	private static final long CLIPBOARD_WAIT_MS = 100;

	// The answer a node offers Paste on. TextView asks the clipboard service on the UI thread and waits for as long as
	// it takes, which is what freezes the UI thread when the service is slow. A query that is already running is
	// waited for here up to CLIPBOARD_WAIT_MS, so the node normally carries the same answer TextView would give. Only
	// a service slower than that leaves the previous answer in the node, which is then refreshed when the new one
	// arrives; and only one node waits for any one query.
	private static boolean clipboardHasClipForNode(View view) {
		synchronized (clipboardAnswered) {
			if (clipboardRequests.get() != 0 && !clipboardWaitGaveUp) {
				long deadline = SystemClock.uptimeMillis() + CLIPBOARD_WAIT_MS, left;
				while (clipboardRequests.get() != 0 && (left = deadline - SystemClock.uptimeMillis()) > 0) {
					try {
						clipboardAnswered.wait(left);
					} catch (InterruptedException e) {
						break;
					}
				}
				if (clipboardRequests.get() != 0) clipboardWaitGaveUp = true;
			}
			if (clipboardRequests.get() != 0) clipboardStaleView = new WeakReference<>(view);
			return clipboardHasClip;
		}
	}

	/**
	 * Asks the clipboard service, on a background thread, whether the clipboard holds anything, for the Paste action
	 * of addFocusedAccessibilityActions. Call it from the UI thread when an input field gains focus, and when the
	 * window of a focused input field gains or loses focus; the first call also starts listening for clipboard
	 * changes, which ask again. Only one query runs at a time, and a request made while one is running makes it ask
	 * once more before it ends.
	 */
	public static void refreshClipboardState(Context context) {
		if (clipboardRequests.getAndIncrement() != 0) return;
		final Context app = context.getApplicationContext();
		// Up to Android 8.1 a ClipboardManager creates a Handler on the thread that first asks for it, which throws on a
		// thread without a Looper and would deliver clipboard changes there, so it is fetched here on the UI thread.
		final ClipboardManager clipboard;
		try {
			clipboard = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
		} catch (RuntimeException e) {
			clipboardRequests.set(0);
			return;
		}
		Thread thread = new Thread(() -> {
			// canShare's setting, read here off the UI thread, ahead of the node that needs it; see canShare.
			if (Build.VERSION.SDK_INT >= 24 && !deviceProvisioned) {
				try {
					deviceProvisioned = Settings.Global.getInt(app.getContentResolver(), Settings.Global.DEVICE_PROVISIONED, 0) != 0;
				} catch (RuntimeException e) {}
			}
			int seen;
			do {
				seen = clipboardRequests.get();
				boolean hasClip = false;
				try {
					if (clipboard != null && !clipboardListening) {
						clipboard.addPrimaryClipChangedListener(() -> refreshClipboardState(app));
						clipboardListening = true;
					}
					hasClip = clipboard != null && clipboard.hasPrimaryClip();
				} catch (RuntimeException e) {}
				clipboardHasClip = hasClip;
			} while (!clipboardRequests.compareAndSet(seen, 0));
			final View stale;
			synchronized (clipboardAnswered) {
				stale = clipboardStaleView != null ? clipboardStaleView.get() : null;
				clipboardStaleView = null;
				clipboardWaitGaveUp = false;
				clipboardAnswered.notifyAll();
			}
			// Have accessibility services fetch the node again, now that it can carry the answer.
			if (stale != null) stale.post(() -> {
				ViewParent parent = stale.getParent();
				if (parent != null && stale.isFocused()) parent.notifySubtreeAccessibilityStateChanged(stale, stale, AccessibilityEvent.CONTENT_CHANGE_TYPE_UNDEFINED);
			});
		}, "NVGT clipboard");
		thread.setDaemon(true);
		try {
			thread.start();
		} catch (OutOfMemoryError | RuntimeException e) {
			// No thread could be started; the next request tries again.
			clipboardRequests.set(0);
		}
	}

	// TextView's own id for its Share action (TextView.ACCESSIBILITY_ACTION_SHARE, unchanged since Android 6). TextView
	// performs it itself, after checking again that the view is focused and that sharing is allowed.
	private static final int ACCESSIBILITY_ACTION_SHARE = 0x10000000;
	private static volatile boolean deviceProvisioned = false;

	// TextView.canShare without its canCopy part. canStartActivityForResult is hidden, but only an Activity answers true.
	static boolean canShare(TextView view) {
		Context context = view.getContext();
		if (Build.VERSION.SDK_INT >= 24) {
			boolean activity = false;
			for (Context c = context; c != null && !activity; c = c instanceof ContextWrapper ? ((ContextWrapper) c).getBaseContext() : null) activity = c instanceof Activity;
			if (!activity) return false;
			// Like TextView, remember a provisioned device instead of asking settings again; provisioning is not undone. The setting is
			// read through the settings provider, a binder call into the system on the UI thread; refreshClipboardState reads it on its
			// thread first, as the input gains focus, so it is asked here only for a node built before that read came back.
			if (!deviceProvisioned) deviceProvisioned = Settings.Global.getInt(context.getContentResolver(), Settings.Global.DEVICE_PROVISIONED, 0) != 0;
			if (!deviceProvisioned) return false;
		}
		if (Build.VERSION.SDK_INT >= 35) {
			int id = view.getResources().getIdentifier("config_textShareSupported", "bool", "android");
			if (id != 0 && !view.getResources().getBoolean(id)) return false;
		}
		return true;
	}

	// A string from Android's own resources, which TextView uses for these action labels, or null if there is none.
	private static CharSequence systemString(TextView view, String name) {
		int id = view.getResources().getIdentifier(name, "string", "android");
		return id != 0 ? view.getResources().getText(id) : null;
	}

	// Android's own test for offering text suggestions to accessibility services, TextView.canReplace together with
	// Editor.shouldOfferToShowSuggestions; both are written against public API, so it can be reproduced exactly.
	static boolean canShowSuggestions(TextView view) {
		if (view.getTransformationMethod() instanceof PasswordTransformationMethod) return false;
		CharSequence text = view.getText();
		if (text.length() == 0 || !(text instanceof Spannable) || !view.isSuggestionsEnabled()) return false;
		Spannable spannable = (Spannable) text;
		int selectionStart = view.getSelectionStart(), selectionEnd = view.getSelectionEnd();
		SuggestionSpan[] spans = spannable.getSpans(selectionStart, selectionEnd, SuggestionSpan.class);
		if (spans.length == 0) return false;
		if (selectionStart == selectionEnd) {
			for (SuggestionSpan span : spans) {
				if (span.getSuggestions().length > 0) return true;
			}
			return false;
		}
		int minSpanStart = text.length(), maxSpanEnd = 0;
		int coverStart = text.length(), coverEnd = 0;
		boolean hasValidSuggestions = false;
		for (SuggestionSpan span : spans) {
			int spanStart = spannable.getSpanStart(span), spanEnd = spannable.getSpanEnd(span);
			minSpanStart = Math.min(minSpanStart, spanStart);
			maxSpanEnd = Math.max(maxSpanEnd, spanEnd);
			if (selectionStart < spanStart || selectionStart > spanEnd) continue;
			hasValidSuggestions = hasValidSuggestions || span.getSuggestions().length > 0;
			coverStart = Math.min(coverStart, spanStart);
			coverEnd = Math.max(coverEnd, spanEnd);
		}
		if (!hasValidSuggestions || coverStart >= coverEnd) return false;
		return minSpanStart >= coverStart && maxSpanEnd <= coverEnd;
	}

	public static BoxAnswer<String> inputBox(Activity activity, String caption, String prompt, String defaultText) {
		Objects.requireNonNull(activity, "activity");
		Objects.requireNonNull(caption, "caption");
		Objects.requireNonNull(prompt, "prompt");
		final String initial = defaultText != null ? defaultText : "";
		final BoxAnswer<String> result = new BoxAnswer<>();
		activity.runOnUiThread(() -> {
			// Building the dialog runs framework code that can throw, for example when a widget cannot load one of the
			// system's own resources or the activity's window is already gone. Uncaught on the UI thread that ends the
			// process, and inputBoxSync would otherwise wait on this future forever, so report it as a cancelled input.
			try {
			EditText edit = new EditText(activity) {
				// Builds its accessibility node as if unfocused; see addFocusedAccessibilityActions.
				private boolean buildingNode;

				@Override
				public boolean isFocused() {
					return !buildingNode && super.isFocused();
				}

				@Override
				public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
					boolean focused = super.isFocused();
					buildingNode = true;
					try {
						super.onInitializeAccessibilityNodeInfo(info);
					} finally {
						buildingNode = false;
					}
					if (focused) addFocusedAccessibilityActions(this, info);
				}

				@Override
				protected void onFocusChanged(boolean gainFocus, int direction, Rect previouslyFocusedRect) {
					super.onFocusChanged(gainFocus, direction, previouslyFocusedRect);
					if (gainFocus) refreshClipboardState(getContext());
				}

				@Override
				public void onWindowFocusChanged(boolean hasWindowFocus) {
					super.onWindowFocusChanged(hasWindowFocus);
					// Also on losing it: from Android 10 an app without focus is told the clipboard is empty.
					if (isFocused()) refreshClipboardState(getContext());
				}
			};
			edit.setSingleLine(true);
			edit.setText(initial);
			edit.setSelection(initial.length());
			edit.setImeOptions(EditorInfo.IME_ACTION_DONE);
			AlertDialog dialog = new AlertDialog.Builder(activity)
				.setTitle(caption)
				.setMessage(prompt)
				.setView(edit)
				.setCancelable(true)
				.setPositiveButton("OK", (dlg, which) ->
					result.complete(edit.getText().toString())
				)
				.setNegativeButton("Cancel", (dlg, which) ->
					result.complete("\u00FF")
				)
				.setOnCancelListener(dlg ->
					result.complete("\u00FF")
				)
				.create();
			dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE);
			dialog.setCanceledOnTouchOutside(false);
			if (Build.VERSION.SDK_INT >= 28 && prompt.length() >= MEASURED_OFF_UI_THREAD_LENGTH) {
				// The dialog's message view measures every character of the prompt on this thread as the dialog is first laid out, as
				// infoBox's text view does: a long prompt is measured on a thread of its own instead, with the parameters of that view, made
				// here with the prompt in it (create()), and the dialog shows once that is done, laid out from it. The default text can't
				// be measured ahead so: an editable view copies whatever text it is given into an Editable (TextView.setText(), Android 9
				// to 16), which it measures again.
				dialog.create();
				View found = dialog.findViewById(android.R.id.message);
				if (found instanceof TextView) {
					final TextView message = (TextView) found;
					final PrecomputedText.Params params = message.getTextMetricsParams();
					Thread thread = new Thread(() -> {
						CharSequence measured = prompt;
						try {
							measured = PrecomputedText.create(prompt, params);
						} catch (RuntimeException e) {}
						final CharSequence shown = measured;
						activity.runOnUiThread(() -> {
							try {
								try {
									message.setText(shown);
								} catch (IllegalArgumentException e) {
									message.setText(prompt);
								}
								showInputBox(activity, dialog, edit, result);
							} catch (RuntimeException e) {
								result.complete("\u00FF");
							}
						});
					}, "NVGT input box prompt");
					thread.setDaemon(true);
					try {
						thread.start();
						return;
					} catch (OutOfMemoryError | RuntimeException e) {
						// No thread could be started (the process is at its thread limit): measured here, as before.
					}
				}
			}
			showInputBox(activity, dialog, edit, result);
			} catch (RuntimeException e) {
				result.complete("\u00FF");
			}
		});
		return result;
	}
	private static void showInputBox(Activity activity, AlertDialog dialog, EditText edit, BoxAnswer<String> result) {
		if (!showWaitedFor(activity, dialog, () -> result.complete("\u00FF"))) return;
		// OK answers as it is clicked, as the activity can go before the message AlertDialog posts for its listener, whose text would then
		// come after the cancel the activity's end gives (see showWaitedFor()). The rest as AlertDialog does it: the dialog goes after.
		Button ok = dialog.getButton(DialogInterface.BUTTON_POSITIVE);
		if (ok != null) ok.setOnClickListener(v -> {
			result.complete(edit.getText().toString());
			dialog.dismiss();
		});
		edit.setOnEditorActionListener((v, actionId, event) -> {
			if (actionId == EditorInfo.IME_ACTION_DONE) {
				dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
				return true;
			}
			return false;
		});
	}


/**
	 * Displays a modal information dialog with title, prompt, and multi-line text.
	 * Resolves when the user taps "Close".
	 */

	public static BoxAnswer<Void> infoBox(Activity activity, String caption, String prompt, String text) {
		Objects.requireNonNull(activity, "activity");
		Objects.requireNonNull(caption, "caption");
		Objects.requireNonNull(prompt, "prompt");
		Objects.requireNonNull(text, "text");
		final BoxAnswer<Void> done = new BoxAnswer<>();
		activity.runOnUiThread(() -> {
			// Same reasoning as inputBox: a framework failure while building the dialog must resolve the future.
			try {
			LinearLayout container = new LinearLayout(activity);
			container.setOrientation(LinearLayout.VERTICAL);
			int padding = (int)(16 * activity.getResources().getDisplayMetrics().density);
			container.setPadding(padding, padding, padding, padding);
			TextView lbl = new TextView(activity);
			// A long prompt is measured with the text, see below.
			final boolean measurePrompt = Build.VERSION.SDK_INT >= 28 && prompt.length() >= MEASURED_OFF_UI_THREAD_LENGTH;
			if (!measurePrompt) lbl.setText(prompt);
			lbl.setTypeface(Typeface.DEFAULT_BOLD);
			container.addView(lbl, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
			ScrollView scroller = new ScrollView(activity);
			TextView tv = new TextView(activity);
			final boolean measureText = Build.VERSION.SDK_INT >= 28 && text.length() >= MEASURED_OFF_UI_THREAD_LENGTH;
			if (measurePrompt || measureText) {
				// TextView measures every character of its text on the UI thread as the dialog is first laid out, which takes seconds
				// for a text of megabytes, long enough to be reported as not responding. Such a text, and such a prompt, are measured on a
				// thread of their own (PrecomputedText, with each view's own text parameters, the prompt's bold typeface among them) and the
				// dialog shows when that is done, laid out from them: the same texts, the same layout. Should a view's parameters change
				// meanwhile, TextView refuses the measurement, and the text is set as it was before.
				final PrecomputedText.Params promptParams = measurePrompt ? lbl.getTextMetricsParams() : null;
				final PrecomputedText.Params params = measureText ? tv.getTextMetricsParams() : null;
				Thread thread = new Thread(() -> {
					CharSequence measuredPrompt = prompt, measured = text;
					if (measurePrompt) {
						try {
							measuredPrompt = PrecomputedText.create(prompt, promptParams);
						} catch (RuntimeException e) {}
					}
					if (measureText) {
						try {
							measured = PrecomputedText.create(text, params);
						} catch (RuntimeException e) {}
					}
					final CharSequence shownPrompt = measurePrompt ? measuredPrompt : null, shown = measured;
					activity.runOnUiThread(() -> showInfoBox(activity, caption, container, lbl, shownPrompt, prompt, scroller, tv, shown, text, done));
				}, "NVGT info box text");
				thread.setDaemon(true);
				try {
					thread.start();
				} catch (OutOfMemoryError | RuntimeException e) {
					// No thread could be started (the process is at its thread limit): measured here, as before, rather than the error
					// ending the app on this thread.
					showInfoBox(activity, caption, container, lbl, measurePrompt ? prompt : null, prompt, scroller, tv, text, text, done);
				}
			} else {
				showInfoBox(activity, caption, container, lbl, null, prompt, scroller, tv, text, text, done);
			}
			} catch (RuntimeException e) {
				done.complete(null);
			}
		});
		return done;
	}
	private static final int MEASURED_OFF_UI_THREAD_LENGTH = 65536;
	// shownPrompt is the prompt for lbl when it was left to be set here (a long one), otherwise null.
	private static void showInfoBox(Activity activity, String caption, LinearLayout container, TextView lbl, CharSequence shownPrompt, String prompt, ScrollView scroller, TextView tv, CharSequence shown, String text, BoxAnswer<Void> done) {
		try {
			if (shownPrompt != null) {
				try {
					lbl.setText(shownPrompt);
				} catch (IllegalArgumentException e) {
					lbl.setText(prompt);
				}
			}
			try {
				tv.setText(shown);
			} catch (IllegalArgumentException e) {
				tv.setText(text);
			}
			tv.setMovementMethod(new ScrollingMovementMethod());
			scroller.addView(tv, new ScrollView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
			container.addView(scroller, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1.0f));
			AlertDialog dialog = new AlertDialog.Builder(activity)
				.setTitle(caption)
				.setView(container)
				.setCancelable(true)
				.setPositiveButton("Close", (dlg, which) -> {
					done.complete(null);
				})
				.setOnCancelListener(dlg -> done.complete(null))
				.create();
			showWaitedFor(activity, dialog, () -> done.complete(null));
		} catch (RuntimeException e) {
			done.complete(null);
		}
	}

	// The input and info boxes a script thread waits for, shown and not gone yet, each with the answer it gives as its activity goes: Android
	// removes a dialog's window together with its activity's as the activity is destroyed (WindowManagerGlobal.closeAll() right after
	// onDestroy(), Android 5 to 16) without dismissing or cancelling the dialog, so no listener of it ran and inputBoxSync() or infoBoxSync()
	// waited for good. SDLActivity.onDestroy() calls activityDestroyed(). UI thread only.
	private static final class WaitedFor {
		final Activity activity;
		final AlertDialog dialog;
		final Runnable answer;

		WaitedFor(Activity activity, AlertDialog dialog, Runnable answer) {
			this.activity = activity;
			this.dialog = dialog;
			this.answer = answer;
		}
	}
	private static final java.util.ArrayList<WaitedFor> waitedFor = new java.util.ArrayList<>();

	// Shows a dialog a script thread waits for, which then answers as its activity goes (see waitedFor). A destroyed activity shows none: the
	// window was refused (an exception, which the callers answer as a cancel) or, while the system still had the activity, went with the
	// activity's windows without an answer; it answers as a cancel at once instead. Returns whether the dialog was shown.
	private static boolean showWaitedFor(Activity activity, AlertDialog dialog, Runnable answer) {
		if (activity.isDestroyed()) {
			answer.run();
			return false;
		}
		dialog.show();
		final WaitedFor entry = new WaitedFor(activity, dialog, answer);
		waitedFor.add(entry);
		dialog.setOnDismissListener(d -> waitedFor.remove(entry));
		return true;
	}

	/**
	 * Answers the input and info boxes shown on an activity that is being destroyed, as a cancelled input and a closed box answer; called by
	 * SDLActivity.onDestroy(). A box whose button was clicked already keeps that answer (the futures take the first one). The dialogs go now
	 * rather than with the activity's windows.
	 */
	public static void activityDestroyed(Activity activity) {
		for (WaitedFor entry : new java.util.ArrayList<>(waitedFor)) {
			if (entry.activity != activity) continue;
			waitedFor.remove(entry);
			entry.answer.run();
			try {
				entry.dialog.dismiss();
			} catch (RuntimeException e) {}
		}
	}

	// On the UI thread these waited for a dialog that only that same thread can show and answer, which never came: the app stopped responding
	// for good. They answer as a cancelled input and a closed box at once there instead.
	public static String inputBoxSync(Activity activity, String caption, String prompt, String defaultText) {
		if (Looper.myLooper() == Looper.getMainLooper()) return "\u00FF";
		try {
			return inputBox(activity, caption, prompt, defaultText).get();
		} catch (Exception e) {
			return "\u00FF";
		}
	}

	public static void infoBoxSync(Activity activity, String caption, String prompt, String text) {
		if (Looper.myLooper() == Looper.getMainLooper()) return;
		try {
			infoBox(activity, caption, prompt, text).get();
		} catch (Exception ignored) { }
	}

	// SDL_CreateRenderer holds SDL's activity lock and, deeper inside, waits for the activity to resume if a pause has
	// arrived in the meantime. Only the UI thread can resume it, and the UI thread first needs that same lock to release
	// the surface, so both threads then wait for ever. NVGT holds rendererCreation while it creates a renderer, and
	// SDLActivity calls waitForRendererCreation before it tells native code that the activity pauses, so a pause reaches
	// SDL before or after a renderer is created, never in the middle. The wait is bounded so that a renderer creation
	// held up for some other reason cannot stall the UI thread.
	private static final ReentrantLock rendererCreation = new ReentrantLock();
	private static final long RENDERER_CREATION_WAIT_MS = 2000;

	public static void beginRendererCreation() {
		rendererCreation.lock();
	}

	public static void endRendererCreation() {
		if (rendererCreation.isHeldByCurrentThread()) rendererCreation.unlock();
	}

	public static void waitForRendererCreation() {
		try {
			if (rendererCreation.tryLock(RENDERER_CREATION_WAIT_MS, TimeUnit.MILLISECONDS)) rendererCreation.unlock();
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	public static boolean isWindowActive(Activity activity) {
		if (activity == null) return false;
		PowerManager pm = (PowerManager)activity.getSystemService(Context.POWER_SERVICE);
		boolean screenOn = pm == null || pm.isInteractive();
		return activity.hasWindowFocus() && SDLActivity.mIsResumedCalled && screenOn;
	}
}
