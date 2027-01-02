/* VolumeKeys.java - changes the volume for the volume keys without keeping the main thread waiting
 *
 * NVGT - NonVisual Gaming Toolkit (https://nvgt.dev)
 * Copyright (c) 2022-2026 Sam Tupy
 * license: zlib
*/

package com.samtupy.nvgt;

import android.content.Context;
import android.media.AudioManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.view.KeyEvent;

/**
 * Left to Android, a volume key makes the main thread wait for the system's media session service, and where that was slow the app was
 * reported as not responding. AudioManager's public call ends up in the same place of that service, which picks what the key changes
 * (the music, a screen reader's voice, a cast device), so it's made here, on a thread of its own, with what the service itself
 * makes of a key.
 */
public final class VolumeKeys {
	private static final int FLAG_FROM_KEY = 1 << 12; // AudioManager's own, which it doesn't make public.
	private static Handler handler;

	private VolumeKeys() {}

	/** Takes the press or release of KEYCODE_VOLUME_UP or KEYCODE_VOLUME_DOWN. Called on the main thread. */
	public static boolean handle(Context context, KeyEvent event) {
		final boolean pressed = event.getAction() == KeyEvent.ACTION_DOWN;
		if (!pressed && event.getAction() != KeyEvent.ACTION_UP) return false;
		final int direction = !pressed ? AudioManager.ADJUST_SAME : event.getKeyCode() == KeyEvent.KEYCODE_VOLUME_UP ? AudioManager.ADJUST_RAISE : AudioManager.ADJUST_LOWER;
		final int flags = FLAG_FROM_KEY | AudioManager.FLAG_VIBRATE | (pressed ? AudioManager.FLAG_SHOW_UI : AudioManager.FLAG_PLAY_SOUND);
		final Context app = context.getApplicationContext();
		if (handler == null) {
			HandlerThread thread = new HandlerThread("NVGTVolumeKeys");
			thread.start();
			handler = new Handler(thread.getLooper());
		}
		handler.post(() -> {
			try {
				((AudioManager) app.getSystemService(Context.AUDIO_SERVICE)).adjustSuggestedStreamVolume(direction, AudioManager.USE_DEFAULT_STREAM_TYPE, flags);
			} catch (RuntimeException e) {
				Log.w("NVGT", "Unable to change the volume", e);
			}
		});
		return true;
	}
}
