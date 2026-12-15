/* MidiInput.java - MIDI input (keyboards, pads) through android.media.midi for midi_in.cpp
 *
 * NVGT - NonVisual Gaming Toolkit
 * Copyright (c) 2022-2026 Sam Tupy
 * https://nvgt.dev
 * This software is provided "as-is", without any express or implied warranty. In no event will the authors be held liable for any damages arising from the use of this software.
 * Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
 * 1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
*/

package com.samtupy.nvgt;

import android.annotation.TargetApi;
import android.content.Context;
import android.content.pm.PackageManager;
import android.media.midi.MidiDevice;
import android.media.midi.MidiDeviceInfo;
import android.media.midi.MidiManager;
import android.media.midi.MidiOutputPort;
import android.media.midi.MidiReceiver;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

// One input at a time. The script side polls read(): the messages wait here in a ring, so no native method has to be
// registered and nothing calls into native code from a binder thread. A message is packed the way winmm hands it over
// (status | data1 << 8 | data2 << 16), so a script reads the same numbers on every platform. Only channel messages
// (0x80-0xEF) are kept; clock, active sensing and system exclusive data are dropped here. Running status is resolved.
// MidiManager exists from API 23; on older systems isSupported() is false and nothing else does anything.
public final class MidiInput {
	private static final Object lock = new Object();
	private static final int QUEUE_MAX = 1024;
	private static final int[] queue = new int[QUEUE_MAX];
	private static int qHead = 0, qCount = 0;
	// 0 closed, 1 opening, 2 open, -1 failed (same numbers as the script API)
	private static int state = 0;
	private static String error = "";
	private static int generation = 0; // an open that finishes after a close (or a newer open) is thrown away
	private static Object[] listed = null; // MidiDeviceInfo snapshot of the last getDevices(), open() picks from it
	private static Object device = null;   // MidiDevice
	private static Object port = null;     // MidiOutputPort
	private static Object receiver = null; // MidiReceiver
	private static int runningStatus = 0;
	private static int pendingData1 = -1;

	private MidiInput() {}

	public static boolean isSupported(Context ctx) {
		if (ctx == null || Build.VERSION.SDK_INT < 23) return false;
		try {
			return ctx.getPackageManager().hasSystemFeature(PackageManager.FEATURE_MIDI) && ctx.getSystemService(Context.MIDI_SERVICE) != null;
		} catch (Throwable t) {
			return false;
		}
	}

	// Names of the devices that send MIDI (an output port of the device is an input for us).
	public static String[] getDevices(Context ctx) {
		if (!isSupported(ctx)) return new String[0];
		return getDevices23(ctx);
	}

	@TargetApi(23)
	private static String[] getDevices23(Context ctx) {
		try {
			MidiManager mm = (MidiManager)ctx.getSystemService(Context.MIDI_SERVICE);
			MidiDeviceInfo[] all = allDevices(mm);
			java.util.ArrayList<MidiDeviceInfo> keep = new java.util.ArrayList<MidiDeviceInfo>();
			java.util.ArrayList<String> names = new java.util.ArrayList<String>();
			for (MidiDeviceInfo info : all) {
				if (info.getOutputPortCount() < 1) continue;
				keep.add(info);
				names.add(deviceName(info, keep.size()));
			}
			synchronized (lock) {
				listed = keep.toArray();
			}
			return names.toArray(new String[0]);
		} catch (Throwable t) {
			return new String[0];
		}
	}

	// API 33 lists byte-stream (MIDI 1.0) devices through getDevicesForTransport, which is what this class reads;
	// getDevices() is deprecated there but is the only call before it.
	@TargetApi(23)
	@SuppressWarnings("deprecation")
	private static MidiDeviceInfo[] allDevices(MidiManager mm) {
		if (Build.VERSION.SDK_INT >= 33) return mm.getDevicesForTransport(MidiManager.TRANSPORT_MIDI_BYTE_STREAM).toArray(new MidiDeviceInfo[0]);
		return mm.getDevices();
	}

	@TargetApi(23)
	private static String deviceName(MidiDeviceInfo info, int number) {
		String name = null;
		try {
			Bundle p = info.getProperties();
			if (p != null) {
				name = p.getString(MidiDeviceInfo.PROPERTY_NAME);
				if (name == null || name.isEmpty()) {
					String maker = p.getString(MidiDeviceInfo.PROPERTY_MANUFACTURER);
					String product = p.getString(MidiDeviceInfo.PROPERTY_PRODUCT);
					if (product != null && !product.isEmpty()) name = (maker != null && !maker.isEmpty() ? maker + " " : "") + product;
				}
			}
		} catch (Throwable t) {
			name = null;
		}
		if (name == null || name.trim().isEmpty()) name = "MIDI input " + number;
		return name.trim();
	}

	// Starts opening the index-th device of the last getDevices() list; the result shows in getState() (opening is
	// asynchronous on Android). Returns false when it could not even start.
	public static boolean open(Context ctx, int index) {
		close();
		if (!isSupported(ctx)) {
			setFailed("MIDI is not available on this device");
			return false;
		}
		return open23(ctx, index);
	}

	@TargetApi(23)
	private static boolean open23(Context ctx, int index) {
		final MidiDeviceInfo info;
		final int gen;
		synchronized (lock) {
			if (listed == null || index < 0 || index >= listed.length) {
				state = -1;
				error = "no such MIDI device";
				return false;
			}
			info = (MidiDeviceInfo)listed[index];
			gen = ++generation;
			state = 1;
			error = "";
			qHead = 0;
			qCount = 0;
			runningStatus = 0;
			pendingData1 = -1;
		}
		try {
			MidiManager mm = (MidiManager)ctx.getSystemService(Context.MIDI_SERVICE);
			mm.openDevice(info, new MidiManager.OnDeviceOpenedListener() {
				@Override
				public void onDeviceOpened(MidiDevice dev) {
					opened(gen, dev);
				}
			}, openedHandler());
			return true;
		} catch (Throwable t) {
			synchronized (lock) {
				if (gen == generation) {
					state = -1;
					error = "the device could not be opened";
				}
			}
			return false;
		}
	}

	// The thread an opened device is handed to, started at the first open. opened() asks the device for its output port, a binder
	// call into the process that serves the device (the system's USB service, the Bluetooth MIDI service, another app's
	// MidiDeviceService) that waits for its answer (IMidiDeviceServer.openOutputPort(), Android 6 to 16), and closes the port and the
	// device over binder when the open is stale or fails: on the main thread, where MidiManager delivered it, a device process slow to
	// answer held up the app's input and drawing, long enough to be reported as not responding. Nothing there needs the main thread
	// (MidiOutputPort reads on a thread of its own), and the opens of a thread come one after the other, as on the main thread. With
	// no thread to be had (the process at its limit of threads or of memory for their stacks) the main thread, as before; a later open
	// tries again.
	private static Handler openedHandler = null;

	private static synchronized Handler openedHandler() {
		if (openedHandler == null) {
			android.os.HandlerThread thread = new android.os.HandlerThread("NVGT MIDI");
			try {
				thread.start();
			} catch (OutOfMemoryError | RuntimeException e) {
				return new Handler(Looper.getMainLooper());
			}
			openedHandler = new Handler(thread.getLooper());
		}
		return openedHandler;
	}

	@TargetApi(23)
	private static void opened(int gen, MidiDevice dev) {
		if (dev == null) {
			synchronized (lock) {
				if (gen == generation) {
					state = -1;
					error = "the device could not be opened, it may be in use by another app";
				}
			}
			return;
		}
		MidiOutputPort out = null;
		try {
			out = dev.openOutputPort(0);
		} catch (Throwable t) {
			out = null;
		}
		boolean stale;
		synchronized (lock) {
			stale = gen != generation;
			if (!stale && out == null) {
				state = -1;
				error = "the device's MIDI output could not be opened";
			}
		}
		if (stale || out == null) {
			closeQuietly(out, dev);
			return;
		}
		MidiReceiver rcv = new MidiReceiver() {
			@Override
			public void onSend(byte[] msg, int offset, int count, long timestamp) {
				received(gen, msg, offset, count);
			}
		};
		try {
			out.connect(rcv);
		} catch (Throwable t) {
			synchronized (lock) {
				if (gen == generation) {
					state = -1;
					error = "the device's MIDI output could not be read";
				}
			}
			closeQuietly(out, dev);
			return;
		}
		synchronized (lock) {
			if (gen != generation) stale = true;
			else {
				device = dev;
				port = out;
				receiver = rcv;
				state = 2;
			}
		}
		if (stale) {
			try { out.disconnect(rcv); } catch (Throwable t) {}
			closeQuietly(out, dev);
		}
	}

	// Called on a MIDI thread with whatever bytes arrived; a message may be split over calls or several may come at once.
	private static void received(int gen, byte[] msg, int offset, int count) {
		if (msg == null) return;
		synchronized (lock) {
			if (gen != generation) return;
			for (int i = offset; i < offset + count && i < msg.length; i++) {
				int b = msg[i] & 0xFF;
				if (b >= 0xF8) continue; // real time (clock, active sensing ...) may sit inside another message
				if (b >= 0xF0) { runningStatus = 0; pendingData1 = -1; continue; } // system common / exclusive: not kept, cancels running status
				if (b >= 0x80) { runningStatus = b; pendingData1 = -1; continue; }
				if (runningStatus == 0) continue; // data without a status (inside system exclusive)
				int type = runningStatus & 0xF0;
				boolean oneByte = type == 0xC0 || type == 0xD0; // program change, channel pressure
				if (oneByte) { push(runningStatus | (b << 8)); continue; }
				if (pendingData1 < 0) { pendingData1 = b; continue; }
				push(runningStatus | (pendingData1 << 8) | (b << 16));
				pendingData1 = -1;
			}
		}
	}

	private static void push(int packed) {
		// under lock
		if (qCount >= QUEUE_MAX) { qHead = (qHead + 1) % QUEUE_MAX; qCount--; } // the oldest goes
		queue[(qHead + qCount) % QUEUE_MAX] = packed;
		qCount++;
	}

	// Up to max waiting messages, oldest first, taken out of the queue.
	public static int[] read(int max) {
		synchronized (lock) {
			int n = Math.min(qCount, Math.max(0, max));
			int[] r = new int[n];
			for (int i = 0; i < n; i++) {
				r[i] = queue[qHead];
				qHead = (qHead + 1) % QUEUE_MAX;
			}
			qCount -= n;
			return r;
		}
	}

	public static int getState() {
		synchronized (lock) {
			return state;
		}
	}

	public static String getError() {
		synchronized (lock) {
			return error;
		}
	}

	public static void close() {
		Object dev, out, rcv;
		synchronized (lock) {
			generation++;
			dev = device;
			out = port;
			rcv = receiver;
			device = null;
			port = null;
			receiver = null;
			state = 0;
			error = "";
			qHead = 0;
			qCount = 0;
			runningStatus = 0;
			pendingData1 = -1;
		}
		if (Build.VERSION.SDK_INT >= 23) close23(dev, out, rcv);
	}

	@TargetApi(23)
	private static void close23(Object dev, Object out, Object rcv) {
		if (out != null && rcv != null) {
			try { ((MidiOutputPort)out).disconnect((MidiReceiver)rcv); } catch (Throwable t) {}
		}
		closeQuietly((MidiOutputPort)out, (MidiDevice)dev);
	}

	@TargetApi(23)
	private static void closeQuietly(MidiOutputPort out, MidiDevice dev) {
		if (out != null) {
			try { out.close(); } catch (Throwable t) {}
		}
		if (dev != null) {
			try { dev.close(); } catch (Throwable t) {}
		}
	}

	private static void setFailed(String why) {
		synchronized (lock) {
			state = -1;
			error = why;
		}
	}
}
