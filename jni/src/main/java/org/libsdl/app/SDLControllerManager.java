package org.libsdl.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

import android.content.Context;
import android.hardware.lights.Light;
import android.hardware.lights.LightsRequest;
import android.hardware.lights.LightsManager;
import android.hardware.lights.LightState;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.graphics.Color;
import android.os.Build;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.os.VibratorManager;
import android.util.Log;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;


public class SDLControllerManager
{

    static native void nativeSetupJNI();

    static native void nativeAddJoystick(int device_id, String name, String desc,
                                                int vendor_id, int product_id,
                                                int button_mask,
                                                int naxes, int axis_mask, int nhats, boolean can_rumble, boolean has_rgb_led,
                                                boolean has_accelerometer, boolean has_gyroscope);
    static native void nativeRemoveJoystick(int device_id);
    static native void nativeAddHaptic(int device_id, String name);
    static native void nativeRemoveHaptic(int device_id);
    static public native boolean onNativePadDown(int device_id, int keycode, int scancode);
    static public native boolean onNativePadUp(int device_id, int keycode, int scancode);
    static native void onNativeJoy(int device_id, int axis,
                                          float value);
    static native void onNativeHat(int device_id, int hat_id,
                                          int x, int y);
    static native void onNativeJoySensor(int device_id, int sensor_type, long sensor_timestamp, float x, float y, float z);
    // The calls above for the main thread's input, see SDLActivity.JoystickCall: the ...IfUnlocked() ones act only while no other thread holds
    // SDL's joystick lock, and answer JOYSTICK_CALL_MADE when made, JOYSTICK_CALL_NOT_SDLS when SDL takes no part in the event (a key that
    // isn't a gamepad button, a hat value out of range: nothing done, as with the calls above), or else, having done nothing, the event's
    // time for the ...At() ones, which wait for the lock as the calls above do. A time of 0 is the time now.
    static native long onNativePadIfUnlocked(long timestamp, int device_id, int keycode, int scancode, boolean down);
    static native boolean onNativePadAt(long timestamp, int device_id, int keycode, int scancode, boolean down);
    static native long onNativeJoyIfUnlocked(long timestamp, int device_id, int axis, float value);
    static native void onNativeJoyAt(long timestamp, int device_id, int axis, float value);
    static native long onNativeHatIfUnlocked(long timestamp, int device_id, int hat_id, int x, int y);
    static native void onNativeHatAt(long timestamp, int device_id, int hat_id, int x, int y);
    static final long JOYSTICK_CALL_MADE = 0;
    static final long JOYSTICK_CALL_NOT_SDLS = -1;
    // False once an SDL without the calls above (libSDL3 without NVGT's android-joystick-calls-when-unlocked patch) was found, which makes
    // the calls further above then, waiting, as before. Only found missing on the main thread: the joystick thread makes a call only after
    // an ...IfUnlocked() one answered.
    private static volatile boolean mCallsIfUnlocked = true;
    private static final long JOYSTICK_CALLS_MISSING = Long.MIN_VALUE;

    private static long callsMissing(UnsatisfiedLinkError e) {
        mCallsIfUnlocked = false;
        return JOYSTICK_CALLS_MISSING;
    }

    /** A gamepad key of the main thread's input, as onNativePadDown() or onNativePadUp() (see SDLActivity.JoystickCall). */
    static final class PadCall extends SDLActivity.JoystickCall {
        private final int mDeviceId, mKeyCode, mScanCode;
        private final boolean mDown;
        private long mTimestamp = 0;
        private boolean mTaken = false; // What SDL answered once made: whether it took the key as a gamepad button.

        PadCall(int device_id, int keycode, int scancode, boolean down) {
            mDeviceId = device_id;
            mKeyCode = keycode;
            mScanCode = scancode;
            mDown = down;
        }

        @Override
        boolean makeIfUnlocked() {
            long answer;
            try {
                answer = mCallsIfUnlocked ? onNativePadIfUnlocked(mTimestamp, mDeviceId, mKeyCode, mScanCode, mDown) : JOYSTICK_CALLS_MISSING;
            } catch (UnsatisfiedLinkError e) {
                answer = callsMissing(e);
            }
            if (answer == JOYSTICK_CALL_MADE || answer == JOYSTICK_CALL_NOT_SDLS) {
                mTaken = answer == JOYSTICK_CALL_MADE;
            } else if (answer == JOYSTICK_CALLS_MISSING) {
                makeWaiting();
            } else {
                mTimestamp = answer;
                return false;
            }
            return true;
        }

        @Override
        void makeWaiting() {
            if (mCallsIfUnlocked) {
                try {
                    mTaken = onNativePadAt(mTimestamp, mDeviceId, mKeyCode, mScanCode, mDown);
                    return;
                } catch (UnsatisfiedLinkError e) {
                    callsMissing(e);
                }
            }
            mTaken = mDown ? onNativePadDown(mDeviceId, mKeyCode, mScanCode) : onNativePadUp(mDeviceId, mKeyCode, mScanCode);
        }

        /** Whether SDL took the key as a gamepad button: what onNativePadDown() or onNativePadUp() answered. Read once the call is made. */
        boolean takenAsButton() {
            return mTaken;
        }
    }

    /** onNativePadDown() or onNativePadUp() for a key of the main thread's input, called only with no input queued before it (see
     *  SDLActivity.queueInput()): made now, unless SDL's joystick lock is held, when it is made later, in order (SDLActivity.JoystickCall),
     *  and true is answered, which SDL answers exactly when it goes on to take that lock. */
    static boolean padEvent(int device_id, int keycode, int scancode, boolean down) {
        PadCall call = new PadCall(device_id, keycode, scancode, down);
        return !SDLActivity.queueJoystickCall(call) || call.takenAsButton();
    }

    /** A gamepad axis of the main thread's input, as onNativeJoy() (see SDLActivity.JoystickCall). */
    static final class JoyCall extends SDLActivity.JoystickCall {
        private final int mDeviceId, mAxis;
        private final float mValue;
        private long mTimestamp = 0;

        JoyCall(int device_id, int axis, float value) {
            mDeviceId = device_id;
            mAxis = axis;
            mValue = value;
        }

        @Override
        boolean makeIfUnlocked() {
            long answer;
            try {
                answer = mCallsIfUnlocked ? onNativeJoyIfUnlocked(mTimestamp, mDeviceId, mAxis, mValue) : JOYSTICK_CALLS_MISSING;
            } catch (UnsatisfiedLinkError e) {
                answer = callsMissing(e);
            }
            if (answer == JOYSTICK_CALLS_MISSING) {
                makeWaiting();
            } else if (answer != JOYSTICK_CALL_MADE && answer != JOYSTICK_CALL_NOT_SDLS) {
                mTimestamp = answer;
                return false;
            }
            return true;
        }

        @Override
        void makeWaiting() {
            if (mCallsIfUnlocked) {
                try {
                    onNativeJoyAt(mTimestamp, mDeviceId, mAxis, mValue);
                    return;
                } catch (UnsatisfiedLinkError e) {
                    callsMissing(e);
                }
            }
            onNativeJoy(mDeviceId, mAxis, mValue);
        }
    }

    /** A gamepad hat of the main thread's input, as onNativeHat() (see SDLActivity.JoystickCall). */
    static final class HatCall extends SDLActivity.JoystickCall {
        private final int mDeviceId, mHatId, mX, mY;
        private long mTimestamp = 0;

        HatCall(int device_id, int hat_id, int x, int y) {
            mDeviceId = device_id;
            mHatId = hat_id;
            mX = x;
            mY = y;
        }

        @Override
        boolean makeIfUnlocked() {
            long answer;
            try {
                answer = mCallsIfUnlocked ? onNativeHatIfUnlocked(mTimestamp, mDeviceId, mHatId, mX, mY) : JOYSTICK_CALLS_MISSING;
            } catch (UnsatisfiedLinkError e) {
                answer = callsMissing(e);
            }
            if (answer == JOYSTICK_CALLS_MISSING) {
                makeWaiting();
            } else if (answer != JOYSTICK_CALL_MADE && answer != JOYSTICK_CALL_NOT_SDLS) {
                mTimestamp = answer;
                return false;
            }
            return true;
        }

        @Override
        void makeWaiting() {
            if (mCallsIfUnlocked) {
                try {
                    onNativeHatAt(mTimestamp, mDeviceId, mHatId, mX, mY);
                    return;
                } catch (UnsatisfiedLinkError e) {
                    callsMissing(e);
                }
            }
            onNativeHat(mDeviceId, mHatId, mX, mY);
        }
    }

    protected static SDLJoystickHandler mJoystickHandler;
    protected static SDLHapticHandler mHapticHandler;

    private static final String TAG = "SDLControllerManager";

    static void initialize() {
        if (mJoystickHandler == null) {
            mJoystickHandler = new SDLJoystickHandler();
        }

        if (mHapticHandler == null) {
            if (Build.VERSION.SDK_INT >= 31 /* Android 12.0 (S) */) {
                mHapticHandler = new SDLHapticHandler_API31();
            } else if (Build.VERSION.SDK_INT >= 26 /* Android 8.0 (O) */) {
                mHapticHandler = new SDLHapticHandler_API26();
            } else {
                mHapticHandler = new SDLHapticHandler();
            }
        }
    }

    // Joystick glue code, just a series of stubs that redirect to the SDLJoystickHandler instance
    static public boolean handleJoystickMotionEvent(MotionEvent event) {
        return mJoystickHandler.handleMotionEvent(event);
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void pollInputDevices() {
        mJoystickHandler.pollInputDevices();
    }

    /**
     * This method is called by SDL using JNI: pollInputDevices() on a thread of its own. SDL called pollInputDevices() every three seconds
     * with its joystick lock held, which Java's UI thread waits for to deliver every gamepad key, axis and hat event, and a poll asks the
     * input manager about the devices over binder calls (their vibrators, lights and sensors too from Android 12 on), so a system slow to
     * answer held the UI thread up. SDL waits only for the first poll (pollInputDevices()), which lists the devices attached when its
     * joysticks start; the poll takes SDL's joystick lock only to add or remove a device. A poll asked for while another waits to start is
     * the same poll.
     */
    static void pollInputDevicesLater() {
        if (mPollPending.getAndSet(true)) {
            return;
        }
        // Made here, as before, when no thread can be started (see SDLActivity.newThreadHandler()).
        SDLActivity.runOn(getPollHandler(), new Runnable() {
            @Override
            public void run() {
                mPollPending.set(false);
                mJoystickHandler.pollInputDevices();
            }
        });
    }

    private static final java.util.concurrent.atomic.AtomicBoolean mPollPending = new java.util.concurrent.atomic.AtomicBoolean(false);
    private static android.os.Handler mPollHandler;

    private static synchronized android.os.Handler getPollHandler() {
        if (mPollHandler == null) {
            mPollHandler = SDLActivity.newThreadHandler("SDLInputDevices");
        }
        return mPollHandler;
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void joystickSetLED(int device_id, int red, int green, int blue) {
        mJoystickHandler.setLED(device_id, red, green, blue);
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void joystickSetSensorsEnabled(int device_id, boolean enabled) {
        mJoystickHandler.setSensorsEnabled(device_id, enabled);
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void pollHapticDevices() {
        mHapticHandler.pollHapticDevices();
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void hapticRun(int device_id, float intensity, int length) {
        mHapticHandler.run(device_id, intensity, length);
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void hapticRumble(int device_id, float low_frequency_intensity, float high_frequency_intensity, int length) {
        mHapticHandler.rumble(device_id, low_frequency_intensity, high_frequency_intensity, length);
    }

    /**
     * This method is called by SDL using JNI.
     */
    static void hapticStop(int device_id)
    {
        mHapticHandler.stop(device_id);
    }

    /**
     * Whether SDL takes a key of a joystick device as a gamepad button: onNativePadDown() and onNativePadUp() answer true exactly then,
     * from these two codes alone (keycode_to_SDL() and scancode_to_SDL() in SDL 3.4.20's joystick/android/SDL_sysjoystick.c, which this
     * follows; keep the two in step). SDLActivity.handleKeyEvent() needs the answer before it can make that call.
     */
    static boolean isPadButton(int keyCode, int scanCode) {
        switch (keyCode) {
        case KeyEvent.KEYCODE_BUTTON_A:
        case KeyEvent.KEYCODE_BUTTON_B:
        case KeyEvent.KEYCODE_BUTTON_X:
        case KeyEvent.KEYCODE_BUTTON_Y:
        case KeyEvent.KEYCODE_BUTTON_L1:
        case KeyEvent.KEYCODE_BUTTON_R1:
        case KeyEvent.KEYCODE_BUTTON_THUMBL:
        case KeyEvent.KEYCODE_BUTTON_THUMBR:
        case KeyEvent.KEYCODE_MENU:
        case KeyEvent.KEYCODE_BUTTON_START:
        case KeyEvent.KEYCODE_BACK:
        case KeyEvent.KEYCODE_BUTTON_SELECT:
        case KeyEvent.KEYCODE_BUTTON_MODE:
        case KeyEvent.KEYCODE_BUTTON_L2:
        case KeyEvent.KEYCODE_MEDIA_RECORD:
        case KeyEvent.KEYCODE_BUTTON_R2:
        case KeyEvent.KEYCODE_BUTTON_C:
        case KeyEvent.KEYCODE_BUTTON_Z:
        case KeyEvent.KEYCODE_DPAD_UP:
        case KeyEvent.KEYCODE_DPAD_DOWN:
        case KeyEvent.KEYCODE_DPAD_LEFT:
        case KeyEvent.KEYCODE_DPAD_RIGHT:
        case KeyEvent.KEYCODE_DPAD_CENTER:
        case KeyEvent.KEYCODE_BUTTON_1:
        case KeyEvent.KEYCODE_BUTTON_2:
        case KeyEvent.KEYCODE_BUTTON_3:
        case KeyEvent.KEYCODE_BUTTON_4:
        case KeyEvent.KEYCODE_BUTTON_5:
        case KeyEvent.KEYCODE_BUTTON_6:
        case KeyEvent.KEYCODE_BUTTON_7:
        case KeyEvent.KEYCODE_BUTTON_8:
        case KeyEvent.KEYCODE_BUTTON_9:
        case KeyEvent.KEYCODE_BUTTON_10:
        case KeyEvent.KEYCODE_BUTTON_11:
        case KeyEvent.KEYCODE_BUTTON_12:
        case KeyEvent.KEYCODE_BUTTON_13:
        case KeyEvent.KEYCODE_BUTTON_14:
        case KeyEvent.KEYCODE_BUTTON_15:
        case KeyEvent.KEYCODE_BUTTON_16:
            return true;
        default:
            // BTN_DPAD_UP, BTN_DPAD_DOWN, BTN_DPAD_LEFT and BTN_DPAD_RIGHT (linux/input-event-codes.h): the left Joy-Con's D-pad.
            return scanCode >= 0x220 && scanCode <= 0x223;
        }
    }

    // Check if a given device is considered a possible SDL joystick
    static public boolean isDeviceSDLJoystick(int deviceId) {
        InputDevice device = InputDevice.getDevice(deviceId);
        // We cannot use InputDevice.isVirtual before API 16, so let's accept
        // only nonnegative device ids (VIRTUAL_KEYBOARD equals -1)
        if ((device == null) || (deviceId < 0)) {
            return false;
        }
        int sources = device.getSources();

        /* This is called for every button press, so let's not spam the logs */
        /*
        if ((sources & InputDevice.SOURCE_CLASS_JOYSTICK) != 0) {
            Log.v(TAG, "Input device " + device.getName() + " has class joystick.");
        }
        if ((sources & InputDevice.SOURCE_DPAD) == InputDevice.SOURCE_DPAD) {
            Log.v(TAG, "Input device " + device.getName() + " is a dpad.");
        }
        if ((sources & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD) {
            Log.v(TAG, "Input device " + device.getName() + " is a gamepad.");
        }
        */

        return ((sources & InputDevice.SOURCE_CLASS_JOYSTICK) != 0 ||
                ((sources & InputDevice.SOURCE_DPAD) == InputDevice.SOURCE_DPAD) ||
                ((sources & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD)
        );
    }

}


/* Actual joystick functionality available for API >= 19 devices */
class SDLJoystickHandler {

    static class SDLJoystick {
        int device_id;
        String name;
        String desc;
        ArrayList<InputDevice.MotionRange> axes;
        ArrayList<InputDevice.MotionRange> hats;
        ArrayList<Light> lights;
        LightsManager.LightsSession lightsSession;
        SensorManager sensorManager;
        SDLJoySensorListener sensorListener;
        Sensor accelerometerSensor;
        Sensor gyroscopeSensor;
    }
    static class RangeComparator implements Comparator<InputDevice.MotionRange> {
        @Override
        public int compare(InputDevice.MotionRange arg0, InputDevice.MotionRange arg1) {
            // Some controllers, like the Moga Pro 2, return AXIS_GAS (22) for right trigger and AXIS_BRAKE (23) for left trigger - swap them so they're sorted in the right order for SDL
            int arg0Axis = arg0.getAxis();
            int arg1Axis = arg1.getAxis();
            if (arg0Axis == MotionEvent.AXIS_GAS) {
                arg0Axis = MotionEvent.AXIS_BRAKE;
            } else if (arg0Axis == MotionEvent.AXIS_BRAKE) {
                arg0Axis = MotionEvent.AXIS_GAS;
            }
            if (arg1Axis == MotionEvent.AXIS_GAS) {
                arg1Axis = MotionEvent.AXIS_BRAKE;
            } else if (arg1Axis == MotionEvent.AXIS_BRAKE) {
                arg1Axis = MotionEvent.AXIS_GAS;
            }

            // Make sure the AXIS_Z is sorted between AXIS_RY and AXIS_RZ.
            // This is because the usual pairing are:
            // - AXIS_X + AXIS_Y (left stick).
            // - AXIS_RX, AXIS_RY (sometimes the right stick, sometimes triggers).
            // - AXIS_Z, AXIS_RZ (sometimes the right stick, sometimes triggers).
            // This sorts the axes in the above order, which tends to be correct
            // for Xbox-ish game pads that have the right stick on RX/RY and the
            // triggers on Z/RZ.
            //
            // Gamepads that don't have AXIS_Z/AXIS_RZ but use
            // AXIS_LTRIGGER/AXIS_RTRIGGER are unaffected by this.
            //
            // References:
            // - https://developer.android.com/develop/ui/views/touch-and-input/game-controllers/controller-input
            // - https://www.kernel.org/doc/html/latest/input/gamepad.html
            if (arg0Axis == MotionEvent.AXIS_Z) {
                arg0Axis = MotionEvent.AXIS_RZ - 1;
            } else if (arg0Axis > MotionEvent.AXIS_Z && arg0Axis < MotionEvent.AXIS_RZ) {
                --arg0Axis;
            }
            if (arg1Axis == MotionEvent.AXIS_Z) {
                arg1Axis = MotionEvent.AXIS_RZ - 1;
            } else if (arg1Axis > MotionEvent.AXIS_Z && arg1Axis < MotionEvent.AXIS_RZ) {
                --arg1Axis;
            }

            return arg0Axis - arg1Axis;
        }
    }

    // Read without a lock: every joystick motion event looks its joystick up here on the main thread, and pollInputDevices() holds
    // this object's lock while it asks the input manager about new devices over binder (their vibrators, lights and sensors from
    // Android 12 on). The list is only changed by pollInputDevices().
    private final java.util.concurrent.CopyOnWriteArrayList<SDLJoystick> mJoysticks;
    // The devices a poll is adding, which another poll leaves to it; under this object's lock.
    private final java.util.HashSet<Integer> mAdding = new java.util.HashSet<Integer>();

    SDLJoystickHandler() {

        mJoysticks = new java.util.concurrent.CopyOnWriteArrayList<SDLJoystick>();
    }

    /**
     * Handles adding and removing of input devices.
     *
     * The devices are looked at with this object's lock held, and handed to SDL after it is let go of: SDL adds and removes them with
     * its joystick lock, which it holds while it calls the first poll (pollInputDevices()), so a poll on another thread that held this
     * lock while it waited for SDL's would leave both threads waiting. SDL gets the same calls in the same order as before.
     */
    void pollInputDevices() {
        ArrayList<SDLJoystick> added = new ArrayList<SDLJoystick>();
        ArrayList<int[]> addedInfo = new ArrayList<int[]>();
        ArrayList<Integer> removedDevices = null;
        synchronized (this) {
        int[] deviceIds = InputDevice.getDeviceIds();

        for (int device_id : deviceIds) {
            if (SDLControllerManager.isDeviceSDLJoystick(device_id)) {
                SDLJoystick joystick = getJoystick(device_id);
                if (joystick == null && !mAdding.contains(device_id)) {
                    InputDevice joystickDevice = InputDevice.getDevice(device_id);
                    if (joystickDevice == null) {
                        // Removed since isDeviceSDLJoystick() found it: the input manager forgets a device on a binder thread whenever
                        // it goes (InputManager on Android 5 to 13, InputManagerGlobal on 14 to 16), and the null was dereferenced below,
                        // which ended the app on the thread polling. Left out, as a poll made a moment later leaves it out.
                        continue;
                    }
                    joystick = new SDLJoystick();
                    joystick.device_id = device_id;
                    joystick.name = joystickDevice.getName();
                    joystick.desc = getJoystickDescriptor(joystickDevice);
                    joystick.axes = new ArrayList<InputDevice.MotionRange>();
                    joystick.hats = new ArrayList<InputDevice.MotionRange>();
                    java.util.Set<Integer> axisStrsSet = new java.util.HashSet<Integer>();
                    joystick.lights = new ArrayList<Light>();

                    // A copy: getMotionRanges() is the device's own list (InputDevice on Android 5 to 16), which the input manager shares
                    // with every user of the device, the main thread among them (getMotionRange() reads it there, as ViewRootImpl's touch
                    // navigation handler does on Android 5), and sorting it in place here, on the thread polling, reordered it under such
                    // a reader. The axes are sorted the same.
                    List<InputDevice.MotionRange> ranges = new ArrayList<InputDevice.MotionRange>(joystickDevice.getMotionRanges());
                    Collections.sort(ranges, new RangeComparator());
                    for (InputDevice.MotionRange range : ranges) {
                        if (((range.getSource() & InputDevice.SOURCE_CLASS_JOYSTICK) != 0) && axisStrsSet.add(range.getAxis())) {
                            if (range.getAxis() == MotionEvent.AXIS_HAT_X || range.getAxis() == MotionEvent.AXIS_HAT_Y) {
                                joystick.hats.add(range);
                            } else {
                                joystick.axes.add(range);
                            }
                        }
                    }

                    boolean can_rumble = false;
                    boolean has_rgb_led = false;
                    boolean has_accelerometer = false;
                    boolean has_gyroscope = false;
                    if (Build.VERSION.SDK_INT >= 31 /* Android 12.0 (S) */) {
                        VibratorManager vibratorManager = joystickDevice.getVibratorManager();
                        int[] vibrators = vibratorManager.getVibratorIds();
                        if (vibrators.length > 0) {
                            can_rumble = true;
                        }
                        LightsManager lightsManager = joystickDevice.getLightsManager();
                        List<Light> lights = lightsManager.getLights();
                        for (Light light : lights) {
                            if (light.hasRgbControl()) {
                                joystick.lights.add(light);
                            }
                        }
                        if (!joystick.lights.isEmpty()) {
                            joystick.lightsSession = lightsManager.openSession();
                            has_rgb_led = true;
                        }
                        // The first getSensorManager() call creates the framework's InputDeviceSensorManager, which
                        // listens for input device changes on its own thread. On Android 12 its handler looks the
                        // changed device up and calls hasSensor() on it without a null check, so a device that is
                        // gone by then throws a NullPointerException there and takes the process down. Android 13
                        // added the check; on 12 controller motion sensors are left unused instead.
                        SensorManager sensorManager = Build.VERSION.SDK_INT >= 33 /* Android 13 (T) */ ? joystickDevice.getSensorManager() : null;
                        if (sensorManager != null) {
                            joystick.sensorManager = sensorManager;
                            joystick.sensorListener = new SDLJoySensorListener(joystick.device_id);
                            joystick.accelerometerSensor = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
                            if (joystick.accelerometerSensor != null) {
                                has_accelerometer = true;
                            }
                            joystick.gyroscopeSensor = sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE);
                            if (joystick.gyroscopeSensor != null) {
                                has_gyroscope = true;
                            }
                        }
                    }

                    mAdding.add(device_id);
                    added.add(joystick);
                    addedInfo.add(new int[] { getVendorId(joystickDevice), getProductId(joystickDevice), getButtonMask(joystickDevice),
                            getAxisMask(joystick.axes), can_rumble ? 1 : 0, has_rgb_led ? 1 : 0, has_accelerometer ? 1 : 0, has_gyroscope ? 1 : 0 });
                }
            }
        }

        /* Check removed devices */
        for (SDLJoystick joystick : mJoysticks) {
            int device_id = joystick.device_id;
            int i;
            for (i = 0; i < deviceIds.length; i++) {
                if (device_id == deviceIds[i]) break;
            }
            // Not one another poll is still adding: SDL would hear of its removal before its addition, which that poll makes after this one
            // let go of the lock, and would then keep a joystick that is gone. Polls ran one after the other with SDL's joystick lock held,
            // and since that lock isn't held for them (pollInputDevicesLater()), SDL's first poll and a later one can overlap. The next poll
            // removes it, once it has been added.
            if (i == deviceIds.length && !mAdding.contains(device_id)) {
                if (removedDevices == null) {
                    removedDevices = new ArrayList<Integer>();
                }
                removedDevices.add(device_id);
            }
        }
        }

        for (int i = 0; i < added.size(); i++) {
            SDLJoystick joystick = added.get(i);
            int[] info = addedInfo.get(i);
            mJoysticks.add(joystick);
            SDLControllerManager.nativeAddJoystick(joystick.device_id, joystick.name, joystick.desc,
                    info[0], info[1],
                    info[2], joystick.axes.size(), info[3], joystick.hats.size()/2, info[4] != 0, info[5] != 0,
                    info[6] != 0, info[7] != 0);
            synchronized (this) {
                mAdding.remove(joystick.device_id);
            }
        }

        if (removedDevices != null) {
            for (int device_id : removedDevices) {
                SDLControllerManager.nativeRemoveJoystick(device_id);
                synchronized (this) {
                for (int i = 0; i < mJoysticks.size(); i++) {
                    if (mJoysticks.get(i).device_id == device_id) {
                        if (Build.VERSION.SDK_INT >= 31 /* Android 12.0 (S) */) {
                            if (mJoysticks.get(i).lightsSession != null) {
                                try {
                                    mJoysticks.get(i).lightsSession.close();
                                } catch (Exception e) {
                                    // Session may already be unregistered when device disconnects
                                }
                                mJoysticks.get(i).lightsSession = null;
                            }
                        }
                        mJoysticks.remove(i);
                        break;
                    }
                }
                }
            }
        }
    }

    protected SDLJoystick getJoystick(int device_id) {
        for (SDLJoystick joystick : mJoysticks) {
            if (joystick.device_id == device_id) {
                return joystick;
            }
        }
        return null;
    }

    /**
     * Handles given MotionEvent.
     * @param event the event to be handled.
     * @return if given event was processed.
     */
    boolean handleMotionEvent(MotionEvent event) {
        int actionPointerIndex = event.getActionIndex();
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_MOVE) {
            SDLJoystick joystick = getJoystick(event.getDeviceId());
            if (joystick != null) {
                for (int i = 0; i < joystick.axes.size(); i++) {
                    InputDevice.MotionRange range = joystick.axes.get(i);
                    /* Normalize the value to -1...1 */
                    float value = (event.getAxisValue(range.getAxis(), actionPointerIndex) - range.getMin()) / range.getRange() * 2.0f - 1.0f;
                    queueJoy(joystick.device_id, i, value);
                }
                for (int i = 0; i < joystick.hats.size() / 2; i++) {
                    int hatX = Math.round(event.getAxisValue(joystick.hats.get(2 * i).getAxis(), actionPointerIndex));
                    int hatY = Math.round(event.getAxisValue(joystick.hats.get(2 * i + 1).getAxis(), actionPointerIndex));
                    queueHat(joystick.device_id, i, hatX, hatY);
                }
            }
        }
        return true;
    }

    // Through SDL's input queue, after the input that came before them, see SDLActivity.queueInput(), and as joystick calls, see
    // SDLActivity.JoystickCall.
    private static void queueJoy(final int device_id, final int axis, final float value) {
        SDLActivity.queueJoystickCall(new SDLControllerManager.JoyCall(device_id, axis, value));
    }

    private static void queueHat(final int device_id, final int hat_id, final int x, final int y) {
        SDLActivity.queueJoystickCall(new SDLControllerManager.HatCall(device_id, hat_id, x, y));
    }

    String getJoystickDescriptor(InputDevice joystickDevice) {
        String desc = joystickDevice.getDescriptor();

        if (desc != null && !desc.isEmpty()) {
            return desc;
        }

        return joystickDevice.getName();
    }

    int getProductId(InputDevice joystickDevice) {
        return joystickDevice.getProductId();
    }

    int getVendorId(InputDevice joystickDevice) {
        return joystickDevice.getVendorId();
    }

    int getAxisMask(List<InputDevice.MotionRange> ranges) {
        // For compatibility, keep computing the axis mask like before,
        // only really distinguishing 2, 4 and 6 axes.
        int axis_mask = 0;
        if (ranges.size() >= 2) {
            // ((1 << SDL_GAMEPAD_AXIS_LEFTX) | (1 << SDL_GAMEPAD_AXIS_LEFTY))
            axis_mask |= 0x0003;
        }
        if (ranges.size() >= 4) {
            // ((1 << SDL_GAMEPAD_AXIS_RIGHTX) | (1 << SDL_GAMEPAD_AXIS_RIGHTY))
            axis_mask |= 0x000c;
        }
        if (ranges.size() >= 6) {
            // ((1 << SDL_GAMEPAD_AXIS_LEFT_TRIGGER) | (1 << SDL_GAMEPAD_AXIS_RIGHT_TRIGGER))
            axis_mask |= 0x0030;
        }
        // Also add an indicator bit for whether the sorting order has changed.
        // This serves to disable outdated gamecontrollerdb.txt mappings.
        boolean have_z = false;
        boolean have_past_z_before_rz = false;
        for (InputDevice.MotionRange range : ranges) {
            int axis = range.getAxis();
            if (axis == MotionEvent.AXIS_Z) {
                have_z = true;
            } else if (axis > MotionEvent.AXIS_Z && axis < MotionEvent.AXIS_RZ) {
                have_past_z_before_rz = true;
            }
        }
        if (have_z && have_past_z_before_rz) {
            // If both these exist, the compare() function changed sorting order.
            // Set a bit to indicate this fact.
            axis_mask |= 0x8000;
        }
        return axis_mask;
    }

    int getButtonMask(InputDevice joystickDevice) {
        int button_mask = 0;
        int[] keys = new int[] {
            KeyEvent.KEYCODE_BUTTON_A,
            KeyEvent.KEYCODE_BUTTON_B,
            KeyEvent.KEYCODE_BUTTON_X,
            KeyEvent.KEYCODE_BUTTON_Y,
            KeyEvent.KEYCODE_BACK,
            KeyEvent.KEYCODE_MENU,
            KeyEvent.KEYCODE_BUTTON_MODE,
            KeyEvent.KEYCODE_BUTTON_START,
            KeyEvent.KEYCODE_BUTTON_THUMBL,
            KeyEvent.KEYCODE_BUTTON_THUMBR,
            KeyEvent.KEYCODE_BUTTON_L1,
            KeyEvent.KEYCODE_BUTTON_R1,
            KeyEvent.KEYCODE_DPAD_UP,
            KeyEvent.KEYCODE_DPAD_DOWN,
            KeyEvent.KEYCODE_DPAD_LEFT,
            KeyEvent.KEYCODE_DPAD_RIGHT,
            KeyEvent.KEYCODE_BUTTON_SELECT,
            KeyEvent.KEYCODE_DPAD_CENTER,

            // These don't map into any SDL controller buttons directly
            KeyEvent.KEYCODE_BUTTON_L2,
            KeyEvent.KEYCODE_BUTTON_R2,
            KeyEvent.KEYCODE_BUTTON_C,
            KeyEvent.KEYCODE_BUTTON_Z,
            KeyEvent.KEYCODE_BUTTON_1,
            KeyEvent.KEYCODE_BUTTON_2,
            KeyEvent.KEYCODE_BUTTON_3,
            KeyEvent.KEYCODE_BUTTON_4,
            KeyEvent.KEYCODE_BUTTON_5,
            KeyEvent.KEYCODE_BUTTON_6,
            KeyEvent.KEYCODE_BUTTON_7,
            KeyEvent.KEYCODE_BUTTON_8,
            KeyEvent.KEYCODE_BUTTON_9,
            KeyEvent.KEYCODE_BUTTON_10,
            KeyEvent.KEYCODE_BUTTON_11,
            KeyEvent.KEYCODE_BUTTON_12,
            KeyEvent.KEYCODE_BUTTON_13,
            KeyEvent.KEYCODE_BUTTON_14,
            KeyEvent.KEYCODE_BUTTON_15,
            KeyEvent.KEYCODE_BUTTON_16,
        };
        int[] masks = new int[] {
            (1 << 0),   // A -> A
            (1 << 1),   // B -> B
            (1 << 2),   // X -> X
            (1 << 3),   // Y -> Y
            (1 << 4),   // BACK -> BACK
            (1 << 6),   // MENU -> START
            (1 << 5),   // MODE -> GUIDE
            (1 << 6),   // START -> START
            (1 << 7),   // THUMBL -> LEFTSTICK
            (1 << 8),   // THUMBR -> RIGHTSTICK
            (1 << 9),   // L1 -> LEFTSHOULDER
            (1 << 10),  // R1 -> RIGHTSHOULDER
            (1 << 11),  // DPAD_UP -> DPAD_UP
            (1 << 12),  // DPAD_DOWN -> DPAD_DOWN
            (1 << 13),  // DPAD_LEFT -> DPAD_LEFT
            (1 << 14),  // DPAD_RIGHT -> DPAD_RIGHT
            (1 << 4),   // SELECT -> BACK
            (1 << 0),   // DPAD_CENTER -> A
            (1 << 15),  // L2 -> ??
            (1 << 16),  // R2 -> ??
            (1 << 17),  // C -> ??
            (1 << 18),  // Z -> ??
            (1 << 20),  // 1 -> ??
            (1 << 21),  // 2 -> ??
            (1 << 22),  // 3 -> ??
            (1 << 23),  // 4 -> ??
            (1 << 24),  // 5 -> ??
            (1 << 25),  // 6 -> ??
            (1 << 26),  // 7 -> ??
            (1 << 27),  // 8 -> ??
            (1 << 28),  // 9 -> ??
            (1 << 29),  // 10 -> ??
            (1 << 30),  // 11 -> ??
            (1 << 31),  // 12 -> ??
            // We're out of room...
            0xFFFFFFFF,  // 13 -> ??
            0xFFFFFFFF,  // 14 -> ??
            0xFFFFFFFF,  // 15 -> ??
            0xFFFFFFFF,  // 16 -> ??
        };
        boolean[] has_keys = joystickDevice.hasKeys(keys);
        for (int i = 0; i < keys.length; ++i) {
            if (has_keys[i]) {
                button_mask |= masks[i];
            }
        }
        return button_mask;
    }

    void setLED(int device_id, int red, int green, int blue) {
        if (Build.VERSION.SDK_INT < 31 /* Android 12.0 (S) */) {
            return;
        }
        SDLJoystick joystick = getJoystick(device_id);
        if (joystick == null || joystick.lights.isEmpty()) {
            return;
        }
        LightsRequest.Builder lightsRequest = new LightsRequest.Builder();
        LightState lightState = new LightState.Builder().setColor(Color.rgb(red, green, blue)).build();
        for (Light light : joystick.lights) {
            if (light.hasRgbControl()) {
                lightsRequest.addLight(light, lightState);
            }
        }
        joystick.lightsSession.requestLights(lightsRequest.build());
    }

    void setSensorsEnabled(int device_id, boolean enabled) {
        if (Build.VERSION.SDK_INT < 31 /* Android 12.0 (S) */) {
            return;
        }
        SDLJoystick joystick = getJoystick(device_id);
        if (joystick == null || joystick.sensorManager == null) {
            return;
        }
        if (enabled) {
            if (joystick.accelerometerSensor != null) {
                SDLSensorManager.registerListener(joystick.sensorManager, joystick.sensorListener, joystick.accelerometerSensor, SensorManager.SENSOR_DELAY_GAME);
            }
            if (joystick.gyroscopeSensor != null) {
                SDLSensorManager.registerListener(joystick.sensorManager, joystick.sensorListener, joystick.gyroscopeSensor, SensorManager.SENSOR_DELAY_GAME);
            }
        } else {
            if (joystick.accelerometerSensor != null) {
                SDLSensorManager.unregisterListener(joystick.sensorManager, joystick.sensorListener, joystick.accelerometerSensor);
            }
            if (joystick.gyroscopeSensor != null) {
                SDLSensorManager.unregisterListener(joystick.sensorManager, joystick.sensorListener, joystick.gyroscopeSensor);
            }
        }
    }
}

class SDLHapticHandler_API31 extends SDLHapticHandler {
    @Override
    void run(int device_id, float intensity, int length) {
        SDLHaptic haptic = getHaptic(device_id);
        if (haptic != null) {
            vibrate(haptic.vib, intensity, length);
        }
    }

    @Override
    void rumble(int device_id, float low_frequency_intensity, float high_frequency_intensity, int length) {
        InputDevice device = InputDevice.getDevice(device_id);
        if (device == null) {
            return;
        }

        if (Build.VERSION.SDK_INT < 31 /* Android 12.0 (S) */) {
            /* Silence 'lint' warning */
            return;
        }

        VibratorManager manager = device.getVibratorManager();
        int[] vibrators = manager.getVibratorIds();
        if (vibrators.length >= 2) {
            vibrate(manager.getVibrator(vibrators[0]), low_frequency_intensity, length);
            vibrate(manager.getVibrator(vibrators[1]), high_frequency_intensity, length);
        } else if (vibrators.length == 1) {
            float intensity = (low_frequency_intensity * 0.6f) + (high_frequency_intensity * 0.4f);
            vibrate(manager.getVibrator(vibrators[0]), intensity, length);
        }
    }

    private void vibrate(Vibrator vibrator, float intensity, int length) {

        if (Build.VERSION.SDK_INT < 31 /* Android 12.0 (S) */) {
            /* Silence 'lint' warning */
            return;
        }

        if (intensity == 0.0f) {
            vibrator.cancel();
            return;
        }

        int value = Math.round(intensity * 255);
        if (value > 255) {
            value = 255;
        }
        if (value < 1) {
            vibrator.cancel();
            return;
        }
        try {
            vibrator.vibrate(VibrationEffect.createOneShot(length, value));
        }
        catch (Exception e) {
            // Fall back to the generic method, which uses DEFAULT_AMPLITUDE, but works even if
            // something went horribly wrong with the Android 8.0 APIs.
            vibrator.vibrate(length);
        }
    }
}

class SDLHapticHandler_API26 extends SDLHapticHandler {
    @Override
    void run(int device_id, float intensity, int length) {

        if (Build.VERSION.SDK_INT < 26 /* Android 8.0 (O) */) {
            /* Silence 'lint' warning */
            return;
        }

        SDLHaptic haptic = getHaptic(device_id);
        if (haptic != null) {
            if (intensity == 0.0f) {
                stop(device_id);
                return;
            }

            int vibeValue = Math.round(intensity * 255);

            if (vibeValue > 255) {
                vibeValue = 255;
            }
            if (vibeValue < 1) {
                stop(device_id);
                return;
            }
            try {
                haptic.vib.vibrate(VibrationEffect.createOneShot(length, vibeValue));
            }
            catch (Exception e) {
                // Fall back to the generic method, which uses DEFAULT_AMPLITUDE, but works even if
                // something went horribly wrong with the Android 8.0 APIs.
                haptic.vib.vibrate(length);
            }
        }
    }
}

class SDLHapticHandler {

    static class SDLHaptic {
        int device_id;
        String name;
        Vibrator vib;
    }

    private final ArrayList<SDLHaptic> mHaptics;

    SDLHapticHandler() {
        mHaptics = new ArrayList<SDLHaptic>();
    }

    void run(int device_id, float intensity, int length) {
        SDLHaptic haptic = getHaptic(device_id);
        if (haptic != null) {
            haptic.vib.vibrate(length);
        }
    }

    void rumble(int device_id, float low_frequency_intensity, float high_frequency_intensity, int length) {
        // Not supported in older APIs
    }

    void stop(int device_id) {
        SDLHaptic haptic = getHaptic(device_id);
        if (haptic != null) {
            haptic.vib.cancel();
        }
    }

    synchronized void pollHapticDevices() {

        final int deviceId_VIBRATOR_SERVICE = 999999;
        boolean hasVibratorService = false;

        /* Check VIBRATOR_SERVICE */
        Vibrator vib = (Vibrator) SDL.getContext().getSystemService(Context.VIBRATOR_SERVICE);
        if (vib != null) {
            hasVibratorService = vib.hasVibrator();

            if (hasVibratorService) {
                SDLHaptic haptic = getHaptic(deviceId_VIBRATOR_SERVICE);
                if (haptic == null) {
                    haptic = new SDLHaptic();
                    haptic.device_id = deviceId_VIBRATOR_SERVICE;
                    haptic.name = "VIBRATOR_SERVICE";
                    haptic.vib = vib;
                    mHaptics.add(haptic);
                    SDLControllerManager.nativeAddHaptic(haptic.device_id, haptic.name);
                }
            }
        }

        /* Check removed devices */
        ArrayList<Integer> removedDevices = null;
        for (SDLHaptic haptic : mHaptics) {
            int device_id = haptic.device_id;
            if (device_id != deviceId_VIBRATOR_SERVICE || !hasVibratorService) {
                if (removedDevices == null) {
                    removedDevices = new ArrayList<Integer>();
                }
                removedDevices.add(device_id);
            }  // else: don't remove the vibrator if it is still present
        }

        if (removedDevices != null) {
            for (int device_id : removedDevices) {
                SDLControllerManager.nativeRemoveHaptic(device_id);
                for (int i = 0; i < mHaptics.size(); i++) {
                    if (mHaptics.get(i).device_id == device_id) {
                        mHaptics.remove(i);
                        break;
                    }
                }
            }
        }
    }

    synchronized protected SDLHaptic getHaptic(int device_id) {
        for (SDLHaptic haptic : mHaptics) {
            if (haptic.device_id == device_id) {
                return haptic;
            }
        }
        return null;
    }
}

class SDLGenericMotionListener_API14 implements View.OnGenericMotionListener {
    protected static final int SDL_PEN_DEVICE_TYPE_UNKNOWN = 0;
    protected static final int SDL_PEN_DEVICE_TYPE_DIRECT = 1;
    protected static final int SDL_PEN_DEVICE_TYPE_INDIRECT = 2;

    // Generic Motion (mouse hover, joystick...) events go here
    @Override
    public boolean onGenericMotion(View v, MotionEvent event) {
        if (event.getSource() == InputDevice.SOURCE_JOYSTICK)
            return SDLControllerManager.handleJoystickMotionEvent(event);

        float x, y;
        int action = event.getActionMasked();
        int pointerCount = event.getPointerCount();
        boolean consumed = false;

        for (int i = 0; i < pointerCount; i++) {
            int toolType = event.getToolType(i);

            if (toolType == MotionEvent.TOOL_TYPE_MOUSE) {
                int buttonState = event.getButtonState();

                switch (action) {
                    case MotionEvent.ACTION_SCROLL:
                        x = event.getAxisValue(MotionEvent.AXIS_HSCROLL, i);
                        y = event.getAxisValue(MotionEvent.AXIS_VSCROLL, i);
                        SDLSurface.queueMouse(buttonState, action, x, y, false);
                        consumed = true;
                        break;

                    case MotionEvent.ACTION_HOVER_MOVE:     // Absolute mode mouse movement
                    case MotionEvent.ACTION_MOVE:           // Relative mode mouse movement
                    case MotionEvent.ACTION_BUTTON_PRESS:
                    case MotionEvent.ACTION_BUTTON_RELEASE:
                        boolean isRelative = checkRelativeEvent(event);
                        x = getEventX(event, i);
                        y = getEventY(event, i);

                        if (isRelative || (action != MotionEvent.ACTION_BUTTON_PRESS && action != MotionEvent.ACTION_BUTTON_RELEASE)) {
                            // In absolute mode, we get touch events alongside the mouse clicks, and handle those elsewhere. 
                            // In relative mode, we ONLY get the ACTION_BUTTON_PRESS/ACTION_BUTTON_RELEASE, so if we don't consume them they
                            // will be turned into key events for Enter or Select or Back or something similar.
                            SDLSurface.queueMouse(buttonState, action, x, y, isRelative);
                            consumed = true;                            
                        }
                        break;

                    default:
                        break;
                }
            } else if (toolType == MotionEvent.TOOL_TYPE_STYLUS || toolType == MotionEvent.TOOL_TYPE_ERASER) {
                switch (action) {
                    case MotionEvent.ACTION_HOVER_ENTER:
                    case MotionEvent.ACTION_HOVER_MOVE:
                    case MotionEvent.ACTION_HOVER_EXIT:
                        x = event.getX(i);
                        y = event.getY(i);
                        float p = event.getPressure(i);
                        if (p > 1.0f) {
                            // may be larger than 1.0f on some devices
                            // see the documentation of getPressure(i)
                            p = 1.0f;
                        }

                        // BUTTON_STYLUS_PRIMARY is 2^5, so shift by 4, and apply SDL_PEN_INPUT_DOWN/SDL_PEN_INPUT_ERASER_TIP
                        int buttons = (event.getButtonState() >> 4) | (1 << (toolType == MotionEvent.TOOL_TYPE_STYLUS ? 0 : 30));
                        if ((event.getButtonState() & MotionEvent.BUTTON_TERTIARY) != 0) {
                            buttons |= 0x08;
                        }

                        SDLSurface.queuePen(event.getPointerId(i), getPenDeviceType(event.getDevice()), buttons, action, x, y, p);
                        consumed = true;
                        break;
                }
            }
        }

        return consumed;
    }

    boolean supportsRelativeMouse() {
        return false;
    }

    boolean inRelativeMode() {
        return false;
    }

    boolean setRelativeMouseEnabled(boolean enabled) {
        return false;
    }

    void reclaimRelativeMouseModeIfNeeded() {

    }

    boolean checkRelativeEvent(MotionEvent event) {
        return inRelativeMode();
    }

    float getEventX(MotionEvent event, int pointerIndex) {
        return event.getX(pointerIndex);
    }

    float getEventY(MotionEvent event, int pointerIndex) {
        return event.getY(pointerIndex);
    }

    int getPenDeviceType(InputDevice penDevice) {
        return SDL_PEN_DEVICE_TYPE_UNKNOWN;
    }
}

class SDLGenericMotionListener_API24 extends SDLGenericMotionListener_API14 {
    // Generic Motion (mouse hover, joystick...) events go here

    private boolean mRelativeModeEnabled;

    @Override
    boolean supportsRelativeMouse() {
        return true;
    }

    @Override
    boolean inRelativeMode() {
        return mRelativeModeEnabled;
    }

    @Override
    boolean setRelativeMouseEnabled(boolean enabled) {
        mRelativeModeEnabled = enabled;
        return true;
    }

    @Override
    float getEventX(MotionEvent event, int pointerIndex) {
        if (Build.VERSION.SDK_INT < 24 /* Android 7.0 (N) */) {
            /* Silence 'lint' warning */
            return 0;
        }

        if (mRelativeModeEnabled && event.getToolType(pointerIndex) == MotionEvent.TOOL_TYPE_MOUSE) {
            return event.getAxisValue(MotionEvent.AXIS_RELATIVE_X, pointerIndex);
        } else {
            return event.getX(pointerIndex);
        }
    }

    @Override
    float getEventY(MotionEvent event, int pointerIndex) {
        if (Build.VERSION.SDK_INT < 24 /* Android 7.0 (N) */) {
            /* Silence 'lint' warning */
            return 0;
        }

        if (mRelativeModeEnabled && event.getToolType(pointerIndex) == MotionEvent.TOOL_TYPE_MOUSE) {
            return event.getAxisValue(MotionEvent.AXIS_RELATIVE_Y, pointerIndex);
        } else {
            return event.getY(pointerIndex);
        }
    }
}

class SDLGenericMotionListener_API26 extends SDLGenericMotionListener_API24 {
    // Generic Motion (mouse hover, joystick...) events go here
    private volatile boolean mRelativeModeEnabled; // Set on SDL's thread, read on the main thread and the pointer capture one
    // Held by setRelativeMouseEnabled() across its capture call and the change of mRelativeModeEnabled, and on Android 8 to 11 by the pointer
    // capture thread's reclaim across its check of mRelativeModeEnabled and its request, see reclaimRelativeMouseModeIfNeeded().
    private final Object mPointerCaptureLock = new Object();

    @Override
    boolean supportsRelativeMouse() {
        return (!SDLActivity.isDeXMode() || Build.VERSION.SDK_INT >= 27 /* Android 8.1 (O_MR1) */);
    }

    @Override
    boolean inRelativeMode() {
        return mRelativeModeEnabled;
    }

    @Override
    boolean setRelativeMouseEnabled(boolean enabled) {

        if (Build.VERSION.SDK_INT < 26 /* Android 8.0 (O) */) {
            /* Silence 'lint' warning */
            return false;
        }

        if (!SDLActivity.isDeXMode() || Build.VERSION.SDK_INT >= 27 /* Android 8.1 (O_MR1) */) {
            synchronized (mPointerCaptureLock) {
                if (enabled) {
                    SDLActivity.getContentView().requestPointerCapture();
                } else {
                    SDLActivity.getContentView().releasePointerCapture();
                }
                mRelativeModeEnabled = enabled;
            }
            return true;
        } else {
            return false;
        }
    }

    @Override
    void reclaimRelativeMouseModeIfNeeded() {

        if (Build.VERSION.SDK_INT < 26 /* Android 8.0 (O) */) {
            /* Silence 'lint' warning */
            return;
        }

        if (Build.VERSION.SDK_INT <= 30 /* Android 11 (R) */) {
            // Called on the main thread as the window gains the focus. Up to Android 11 the request is a binder call into the input manager
            // service that waits for its answer (IInputManager.requestPointerCapture() became a oneway call in Android 12), which a slow
            // system could hold long enough for the main thread to be reported as not responding. There ViewRootImpl takes it on any thread
            // (Android 8 to 11: the window token of its AttachInfo, a final field, and the capture state it checks first), as SDL's thread
            // makes it in setRelativeMouseEnabled(), so it is made on a thread of its own, which asks whether relative mode is still on as it
            // runs. From Android 12 the call returns at once, and is made here as before. Without relative mode there is nothing to ask for.
            // The check and the request are made under mPointerCaptureLock, as one step against SDL's thread turning relative mode off: read
            // just before that thread released the capture and set the mode off, a true made the request after the release, and the pointer
            // stayed captured, its moves delivered as relative ones, with relative mode off. (The framework can still swallow a release that
            // comes right after a request, before the main thread has heard the capture change: ViewRootImpl asks only when its own state
            // differs, as it did before this thread existed.)
            if (!mRelativeModeEnabled) {
                return;
            }
            SDLActivity.runOn(getPointerCaptureHandler(), new Runnable() {
                @Override
                public void run() {
                    try {
                        synchronized (mPointerCaptureLock) {
                            reclaimRelativeMouseModeNow();
                        }
                    } catch (RuntimeException e) {
                        // The view went from its window meanwhile (its AttachInfo set to null on the main thread): nothing to capture.
                        Log.w("SDL", "Unable to reclaim the pointer capture", e);
                    }
                }
            });
            return;
        }

        reclaimRelativeMouseModeNow();
    }

    private void reclaimRelativeMouseModeNow() {
        if (mRelativeModeEnabled && !SDLActivity.isDeXMode()) {
            SDLActivity.getContentView().requestPointerCapture();
        }
    }

    private static android.os.Handler mPointerCaptureHandler;

    private static synchronized android.os.Handler getPointerCaptureHandler() {
        if (mPointerCaptureHandler == null) {
            mPointerCaptureHandler = SDLActivity.newThreadHandler("SDLPointerCapture"); // Null when no thread starts: then made here, as before.
        }
        return mPointerCaptureHandler;
    }

    @Override
    boolean checkRelativeEvent(MotionEvent event) {
        if (Build.VERSION.SDK_INT < 26 /* Android 8.0 (O) */) {
            /* Silence 'lint' warning */
            return false;
        }
        return event.getSource() == InputDevice.SOURCE_MOUSE_RELATIVE;
    }

    @Override
    float getEventX(MotionEvent event, int pointerIndex) {
        // Relative mouse in capture mode will only have relative for X/Y
        return event.getX(pointerIndex);
    }

    @Override
    float getEventY(MotionEvent event, int pointerIndex) {
        // Relative mouse in capture mode will only have relative for X/Y
        return event.getY(pointerIndex);
    }
}

class SDLGenericMotionListener_API29 extends SDLGenericMotionListener_API26 {
    @Override
    int getPenDeviceType(InputDevice penDevice)
    {
        if (penDevice == null) {
            return SDL_PEN_DEVICE_TYPE_UNKNOWN;
        }

        return penDevice.isExternal() ? SDL_PEN_DEVICE_TYPE_INDIRECT : SDL_PEN_DEVICE_TYPE_DIRECT;
    }
}

class SDLJoySensorListener implements SensorEventListener {
    int device_id;

    public SDLJoySensorListener(int device_id) {
        this.device_id = device_id;
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {}

    @Override
    public void onSensorChanged(SensorEvent event) {
        final int sensor_type = event.sensor.getType();
        final long timestamp = event.timestamp;
        final float x = event.values[0], y = event.values[1], z = event.values[2];
        // The input queue belongs to the main thread, and an input device's sensor manager calls this on a thread of its own ("SensorThread",
        // InputDeviceSensorManager on Android 13 to 16, for a listener registered without a Handler, as SDLSensorManager registers it): there the
        // call goes to SDL at once, as it always went, and its order against the main thread's input was never fixed. On the main thread it goes
        // through SDL's input queue, after the input that came before it, see SDLActivity.queueInput().
        if (android.os.Looper.myLooper() != android.os.Looper.getMainLooper()) {
            SDLControllerManager.onNativeJoySensor(device_id, sensor_type, timestamp, x, y, z);
        } else if (SDLActivity.inputQueued()) {
            SDLActivity.queueInput(new Runnable() {
                @Override
                public void run() {
                    SDLControllerManager.onNativeJoySensor(device_id, sensor_type, timestamp, x, y, z);
                }
            });
        } else {
            SDLControllerManager.onNativeJoySensor(device_id, sensor_type, timestamp, x, y, z);
        }
    }
}
