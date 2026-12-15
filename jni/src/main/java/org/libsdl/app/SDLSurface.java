package org.libsdl.app;


import android.content.Context;
import android.content.pm.ActivityInfo;
import android.graphics.Insets;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Build;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.Display;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.PointerIcon;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;

import android.view.ScaleGestureDetector;

/**
    SDLSurface. This is what we draw on, so we need to know when it's created
    in order to do anything useful.

    Because of this, that's where we set up the SDL thread
*/
public class SDLSurface extends SurfaceView implements SurfaceHolder.Callback,
    View.OnApplyWindowInsetsListener, View.OnKeyListener, View.OnTouchListener,
    SensorEventListener, ScaleGestureDetector.OnScaleGestureListener {

    // Sensors
    protected SensorManager mSensorManager;
    protected Display mDisplay;

    // Keep track of the surface size to normalize touch events
    protected float mWidth, mHeight;

    // Is SurfaceView ready for rendering
    protected boolean mIsSurfaceReady;

    // Is on-screen keyboard visible
    protected boolean mKeyboardVisible;

    // Pinch events
    private final ScaleGestureDetector scaleGestureDetector;

    // Startup
    protected SDLSurface(Context context) {
        super(context);
        getHolder().addCallback(this);

        scaleGestureDetector = new ScaleGestureDetector(context, this);

        setFocusable(true);
        setFocusableInTouchMode(true);
        requestFocus();
        setOnApplyWindowInsetsListener(this);
        setOnKeyListener(this);
        setOnTouchListener(this);

        mDisplay = ((WindowManager)context.getSystemService(Context.WINDOW_SERVICE)).getDefaultDisplay();
        // mSensorManager is fetched by enableSensor(), as it is first needed: see there.

        setOnGenericMotionListener(SDLActivity.getMotionListener());

        // Some arbitrary defaults to avoid a potential division by zero
        mWidth = 1.0f;
        mHeight = 1.0f;

        mIsSurfaceReady = false;
    }

    protected void handlePause() {
        enableSensor(Sensor.TYPE_ACCELEROMETER, false);
    }

    protected void handleResume() {
        setFocusable(true);
        setFocusableInTouchMode(true);
        requestFocus();
        setOnApplyWindowInsetsListener(this);
        setOnKeyListener(this);
        setOnTouchListener(this);
        enableSensor(Sensor.TYPE_ACCELEROMETER, true);
    }

    protected Surface getNativeSurface() {
        return getHolder().getSurface();
    }

    // Called when we have a valid drawing surface
    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        Log.v("SDL", "surfaceCreated()");
        // Through SDL's input queue, after the input that came before it, see SDLActivity.queueInput().
        SDLActivity.queueInput(new Runnable() {
            @Override
            public void run() {
                SDLActivity.onNativeSurfaceCreated();
            }
        });
    }

    // Called when we lose the surface
    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        Log.v("SDL", "surfaceDestroyed()");

        // Transition to pause, if needed
        SDLActivity.mNextNativeState = SDLActivity.NativeState.PAUSED;
        SDLActivity.handleNativeState();

        // SDL has to let go of the surface before this returns, for which it has to be paused, after the input that came before the pause:
        // the pause queued just now or earlier and everything before it is made now, see SDLActivity.flushInput().
        SDLActivity.flushInput();

        mIsSurfaceReady = false;
        SDLActivity.onNativeSurfaceDestroyed();
    }

    // Called when the surface is resized
    @Override
    public void surfaceChanged(SurfaceHolder holder,
                               int format, int width, int height) {
        Log.v("SDL", "surfaceChanged()");

        if (SDLActivity.mSingleton == null) {
            return;
        }

        mWidth = width;
        mHeight = height;
        int nDeviceWidth = width;
        int nDeviceHeight = height;
        float density = 1.0f;
        try
        {
            DisplayMetrics realMetrics = new DisplayMetrics();
            mDisplay.getRealMetrics( realMetrics );
            nDeviceWidth = realMetrics.widthPixels;
            nDeviceHeight = realMetrics.heightPixels;
            // Use densityDpi instead of density to more closely match what the UI scale is
            density = (float)realMetrics.densityDpi / 160.0f;
        } catch(Exception ignored) {
        }

        synchronized(SDLActivity.getContext()) {
            // In case we're waiting on a size change after going fullscreen, send a notification.
            SDLActivity.getContext().notifyAll();
        }

        Log.v("SDL", "Window size: " + width + "x" + height);
        Log.v("SDL", "Device size: " + nDeviceWidth + "x" + nDeviceHeight);
        // Through SDL's input queue, after the input that came before them, as is the surface change below, see SDLActivity.queueInput().
        final int surfaceWidth = width, surfaceHeight = height, deviceWidth = nDeviceWidth, deviceHeight = nDeviceHeight;
        final float deviceDensity = density, refreshRate = mDisplay.getRefreshRate();
        SDLActivity.queueInput(new Runnable() {
            @Override
            public void run() {
                SDLActivity.nativeSetScreenResolution(surfaceWidth, surfaceHeight, deviceWidth, deviceHeight, deviceDensity, refreshRate);
                SDLActivity.onNativeResize();
            }
        });

        // Prevent a screen distortion glitch,
        // for instance when the device is in Landscape and a Portrait App is resumed.
        boolean skip = false;
        // Don't skip if we might be multi-window or have popup dialogs, which is always from Android 7.0 (N) on. Only below it is
        // the requested orientation needed: Activity.getRequestedOrientation() is a binder call into the window manager on this
        // thread, made with every surface change for nothing, so it is skipped there; below 7.0 the orientation SDL last asked
        // for is used when it asked for one (see SDLActivity.setOrientationBis), which is what the window manager answers.
        if (Build.VERSION.SDK_INT < 24 /* Android 7.0 (N) */) {
            SDLActivity.OrientationRequest set = SDLActivity.mOrientationSet;
            int requestedOrientation;
            if (set != null && set.activity.get() == SDLActivity.mSingleton) {
                requestedOrientation = set.orientation;
            } else {
                requestedOrientation = SDLActivity.mSingleton.getRequestedOrientation();
            }

            if (requestedOrientation == ActivityInfo.SCREEN_ORIENTATION_PORTRAIT || requestedOrientation == ActivityInfo.SCREEN_ORIENTATION_SENSOR_PORTRAIT) {
                if (mWidth > mHeight) {
                   skip = true;
                }
            } else if (requestedOrientation == ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE || requestedOrientation == ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE) {
                if (mWidth < mHeight) {
                   skip = true;
                }
            }

            // Special Patch for Square Resolution: Black Berry Passport
            if (skip) {
               double min = Math.min(mWidth, mHeight);
               double max = Math.max(mWidth, mHeight);

               if (max / min < 1.20) {
                  Log.v("SDL", "Don't skip on such aspect-ratio. Could be a square resolution.");
                  skip = false;
               }
            }
        }

        if (skip) {
           Log.v("SDL", "Skip .. Surface is not ready.");
           mIsSurfaceReady = false;
           return;
        }

        /* If the surface has been previously destroyed by onNativeSurfaceDestroyed, recreate it here */
        SDLActivity.queueInput(new Runnable() {
            @Override
            public void run() {
                SDLActivity.onNativeSurfaceChanged();
            }
        });

        /* Surface is ready */
        mIsSurfaceReady = true;

        SDLActivity.mNextNativeState = SDLActivity.NativeState.RESUMED;
        SDLActivity.handleNativeState();
    }

    // Window inset
    @Override
    public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
        if (Build.VERSION.SDK_INT >= 30 /* Android 11 (R) */) {
            Insets combined = insets.getInsets(WindowInsets.Type.systemBars() |
                                               WindowInsets.Type.systemGestures() |
                                               WindowInsets.Type.mandatorySystemGestures() |
                                               WindowInsets.Type.tappableElement() |
                                               WindowInsets.Type.displayCutout());

            // Through SDL's input queue, after the input that came before them, see SDLActivity.queueInput().
            final int left = combined.left, right = combined.right, top = combined.top, bottom = combined.bottom;
            if (SDLActivity.inputQueued()) {
                SDLActivity.queueInput(new Runnable() {
                    @Override
                    public void run() {
                        SDLActivity.onNativeInsetsChanged(left, right, top, bottom);
                    }
                });
            } else {
                SDLActivity.onNativeInsetsChanged(left, right, top, bottom);
            }

            if (insets.isVisible(WindowInsets.Type.ime())) {
                if (!mKeyboardVisible) {
                    mKeyboardVisible = true;
                    SDLActivity.queueScreenKeyboardShown();
                }
            } else {
                if (mKeyboardVisible) {
                    mKeyboardVisible = false;
                    SDLActivity.queueScreenKeyboardHidden();
                }
            }
        }

        // Pass these to any child views in case they need them
        return insets;
    }

    // Key events
    @Override
    public boolean onKey(View v, int keyCode, KeyEvent event) {
        return SDLActivity.handleKeyEvent(v, keyCode, event, null);
    }

    // Ctrl+Space is reserved by Android as the physical-keyboard "switch input method"
    // shortcut, so the IME consumes it before it reaches onKey (post-IME). onKeyPreIme runs
    // before the IME: intercept Ctrl+Space here, forward it to SDL as a normal key event, and
    // return true so the IME never switches. This makes Ctrl+Space behave like on desktop.
    @Override
    public boolean onKeyPreIme(int keyCode, KeyEvent event) {
        if (!SDLActivity.mBrokenLibraries &&
            keyCode == KeyEvent.KEYCODE_SPACE &&
            event.isCtrlPressed()) {
            return SDLActivity.handleKeyEvent(this, keyCode, event, null);
        }
        return super.onKeyPreIme(keyCode, event);
    }

    private float getNormalizedX(float x)
    {
        if (mWidth <= 1) {
            return 0.5f;
        } else {
            return (x / (mWidth - 1));
        }
    }

    private float getNormalizedY(float y)
    {
        if (mHeight <= 1) {
            return 0.5f;
        } else {
            return (y / (mHeight - 1));
        }
    }

    // Touch events
    @Override
    public boolean onTouch(View v, MotionEvent event) {
        /* Ref: http://developer.android.com/training/gestures/multi.html */
        int touchDevId = event.getDeviceId();
        final int pointerCount = event.getPointerCount();
        int action = event.getActionMasked();
        int pointerId;
        int i = 0;
        float x,y,p;

        if (action == MotionEvent.ACTION_POINTER_UP || action == MotionEvent.ACTION_POINTER_DOWN)
            i = event.getActionIndex();

        do {
            int toolType = event.getToolType(i);

            if (toolType == MotionEvent.TOOL_TYPE_MOUSE) {
                int buttonState = event.getButtonState();
                boolean relative = false;

                // We need to check if we're in relative mouse mode and get the axis offset rather than the x/y values
                // if we are. We'll leverage our existing mouse motion listener
                SDLGenericMotionListener_API14 motionListener = SDLActivity.getMotionListener();
                x = motionListener.getEventX(event, i);
                y = motionListener.getEventY(event, i);
                relative = motionListener.inRelativeMode();

                queueMouse(buttonState, action, x, y, relative);
            } else if (toolType == MotionEvent.TOOL_TYPE_STYLUS || toolType == MotionEvent.TOOL_TYPE_ERASER) {
                pointerId = event.getPointerId(i);
                x = event.getX(i);
                y = event.getY(i);
                p = event.getPressure(i);
                if (p > 1.0f) {
                    // may be larger than 1.0f on some devices
                    // see the documentation of getPressure(i)
                    p = 1.0f;
                }

                // BUTTON_STYLUS_PRIMARY is 2^5, so shift by 4, and apply SDL_PEN_INPUT_DOWN/SDL_PEN_INPUT_ERASER_TIP
                int buttonState = (event.getButtonState() >> 4) | (1 << (toolType == MotionEvent.TOOL_TYPE_STYLUS ? 0 : 30));
                if ((event.getButtonState() & MotionEvent.BUTTON_TERTIARY) != 0) {
                    buttonState |= 0x08;
                }

                queuePen(pointerId, SDLActivity.getMotionListener().getPenDeviceType(event.getDevice()), buttonState, action, x, y, p);
            } else { // MotionEvent.TOOL_TYPE_FINGER or MotionEvent.TOOL_TYPE_UNKNOWN
                pointerId = event.getPointerId(i);
                x = getNormalizedX(event.getX(i));
                y = getNormalizedY(event.getY(i));
                p = event.getPressure(i);
                if (p > 1.0f) {
                    // may be larger than 1.0f on some devices
                    // see the documentation of getPressure(i)
                    p = 1.0f;
                }

                queueTouch(touchDevId, pointerId, action, x, y, p);
            }

            // Non-primary up/down
            if (action == MotionEvent.ACTION_POINTER_UP || action == MotionEvent.ACTION_POINTER_DOWN)
                break;
        } while (++i < pointerCount);

        scaleGestureDetector.onTouchEvent(event);

        return true;
    }

    // The native calls of touch, mouse, pen and pinch events go through SDL's input queue, see SDLActivity.queueInput().
    static void queueTouch(final int touchDevId, final int pointerFingerId, final int action, final float x, final float y, final float p) {
        if (SDLActivity.inputQueued()) {
            SDLActivity.queueInput(new Runnable() {
                @Override
                public void run() {
                    SDLActivity.onNativeTouch(touchDevId, pointerFingerId, action, x, y, p);
                }
            });
        } else {
            SDLActivity.onNativeTouch(touchDevId, pointerFingerId, action, x, y, p);
        }
    }

    static void queueMouse(final int button, final int action, final float x, final float y, final boolean relative) {
        if (SDLActivity.inputQueued()) {
            SDLActivity.queueInput(new Runnable() {
                @Override
                public void run() {
                    SDLActivity.onNativeMouse(button, action, x, y, relative);
                }
            });
        } else {
            SDLActivity.onNativeMouse(button, action, x, y, relative);
        }
    }

    static void queuePen(final int penId, final int deviceType, final int button, final int action, final float x, final float y, final float p) {
        if (SDLActivity.inputQueued()) {
            SDLActivity.queueInput(new Runnable() {
                @Override
                public void run() {
                    SDLActivity.onNativePen(penId, deviceType, button, action, x, y, p);
                }
            });
        } else {
            SDLActivity.onNativePen(penId, deviceType, button, action, x, y, p);
        }
    }

    // Pinch events: 0 begins, 1 updates with the scale, 2 ends.
    private static void queuePinch(final int what, final float scale) {
        Runnable call = new Runnable() {
            @Override
            public void run() {
                if (what == 0) {
                    SDLActivity.onNativePinchStart();
                } else if (what == 1) {
                    SDLActivity.onNativePinchUpdate(scale);
                } else {
                    SDLActivity.onNativePinchEnd();
                }
            }
        };
        if (SDLActivity.inputQueued()) {
            SDLActivity.queueInput(call);
        } else {
            call.run();
        }
    }

    // Sensor events
    protected void enableSensor(int sensortype, boolean enabled) {
        // TODO: This uses getDefaultSensor - what if we have >1 accels?
        // The sensor service is fetched as it is first needed, rather than by the constructor on the main thread in onCreate: the first
        // SensorManager of a process connects to the sensor service and reads its list of sensors over binder (SystemSensorManager on
        // Android 5 to 16), calls that wait for the service, and NVGT's surface never registers a sensor (NVGTSurface), so they were made
        // for nothing as the app started. The same context gives the same SensorManager.
        if (mSensorManager == null) {
            mSensorManager = (SensorManager)getContext().getSystemService(Context.SENSOR_SERVICE);
        }
        if (enabled) {
            SDLSensorManager.registerListener(mSensorManager, this,
                            mSensorManager.getDefaultSensor(sensortype),
                            SensorManager.SENSOR_DELAY_GAME);
        } else {
            SDLSensorManager.unregisterListener(mSensorManager, this,
                            mSensorManager.getDefaultSensor(sensortype));
        }
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
        // TODO
    }

    @Override
    public void onSensorChanged(SensorEvent event) {
        if (event.sensor.getType() == Sensor.TYPE_ACCELEROMETER) {

            // Since we may have an orientation set, we won't receive onConfigurationChanged events.
            // We thus should check here.
            int newRotation;

            float x, y;
            switch (mDisplay.getRotation()) {
                case Surface.ROTATION_0:
                default:
                    x = event.values[0];
                    y = event.values[1];
                    newRotation = 0;
                    break;
                case Surface.ROTATION_90:
                    x = -event.values[1];
                    y = event.values[0];
                    newRotation = 90;
                    break;
                case Surface.ROTATION_180:
                    x = -event.values[0];
                    y = -event.values[1];
                    newRotation = 180;
                    break;
                case Surface.ROTATION_270:
                    x = event.values[1];
                    y = -event.values[0];
                    newRotation = 270;
                    break;
            }

            if (newRotation != SDLActivity.mCurrentRotation) {
                SDLActivity.mCurrentRotation = newRotation;
                SDLActivity.onNativeRotationChanged(newRotation);
            }

            SDLActivity.onNativeAccel(-x / SensorManager.GRAVITY_EARTH,
                                      y / SensorManager.GRAVITY_EARTH,
                                      event.values[2] / SensorManager.GRAVITY_EARTH);


        }
    }

    // Prevent android internal NullPointerException (https://github.com/libsdl-org/SDL/issues/13306)
    @Override
    public PointerIcon onResolvePointerIcon(MotionEvent event, int pointerIndex) {
        try {
            return super.onResolvePointerIcon(event, pointerIndex);
        } catch (NullPointerException e) {
            return null;
        }
    }

    // Captured pointer events for API 26.
    @Override
    public boolean onCapturedPointerEvent(MotionEvent event)
    {
        return SDLActivity.getMotionListener().onGenericMotion(this, event);
    }

    @Override
    public boolean onScale(ScaleGestureDetector detector) {
        float scale = detector.getScaleFactor();
        queuePinch(1, scale);
        return true;
    }

    @Override
    public boolean onScaleBegin(ScaleGestureDetector detector) {
        queuePinch(0, 0);
        return true;
    }

    @Override
    public void onScaleEnd(ScaleGestureDetector detector) {
        queuePinch(2, 0);
    }

}
