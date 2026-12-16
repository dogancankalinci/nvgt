package org.libsdl.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.app.UiModeManager;
import android.content.ClipboardManager;
import android.content.ClipData;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.PorterDuff;
import android.graphics.drawable.Drawable;
import android.hardware.Sensor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.LocaleList;
import android.os.Message;
import android.os.ParcelFileDescriptor;
import android.util.DisplayMetrics;
import android.util.Log;
import android.util.SparseArray;
import android.view.Display;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.PointerIcon;
import android.view.Surface;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import android.webkit.MimeTypeMap;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.RelativeLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.FileNotFoundException;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.Locale;


/**
    SDL Activity
*/
public class SDLActivity extends Activity implements View.OnSystemUiVisibilityChangeListener {
    private static final String TAG = "SDL";
    private static final int SDL_MAJOR_VERSION = 3;
    private static final int SDL_MINOR_VERSION = 4;
    private static final int SDL_MICRO_VERSION = 20;
/*
    // Display InputType.SOURCE/CLASS of events and devices
    //
    // SDLActivity.debugSource(device.getSources(), "device[" + device.getName() + "]");
    // SDLActivity.debugSource(event.getSource(), "event");
    public static void debugSource(int sources, String prefix) {
        int s = sources;
        int s_copy = sources;
        String cls = "";
        String src = "";
        int tst = 0;
        int FLAG_TAINTED = 0x80000000;

        if ((s & InputDevice.SOURCE_CLASS_BUTTON) != 0)     cls += " BUTTON";
        if ((s & InputDevice.SOURCE_CLASS_JOYSTICK) != 0)   cls += " JOYSTICK";
        if ((s & InputDevice.SOURCE_CLASS_POINTER) != 0)    cls += " POINTER";
        if ((s & InputDevice.SOURCE_CLASS_POSITION) != 0)   cls += " POSITION";
        if ((s & InputDevice.SOURCE_CLASS_TRACKBALL) != 0)  cls += " TRACKBALL";


        int s2 = s_copy & ~InputDevice.SOURCE_ANY; // keep class bits
        s2 &= ~(  InputDevice.SOURCE_CLASS_BUTTON
                | InputDevice.SOURCE_CLASS_JOYSTICK
                | InputDevice.SOURCE_CLASS_POINTER
                | InputDevice.SOURCE_CLASS_POSITION
                | InputDevice.SOURCE_CLASS_TRACKBALL);

        if (s2 != 0) cls += "Some_Unknown";

        s2 = s_copy & InputDevice.SOURCE_ANY; // keep source only, no class;

        if (Build.VERSION.SDK_INT >= 23) {
            tst = InputDevice.SOURCE_BLUETOOTH_STYLUS;
            if ((s & tst) == tst) src += " BLUETOOTH_STYLUS";
            s2 &= ~tst;
        }

        tst = InputDevice.SOURCE_DPAD;
        if ((s & tst) == tst) src += " DPAD";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_GAMEPAD;
        if ((s & tst) == tst) src += " GAMEPAD";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_HDMI;
        if ((s & tst) == tst) src += " HDMI";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_JOYSTICK;
        if ((s & tst) == tst) src += " JOYSTICK";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_KEYBOARD;
        if ((s & tst) == tst) src += " KEYBOARD";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_MOUSE;
        if ((s & tst) == tst) src += " MOUSE";
        s2 &= ~tst;

        if (Build.VERSION.SDK_INT >= 26) {
            tst = InputDevice.SOURCE_MOUSE_RELATIVE;
            if ((s & tst) == tst) src += " MOUSE_RELATIVE";
            s2 &= ~tst;

            tst = InputDevice.SOURCE_ROTARY_ENCODER;
            if ((s & tst) == tst) src += " ROTARY_ENCODER";
            s2 &= ~tst;
        }
        tst = InputDevice.SOURCE_STYLUS;
        if ((s & tst) == tst) src += " STYLUS";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_TOUCHPAD;
        if ((s & tst) == tst) src += " TOUCHPAD";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_TOUCHSCREEN;
        if ((s & tst) == tst) src += " TOUCHSCREEN";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_TOUCH_NAVIGATION;
        if ((s & tst) == tst) src += " TOUCH_NAVIGATION";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_TRACKBALL;
        if ((s & tst) == tst) src += " TRACKBALL";
        s2 &= ~tst;

        tst = InputDevice.SOURCE_ANY;
        if ((s & tst) == tst) src += " ANY";
        s2 &= ~tst;

        if (s == FLAG_TAINTED) src += " FLAG_TAINTED";
        s2 &= ~FLAG_TAINTED;

        if (s2 != 0) src += " Some_Unknown";

        Log.v(TAG, prefix + "int=" + s_copy + " CLASS={" + cls + " } source(s):" + src);
    }
*/

    public static boolean mIsResumedCalled, mHasFocus;
    public static final boolean mHasMultiWindow = (Build.VERSION.SDK_INT >= 24  /* Android 7.0 (N) */);

    // Cursor types
    // private static final int SDL_SYSTEM_CURSOR_NONE = -1;
    private static final int SDL_SYSTEM_CURSOR_ARROW = 0;
    private static final int SDL_SYSTEM_CURSOR_IBEAM = 1;
    private static final int SDL_SYSTEM_CURSOR_WAIT = 2;
    private static final int SDL_SYSTEM_CURSOR_CROSSHAIR = 3;
    private static final int SDL_SYSTEM_CURSOR_WAITARROW = 4;
    private static final int SDL_SYSTEM_CURSOR_SIZENWSE = 5;
    private static final int SDL_SYSTEM_CURSOR_SIZENESW = 6;
    private static final int SDL_SYSTEM_CURSOR_SIZEWE = 7;
    private static final int SDL_SYSTEM_CURSOR_SIZENS = 8;
    private static final int SDL_SYSTEM_CURSOR_SIZEALL = 9;
    private static final int SDL_SYSTEM_CURSOR_NO = 10;
    private static final int SDL_SYSTEM_CURSOR_HAND = 11;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_TOPLEFT = 12;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_TOP = 13;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_TOPRIGHT = 14;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_RIGHT = 15;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_BOTTOMRIGHT = 16;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_BOTTOM = 17;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_BOTTOMLEFT = 18;
    private static final int SDL_SYSTEM_CURSOR_WINDOW_LEFT = 19;

    protected static final int SDL_ORIENTATION_UNKNOWN = 0;
    protected static final int SDL_ORIENTATION_LANDSCAPE = 1;
    protected static final int SDL_ORIENTATION_LANDSCAPE_FLIPPED = 2;
    protected static final int SDL_ORIENTATION_PORTRAIT = 3;
    protected static final int SDL_ORIENTATION_PORTRAIT_FLIPPED = 4;

    protected static int mCurrentRotation;
    protected static Locale mCurrentLocale;

    // Handle the state of the native layer
    public enum NativeState {
           INIT, RESUMED, PAUSED
    }

    public static NativeState mNextNativeState;
    public static NativeState mCurrentNativeState;

    /** If shared libraries (e.g. SDL or the native application) could not be loaded. */
    public static boolean mBrokenLibraries = true;

    // Main components
    protected static SDLActivity mSingleton;
    protected static SDLSurface mSurface;
    protected static SDLDummyEdit mTextEdit;
    protected static ViewGroup mLayout;
    protected static SDLClipboardHandler mClipboardHandler;
    protected static Hashtable<Integer, PointerIcon> mCursors;
    protected static int mLastCursorID;
    protected static SDLGenericMotionListener_API14 mMotionListener;
    protected static HIDDeviceManager mHIDDeviceManager;

    // This is what SDL runs in. It invokes SDL_main(), eventually
    protected static Thread mSDLThread;
    protected static boolean mSDLMainFinished = false;
    protected static boolean mActivityCreated = false;
    private static volatile SDLFileDialogState mFileDialogState = null; // Set on SDL's thread, read on the main thread.
    protected static boolean mDispatchingKeyEvent = false;

    public static SDLGenericMotionListener_API14 getMotionListener() {
        if (mMotionListener == null) {
            if (Build.VERSION.SDK_INT >= 29 /* Android 10 (Q) */) {
                mMotionListener = new SDLGenericMotionListener_API29();
            } else if (Build.VERSION.SDK_INT >= 26 /* Android 8.0 (O) */) {
                mMotionListener = new SDLGenericMotionListener_API26();
            } else if (Build.VERSION.SDK_INT >= 24 /* Android 7.0 (N) */) {
                mMotionListener = new SDLGenericMotionListener_API24();
            } else {
                mMotionListener = new SDLGenericMotionListener_API14();
            }
        }

        return mMotionListener;
    }

    /**
     * The application entry point, called on a dedicated thread (SDLThread).
     * The default implementation uses the getMainSharedObject() and getMainFunction() methods
     * to invoke native code from the specified shared library.
     * It can be overridden by derived classes.
     */
    protected void main() {
        String library = SDLActivity.mSingleton.getMainSharedObject();
        String function = SDLActivity.mSingleton.getMainFunction();
        String[] arguments = SDLActivity.mSingleton.getArguments();

        Log.v("SDL", "Running main function " + function + " from library " + library);
        SDLActivity.nativeRunMain(library, function, arguments);
        Log.v("SDL", "Finished main function");
    }

    /**
     * This method returns the name of the shared object with the application entry point
     * It can be overridden by derived classes.
     */
    protected String getMainSharedObject() {
        String library;
        String[] libraries = SDLActivity.mSingleton.getLibraries();
        if (libraries.length > 0) {
            library = "lib" + libraries[libraries.length - 1] + ".so";
        } else {
            library = "libmain.so";
        }
        return getContext().getApplicationInfo().nativeLibraryDir + "/" + library;
    }

    /**
     * This method returns the name of the application entry point
     * It can be overridden by derived classes.
     */
    protected String getMainFunction() {
        return "SDL_main";
    }

    /**
     * This method is called by SDL before loading the native shared libraries.
     * It can be overridden to provide names of shared libraries to be loaded.
     * The default implementation returns the defaults. It never returns null.
     * An array returned by a new implementation must at least contain "SDL3".
     * Also keep in mind that the order the libraries are loaded may matter.
     * @return names of shared libraries to be loaded (e.g. "SDL3", "main").
     */
    protected String[] getLibraries() {
        return new String[] {
            "SDL3",
            // "SDL3_image",
            // "SDL3_mixer",
            // "SDL3_net",
            // "SDL3_ttf",
            "main"
        };
    }

    // Load the .so
    public void loadLibraries() {
       for (String lib : getLibraries()) {
          SDL.loadLibrary(lib, this);
       }
    }

    /**
     * This method is called by SDL before starting the native application thread.
     * It can be overridden to provide the arguments after the application name.
     * The default implementation returns an empty array. It never returns null.
     * @return arguments for the native application.
     */
    protected String[] getArguments() {
        return new String[0];
    }

    public static void initialize() {
        // The static nature of the singleton and Android quirkyness force us to initialize everything here
        // Otherwise, when exiting the app and returning to it, these variables *keep* their pre exit values
        mSingleton = null;
        mSurface = null;
        mTextEdit = null;
        mLayout = null;
        mClipboardHandler = null;
        mCursors = new Hashtable<Integer, PointerIcon>();
        mLastCursorID = 0;
        mSDLThread = null;
        mIsResumedCalled = false;
        mHasFocus = true;
        mNextNativeState = NativeState.INIT;
        mCurrentNativeState = NativeState.INIT;
    }

    protected SDLSurface createSDLSurface(Context context) {
        return new SDLSurface(context);
    }

    // Setup
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Log.v(TAG, "Manufacturer: " + Build.MANUFACTURER);
        Log.v(TAG, "Device: " + Build.DEVICE);
        Log.v(TAG, "Model: " + Build.MODEL);
        Log.v(TAG, "onCreate()");
        super.onCreate(savedInstanceState);


        /* Control activity re-creation */
        if (mSDLMainFinished || mActivityCreated) {
              boolean allow_recreate;
              try {
                  allow_recreate = SDLActivity.nativeAllowRecreateActivity();
              } catch (UnsatisfiedLinkError e) {
                  // SDL's library didn't load for the activity before this one (mBrokenLibraries), so its native methods aren't there: the
                  // call ended the app here as it was started again, rather than showing the error below once more. With no library there is
                  // no native state to keep or to throw away, so this activity goes on, loading the libraries again.
                  allow_recreate = true;
              }
              if (mSDLMainFinished) {
                  Log.v(TAG, "SDL main() finished");
              }
              if (allow_recreate) {
                  Log.v(TAG, "activity re-created");
              } else {
                  Log.v(TAG, "activity finished");
                  System.exit(0);
                  return;
              }
        }

        mActivityCreated = true;

        try {
            Thread.currentThread().setName("SDLActivity");
        } catch (Exception e) {
            Log.v(TAG, "modify thread properties failed " + e.toString());
        }

        // Load shared libraries
        String errorMsgBrokenLib = "";
        try {
            loadLibraries();
            mBrokenLibraries = false; /* success */
        } catch(UnsatisfiedLinkError e) {
            System.err.println(e.getMessage());
            mBrokenLibraries = true;
            errorMsgBrokenLib = e.getMessage();
        } catch(Exception e) {
            System.err.println(e.getMessage());
            mBrokenLibraries = true;
            errorMsgBrokenLib = e.getMessage();
        }

        if (!mBrokenLibraries) {
            String expected_version = String.valueOf(SDL_MAJOR_VERSION) + "." +
                                      String.valueOf(SDL_MINOR_VERSION) + "." +
                                      String.valueOf(SDL_MICRO_VERSION);
            String version = nativeGetVersion();
            if (!version.equals(expected_version)) {
                mBrokenLibraries = true;
                errorMsgBrokenLib = "SDL C/Java version mismatch (expected " + expected_version + ", got " + version + ")";
            }
        }

        if (mBrokenLibraries) {
            mSingleton = this;
            AlertDialog.Builder dlgAlert  = new AlertDialog.Builder(this);
            dlgAlert.setMessage("An error occurred while trying to start the application. Please try again and/or reinstall."
                  + System.getProperty("line.separator")
                  + System.getProperty("line.separator")
                  + "Error: " + errorMsgBrokenLib);
            dlgAlert.setTitle("SDL Error");
            dlgAlert.setPositiveButton("Exit",
                new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog,int id) {
                        // if this button is clicked, close current activity
                        SDLActivity.mSingleton.finish();
                    }
                });
           dlgAlert.setCancelable(false);
           dlgAlert.create().show();

           return;
        }


        /* Control activity re-creation */
        /* Robustness: check that the native code is run for the first time.
         * (Maybe Activity was reset, but not the native code.) */
        {
            int run_count = SDLActivity.nativeCheckSDLThreadCounter(); /* get and increment a native counter */
            if (run_count != 0) {
                boolean allow_recreate = SDLActivity.nativeAllowRecreateActivity();
                if (allow_recreate) {
                    Log.v(TAG, "activity re-created // run_count: " + run_count);
                } else {
                    Log.v(TAG, "activity finished // run_count: " + run_count);
                    System.exit(0);
                    return;
                }
            }
        }

        // A nativeQuit() the activity before left to SDL's thread (see quitNativeOrLeaveToSDLThread()) isn't made any more: this activity
        // takes SDL's native state over as it is, which nativeQuit() would free under it.
        synchronized (mNativeQuitLock) {
            mNativeQuitLeftToSDLThread = false;
        }

        // Set up JNI
        SDL.setupJNI();

        // Initialize state
        SDL.initialize();

        // So we can call stuff from static callbacks
        mSingleton = this;
        SDL.setContext(this);

        mClipboardHandler = new SDLClipboardHandler();

        mHIDDeviceManager = HIDDeviceManager.acquire(this);

        // Set up the surface
        mSurface = createSDLSurface(this);

        mLayout = new RelativeLayout(this);
        mLayout.addView(mSurface);

        // Get our current screen orientation and pass it down.
        SDLActivity.nativeSetNaturalOrientation(SDLActivity.getNaturalOrientation());
        mCurrentRotation = SDLActivity.getCurrentRotation();
        SDLActivity.onNativeRotationChanged(mCurrentRotation);

        try {
            if (Build.VERSION.SDK_INT < 24 /* Android 7.0 (N) */) {
                mCurrentLocale = getContext().getResources().getConfiguration().locale;
            } else {
                mCurrentLocale = getContext().getResources().getConfiguration().getLocales().get(0);
            }
        } catch(Exception ignored) {
        }

        switch (getContext().getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) {
        case Configuration.UI_MODE_NIGHT_NO:
            SDLActivity.onNativeDarkModeChanged(false);
            break;
        case Configuration.UI_MODE_NIGHT_YES:
            SDLActivity.onNativeDarkModeChanged(true);
            break;
        }

        setContentView(mLayout);

        setWindowStyle(false);

        getWindow().getDecorView().setOnSystemUiVisibilityChangeListener(this);

        // Get filename from "Open with" of another application
        Intent intent = getIntent();
        if (intent != null && intent.getData() != null) {
            String filename = intent.getData().toString();
            if (filename != null) {
                Log.v(TAG, "Got filename: " + filename);
                SDLActivity.onNativeDropFile(filename);
            }
        }
    }

    protected void pauseNativeThread() {
        mNextNativeState = NativeState.PAUSED;
        mIsResumedCalled = false;

        if (SDLActivity.mBrokenLibraries) {
            return;
        }

        SDLActivity.handleNativeState();
    }

    protected void resumeNativeThread() {
        mNextNativeState = NativeState.RESUMED;
        mIsResumedCalled = true;

        if (SDLActivity.mBrokenLibraries) {
           return;
        }

        SDLActivity.handleNativeState();
    }

    // Events
    @Override
    protected void onPause() {
        Log.v(TAG, "onPause()");
        super.onPause();

        if (mHIDDeviceManager != null) {
            mHIDDeviceManager.setFrozen(true);
        }        

        if (!mHasMultiWindow) {
            pauseNativeThread();
        }
    }

    @Override
    protected void onResume() {
        Log.v(TAG, "onResume()");
        super.onResume();

        if (mHIDDeviceManager != null) {
            mHIDDeviceManager.setFrozen(false);
        }        

        if (!mHasMultiWindow) {
            resumeNativeThread();
        }
    }

    @Override
    protected void onStop() {
        Log.v(TAG, "onStop()");
        super.onStop();
        if (mHasMultiWindow) {
            pauseNativeThread();
        }
    }

    @Override
    protected void onStart() {
        Log.v(TAG, "onStart()");
        super.onStart();
        if (mHasMultiWindow) {
            resumeNativeThread();
        }
    }

    public static int getNaturalOrientation() {
        int result = SDL_ORIENTATION_UNKNOWN;

        Activity activity = getContext();
        if (activity != null) {
            Configuration config = activity.getResources().getConfiguration();
            Display display = activity.getWindowManager().getDefaultDisplay();
            int rotation = display.getRotation();
            if (((rotation == Surface.ROTATION_0 || rotation == Surface.ROTATION_180) &&
                    config.orientation == Configuration.ORIENTATION_LANDSCAPE) ||
                ((rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) &&
                    config.orientation == Configuration.ORIENTATION_PORTRAIT)) {
                result = SDL_ORIENTATION_LANDSCAPE;
            } else {
                result = SDL_ORIENTATION_PORTRAIT;
            }
        }
        return result;
    }

    public static int getCurrentRotation() {
        int result = 0;

        Activity activity = getContext();
        if (activity != null) {
            Display display = activity.getWindowManager().getDefaultDisplay();
            switch (display.getRotation()) {
                case Surface.ROTATION_0:
                    result = 0;
                    break;
                case Surface.ROTATION_90:
                    result = 90;
                    break;
                case Surface.ROTATION_180:
                    result = 180;
                    break;
                case Surface.ROTATION_270:
                    result = 270;
                    break;
            }
        }
        return result;
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        Log.v(TAG, "onWindowFocusChanged(): " + hasFocus);

        // If we are gaining focus, we can always try to restore our USB devices. If we are losing focus,
        // only try to relinquish them if we don't have background events allowed (for multi-window Android setups).
        // Not asked when SDL's library didn't load (there are no USB devices then): its native methods aren't there, and the call ended the
        // app as the error dialog onCreate() shows took the focus.
        if (hasFocus || (!SDLActivity.mBrokenLibraries && !SDLActivity.nativeGetHintBoolean("SDL_JOYSTICK_ALLOW_BACKGROUND_EVENTS", false))) {
            if (mHIDDeviceManager != null) {
                mHIDDeviceManager.setFrozen(!hasFocus);
            }            
        }

        if (SDLActivity.mBrokenLibraries) {
           return;
        }

        mHasFocus = hasFocus;
        if (hasFocus) {
           mNextNativeState = NativeState.RESUMED;
           SDLActivity.getMotionListener().reclaimRelativeMouseModeIfNeeded();

           SDLActivity.handleNativeState();
           queueFocusChanged(true);

        } else {
           queueFocusChanged(false);
           if (!mHasMultiWindow) {
               mNextNativeState = NativeState.PAUSED;
               SDLActivity.handleNativeState();
           }
        }
    }

    @Override
    public void onTrimMemory(int level) {
        Log.v(TAG, "onTrimMemory()");
        super.onTrimMemory(level);

        if (SDLActivity.mBrokenLibraries) {
           return;
        }

        // Through SDL's input queue, after the input that came before it, see queueInput().
        queueInput(new Runnable() {
            @Override
            public void run() {
                SDLActivity.nativeLowMemory();
            }
        });
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        Log.v(TAG, "onConfigurationChanged()");
        super.onConfigurationChanged(newConfig);

        if (SDLActivity.mBrokenLibraries) {
           return;
        }

        final boolean localeChanged = mCurrentLocale == null || !mCurrentLocale.equals(newConfig.locale);
        if (localeChanged) {
            mCurrentLocale = newConfig.locale;
        }
        final int nightMode = newConfig.uiMode & Configuration.UI_MODE_NIGHT_MASK;

        // Through SDL's input queue, after the input that came before them, see queueInput().
        queueInput(new Runnable() {
            @Override
            public void run() {
                if (localeChanged) {
                    SDLActivity.onNativeLocaleChanged();
                }
                switch (nightMode) {
                case Configuration.UI_MODE_NIGHT_NO:
                    SDLActivity.onNativeDarkModeChanged(false);
                    break;
                case Configuration.UI_MODE_NIGHT_YES:
                    SDLActivity.onNativeDarkModeChanged(true);
                    break;
                }
            }
        });
    }

    @Override
    protected void onDestroy() {
        Log.v(TAG, "onDestroy()");

        answerDialogsAsActivityGoes();

        if (mHIDDeviceManager != null) {
            HIDDeviceManager.release(mHIDDeviceManager);
            mHIDDeviceManager = null;
        }

        SDLAudioManager.release(this);

        if (SDLActivity.mBrokenLibraries) {
           super.onDestroy();
           return;
        }

        if (SDLActivity.mSDLThread != null) {

            // Send Quit event to "SDLThread" thread, after the input still queued, which has to reach SDL before it quits, see flushInput().
            flushInput();
            SDLActivity.nativeSendQuit();

            // Wait for "SDLThread" thread to end
            try {
                // Use a timeout because:
                // C SDLmain() thread might have started (mSDLThread.start() called)
                // while the SDL_Init() might not have been called yet,
                // and so the previous QUIT event will be discarded by SDL_Init() and app is running, not exiting.
                SDLActivity.mSDLThread.join(1000);
            } catch(Exception e) {
                Log.v(TAG, "Problem stopping SDLThread: " + e);
            }
        }

        quitNativeOrLeaveToSDLThread();

        super.onDestroy();
    }

    // nativeQuit() frees SDL's activity and lifecycle locks, its lifecycle semaphore and its asset manager, which SDL's thread uses for as long
    // as it runs: still running when onDestroy() stopped waiting for it (a script taking more than a second to end, its window being destroyed
    // as it quits, say), it could be holding the activity lock as nativeQuit() destroyed and freed it, and then unlock the freed lock, or wait
    // on the freed semaphore. Then the thread makes nativeQuit() itself, once SDL's main has returned (sdlMainReturned()), rather than this
    // thread under it; otherwise it is made here, at once, as before. Under mNativeQuitLock.
    private static final Object mNativeQuitLock = new Object();
    private static boolean mSDLMainReturned = false;
    private static boolean mNativeQuitLeftToSDLThread = false;

    private static void quitNativeOrLeaveToSDLThread() {
        Thread sdlThread = SDLActivity.mSDLThread;
        synchronized (mNativeQuitLock) {
            if (sdlThread != null && sdlThread.isAlive() && !mSDLMainReturned) {
                Log.v(TAG, "SDLThread still running: native quit left to it");
                mNativeQuitLeftToSDLThread = true;
                return;
            }
        }
        SDLActivity.nativeQuit();
    }

    // Whether SDL's main has returned in this activity, whose finish() SDLMain then asks for: see sdlMainEnded(). Under mNativeQuitLock.
    private boolean mSDLMainEnded = false;

    /** Called by SDLMain on SDL's thread once SDL's main has returned, around its finish() of the activity: with ended true before finish(), as
     *  there is no SDL thread any more (mSDLThread null), and false again should the activity have refused to finish (lock task mode keeps the
     *  root activity of the locked task: Activity.isFinishing() stays false, Android 5 to 16). A resume that came while the activity was
     *  finishing found no SDL thread and started SDL's main again, in the finishing activity: on Android 5 and 6, where a focus loss pauses SDL,
     *  the focus coming back after SDL's main returned (as the dialog that had it goes, the alert() a script shows before it ends among them),
     *  and on any version a surface change after the surface went; the app's main then ran a second time in the same process while the activity
     *  was being destroyed. Such a resume now starts nothing; in an activity that refused to finish, the next resume starts SDL's main again,
     *  as resumes did. */
    static void sdlMainEnded(SDLActivity activity, boolean ended) {
        synchronized (mNativeQuitLock) {
            if (ended) {
                mSDLThread = null;
            }
            activity.mSDLMainEnded = ended;
        }
    }

    // Called by SDLMain on SDL's thread as SDL's main returns.
    static void sdlMainReturned() {
        boolean quit;
        synchronized (mNativeQuitLock) {
            mSDLMainReturned = true;
            quit = mNativeQuitLeftToSDLThread;
            mNativeQuitLeftToSDLThread = false;
        }
        if (quit) {
            SDLActivity.nativeQuit();
        }
    }

    /** Answers the dialogs that script threads wait for on this activity as it is destroyed. Android removes a dialog's window together with
     *  its activity's (WindowManagerGlobal.closeAll() right after onDestroy(), Android 5 to 16) without dismissing the dialog, so its dismiss
     *  listener never ran and the thread waited for good; when that was SDL's thread, it didn't quit either within the second onDestroy()
     *  gives it. Each gets the answer a dialog gives when it goes without a choice, before SDL is told to quit. */
    private void answerDialogsAsActivityGoes() {
        answerMessageboxesAsActivityGoes();
        com.samtupy.nvgt.DialogUtils.activityDestroyed(this); // NVGT's input and info boxes
        answerFileDialogAsActivityGoes();
        answerPermissionRequestsAsActivityGoes();
    }

    @Override
    public void onBackPressed() {
        // Check if we want to block the back button in case of mouse right click.
        //
        // If we do, the normal hardware back button will no longer work and people have to use home,
        // but the mouse right click will work.
        //
        // Not asked when SDL's library didn't load: its native methods aren't there, and the call ended the app with a back press that reached
        // the activity once the error dialog onCreate() shows had gone (its Exit button finishes the activity), as onWindowFocusChanged() did.
        // With no library there is no hint to trap the button with, and the system's behavior follows, as for an unset hint.
        boolean trapBack = !SDLActivity.mBrokenLibraries && SDLActivity.nativeGetHintBoolean("SDL_ANDROID_TRAP_BACK_BUTTON", false);
        if (trapBack) {
            // Exit and let the mouse handler handle this button (if appropriate)
            return;
        }

        // Default system back button behavior.
        if (!isFinishing()) {
            super.onBackPressed();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        SDLFileDialogState fileDialogState = mFileDialogState;
        if (fileDialogState != null && fileDialogState.requestCode == requestCode) {
            /* This is our file dialog */
            String[] filelist = null;
            // Cleared before SDL hears the answer, whose callback can have the next dialog opened at once on another thread: cleared
            // after, that dialog's state went, and its answer was ignored.
            mFileDialogState = null;

            // A picker that is cancelled, or that fails, can still hand back an Intent with neither a file nor clip data in it: the clip
            // data was then dereferenced as null on this thread, which ended the app while the script waited for the dialog; such an
            // Intent now answers with no file, and clip items without a URI, which ended it the same way, are left out. Whatever files
            // an Intent names are the answer, whatever the result code, as before.
            if (data != null) {
                Uri singleFileUri = data.getData();

                if (singleFileUri == null) {
                    /* Use Intent.getClipData to get multiple choices */
                    ClipData clipData = data.getClipData();
                    ArrayList<String> uris = new ArrayList<>();
                    for (int i = 0; clipData != null && i < clipData.getItemCount(); i++) {
                        Uri uri = clipData.getItemAt(i).getUri();
                        if (uri != null) {
                            uris.add(uri.toString());
                        }
                    }
                    filelist = uris.toArray(new String[0]);
                } else {
                    /* Only one file is selected. */
                    filelist = new String[]{singleFileUri.toString()};
                }
            } else {
                /* User cancelled the request. */
                filelist = new String[0];
            }

            // TODO: Detect the file MIME type and pass the filter value accordingly.
            // Through SDL's input queue, after the input that came before it, see queueInput().
            final String[] files = filelist;
            queueInput(new Runnable() {
                @Override
                public void run() {
                    SDLActivity.onNativeFileDialog(requestCode, files, -1);
                }
            });
        }
    }

    // Called by JNI from SDL.
    public static void manualBackButton() {
        mSingleton.pressBackButton();
    }

    // Used to get us onto the activity's main thread
    public void pressBackButton() {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (!SDLActivity.this.isFinishing()) {
                    SDLActivity.this.superOnBackPressed();
                }
            }
        });
    }

    // Used to access the system back behavior.
    public void superOnBackPressed() {
        super.onBackPressed();
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {

        if (SDLActivity.mBrokenLibraries) {
           return false;
        }

        int keyCode = event.getKeyCode();
        // Ignore certain special keys so they're handled by Android
        if (keyCode == KeyEvent.KEYCODE_VOLUME_DOWN ||
            keyCode == KeyEvent.KEYCODE_VOLUME_UP ||
            keyCode == KeyEvent.KEYCODE_CAMERA ||
            keyCode == KeyEvent.KEYCODE_ZOOM_IN || /* API 11 */
            keyCode == KeyEvent.KEYCODE_ZOOM_OUT /* API 11 */
            ) {
            return false;
        }
        mDispatchingKeyEvent = true;
        boolean result = super.dispatchKeyEvent(event);
        mDispatchingKeyEvent = false;
        return result;
    }

    public static boolean dispatchingKeyEvent() {
        return mDispatchingKeyEvent;
    }

    /* Transition to next state */
    public static void handleNativeState() {
        if (mNextNativeState == mCurrentNativeState) {
            // Already in same state, discard.
            return;
        }

        // Try a transition to init state
        if (mNextNativeState == NativeState.INIT) {

            mCurrentNativeState = mNextNativeState;
            return;
        }

        // Try a transition to paused state
        if (mNextNativeState == NativeState.PAUSED) {
            if (mSDLThread != null) {
                queueInput(mNativePause); // Through SDL's input queue, after the input that came before it, see queueInput().
            }
            if (mSurface != null) {
                mSurface.handlePause();
            }
            mCurrentNativeState = mNextNativeState;
            return;
        }

        // Try a transition to resumed state
        if (mNextNativeState == NativeState.RESUMED) {
            if (mSurface.mIsSurfaceReady && (mHasFocus || mHasMultiWindow) && mIsResumedCalled) {
                Thread sdlThread;
                boolean sdlMainEnded;
                synchronized (mNativeQuitLock) { // See sdlMainEnded()
                    sdlThread = mSDLThread;
                    sdlMainEnded = mSingleton != null && mSingleton.mSDLMainEnded;
                }
                if (sdlThread == null && sdlMainEnded) {
                    // SDL's main has returned in this activity, which is finishing: nothing to resume, and SDL's main isn't started again.
                } else if (sdlThread == null) {
                    // This is the entry point to the C app.
                    // Start up the C app thread and enable sensor input for the first time
                    // FIXME: Why aren't we enabling sensor input at start?

                    mSDLThread = new Thread(new SDLMain(), "SDLThread");
                    synchronized (mNativeQuitLock) {
                        mSDLMainReturned = false; // This thread's, see quitNativeOrLeaveToSDLThread()
                    }
                    mSurface.enableSensor(Sensor.TYPE_ACCELEROMETER, true);
                    // SDL's thread reads the surface's size as it creates its window: whatever is queued, the size among it (see
                    // SDLSurface.surfaceChanged()), is made first, as it was before the thread started. Nothing is queued then in practice.
                    flushInput();
                    mSDLThread.start();

                    // No nativeResume(), don't signal Android_ResumeSem
                } else {
                    queueInput(mNativeResume); // Through SDL's input queue, after the input that came before it, see queueInput().
                }
                mSurface.handleResume();

                mCurrentNativeState = mNextNativeState;
            }
        }
    }

    // The pause and the resume as SDL gets them, see handleNativeState().
    private static final Runnable mNativePause = new Runnable() {
        @Override
        public void run() {
            // A pause that reaches SDL while it creates a renderer deadlocks both threads, see DialogUtils.
            com.samtupy.nvgt.DialogUtils.waitForRendererCreation();
            nativePause();
        }
    };

    private static final Runnable mNativeResume = new Runnable() {
        @Override
        public void run() {
            nativeResume();
        }
    };

    // Messages from the SDLMain thread
    protected static final int COMMAND_CHANGE_TITLE = 1;
    protected static final int COMMAND_CHANGE_WINDOW_STYLE = 2;
    protected static final int COMMAND_TEXTEDIT_HIDE = 3;

    // Showing and hiding the keyboard are binder calls into the input method service that wait for its answer, and on Android 14
    // and 15 each comes after another such call, to ImeTracker (onRequestShow/onRequestHide on 14, onStart on 15); on the main
    // thread one that hung while the system was slow froze the app long enough to be reported as not responding. InputMethodManager
    // takes these calls on any thread: what needs the view hierarchy it moves to the view's thread itself (startInputInner on
    // Android 5 to 16, the show's insets callback from Android 13, the insets controller from Android 16). So only these two calls
    // are made on this one thread, in the order the main thread asked for them; everything else a show or a hide does (the layout,
    // the focus, the shown and hidden notifications) stays on the main thread, where it was and in the same order. A hide that runs
    // here after the focus went back to the surface still hides: the view InputMethodManager serves is whichever view of the window
    // has the focus (focusIn() on Android 5 to 10, the window-wide hasImeFocus() of ImeFocusController and InputMethodManager on 11 to
    // 16), and the hide only checks that view's window token. A show that runs here after a hide moved the focus is refused, as the
    // keyboard it would show was hidden right after in any case. Up to Android 15 the show and hide calls hold InputMethodManager's
    // lock, which the main thread takes for every key event and focus change, so a slow call still holds the main thread up when
    // one of those comes meanwhile. Only used on the main thread.
    private static Handler mImeHandler;
    private static final Handler mMainHandler = new Handler(android.os.Looper.getMainLooper());

    static Handler getImeHandler() {
        if (mImeHandler == null) {
            mImeHandler = newThreadHandler("SDLIme");
        }
        return mImeHandler;
    }

    /** A Handler of a thread started for it, or null when no thread can be started: Thread.start() throws OutOfMemoryError when the process
     *  is at its limit of threads or of memory for their stacks, which ended the app wherever one of the threads below was first needed. The
     *  work is then done where it was asked for, as it was before it had a thread of its own (see runOn()), and a later call tries again. */
    static Handler newThreadHandler(String name) {
        android.os.HandlerThread thread = new android.os.HandlerThread(name);
        try {
            thread.start();
        } catch (OutOfMemoryError | RuntimeException e) {
            Log.w(TAG, "Unable to start the thread " + name, e);
            return null;
        }
        return new Handler(thread.getLooper());
    }

    /** Runs the work on the handler's thread, or here without a handler (see newThreadHandler()). */
    static void runOn(Handler handler, Runnable work) {
        if (handler != null) {
            handler.post(work);
        } else {
            work.run();
        }
    }

    // The native input calls made on the main thread, in the order they came. A long change of the text (a paste, a long deletion)
    // becomes a simulated key press per character, each a native call that queues two to four events, and made at once they held the
    // main thread for seconds, long enough to be reported as not responding. So a change with more calls than one message of the main
    // thread makes (INPUT_CALLS_PER_MESSAGE) makes the rest in the messages after it, and every native input call that comes meanwhile
    // (keys, text, touches, mouse, pen, gamepad, focus, keyboard shown and hidden) waits in this queue behind it: SDL gets every call,
    // in the same order, only later. With nothing queued, which is nearly always, a call is made at once, as before. The lifecycle,
    // configuration, permission, file dialog and surface calls go through the queue too, after the input that came before them; only
    // those SDL has to have handled before Android goes on first make whatever is queued (see flushInput()). SDL's event queue holds
    // 65535 events: a change that queued more at once lost the rest before, while now SDL's thread can take events out between the
    // messages. Main thread only.
    static abstract class InputSeries {
        /** Makes up to budget of the series' calls and returns how many it made. */
        abstract int run(int budget);
        abstract boolean finished();
    }

    static final int INPUT_CALLS_PER_MESSAGE = 512;
    private static final java.util.ArrayDeque<Object> mInputQueue = new java.util.ArrayDeque<Object>(); // Runnable, InputSeries or JoystickCall
    // While a queued call runs: the input calls it makes in turn, which go ahead of what is queued after it, as they came before.
    private static java.util.ArrayList<Object> mInputNested = null;
    private static boolean mInputSeriesRunning = false; // An InputSeries is making its calls, whose own input calls are made at once.
    private static boolean mInputDrainPosted = false;

    /** Whether input still waits in the queue, so that a native input call has to go through queueInput(). */
    static boolean inputQueued() {
        return !mInputQueue.isEmpty() || mInputNested != null;
    }

    /** Makes a native input call now, or after the input still queued. */
    static void queueInput(Runnable call) {
        if (mInputSeriesRunning) {
            call.run();
        } else if (mInputNested != null) {
            mInputNested.add(call);
        } else if (mInputQueue.isEmpty()) {
            call.run();
        } else {
            mInputQueue.addLast(call);
        }
    }

    /** Makes the calls of a series, as many as one message makes now when nothing is queued, the others in the messages after it. */
    static void queueInputSeries(InputSeries series) {
        if (mInputSeriesRunning) {
            while (!series.finished()) {
                series.run(Integer.MAX_VALUE);
            }
        } else if (mInputNested != null) {
            mInputNested.add(series);
        } else {
            if (mInputQueue.isEmpty()) {
                mInputSeriesRunning = true;
                try {
                    series.run(INPUT_CALLS_PER_MESSAGE);
                } finally {
                    mInputSeriesRunning = false;
                }
                if (series.finished()) {
                    return;
                }
            }
            mInputQueue.addLast(series);
            postInputDrain();
        }
    }

    /** Makes every queued input call now: called before a native call that SDL has to have handled, after the input before it, before
     *  Android goes on: SDLSurface.surfaceDestroyed(), as SDL must let go of the surface, and be paused, before it returns, and onDestroy(),
     *  before SDL quits. A gamepad call that waits for SDL's joystick lock on the joystick thread is waited for, and the ones after it are
     *  made here, waiting for the lock as they did before (see JoystickCall); the rest of a long text change is made at once. Every other
     *  lifecycle call goes through queueInput() instead: the focus changes, pauses and resumes, configuration changes, memory warnings,
     *  permission and file dialog answers and the surface's creation and changes, which made all that queued input here, waited here for
     *  a joystick call while HIDAPI held SDL's joystick lock to set a USB gamepad up (seconds for a device that doesn't answer), with the
     *  input that came meanwhile timing out behind it. */
    static void flushInput() {
        while (!mInputQueue.isEmpty() && mInputNested == null && !mInputSeriesRunning) {
            runQueuedInput(Integer.MAX_VALUE, true);
        }
    }

    /** A native input call that takes SDL's joystick lock: a gamepad key, axis or hat (SDLControllerManager). That lock is held by whichever
     *  thread uses SDL's joysticks, also while HIDAPI sets a USB gamepad up, which waits for the device's answers (up to a second for each
     *  one a device leaves unanswered), and the main thread waited for it with every such event that came meanwhile (most hardware keyboards'
     *  arrow keys among them, as Android takes a keyboard with arrow keys for a D-pad), long enough to be reported as not responding. So the
     *  call is made here only while the lock is free; otherwise it is made on a thread of its own (getJoystickHandler()), where it waits for
     *  the lock as it did here, and the input after it waits in the queue until it is done (see queueInput()): SDL gets the same calls in the
     *  same order, with the time the event came (taken before the lock is waited for, as SDL did), only later. With an SDL that hasn't these
     *  calls (libSDL3 without NVGT's android-joystick-calls-when-unlocked patch) the calls are made here, waiting, as before. */
    static abstract class JoystickCall {
        /** Makes the call if SDL's joystick lock is free and returns true; otherwise returns false, having done nothing but note the time. */
        abstract boolean makeIfUnlocked();
        /** Makes the call, waiting for SDL's joystick lock while another thread holds it. */
        abstract void makeWaiting();

        private boolean mStarted = false; // Handed to the joystick thread. Main thread only.
        private boolean mDone = false; // Made on the joystick thread. Under this object's lock.

        private synchronized void finished() {
            mDone = true;
            notifyAll();
        }

        /** Whether the joystick thread has made the call; when wait is true, waits until it has. */
        private synchronized boolean done(boolean wait) {
            boolean interrupted = false;
            while (wait && !mDone) {
                try {
                    wait();
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
            return mDone;
        }
    }

    /** Makes a joystick call now when nothing is queued and SDL's joystick lock is free, otherwise after the input still queued, as queueInput()
     *  does, or on the joystick thread with the input after it waiting (see JoystickCall). Returns whether the call was made now. */
    static boolean queueJoystickCall(JoystickCall call) {
        if (mInputSeriesRunning) {
            call.makeWaiting();
            return true;
        } else if (mInputNested != null) {
            mInputNested.add(call);
        } else if (!mInputQueue.isEmpty()) {
            mInputQueue.addLast(call);
        } else if (call.makeIfUnlocked()) {
            return true;
        } else {
            mInputQueue.addLast(call);
            startJoystickCall(call);
        }
        return false;
    }

    private static Handler mJoystickHandler;

    private static Handler getJoystickHandler() {
        if (mJoystickHandler == null) {
            mJoystickHandler = newThreadHandler("SDLJoystickInput");
        }
        return mJoystickHandler;
    }

    // Hands the call at the head of the queue to the joystick thread, which drains the queue again once it is made; made here, waiting, when
    // no thread can be started (see newThreadHandler()).
    private static void startJoystickCall(final JoystickCall call) {
        call.mStarted = true;
        runOn(getJoystickHandler(), new Runnable() {
            @Override
            public void run() {
                try {
                    call.makeWaiting();
                } finally {
                    call.finished();
                    mMainHandler.post(mJoystickCallDone);
                }
            }
        });
    }

    private static final Runnable mJoystickCallDone = new Runnable() {
        @Override
        public void run() {
            postInputDrain();
        }
    };

    /** Whether the call at the head of the queue is still being made on the joystick thread, which then drains the queue when it is done. */
    private static boolean waitingForJoystickCall() {
        Object next = mInputQueue.peekFirst();
        return next instanceof JoystickCall && ((JoystickCall) next).mStarted && !((JoystickCall) next).done(false);
    }

    private static void postInputDrain() {
        if (!mInputDrainPosted) {
            mInputDrainPosted = true;
            mMainHandler.post(mInputDrain);
        }
    }

    private static final Runnable mInputDrain = new Runnable() {
        @Override
        public void run() {
            mInputDrainPosted = false;
            runQueuedInput(INPUT_CALLS_PER_MESSAGE, false);
            if (!mInputQueue.isEmpty() && !waitingForJoystickCall()) {
                postInputDrain();
            }
        }
    };

    // The native input calls made through the queue from more than one place.
    static void queueFocusChanged(final boolean hasFocus) {
        if (inputQueued()) {
            queueInput(new Runnable() {
                @Override
                public void run() {
                    nativeFocusChanged(hasFocus);
                }
            });
        } else {
            nativeFocusChanged(hasFocus);
        }
    }

    static void queueScreenKeyboardShown() {
        if (inputQueued()) {
            queueInput(new Runnable() {
                @Override
                public void run() {
                    onNativeScreenKeyboardShown();
                }
            });
        } else {
            onNativeScreenKeyboardShown();
        }
    }

    static void queueScreenKeyboardHidden() {
        if (inputQueued()) {
            queueInput(new Runnable() {
                @Override
                public void run() {
                    onNativeScreenKeyboardHidden();
                }
            });
        } else {
            onNativeScreenKeyboardHidden();
        }
    }

    static void queueKeyboardFocusLost() {
        if (inputQueued()) {
            queueInput(new Runnable() {
                @Override
                public void run() {
                    onNativeKeyboardFocusLost();
                }
            });
        } else {
            onNativeKeyboardFocusLost();
        }
    }

    // A queued call's own native calls are made directly, except those that go through queueInput() or queueInputSeries() (a text
    // change), which run after it; so in a queued call these must come after its direct native calls, as they do everywhere here.
    // A joystick call that finds SDL's joystick lock held goes to the joystick thread, and the queue waits for it there; with
    // waitForJoysticks (flushInput()) it is waited for here instead, as are the joystick calls after it.
    private static void runQueuedInput(int budget, boolean waitForJoysticks) {
        while (budget > 0 && !mInputQueue.isEmpty()) {
            Object next = mInputQueue.peekFirst();
            if (next instanceof JoystickCall) {
                JoystickCall call = (JoystickCall) next;
                if (call.mStarted) {
                    if (!call.done(waitForJoysticks)) {
                        return;
                    }
                } else if (waitForJoysticks) {
                    call.makeWaiting();
                } else if (!call.makeIfUnlocked()) {
                    startJoystickCall(call);
                    return;
                }
                mInputQueue.pollFirst();
                budget--;
                continue;
            }
            java.util.ArrayList<Object> nested = new java.util.ArrayList<Object>();
            if (next instanceof InputSeries) {
                InputSeries series = (InputSeries) next;
                mInputSeriesRunning = true;
                try {
                    budget -= Math.max(1, series.run(budget));
                } finally {
                    mInputSeriesRunning = false;
                }
                if (series.finished()) {
                    mInputQueue.pollFirst();
                }
            } else {
                mInputQueue.pollFirst();
                mInputNested = nested;
                try {
                    ((Runnable) next).run();
                } finally {
                    mInputNested = null;
                }
                budget--;
            }
            for (int i = nested.size() - 1; i >= 0; i--) {
                mInputQueue.addFirst(nested.get(i));
            }
        }
    }

    /** A change of the text as SDL gets it: a simulated backspace per character no longer in the text, a simulated key press per ASCII
     *  character added, then the added text. stopsAtNewline is what stopsAtNewline() answered as the change was worked out: a change
     *  that stops there ends text input at its first newline and makes nothing after it. */
    static final class TextChange extends InputSeries {
        private int mBackspaces;
        private final String mText;
        private final boolean mSimulateKeys;
        private final boolean mStopsAtNewline;
        private int mOffset = 0;
        private boolean mFinished = false;

        TextChange(int backspaces, String text, boolean simulateKeys, boolean stopsAtNewline) {
            mBackspaces = backspaces;
            mText = text;
            mSimulateKeys = simulateKeys && text != null;
            mStopsAtNewline = stopsAtNewline;
        }

        /** Whether a change with this added text ends at a newline, SDL ending text input there (SDL_HINT_RETURN_KEY_HIDES_IME). A change
         *  is worked out against this answer and made with it, see run(). */
        static boolean stopsAtNewline(String text, boolean simulateKeys) {
            return simulateKeys && text != null && text.indexOf('\n') >= 0 && nativeGetHintBoolean("SDL_RETURN_KEY_HIDES_IME", false);
        }

        @Override
        boolean finished() {
            return mFinished;
        }

        @Override
        int run(int budget) {
            int calls = 0;
            while (calls < budget && !mFinished) {
                calls++;
                if (mBackspaces > 0) {
                    mBackspaces--;
                    SDLInputConnection.nativeGenerateScancodeForUnichar('\b');
                } else if (mSimulateKeys && mOffset < mText.length()) {
                    int codePoint = mText.codePointAt(mOffset);
                    mOffset += Character.charCount(codePoint);
                    if (codePoint == '\n' && mStopsAtNewline) {
                        // The answer the change was worked out with, as SDL's check gave it once when the change came: a change that
                        // waited in the queue can run after the hint changed, and the text kept for the next change to compare with
                        // follows that first answer. onNativeSoftReturnKey() and onNativeKeyboardFocusLost() both end text input
                        // (SDL_StopTextInput()). Without the hint the check answered false and did nothing else, so it isn't made then.
                        if (!onNativeSoftReturnKey()) {
                            onNativeKeyboardFocusLost();
                        }
                        mFinished = true;
                        break;
                    }
                    /* Higher code points don't generate simulated scancodes */
                    if (codePoint > 0 && codePoint < 128) {
                        SDLInputConnection.nativeGenerateScancodeForUnichar((char)codePoint);
                    }
                } else {
                    if (mText != null) {
                        SDLInputConnection.nativeCommitText(mText, 0);
                    }
                    mFinished = true;
                }
            }
            return calls;
        }
    }
    protected static final int COMMAND_SET_KEEP_SCREEN_ON = 5;
    protected static final int COMMAND_USER = 0x8000;

    protected static boolean mFullscreenModeActive;

    /**
     * This method is called by SDL if SDL did not handle a message itself.
     * This happens if a received message contains an unsupported command.
     * Method can be overwritten to handle Messages in a different class.
     * @param command the command of the message.
     * @param param the parameter of the message. May be null.
     * @return if the message was handled in overridden method.
     */
    protected boolean onUnhandledMessage(int command, Object param) {
        return false;
    }

    /**
     * A Handler class for Messages from native SDL applications.
     * It uses current Activities as target (e.g. for the title).
     * static to prevent implicit references to enclosing object.
     */
    protected static class SDLCommandHandler extends Handler {
        @Override
        public void handleMessage(Message msg) {
            Context context = getContext();
            if (context == null) {
                Log.e(TAG, "error handling message, getContext() returned null");
                return;
            }
            switch (msg.arg1) {
            case COMMAND_CHANGE_TITLE:
                if (context instanceof Activity) {
                    ((Activity) context).setTitle((String)msg.obj);
                } else {
                    Log.e(TAG, "error handling message, getContext() returned no Activity");
                }
                break;
            case COMMAND_CHANGE_WINDOW_STYLE:
                if (context instanceof Activity) {
                    Window window = ((Activity) context).getWindow();
                    if (window != null) {
                        if ((msg.obj instanceof Integer) && ((Integer) msg.obj != 0)) {
                            int flags = View.SYSTEM_UI_FLAG_FULLSCREEN |
                                    View.SYSTEM_UI_FLAG_HIDE_NAVIGATION |
                                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY |
                                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN |
                                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION |
                                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.INVISIBLE;
                            window.getDecorView().setSystemUiVisibility(flags);
                            window.addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
                            window.clearFlags(WindowManager.LayoutParams.FLAG_FORCE_NOT_FULLSCREEN);
                            SDLActivity.mFullscreenModeActive = true;
                        } else {
                            int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_VISIBLE;
                            window.getDecorView().setSystemUiVisibility(flags);
                            window.addFlags(WindowManager.LayoutParams.FLAG_FORCE_NOT_FULLSCREEN);
                            window.clearFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
                            SDLActivity.mFullscreenModeActive = false;
                        }
                        if (Build.VERSION.SDK_INT >= 30 /* Android 11 (R) */) {
                            window.getAttributes().layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS;
                        }
                        if (Build.VERSION.SDK_INT >= 30 /* Android 11 (R) */ &&
                            Build.VERSION.SDK_INT < 35 /* Android 15 */) {
                            // Through SDL's input queue, after the input that came before it, as the insets listener's, see queueInput().
                            if (inputQueued()) {
                                queueInput(new Runnable() {
                                    @Override
                                    public void run() {
                                        SDLActivity.onNativeInsetsChanged(0, 0, 0, 0);
                                    }
                                });
                            } else {
                                SDLActivity.onNativeInsetsChanged(0, 0, 0, 0);
                            }
                        }
                    }
                } else {
                    Log.e(TAG, "error handling message, getContext() returned no Activity");
                }
                break;
            case COMMAND_TEXTEDIT_HIDE:
                if (mTextEdit != null) {
                    // Note: On some devices setting view to GONE creates a flicker in landscape.
                    // Setting the View's sizes to 0 is similar to GONE but without the flicker.
                    // The sizes will be set to useful values when the keyboard is shown again.
                    mTextEdit.setLayoutParams(new RelativeLayout.LayoutParams(0, 0));

                    final InputMethodManager imm = (InputMethodManager) context.getSystemService(Context.INPUT_METHOD_SERVICE);
                    final android.os.IBinder windowToken = mTextEdit.getWindowToken();

                    queueScreenKeyboardHidden();

                    mSurface.requestFocus();

                    // The hide itself on the keyboard thread (see getImeHandler()), asked for after the focus moved: moving the focus
                    // takes InputMethodManager's lock on this thread, which the hide holds while it waits for the system.
                    runOn(getImeHandler(), new Runnable() {
                        @Override
                        public void run() {
                            try {
                                imm.hideSoftInputFromWindow(windowToken, 0);
                            } catch (RuntimeException e) {
                                // A system that died or refused the call; there is no keyboard to hide then.
                                Log.w(TAG, "Unable to hide the keyboard", e);
                            }
                        }
                    });
                }
                break;
            case COMMAND_SET_KEEP_SCREEN_ON:
            {
                if (context instanceof Activity) {
                    Window window = ((Activity) context).getWindow();
                    if (window != null) {
                        if ((msg.obj instanceof Integer) && ((Integer) msg.obj != 0)) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                        }
                    }
                }
                break;
            }
            default:
                if ((context instanceof SDLActivity) && !((SDLActivity) context).onUnhandledMessage(msg.arg1, msg.obj)) {
                    Log.e(TAG, "error handling message, command is " + msg.arg1);
                }
            }
        }
    }

    // Handler for the messages
    Handler commandHandler = new SDLCommandHandler();

    // Send a message from the SDLMain thread
    protected boolean sendCommand(int command, Object data) {
        Message msg = commandHandler.obtainMessage();
        msg.arg1 = command;
        msg.obj = data;
        boolean result = commandHandler.sendMessage(msg);

        if (command == COMMAND_CHANGE_WINDOW_STYLE) {
            // Ensure we don't return until the resize has actually happened,
            // or 500ms have passed.

            boolean bShouldWait = false;

            if (data instanceof Integer) {
                // Let's figure out if we're already laid out fullscreen or not.
                Display display = ((WindowManager) getSystemService(Context.WINDOW_SERVICE)).getDefaultDisplay();
                DisplayMetrics realMetrics = new DisplayMetrics();
                display.getRealMetrics(realMetrics);

                boolean bFullscreenLayout = ((realMetrics.widthPixels == mSurface.getWidth()) &&
                        (realMetrics.heightPixels == mSurface.getHeight()));

                if ((Integer) data == 1) {
                    // If we aren't laid out fullscreen or actively in fullscreen mode already, we're going
                    // to change size and should wait for surfaceChanged() before we return, so the size
                    // is right back in native code.  If we're already laid out fullscreen, though, we're
                    // not going to change size even if we change decor modes, so we shouldn't wait for
                    // surfaceChanged() -- which may not even happen -- and should return immediately.
                    bShouldWait = !bFullscreenLayout;
                } else {
                    // If we're laid out fullscreen (even if the status bar and nav bar are present),
                    // or are actively in fullscreen, we're going to change size and should wait for
                    // surfaceChanged before we return, so the size is right back in native code.
                    bShouldWait = bFullscreenLayout;
                }
            }

            if (bShouldWait && (getContext() != null)) {
                // We'll wait for the surfaceChanged() method, which will notify us
                // when called.  That way, we know our current size is really the
                // size we need, instead of grabbing a size that's still got
                // the navigation and/or status bars before they're hidden.
                //
                // We'll wait for up to half a second, because some devices
                // take a surprisingly long time for the surface resize, but
                // then we'll just give up and return.
                //
                synchronized (getContext()) {
                    try {
                        getContext().wait(500);
                    } catch (InterruptedException ie) {
                        ie.printStackTrace();
                    }
                }
            }
        }

        return result;
    }

    // C functions we call
    public static native String nativeGetVersion();
    public static native void nativeSetupJNI();
    public static native void nativeInitMainThread();
    public static native void nativeCleanupMainThread();
    public static native int nativeRunMain(String library, String function, Object arguments);
    public static native void nativeLowMemory();
    public static native void nativeSendQuit();
    public static native void nativeQuit();
    public static native void nativePause();
    public static native void nativeResume();
    public static native void nativeFocusChanged(boolean hasFocus);
    public static native void onNativeDropFile(String filename);
    public static native void nativeSetScreenResolution(int surfaceWidth, int surfaceHeight, int deviceWidth, int deviceHeight, float density, float rate);
    public static native void onNativeResize();
    public static native void onNativeKeyDown(int keycode);
    public static native void onNativeKeyUp(int keycode);
    public static native boolean onNativeSoftReturnKey();
    public static native void onNativeKeyboardFocusLost();
    public static native void onNativeMouse(int button, int action, float x, float y, boolean relative);
    public static native void onNativeTouch(int touchDevId, int pointerFingerId,
                                            int action, float x,
                                            float y, float p);
    public static native void onNativePen(int penId, int device_type, int button, int action, float x, float y, float p);
    public static native void onNativeAccel(float x, float y, float z);
    public static native void onNativeClipboardChanged();
    public static native void onNativeSurfaceCreated();
    public static native void onNativeSurfaceChanged();
    public static native void onNativeSurfaceDestroyed();
    public static native void onNativeScreenKeyboardShown();
    public static native void onNativeScreenKeyboardHidden();
    public static native String nativeGetHint(String name);
    public static native boolean nativeGetHintBoolean(String name, boolean default_value);
    public static native void nativeSetenv(String name, String value);
    public static native void nativeSetNaturalOrientation(int orientation);
    public static native void onNativeRotationChanged(int rotation);
    public static native void onNativeInsetsChanged(int left, int right, int top, int bottom);
    public static native void nativeAddTouch(int touchId, String name);
    public static native void nativePermissionResult(int requestCode, boolean result);
    public static native void onNativeLocaleChanged();
    public static native void onNativeDarkModeChanged(boolean enabled);
    public static native boolean nativeAllowRecreateActivity();
    public static native int nativeCheckSDLThreadCounter();
    public static native void onNativeFileDialog(int requestCode, String[] filelist, int filter);
    public static native void onNativePinchStart();
    public static native void onNativePinchUpdate(float scale);
    public static native void onNativePinchEnd();

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean setActivityTitle(String title) {
        // Called from SDLMain() thread and can't directly affect the view
        return mSingleton.sendCommand(COMMAND_CHANGE_TITLE, title);
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static void setWindowStyle(boolean fullscreen) {
        // Called from SDLMain() thread and can't directly affect the view
        mSingleton.sendCommand(COMMAND_CHANGE_WINDOW_STYLE, fullscreen ? 1 : 0);
    }

    /**
     * This method is called by SDL using JNI.
     * This is a static method for JNI convenience, it calls a non-static method
     * so that is can be overridden
     */
    public static void setOrientation(int w, int h, boolean resizable, String hint)
    {
        if (mSingleton != null) {
            mSingleton.setOrientationBis(w, h, resizable, hint);
        }
    }

    /**
     * This can be overridden
     */
    public void setOrientationBis(int w, int h, boolean resizable, String hint)
    {
        int orientation_landscape = -1;
        int orientation_portrait = -1;

        if (w <= 1 || h <= 1) {
            // Invalid width/height, ignore this request
            return;
        }

        /* If set, hint "explicitly controls which UI orientations are allowed". */
        if (hint.contains("LandscapeRight") && hint.contains("LandscapeLeft")) {
            orientation_landscape = ActivityInfo.SCREEN_ORIENTATION_USER_LANDSCAPE;
        } else if (hint.contains("LandscapeLeft")) {
            orientation_landscape = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE;
        } else if (hint.contains("LandscapeRight")) {
            orientation_landscape = ActivityInfo.SCREEN_ORIENTATION_REVERSE_LANDSCAPE;
        }

        /* exact match to 'Portrait' to distinguish with PortraitUpsideDown */
        boolean contains_Portrait = hint.contains("Portrait ") || hint.endsWith("Portrait");

        if (contains_Portrait && hint.contains("PortraitUpsideDown")) {
            orientation_portrait = ActivityInfo.SCREEN_ORIENTATION_USER_PORTRAIT;
        } else if (contains_Portrait) {
            orientation_portrait = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT;
        } else if (hint.contains("PortraitUpsideDown")) {
            orientation_portrait = ActivityInfo.SCREEN_ORIENTATION_REVERSE_PORTRAIT;
        }

        boolean is_landscape_allowed = (orientation_landscape != -1);
        boolean is_portrait_allowed = (orientation_portrait != -1);
        int req; /* Requested orientation */

        /* No valid hint, nothing is explicitly allowed */
        if (!is_portrait_allowed && !is_landscape_allowed) {
            if (resizable) {
                /* All orientations are allowed, respecting user orientation lock setting */
                req = ActivityInfo.SCREEN_ORIENTATION_FULL_USER;
            } else {
                /* Fixed window and nothing specified. Get orientation from w/h of created window */
                req = (w > h ? ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE : ActivityInfo.SCREEN_ORIENTATION_SENSOR_PORTRAIT);
            }
        } else {
            /* At least one orientation is allowed */
            if (resizable) {
                if (is_portrait_allowed && is_landscape_allowed) {
                    /* hint allows both landscape and portrait, promote to full user */
                    req = ActivityInfo.SCREEN_ORIENTATION_FULL_USER;
                } else {
                    /* Use the only one allowed "orientation" */
                    req = (is_landscape_allowed ? orientation_landscape : orientation_portrait);
                }
            } else {
                /* Fixed window and both orientations are allowed. Choose one. */
                if (is_portrait_allowed && is_landscape_allowed) {
                    req = (w > h ? orientation_landscape : orientation_portrait);
                } else {
                    /* Use the only one allowed "orientation" */
                    req = (is_landscape_allowed ? orientation_landscape : orientation_portrait);
                }
            }
        }

        Log.v(TAG, "setOrientation() requestedOrientation=" + req + " width=" + w +" height="+ h +" resizable=" + resizable + " hint=" + hint);
        // Asking for an orientation is a binder call into the window manager that waits for its answer, and SDL asks with its
        // activity lock held (Android_CreateWindow), which every key, touch and surface callback on the main thread also takes,
        // so a window manager slow to answer held all of those up. Activity.setRequestedOrientation needs no particular thread
        // (on Android 5 to 14 it is only that binder call, with the activity's token; 15 and 16 also keep the orientation last asked
        // for in a field of the activity, which only setRequestedOrientation(), to skip asking again for the same one, and
        // getRequestedOrientation() use, and every request is made on this one thread, one after the other), so it is made on a
        // thread of its own, in the order SDL asked; the orientation changes later than the call in any case.
        final Activity activity = mSingleton;
        final int requested = req;
        mOrientationSet = new OrientationRequest(activity, req);
        runOn(getOrientationHandler(), new Runnable() {
            @Override
            public void run() {
                try {
                    activity.setRequestedOrientation(requested);
                } catch (RuntimeException e) {
                    Log.w(TAG, "Unable to set the requested orientation", e);
                }
            }
        });
    }

    // The orientation SDL last asked for and the activity it asked it of, which SDLSurface.surfaceChanged reads instead of asking the
    // window manager again; null until SDL asks for one. Only for that activity: one made again in the same process (when the script let
    // SDL_ANDROID_ALLOW_RECREATE_ACTIVITY allow it) has been asked for none until SDL asks again, and the window manager is asked for its
    // orientation then, as it always was (a value kept for the activity before it made the surface change of the new one skipped while
    // the new one's surface didn't match an orientation it was never asked for, and SDL then never got that surface).
    // The activity is only weakly referenced: it isn't kept once it is gone.
    static final class OrientationRequest {
        final java.lang.ref.WeakReference<Activity> activity;
        final int orientation;

        OrientationRequest(Activity activity, int orientation) {
            this.activity = new java.lang.ref.WeakReference<Activity>(activity);
            this.orientation = orientation;
        }
    }
    static volatile OrientationRequest mOrientationSet = null;
    private static Handler mOrientationHandler;

    private static synchronized Handler getOrientationHandler() {
        if (mOrientationHandler == null) {
            mOrientationHandler = newThreadHandler("SDLOrientation");
        }
        return mOrientationHandler;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static void minimizeWindow() {

        if (mSingleton == null) {
            return;
        }

        Intent startMain = new Intent(Intent.ACTION_MAIN);
        startMain.addCategory(Intent.CATEGORY_HOME);
        startMain.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        mSingleton.startActivity(startMain);
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean shouldMinimizeOnFocusLoss() {
        return false;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean supportsRelativeMouse()
    {
        // DeX mode in Samsung Experience 9.0 and earlier doesn't support relative mice properly under
        // Android 7 APIs, and simply returns no data under Android 8 APIs.
        //
        // This is fixed in Samsung Experience 9.5, which corresponds to Android 8.1.0, and
        // thus SDK version 27.  If we are in DeX mode and not API 27 or higher, as a result,
        // we should stick to relative mode.
        //
        if (Build.VERSION.SDK_INT < 27 /* Android 8.1 (O_MR1) */ && isDeXMode()) {
            return false;
        }

        return SDLActivity.getMotionListener().supportsRelativeMouse();
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean setRelativeMouseEnabled(boolean enabled)
    {
        if (enabled && !supportsRelativeMouse()) {
            return false;
        }

        return SDLActivity.getMotionListener().setRelativeMouseEnabled(enabled);
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean sendMessage(int command, int param) {
        if (mSingleton == null) {
            return false;
        }
        return mSingleton.sendCommand(command, param);
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static Activity getContext() {
        return SDL.getContext();
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean isAndroidTV() {
        UiModeManager uiModeManager = (UiModeManager) getContext().getSystemService(UI_MODE_SERVICE);
        if (uiModeManager.getCurrentModeType() == Configuration.UI_MODE_TYPE_TELEVISION) {
            return true;
        }
        if (Build.MANUFACTURER.equals("MINIX") && Build.MODEL.equals("NEO-U1")) {
            return true;
        }
        if (Build.MANUFACTURER.equals("Amlogic") &&
            (Build.MODEL.startsWith("TV") ||
             Build.MODEL.equals("X96-W") ||
             Build.MODEL.equals("A95X-R1"))) {
            return true;
        }
        return false;
    }

    public static boolean isVRHeadset() {
        if (Build.MANUFACTURER.equals("Oculus") && Build.MODEL.startsWith("Quest")) {
            return true;
        }
        if (Build.MANUFACTURER.equals("Pico")) {
            return true;
        }
        return false;
    }

    public static double getDiagonal()
    {
        DisplayMetrics metrics = new DisplayMetrics();
        Activity activity = getContext();
        if (activity == null) {
            return 0.0;
        }
        activity.getWindowManager().getDefaultDisplay().getMetrics(metrics);

        double dWidthInches = metrics.widthPixels / (double)metrics.xdpi;
        double dHeightInches = metrics.heightPixels / (double)metrics.ydpi;

        return Math.sqrt((dWidthInches * dWidthInches) + (dHeightInches * dHeightInches));
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean isTablet() {
        // If our diagonal size is seven inches or greater, we consider ourselves a tablet.
        return (getDiagonal() >= 7.0);
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean isChromebook() {
        // Asked once: the features don't change while the device runs, and each hasSystemFeature() is a binder call into the
        // package manager (before Android 11 every time), which SDL makes with its activity lock held (Android_SetWindowFullscreen),
        // the lock the main thread's key, touch and surface callbacks wait for.
        Boolean known = mIsChromebook;
        if (known != null) {
            return known;
        }
        // https://stackoverflow.com/questions/39784415/how-to-detect-programmatically-if-android-app-is-running-in-chrome-book-or-in
        if (getContext() != null) {
            if (getContext().getPackageManager().hasSystemFeature("org.chromium.arc")
                || getContext().getPackageManager().hasSystemFeature("org.chromium.arc.device_management")) {
                mIsChromebook = true;
                return true;
            }
        } else {
            // No activity to ask yet; not remembered, so a later call asks.
            return (Build.MODEL != null && Build.MODEL.startsWith("sdk_gpc_"));
        }

        // Running on AVD emulator
        boolean isChromebookEmulator = (Build.MODEL != null && Build.MODEL.startsWith("sdk_gpc_"));
        mIsChromebook = isChromebookEmulator;
        return isChromebookEmulator;
    }

    private static volatile Boolean mIsChromebook = null;

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean isDeXMode() {
        if (Build.VERSION.SDK_INT < 24 /* Android 7.0 (N) */) {
            return false;
        }
        try {
            final Configuration config = getContext().getResources().getConfiguration();
            final Class<?> configClass = config.getClass();
            return configClass.getField("SEM_DESKTOP_MODE_ENABLED").getInt(configClass)
                    == configClass.getField("semDesktopModeEnabled").getInt(config);
        } catch(Exception ignored) {
            return false;
        }
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean getManifestEnvironmentVariables() {
        try {
            if (getContext() == null) {
                return false;
            }

            ApplicationInfo applicationInfo = getContext().getPackageManager().getApplicationInfo(getContext().getPackageName(), PackageManager.GET_META_DATA);
            Bundle bundle = applicationInfo.metaData;
            if (bundle == null) {
                return false;
            }
            String prefix = "SDL_ENV.";
            final int trimLength = prefix.length();
            for (String key : bundle.keySet()) {
                if (key.startsWith(prefix)) {
                    String name = key.substring(trimLength);
                    String value = bundle.get(key).toString();
                    nativeSetenv(name, value);
                }
            }
            /* environment variables set! */
            return true;
        } catch (Exception e) {
           Log.v(TAG, "exception " + e.toString());
        }
        return false;
    }

    // This method is called by SDLControllerManager's API 26 Generic Motion Handler.
    public static View getContentView() {
        return mLayout;
    }

    static class ShowTextInputTask implements Runnable {
        /*
         * This is used to regulate the pan&scan method to have some offset from
         * the bottom edge of the input region and the top edge of an input
         * method (soft keyboard)
         */
        static final int HEIGHT_PADDING = 15;

        public int input_type;
        public int x, y, w, h;

        public ShowTextInputTask(int input_type, int x, int y, int w, int h) {
            this.input_type = input_type;
            this.x = x;
            this.y = y;
            this.w = w;
            this.h = h;

            /* Minimum size of 1 pixel, so it takes focus. */
            if (this.w <= 0) {
                this.w = 1;
            }
            if (this.h + HEIGHT_PADDING <= 0) {
                this.h = 1 - HEIGHT_PADDING;
            }
        }

        @Override
        public void run() {
            RelativeLayout.LayoutParams params = new RelativeLayout.LayoutParams(w, h + HEIGHT_PADDING);
            params.leftMargin = x;
            params.topMargin = y;

            if (mTextEdit == null) {
                mTextEdit = new SDLDummyEdit(getContext());

                mLayout.addView(mTextEdit, params);
            } else {
                mTextEdit.setLayoutParams(params);
            }
            mTextEdit.setInputType(input_type);

            mTextEdit.setVisibility(View.VISIBLE);
            mTextEdit.requestFocus();

            final InputMethodManager imm = (InputMethodManager) getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
            final SDLDummyEdit view = mTextEdit;

            // Whether the view takes text is asked here, as it was right after the show: the answer is about the input connection, which
            // isAcceptingText() starts for the focused view through checkFocus() on this thread just as the show did when it was made here
            // (Android 5 to 16), and not about the keyboard being on screen. Asked before the show is handed over, which then holds
            // InputMethodManager's lock on the keyboard thread.
            if (imm.isAcceptingText()) {
                queueScreenKeyboardShown();
            }

            // The show itself on the keyboard thread, see getImeHandler().
            runOn(getImeHandler(), new Runnable() {
                @Override
                public void run() {
                    try {
                        imm.showSoftInput(view, 0);
                    } catch (RuntimeException e) {
                        Log.w(TAG, "Unable to show the keyboard", e);
                    }
                }
            });
        }
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean showTextInput(int input_type, int x, int y, int w, int h) {
        // Transfer the task to the main thread as a Runnable
        return mSingleton.commandHandler.post(new ShowTextInputTask(input_type, x, y, w, h));
    }

    public static boolean isTextInputEvent(KeyEvent event) {

        // Key pressed with Ctrl should be sent as SDL_KEYDOWN/SDL_KEYUP and not SDL_TEXTINPUT
        if (event.isCtrlPressed()) {
            return false;
        }

        return event.isPrintingKey() || event.getKeyCode() == KeyEvent.KEYCODE_SPACE;
    }

    public static boolean handleKeyEvent(View v, int keyCode, KeyEvent event, InputConnection ic) {
        int deviceId = event.getDeviceId();
        int source = event.getSource();

        if ((event.getFlags() & KeyEvent.FLAG_FALLBACK) != 0) {
            // If this is a fallback event -- e.g., the mouse is being turned into dpad navigational keys 
            // just eat it, since that's almost never what we actually want to have happen. This will 
            // happen with Logitech mice on Amazon Fire TV devices and some Samsung devices.
            return true;
        }

        // F1-F12 only from a real typing keyboard. Some phones (reported on a Tecno Spark 10C, Android 12) have built-in
        // non-typing key devices (fingerprint sensors, OEM side or gesture keys) that can report a function key, so a
        // game got F11 presses nobody made. Such devices are never KEYBOARD_TYPE_ALPHABETIC; a USB or Bluetooth keyboard
        // is, and the virtual keyboard of injected events is left alone.
        if (keyCode >= KeyEvent.KEYCODE_F1 && keyCode <= KeyEvent.KEYCODE_F12) {
            InputDevice fdev = InputDevice.getDevice(deviceId);
            if (fdev != null && !fdev.isVirtual() && fdev.getKeyboardType() != InputDevice.KEYBOARD_TYPE_ALPHABETIC) {
                return true;
            }
        }

        if (source == InputDevice.SOURCE_UNKNOWN) {
            InputDevice device = InputDevice.getDevice(deviceId);
            if (device != null) {
                source = device.getSources();
            }
        }

        if (inputQueued() && (event.getAction() == KeyEvent.ACTION_DOWN || event.getAction() == KeyEvent.ACTION_UP)) {
            // Input that came before this key still waits (see queueInput()), so this key's native calls wait behind it, the same
            // calls the code below makes, decided on what it reads now. Every path below handles a key down and up (true).
            // The text the key gives an input connection is given to it now, as the code below gives it: given later, it went into
            // the connection's text after the changes the input method and the delete key made meanwhile, and that text then no
            // longer matched what SDL had (a key typed before a delete lost its character there instead of the one before it). The
            // change reaches SDL behind the key's own calls all the same (queueInputSeries()). That the key gets that far is known
            // now too: only a joystick device's key that SDL takes as a gamepad button goes no further, which SDL decides from the
            // key code and scan code alone (SDLControllerManager.isPadButton()).
            final int device_id = deviceId;
            final boolean down = event.getAction() == KeyEvent.ACTION_DOWN;
            final boolean joystick = SDLControllerManager.isDeviceSDLJoystick(deviceId);
            final boolean mouseBackOrForward = ((source & InputDevice.SOURCE_MOUSE) == InputDevice.SOURCE_MOUSE) && !SDLActivity.isVRHeadset() &&
                    ((keyCode == KeyEvent.KEYCODE_BACK) || (keyCode == KeyEvent.KEYCODE_FORWARD));
            final String text = (down && isTextInputEvent(event)) ? String.valueOf((char) event.getUnicodeChar()) : null;
            final int scanCode = event.getScanCode();
            final boolean textGivenNow = text != null && ic != null && !mouseBackOrForward &&
                    !(joystick && SDLControllerManager.isPadButton(keyCode, scanCode));
            final boolean dispatching = mDispatchingKeyEvent; // which the input connection reads as the text arrives
            // The gamepad call is a joystick call of its own (see JoystickCall), whose answer the rest of the key reads once it is made.
            final SDLControllerManager.PadCall pad = joystick ? new SDLControllerManager.PadCall(device_id, keyCode, scanCode, down) : null;
            if (pad != null) {
                queueJoystickCall(pad);
            }
            queueInput(new Runnable() {
                @Override
                public void run() {
                    if (pad != null && pad.takenAsButton()) {
                        return;
                    }
                    if (mouseBackOrForward) {
                        return;
                    }
                    if (down) {
                        onNativeKeyDown(keyCode);
                        if (text != null && !textGivenNow) {
                            if (ic != null) {
                                // Only reached should SDL's gamepad check answer otherwise than isPadButton() foresaw.
                                boolean wasDispatching = mDispatchingKeyEvent;
                                mDispatchingKeyEvent = dispatching;
                                try {
                                    ic.commitText(text, 1);
                                } finally {
                                    mDispatchingKeyEvent = wasDispatching;
                                }
                            } else {
                                SDLInputConnection.nativeCommitText(text, 1);
                            }
                        }
                    } else {
                        onNativeKeyUp(keyCode);
                    }
                }
            });
            if (textGivenNow) {
                ic.commitText(text, 1);
            }
            return true;
        }

//        if (event.getAction() == KeyEvent.ACTION_DOWN) {
//            Log.v("SDL", "key down: " + keyCode + ", deviceId = " + deviceId + ", source = " + source);
//        } else if (event.getAction() == KeyEvent.ACTION_UP) {
//            Log.v("SDL", "key up: " + keyCode + ", deviceId = " + deviceId + ", source = " + source);
//        }

        // Dispatch the different events depending on where they come from
        // Some SOURCE_JOYSTICK, SOURCE_DPAD or SOURCE_GAMEPAD are also SOURCE_KEYBOARD
        // So, we try to process them as JOYSTICK/DPAD/GAMEPAD events first, if that fails we try them as KEYBOARD
        //
        // Furthermore, it's possible a game controller has SOURCE_KEYBOARD and
        // SOURCE_JOYSTICK, while its key events arrive from the keyboard source
        // So, retrieve the device itself and check all of its sources
        if (SDLControllerManager.isDeviceSDLJoystick(deviceId)) {
            // Note that we process events with specific key codes here; made as a joystick call (see JoystickCall)
            if (event.getAction() == KeyEvent.ACTION_DOWN) {
                if (SDLControllerManager.padEvent(deviceId, keyCode, event.getScanCode(), true)) {
                    return true;
                }
            } else if (event.getAction() == KeyEvent.ACTION_UP) {
                if (SDLControllerManager.padEvent(deviceId, keyCode, event.getScanCode(), false)) {
                    return true;
                }
            }
        }

        if ((source & InputDevice.SOURCE_MOUSE) == InputDevice.SOURCE_MOUSE) {
            if (SDLActivity.isVRHeadset()) {
                // The Oculus Quest controller back button comes in as source mouse, so accept that
            } else {
                // on some devices key events are sent for mouse BUTTON_BACK/FORWARD presses
                // they are ignored here because sending them as mouse input to SDL is messy
                if ((keyCode == KeyEvent.KEYCODE_BACK) || (keyCode == KeyEvent.KEYCODE_FORWARD)) {
                    switch (event.getAction()) {
                    case KeyEvent.ACTION_DOWN:
                    case KeyEvent.ACTION_UP:
                        // mark the event as handled or it will be handled by system
                        // handling KEYCODE_BACK by system will call onBackPressed()
                        return true;
                    }
                }
            }
        }

        if (event.getAction() == KeyEvent.ACTION_DOWN) {
            onNativeKeyDown(keyCode);

            if (isTextInputEvent(event)) {
                if (ic != null) {
                    ic.commitText(String.valueOf((char) event.getUnicodeChar()), 1);
                } else {
                    SDLInputConnection.nativeCommitText(String.valueOf((char) event.getUnicodeChar()), 1);
                }
            }
            return true;
        } else if (event.getAction() == KeyEvent.ACTION_UP) {
            onNativeKeyUp(keyCode);
            return true;
        }

        return false;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static Surface getNativeSurface() {
        if (SDLActivity.mSurface == null) {
            return null;
        }
        return SDLActivity.mSurface.getNativeSurface();
    }

    // Input

    /**
     * This method is called by SDL using JNI.
     */
    public static void initTouch() {
        int[] ids = InputDevice.getDeviceIds();

        for (int id : ids) {
            InputDevice device = InputDevice.getDevice(id);
            /* Allow SOURCE_TOUCHSCREEN and also Virtual InputDevices because they can send TOUCHSCREEN events */
            if (device != null && ((device.getSources() & InputDevice.SOURCE_TOUCHSCREEN) == InputDevice.SOURCE_TOUCHSCREEN
                    || device.isVirtual())) {

                nativeAddTouch(device.getId(), device.getName());
            }
        }
    }

    // Messagebox

    /** Result of current messagebox. Also used for blocking the calling thread. */
    protected final int[] messageboxSelection = new int[1];
    // The answer of each message box, by the number its call has, kept for its calling thread: the button chosen as the dialog went, or -1
    // when it couldn't show (see messageboxCreateAndShow()), which can be known before that thread waits. All the calls shared one
    // selection and one notify(), which woke whichever waiting thread it picked: with two message boxes up at once (SDL lets any thread
    // show one) a thread could return the other dialog's button, or none, while its own dialog stayed up. A thread that stopped waiting
    // (interrupted) leaves messageboxWaiting, and its answer isn't kept. All under messageboxSelection's lock.
    private int messageboxCalls = 0;
    private final java.util.HashSet<Integer> messageboxWaiting = new java.util.HashSet<Integer>();
    private final java.util.HashMap<Integer, Integer> messageboxAnswers = new java.util.HashMap<Integer, Integer>();

    private void messageboxAnswered(int call, int selection) {
        synchronized (messageboxSelection) {
            if (messageboxWaiting.contains(call)) {
                messageboxAnswers.put(call, selection);
            }
            messageboxSelection.notifyAll();
        }
    }

    // The message box dialogs this activity shows, by call, with the button each has had chosen (-1 for none yet): answered as the activity
    // goes, see answerDialogsAsActivityGoes(). UI thread only.
    private static final class MessageboxShown {
        final AlertDialog dialog;
        final int[] selection;

        MessageboxShown(AlertDialog dialog, int[] selection) {
            this.dialog = dialog;
            this.selection = selection;
        }
    }
    private final SparseArray<MessageboxShown> messageboxShown = new SparseArray<MessageboxShown>();

    // Each message box still up gets the button chosen, -1 when none was: a button's click chooses it at once (the dismiss listener that
    // answers comes in a later message). Its dialog goes now rather than with the activity's windows; its dismiss listener, still to come,
    // answers the same.
    private void answerMessageboxesAsActivityGoes() {
        for (int i = 0; i < messageboxShown.size(); i++) {
            MessageboxShown shown = messageboxShown.valueAt(i);
            messageboxAnswered(messageboxShown.keyAt(i), shown.selection[0]);
            try {
                shown.dialog.dismiss();
            } catch (RuntimeException e) {
                Log.w(TAG, "Unable to dismiss the message box", e);
            }
        }
        messageboxShown.clear();
    }

    /**
     * This method is called by SDL using JNI.
     * Shows the messagebox from UI thread and block calling thread.
     * buttonFlags, buttonIds and buttonTexts must have same length.
     * @param buttonFlags array containing flags for every button.
     * @param buttonIds array containing id for every button.
     * @param buttonTexts array containing text for every button.
     * @param colors null for default or array of length 5 containing colors.
     * @return button id or -1.
     */
    public int messageboxShowMessageBox(
            final int flags,
            final String title,
            final String message,
            final int[] buttonFlags,
            final int[] buttonIds,
            final String[] buttonTexts,
            final int[] colors) {

        messageboxSelection[0] = -1;

        // sanity checks

        if ((buttonFlags.length != buttonIds.length) && (buttonIds.length != buttonTexts.length)) {
            return -1; // implementation broken
        }

        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            // Asked on the UI thread, which then waited below for the answer of a dialog that only this same thread can show and answer:
            // it never came, and the app stopped responding for good. The caller gets no button (-1) at once, as for a box that can't show.
            Log.w(TAG, "A message box can't be shown and waited for on the UI thread");
            return -1;
        }

        // collect arguments for Dialog

        final Bundle args = new Bundle();
        args.putInt("flags", flags);
        args.putString("title", title);
        args.putString("message", message);
        args.putIntArray("buttonFlags", buttonFlags);
        args.putIntArray("buttonIds", buttonIds);
        args.putStringArray("buttonTexts", buttonTexts);
        args.putIntArray("colors", colors);
        final int call;
        synchronized (messageboxSelection) {
            call = ++messageboxCalls;
            messageboxWaiting.add(call);
        }
        args.putInt("messageboxCall", call);

        // trigger Dialog creation on UI thread

        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                messageboxCreateAndShow(args);
            }
        });

        // block the calling thread

        synchronized (messageboxSelection) {
            try {
                while (!messageboxAnswers.containsKey(call)) {
                    messageboxSelection.wait();
                }
            } catch (InterruptedException ex) {
                ex.printStackTrace();
                messageboxWaiting.remove(call);
                messageboxAnswers.remove(call);
                return -1;
            }
            messageboxWaiting.remove(call);

            // return selected value

            return messageboxAnswers.remove(call);
        }
    }

    protected void messageboxCreateAndShow(Bundle args) {

        final int call = args.getInt("messageboxCall");
        if (isDestroyed()) {
            // Asked for once the activity was destroyed (a script thread still running): see showMessageBoxDialog().
            messageboxAnswered(call, -1);
            return;
        }

        // TODO set values from "flags" to messagebox dialog

        // get colors

        int[] colors = args.getIntArray("colors");
        int backgroundColor;
        int textColor;
        int buttonBorderColor;
        int buttonBackgroundColor;
        int buttonSelectedColor;
        if (colors != null) {
            int i = -1;
            backgroundColor = colors[++i];
            textColor = colors[++i];
            buttonBorderColor = colors[++i];
            buttonBackgroundColor = colors[++i];
            buttonSelectedColor = colors[++i];
        } else {
            backgroundColor = Color.TRANSPARENT;
            textColor = Color.TRANSPARENT;
            buttonBorderColor = Color.TRANSPARENT;
            buttonBackgroundColor = Color.TRANSPARENT;
            buttonSelectedColor = Color.TRANSPARENT;
        }

        // create dialog with title and a listener to wake up calling thread

        final int[] selection = { -1 }; // This dialog's button, see messageboxAnswered().
        final AlertDialog dialog = new AlertDialog.Builder(this).create();
        dialog.setTitle(args.getString("title"));
        dialog.setCancelable(false);
        dialog.setOnDismissListener(new DialogInterface.OnDismissListener() {
            @Override
            public void onDismiss(DialogInterface unused) {
                messageboxShown.remove(call);
                messageboxAnswered(call, selection[0]);
            }
        });

        // create text

        final TextView message = new TextView(this);
        message.setGravity(Gravity.CENTER);
        final String messageText = args.getString("message");
        // TextView measures every character of its text on this thread as the dialog is first laid out, which takes seconds for a
        // text of megabytes, long enough to be reported as not responding. Such a text is measured on a thread of its own
        // (PrecomputedText, with this view's own text parameters, as NVGT's info box does) and the dialog shows once that is done,
        // laid out from it: the same text, the same dialog. Should the view's parameters have changed meanwhile, TextView refuses the
        // measurement and the text is set as before.
        final boolean measureOffUiThread = Build.VERSION.SDK_INT >= 28 /* Android 9 (P) */ && messageText != null &&
                messageText.length() >= MESSAGEBOX_MEASURED_OFF_UI_THREAD_LENGTH;
        if (!measureOffUiThread) {
            message.setText(messageText);
        }
        if (textColor != Color.TRANSPARENT) {
            message.setTextColor(textColor);
        }

        // create buttons

        int[] buttonFlags = args.getIntArray("buttonFlags");
        int[] buttonIds = args.getIntArray("buttonIds");
        String[] buttonTexts = args.getStringArray("buttonTexts");

        final SparseArray<Button> mapping = new SparseArray<Button>();

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(buttonTexts.length < 3? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        buttons.setGravity(Gravity.CENTER);
        for (int i = 0; i < buttonTexts.length; ++i) {
            Button button = new Button(this);
            final int id = buttonIds[i];
            button.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    selection[0] = id;
                    messageboxSelection[0] = id;
                    dialog.dismiss();
                }
            });
            if (buttonFlags[i] != 0) {
                // see SDL_messagebox.h
                if ((buttonFlags[i] & 0x00000001) != 0) {
                    mapping.put(KeyEvent.KEYCODE_ENTER, button);
                }
                if ((buttonFlags[i] & 0x00000002) != 0) {
                    mapping.put(KeyEvent.KEYCODE_ESCAPE, button); /* API 11 */
                }
            }
            button.setText(buttonTexts[i]);
            if (textColor != Color.TRANSPARENT) {
                button.setTextColor(textColor);
            }
            if (buttonBorderColor != Color.TRANSPARENT) {
                // TODO set color for border of messagebox button
            }
            if (buttonBackgroundColor != Color.TRANSPARENT) {
                Drawable drawable = button.getBackground();
                if (drawable == null) {
                    // setting the color this way removes the style
                    button.setBackgroundColor(buttonBackgroundColor);
                } else {
                    // setting the color this way keeps the style (gradient, padding, etc.)
                    drawable.setColorFilter(buttonBackgroundColor, PorterDuff.Mode.MULTIPLY);
                }
            }
            if (buttonSelectedColor != Color.TRANSPARENT) {
                // TODO set color for selected messagebox button
            }
            buttons.addView(button);
        }

        // create content

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.addView(message);
        content.addView(buttons);
        if (backgroundColor != Color.TRANSPARENT) {
            content.setBackgroundColor(backgroundColor);
        }

        // add content to dialog and return

        dialog.setView(content);
        dialog.setOnKeyListener(new Dialog.OnKeyListener() {
            @Override
            public boolean onKey(DialogInterface d, int keyCode, KeyEvent event) {
                Button button = mapping.get(keyCode);
                if (button != null) {
                    if (event.getAction() == KeyEvent.ACTION_UP) {
                        button.performClick();
                    }
                    return true; // also for ignored actions
                }
                return false;
            }
        });

        if (!measureOffUiThread) {
            showMessageBoxDialog(dialog, call, selection);
            return;
        }
        final android.text.PrecomputedText.Params params = message.getTextMetricsParams();
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                CharSequence measured = messageText;
                try {
                    measured = android.text.PrecomputedText.create(messageText, params);
                } catch (RuntimeException e) {
                    // Set as it was before.
                }
                final CharSequence shown = measured;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            try {
                                message.setText(shown);
                            } catch (IllegalArgumentException e) {
                                message.setText(messageText);
                            }
                        } catch (RuntimeException e) {
                            Log.w(TAG, "Unable to show the message box", e);
                            messageboxAnswered(call, -1);
                            return;
                        }
                        // The activity can have been destroyed while the text was measured, see showMessageBoxDialog().
                        showMessageBoxDialog(dialog, call, selection);
                    }
                });
            }
        }, "SDL message box text");
        thread.setDaemon(true);
        try {
            thread.start();
        } catch (OutOfMemoryError | RuntimeException e) {
            // No thread could be started: measured here, as before.
            message.setText(messageText);
            showMessageBoxDialog(dialog, call, selection);
        }
    }

    /** Shows a message box's dialog, or answers its caller with no button (-1) when it can't show: once the activity's window has gone (the
     *  activity was destroyed while a script thread still asked for a message box), Dialog.show() threw, which ended the app on this thread,
     *  or, while the system hadn't removed the destroyed activity yet, showed a dialog whose window went with the activity's without an
     *  answer; so a destroyed activity shows none. A dialog shown is answered as the activity goes (answerDialogsAsActivityGoes()). */
    private void showMessageBoxDialog(AlertDialog dialog, int call, int[] selection) {
        if (isDestroyed()) {
            messageboxAnswered(call, -1);
            return;
        }
        try {
            dialog.show();
        } catch (RuntimeException e) {
            Log.w(TAG, "Unable to show the message box", e);
            messageboxAnswered(call, -1);
            return;
        }
        messageboxShown.put(call, new MessageboxShown(dialog, selection));
    }

    private static final int MESSAGEBOX_MEASURED_OFF_UI_THREAD_LENGTH = 65536;

    private final Runnable rehideSystemUi = new Runnable() {
        @Override
        public void run() {
            int flags = View.SYSTEM_UI_FLAG_FULLSCREEN |
                    View.SYSTEM_UI_FLAG_HIDE_NAVIGATION |
                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY |
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN |
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION |
                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.INVISIBLE;

            SDLActivity.this.getWindow().getDecorView().setSystemUiVisibility(flags);
        }
    };

    public void onSystemUiVisibilityChange(int visibility) {
        if (SDLActivity.mFullscreenModeActive && ((visibility & View.SYSTEM_UI_FLAG_FULLSCREEN) == 0 || (visibility & View.SYSTEM_UI_FLAG_HIDE_NAVIGATION) == 0)) {

            Handler handler = getWindow().getDecorView().getHandler();
            if (handler != null) {
                handler.removeCallbacks(rehideSystemUi); // Prevent a hide loop.
                handler.postDelayed(rehideSystemUi, 2000);
            }

        }
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean clipboardHasText() {
        return mClipboardHandler.clipboardHasText();
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static String clipboardGetText() {
        return mClipboardHandler.clipboardGetText();
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static void clipboardSetText(String string) {
        mClipboardHandler.clipboardSetText(string);
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static int createCustomCursor(int[] colors, int width, int height, int hotSpotX, int hotSpotY) {
        Bitmap bitmap = Bitmap.createBitmap(colors, width, height, Bitmap.Config.ARGB_8888);
        ++mLastCursorID;

        if (Build.VERSION.SDK_INT >= 24 /* Android 7.0 (N) */) {
            try {
                mCursors.put(mLastCursorID, PointerIcon.create(bitmap, hotSpotX, hotSpotY));
            } catch (Exception e) {
                return 0;
            }
        } else {
            return 0;
        }
        return mLastCursorID;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static void destroyCustomCursor(int cursorID) {
        if (Build.VERSION.SDK_INT >= 24 /* Android 7.0 (N) */) {
            try {
                mCursors.remove(cursorID);
            } catch (Exception e) {
            }
        }
        return;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean setCustomCursor(int cursorID) {

        if (Build.VERSION.SDK_INT >= 24 /* Android 7.0 (N) */) {
            try {
                mSurface.setPointerIcon(mCursors.get(cursorID));
            } catch (Exception e) {
                return false;
            }
        } else {
            return false;
        }
        return true;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean setSystemCursor(int cursorID) {
        int cursor_type = 0; //PointerIcon.TYPE_NULL;
        switch (cursorID) {
        case SDL_SYSTEM_CURSOR_ARROW:
            cursor_type = 1000; //PointerIcon.TYPE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_IBEAM:
            cursor_type = 1008; //PointerIcon.TYPE_TEXT;
            break;
        case SDL_SYSTEM_CURSOR_WAIT:
            cursor_type = 1004; //PointerIcon.TYPE_WAIT;
            break;
        case SDL_SYSTEM_CURSOR_CROSSHAIR:
            cursor_type = 1007; //PointerIcon.TYPE_CROSSHAIR;
            break;
        case SDL_SYSTEM_CURSOR_WAITARROW:
            cursor_type = 1004; //PointerIcon.TYPE_WAIT;
            break;
        case SDL_SYSTEM_CURSOR_SIZENWSE:
            cursor_type = 1017; //PointerIcon.TYPE_TOP_LEFT_DIAGONAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_SIZENESW:
            cursor_type = 1016; //PointerIcon.TYPE_TOP_RIGHT_DIAGONAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_SIZEWE:
            cursor_type = 1014; //PointerIcon.TYPE_HORIZONTAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_SIZENS:
            cursor_type = 1015; //PointerIcon.TYPE_VERTICAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_SIZEALL:
            cursor_type = 1020; //PointerIcon.TYPE_GRAB;
            break;
        case SDL_SYSTEM_CURSOR_NO:
            cursor_type = 1012; //PointerIcon.TYPE_NO_DROP;
            break;
        case SDL_SYSTEM_CURSOR_HAND:
            cursor_type = 1002; //PointerIcon.TYPE_HAND;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_TOPLEFT:
            cursor_type = 1017; //PointerIcon.TYPE_TOP_LEFT_DIAGONAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_TOP:
            cursor_type = 1015; //PointerIcon.TYPE_VERTICAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_TOPRIGHT:
            cursor_type = 1016; //PointerIcon.TYPE_TOP_RIGHT_DIAGONAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_RIGHT:
            cursor_type = 1014; //PointerIcon.TYPE_HORIZONTAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_BOTTOMRIGHT:
            cursor_type = 1017; //PointerIcon.TYPE_TOP_LEFT_DIAGONAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_BOTTOM:
            cursor_type = 1015; //PointerIcon.TYPE_VERTICAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_BOTTOMLEFT:
            cursor_type = 1016; //PointerIcon.TYPE_TOP_RIGHT_DIAGONAL_DOUBLE_ARROW;
            break;
        case SDL_SYSTEM_CURSOR_WINDOW_LEFT:
            cursor_type = 1014; //PointerIcon.TYPE_HORIZONTAL_DOUBLE_ARROW;
            break;
        }
        if (Build.VERSION.SDK_INT >= 24 /* Android 7.0 (N) */) {
            try {
                mSurface.setPointerIcon(PointerIcon.getSystemIcon(getContext(), cursor_type));
            } catch (Exception e) {
                return false;
            }
        }
        return true;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static void requestPermission(String permission, int requestCode) {
        if (Build.VERSION.SDK_INT < 23 /* Android 6.0 (M) */) {
            nativePermissionResult(requestCode, true);
            return;
        }

        Activity activity = getContext();
        if (activity.checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
            // Noted for this activity before it asks, as the answer can come before requestPermissions() returns (a request Activity cancels
            // at once); one asked for once the activity is destroyed is refused at once, see answerPermissionRequestsAsActivityGoes().
            if (activity instanceof SDLActivity) {
                SDLActivity sdlActivity = (SDLActivity) activity;
                boolean refused;
                synchronized (mPermissionRequestLock) {
                    refused = sdlActivity.mPermissionRequestsRefused;
                    if (!refused) {
                        sdlActivity.mPermissionRequests.add(requestCode);
                    }
                }
                if (refused) {
                    nativePermissionResult(requestCode, false);
                    return;
                }
            }
            activity.requestPermissions(new String[]{permission}, requestCode);
        } else {
            nativePermissionResult(requestCode, true);
        }
    }

    // The permission requests this activity made whose answer hasn't come, by request code, and whether it refuses further ones as it was
    // destroyed; see answerPermissionRequestsAsActivityGoes(). Under mPermissionRequestLock: requestPermission() runs on the thread SDL asks
    // on, the answers come on the main thread (or on the asking one, see onRequestPermissionsResult()).
    private static final Object mPermissionRequestLock = new Object();
    private final java.util.HashSet<Integer> mPermissionRequests = new java.util.HashSet<Integer>();
    private boolean mPermissionRequestsRefused = false;

    /** A permission request this activity made whose answer hasn't come as the activity is destroyed answers as refused (false), as a request
     *  Activity cancels does: the system delivers the answer to the activity that asked (a result of the permission controller's activity,
     *  which isn't delivered to a destroyed activity), so it never came, and a script that asked without a callback waited for good, SDL's
     *  thread among them, which then didn't quit either. One asked for after this is refused at once (see requestPermission()). The answer
     *  goes to SDL through its input queue, which onDestroy() then makes, before SDL is told to quit. */
    private void answerPermissionRequestsAsActivityGoes() {
        Integer[] requestCodes;
        synchronized (mPermissionRequestLock) {
            mPermissionRequestsRefused = true;
            requestCodes = mPermissionRequests.toArray(new Integer[0]);
            mPermissionRequests.clear();
        }
        if (mBrokenLibraries) {
            return; // No SDL: no permission could have been asked for.
        }
        for (final Integer requestCode : requestCodes) {
            Runnable answer = new Runnable() {
                @Override
                public void run() {
                    nativePermissionResult(requestCode, false);
                }
            };
            if (mSDLThread != null) {
                queueInput(answer); // See queueInput(); made by onDestroy()'s flushInput() if not now.
            } else {
                answer.run();
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        final boolean result = (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED);
        synchronized (mPermissionRequestLock) {
            if (!mPermissionRequests.remove(requestCode) && mPermissionRequestsRefused) {
                return; // Answered already, as refused, as the activity went: see answerPermissionRequestsAsActivityGoes().
            }
        }
        if (android.os.Looper.myLooper() != android.os.Looper.getMainLooper()) {
            // Called by requestPermissions() itself, on the thread SDL asked on (requestPermission(), a script's thread), when another request
            // is still open: Activity cancels this one at once (Android 7 to 16). The input queue belongs to the main thread, which can be
            // changing it meanwhile, so the answer goes to SDL here, as it always did; it answers this thread's own request.
            nativePermissionResult(requestCode, result);
            return;
        }
        // Through SDL's input queue, after the input that came before it, see queueInput().
        queueInput(new Runnable() {
            @Override
            public void run() {
                nativePermissionResult(requestCode, result);
            }
        });
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean openURL(String url)
    {
        try {
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setData(Uri.parse(url));

            int flags = Intent.FLAG_ACTIVITY_NO_HISTORY
                      | Intent.FLAG_ACTIVITY_MULTIPLE_TASK
                      | Intent.FLAG_ACTIVITY_NEW_DOCUMENT;
            i.addFlags(flags);

            mSingleton.startActivity(i);
        } catch (Exception ex) {
            return false;
        }
        return true;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean showToast(String message, int duration, int gravity, int xOffset, int yOffset)
    {
        if(null == mSingleton) {
            return false;
        }

        try
        {
            class OneShotTask implements Runnable {
                private final String mMessage;
                private final int mDuration;
                private final int mGravity;
                private final int mXOffset;
                private final int mYOffset;

                OneShotTask(String message, int duration, int gravity, int xOffset, int yOffset) {
                    mMessage  = message;
                    mDuration = duration;
                    mGravity  = gravity;
                    mXOffset  = xOffset;
                    mYOffset  = yOffset;
                }

                public void run() {
                    try
                    {
                        Toast toast = Toast.makeText(mSingleton, mMessage, mDuration);
                        if (mGravity >= 0) {
                            toast.setGravity(mGravity, mXOffset, mYOffset);
                        }
                        toast.show();
                    } catch(Exception ex) {
                        Log.e(TAG, ex.getMessage());
                    }
                }
            }
            // Not on the UI thread: Toast.show() hands the toast to the notification service with a binder call that waits for its
            // answer. A toast is made and shown on whichever thread has a Looper (Toast takes Looper.myLooper(), on Android 5 to 16, and
            // a toast the app draws itself, before Android 11, is a window of that thread), so it gets a thread of its own.
            Handler toastHandler = getToastHandler();
            if (toastHandler != null) {
                toastHandler.post(new OneShotTask(message, duration, gravity, xOffset, yOffset));
            } else {
                // No thread could be started (see newThreadHandler()): on the UI thread, as before.
                mSingleton.runOnUiThread(new OneShotTask(message, duration, gravity, xOffset, yOffset));
            }
        } catch(Exception ex) {
            return false;
        }
        return true;
    }

    private static Handler mToastHandler;

    private static synchronized Handler getToastHandler() {
        if (mToastHandler == null) {
            mToastHandler = SDLActivity.newThreadHandler("SDLToast");
        }
        return mToastHandler;
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static int openFileDescriptor(String uri, String mode) throws Exception {
        if (mSingleton == null) {
            return -1;
        }

        try {
            ParcelFileDescriptor pfd = mSingleton.getContentResolver().openFileDescriptor(Uri.parse(uri), mode);
            return pfd != null ? pfd.detachFd() : -1;
        } catch (FileNotFoundException e) {
            e.printStackTrace();
            return -1;
        } catch (RuntimeException e) {
            // A URI the app may no longer open (SecurityException, as a document's grant is gone after the app restarted), one no provider
            // takes or a mode it refuses (IllegalArgumentException): the exception went on into SDL's C code, still pending on the calling
            // thread, and the call answered 0 there, which SDL_IOFromFile() took for a file descriptor, standard input's. It fails instead,
            // as for a file that isn't found.
            e.printStackTrace();
            return -1;
        }
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static boolean showFileDialog(String[] filters, boolean allowMultiple, boolean forWrite, int requestCode) {
        if (mSingleton == null) {
            return false;
        }

        if (forWrite) {
            allowMultiple = false;
        }

        /* Convert string list of extensions to their respective MIME types */
        ArrayList<String> mimes = new ArrayList<>();
        MimeTypeMap mimeTypeMap = MimeTypeMap.getSingleton();
        if (filters != null) {
            for (String pattern : filters) {
                String[] extensions = pattern.split(";");

                if (extensions.length == 1 && extensions[0].equals("*")) {
                    /* Handle "*" special case */
                    mimes.add("*/*");
                } else {
                    for (String ext : extensions) {
                        String mime = mimeTypeMap.getMimeTypeFromExtension(ext);
                        if (mime != null) {
                            mimes.add(mime);
                        }
                    }
                }
            }
        }

        /* Display the file dialog */
        Intent intent = new Intent(forWrite ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, allowMultiple);
        switch (mimes.size()) {
            case 0:
                intent.setType("*/*");
                break;
            case 1:
                intent.setType(mimes.get(0));
                break;
            default:
                intent.setType("*/*");
                intent.putExtra(Intent.EXTRA_MIME_TYPES, mimes.toArray(new String[]{}));
        }

        /* Save current dialog state, before the picker is started: its answer comes on the main thread, which ignored an answer that
           came before this thread had saved the state, and SDL then never called the dialog's callback. */
        final SDLActivity activity = mSingleton;
        SDLFileDialogState state = new SDLFileDialogState();
        state.requestCode = requestCode;
        state.multipleChoice = allowMultiple;
        state.activity = activity;
        synchronized (mFileDialogLock) {
            if (activity.mFileDialogsRefused) {
                // The activity was destroyed (see answerFileDialogAsActivityGoes()): no result would come to it, and the caller waited for
                // good. It fails, as a picker that can't start does.
                Log.e(TAG, "Unable to open file dialog: the activity is destroyed.");
                return false;
            }
            mFileDialogState = state;
        }

        try {
            activity.startActivityForResult(intent, requestCode);
        } catch (RuntimeException e) {
            // Not only ActivityNotFoundException: any other exception went on into SDL's C code on this thread, still pending, with the
            // state left saved. It fails the same way.
            Log.e(TAG, "Unable to open file dialog.", e);
            synchronized (mFileDialogLock) {
                if (mFileDialogState != state) {
                    // Answered meanwhile, as the activity went: SDL has had its callback called, which a failure here would call again.
                    return true;
                }
                mFileDialogState = null;
            }
            return false;
        }

        return true;
    }

    /* Internal class used to track active open file dialog */
    static class SDLFileDialogState {
        int requestCode;
        boolean multipleChoice;
        SDLActivity activity; // The one that started the picker, to which its result comes.
    }

    // Guards the saving of mFileDialogState by showFileDialog(), on SDL's thread, against answerFileDialogAsActivityGoes(), with
    // mFileDialogsRefused.
    private static final Object mFileDialogLock = new Object();
    private boolean mFileDialogsRefused = false; // Under mFileDialogLock.

    /** The file dialog this activity started, whose result no longer comes once the activity is destroyed (the system delivers a result to the
     *  activity that asked for it), answers as cancelled (no file), as the picker would; the script waited for good. A file dialog asked for
     *  after this fails (see showFileDialog()). The answer goes to SDL through its input queue, which onDestroy() then makes, before SDL is
     *  told to quit. */
    private void answerFileDialogAsActivityGoes() {
        SDLFileDialogState state;
        synchronized (mFileDialogLock) {
            mFileDialogsRefused = true;
            state = mFileDialogState;
            if (state == null || state.activity != this) {
                return;
            }
            mFileDialogState = null;
        }
        final int requestCode = state.requestCode;
        Runnable answer = new Runnable() {
            @Override
            public void run() {
                SDLActivity.onNativeFileDialog(requestCode, new String[0], -1);
            }
        };
        if (mBrokenLibraries) {
            return; // No SDL: no dialog could have been asked for.
        }
        if (mSDLThread != null) {
            queueInput(answer); // See queueInput(); made by onDestroy()'s flushInput() if not now.
        } else {
            answer.run();
        }
    }

    /**
     * This method is called by SDL using JNI.
     */
    public static String getPreferredLocales() {
        String result = "";
        if (Build.VERSION.SDK_INT >= 24 /* Android 7 (N) */) {
            LocaleList locales = LocaleList.getAdjustedDefault();
            for (int i = 0; i < locales.size(); i++) {
                if (i != 0) result += ",";
                result += formatLocale(locales.get(i));
            }
        } else if (mCurrentLocale != null) {
            result = formatLocale(mCurrentLocale);
        }
        return result;
    }

    public static String formatLocale(Locale locale) {
        String result = "";
        String lang = "";
        if (locale.getLanguage() == "in") {
            // Indonesian is "id" according to ISO 639.2, but on Android is "in" because of Java backwards compatibility
            lang = "id";
        } else if (locale.getLanguage() == "") {
            // Make sure language is never empty
            lang = "und";
        } else {
            lang = locale.getLanguage();
        }

        if (locale.getCountry() == "") {
            result = lang;
        } else {
            result = lang + "_" + locale.getCountry();
        }
        return result;
    }
}

/**
    Simple runnable to start the SDL application
*/
class SDLMain implements Runnable {
    @Override
    public void run() {
        // Runs SDLActivity.main()

        try {
            android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_DISPLAY);
        } catch (Exception e) {
            Log.v("SDL", "modify thread properties failed " + e.toString());
        }

        SDLActivity.nativeInitMainThread();
        SDLActivity.mSingleton.main();
        SDLActivity.sdlMainReturned(); // Makes the nativeQuit() an activity destroyed meanwhile left to this thread, see there.
        SDLActivity.nativeCleanupMainThread();

        final SDLActivity activity = SDLActivity.mSingleton;
        if (activity != null && !activity.isFinishing()) {
            // Let's finish the Activity, in which no SDL thread starts again (SDLActivity.sdlMainEnded() clears mSDLThread), unless it refuses to.
            SDLActivity.sdlMainEnded(activity, true);
            SDLActivity.mSDLMainFinished = true;
            activity.finish();
            if (!activity.isFinishing()) {
                SDLActivity.sdlMainEnded(activity, false);
            }
        }  // else: Activity is already being destroyed

    }
}

class SDLClipboardHandler implements
    ClipboardManager.OnPrimaryClipChangedListener {

    protected ClipboardManager mClipMgr;
    // Whether this listens for clipboard changes, under this object's lock: the thread the constructor starts adds the listener only
    // when a clipboardSetText() didn't come first, or the listener would be in the manager's list twice.
    private boolean mListening = false;

    SDLClipboardHandler() {
       // Fetched here on the main thread: up to Android 8.1 a ClipboardManager creates the Handler that delivers clipboard
       // changes on the thread that creates it, which must have a Looper (see DialogUtils).
       mClipMgr = (ClipboardManager) SDL.getContext().getSystemService(Context.CLIPBOARD_SERVICE);
       // The first listener of a ClipboardManager registers it with the clipboard service, a binder call that waits for the
       // service, which can be slow enough to answer to be reported as not responding (see DialogUtils); this ran on the main
       // thread in onCreate. ClipboardManager takes listeners on any thread (Android 5 to 16) and still delivers the changes
       // through that Handler, so the listener is added on a thread of its own, see mListening.
       Runnable listen = new Runnable() {
           @Override
           public void run() {
               synchronized (SDLClipboardHandler.this) {
                   if (mListening) {
                       return;
                   }
                   try {
                       mClipMgr.addPrimaryClipChangedListener(SDLClipboardHandler.this);
                       mListening = true;
                   } catch (RuntimeException e) {
                       // A clipboard service that died or refused it; clipboardSetText() adds the listener again.
                       Log.w("SDL", "Unable to listen for clipboard changes", e);
                   }
               }
           }
       };
       Thread thread = new Thread(listen, "SDLClipboard");
       thread.setDaemon(true);
       try {
           thread.start();
       } catch (OutOfMemoryError | RuntimeException e) {
           // No thread could be started (the process is at its thread limit): added here, as before.
           listen.run();
       }
    }

    // SDL calls these on its callers' threads and checks no exception, which then stayed pending on that thread, into later JNI calls and up
    // to the thread's end, where the VM takes it as uncaught and ends the app. The clipboard service throws when it fails or refuses a call:
    // a clip over the binder transaction limit, either way (TransactionTooLargeException, rethrown as a RuntimeException from Android 7 on),
    // or a system server that died. Each answers what SDL made of the failed call (no text, an empty one, a text taken as set) without it.
    public boolean clipboardHasText() {
        try {
            if (Build.VERSION.SDK_INT >= 28 /* Android 9 (P) */) {
                return mClipMgr.hasPrimaryClip();
            } else {
                return mClipMgr.hasText();
            }
        } catch (RuntimeException e) {
            Log.w("SDL", "Unable to ask the clipboard for text", e);
            return false;
        }
    }

    public String clipboardGetText() {
        try {
            ClipData clip = mClipMgr.getPrimaryClip();
            if (clip != null) {
                ClipData.Item item = clip.getItemAt(0);
                if (item != null) {
                    CharSequence text = item.getText();
                    if (text != null) {
                        return text.toString();
                    }
                }
            }
        } catch (RuntimeException e) {
            Log.w("SDL", "Unable to get the clipboard text", e);
        }
        return null;
    }

    // The change listener, taken off for the change, also goes back when the change fails: it stayed off, and later changes made by other
    // apps were never reported.
    public synchronized void clipboardSetText(String string) {
        try {
            mClipMgr.removePrimaryClipChangedListener(this);
            if (string.isEmpty()) {
                if (Build.VERSION.SDK_INT >= 28 /* Android 9 (P) */) {
                    mClipMgr.clearPrimaryClip();
                } else {
                    ClipData clip = ClipData.newPlainText(null, "");
                    mClipMgr.setPrimaryClip(clip);
                }
            } else {
                ClipData clip = ClipData.newPlainText(null, string);
                mClipMgr.setPrimaryClip(clip);
            }
        } catch (RuntimeException e) {
            Log.w("SDL", "Unable to set the clipboard text", e);
        }
        try {
            mClipMgr.addPrimaryClipChangedListener(this);
            mListening = true;
        } catch (RuntimeException e) {
            // The next clipboardSetText() adds it again.
            Log.w("SDL", "Unable to listen for clipboard changes", e);
            mListening = false;
        }
    }

    @Override
    public void onPrimaryClipChanged() {
        if (SDLActivity.inputQueued()) {
            SDLActivity.queueInput(new Runnable() {
                @Override
                public void run() {
                    SDLActivity.onNativeClipboardChanged();
                }
            });
        } else {
            SDLActivity.onNativeClipboardChanged();
        }
    }
}

