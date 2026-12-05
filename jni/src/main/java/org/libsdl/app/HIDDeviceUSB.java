package org.libsdl.app;

import android.hardware.usb.*;
import android.os.Build;
import android.util.Log;
import java.util.Arrays;
import java.util.Locale;

class HIDDeviceUSB implements HIDDevice {

    private static final String TAG = "hidapi";

    protected HIDDeviceManager mManager;
    protected UsbDevice mDevice;
    protected int mInterfaceIndex;
    protected int mInterface;
    protected int mDeviceId;
    protected UsbDeviceConnection mConnection;
    protected UsbEndpoint mInputEndpoint;
    protected UsbEndpoint mOutputEndpoint;
    protected InputThread mInputThread;
    protected volatile boolean mRunning;
    protected volatile boolean mFrozen;
    protected final Object mFrozenLock = new Object();
    protected volatile boolean mClaimed;
    // The transfers writeReport() and readReport() are making on mConnection, under mConnectionLock, which also guards mConnection's changes.
    // They come on SDL's threads (the joystick thread, HIDAPI's rumble thread) without this object's lock, and close() closed the connection
    // under them as the device was detached (on the thread of the USB broadcasts), shut down (on the main thread, as the activity is destroyed)
    // or opened again: UsbDeviceConnection's transfers read its native device and use it with no lock of their own, and closing it frees that
    // device (Android 5 to 16), so a transfer still running used freed memory, and the file descriptor it had closed, which the process could
    // have given to something else meanwhile. close() now takes the connection from further transfers where it did, and closes it once the
    // transfers already running have ended, which they do within their timeouts: a transfer takes no lock close() holds.
    private final Object mConnectionLock = new Object();
    private int mTransfers = 0;

    /** The connection for a transfer, counted until endTransfer(), or null when there is none (see mConnectionLock). */
    private UsbDeviceConnection beginTransfer() {
        synchronized (mConnectionLock) {
            UsbDeviceConnection connection = mConnection;
            if (connection != null) {
                mTransfers++;
            }
            return connection;
        }
    }

    private void endTransfer() {
        synchronized (mConnectionLock) {
            if (--mTransfers == 0) {
                mConnectionLock.notifyAll();
            }
        }
    }

    public HIDDeviceUSB(HIDDeviceManager manager, UsbDevice usbDevice, int interface_index) {
        mManager = manager;
        mDevice = usbDevice;
        mInterfaceIndex = interface_index;
        mInterface = mDevice.getInterface(mInterfaceIndex).getId();
        mDeviceId = manager.getDeviceIDForIdentifier(getIdentifier());
        mRunning = false;
        mClaimed = false;
    }

    String getIdentifier() {
        return String.format(Locale.ENGLISH, "%s/%x/%x/%d", mDevice.getDeviceName(), mDevice.getVendorId(), mDevice.getProductId(), mInterfaceIndex);
    }

    @Override
    public int getId() {
        return mDeviceId;
    }

    @Override
    public int getVendorId() {
        return mDevice.getVendorId();
    }

    @Override
    public int getProductId() {
        return mDevice.getProductId();
    }

    @Override
    public String getSerialNumber() {
        String result = null;
        try {
            result = mDevice.getSerialNumber();
        }
        catch (Exception exception) {
            //Log.w(TAG, "App permissions mean we cannot get serial number for device " + getDeviceName() + " message: " + exception.getMessage());
        }
        if (result == null) {
            result = "";
        }
        return result;
    }

    @Override
    public int getVersion() {
        return 0;
    }

    @Override
    public String getManufacturerName() {
        String result;
        result = mDevice.getManufacturerName();
        if (result == null) {
            result = String.format("%x", getVendorId());
        }
        return result;
    }

    @Override
    public String getProductName() {
        String result;
        result = mDevice.getProductName();
        if (result == null) {
            result = String.format("%x", getProductId());
        }
        return result;
    }

    @Override
    public UsbDevice getDevice() {
        return mDevice;
    }

    String getDeviceName() {
        return getManufacturerName() + " " + getProductName() + "(0x" + String.format("%x", getVendorId()) + "/0x" + String.format("%x", getProductId()) + ")";
    }

    // open(), close() and shutdown() hold this object's lock. They come on SDL's thread (HIDDeviceManager.openDevice() and closeDevice()),
    // on the thread of the USB broadcasts (a permission answer opens, a detach shuts down) and on the main thread (HIDDeviceManager.close(),
    // as the activity is destroyed), and ran at the same time: two closes read mInputThread and mConnection again after the other had set
    // them to null (a NullPointerException, on the main thread too), and an open that ran on as the device was shut down started an input
    // thread whose reports went to the manager set to null meanwhile (a NullPointerException on that thread, which ended the app). A close
    // waits for an open in progress (the system's openDevice() call, the interface claim) and the other way round; neither waits for
    // anything that takes this lock. A device shut down doesn't open again, as with its manager gone it couldn't.
    // A device that is open already stays as it is: a USB permission answer opens every interface of its USB device (HIDDeviceManager
    // .handleUsbDevicePermission()), and a gamepad with several interfaces asks for the permission once for each, each request its own
    // dialog and answer, so each interface was opened as many times: every further open left the connection before it open and started
    // another input thread, which close() didn't wait for, and once shutdown() had set mManager to null that thread's next report threw
    // a NullPointerException on it, which ended the app. An open device whose input thread has ended (a transfer threw) is let go of and
    // opened again, as a further open did.
    @Override
    public synchronized boolean open() {
        if (mManager == null) {
            Log.w(TAG, "Unable to open USB device " + getDeviceName() + ": it was shut down");
            return false;
        }
        if (mConnection != null) {
            if (mInputThread != null && mInputThread.isAlive()) {
                return true;
            }
            close();
        }
        UsbDeviceConnection connection = mManager.getUSBManager().openDevice(mDevice);
        synchronized (mConnectionLock) {
            mConnection = connection; // See mConnectionLock
        }
        if (mConnection == null) {
            Log.w(TAG, "Unable to open USB device " + getDeviceName());
            return false;
        }

        // Force claim our interface
        UsbInterface iface = mDevice.getInterface(mInterfaceIndex);
        if (!mConnection.claimInterface(iface, true)) {
            Log.w(TAG, "Failed to claim interfaces on USB device " + getDeviceName());
            close();
            return false;
        }
        mClaimed = true;

        // Find the endpoints
        for (int j = 0; j < iface.getEndpointCount(); j++) {
            UsbEndpoint endpt = iface.getEndpoint(j);
            switch (endpt.getDirection()) {
            case UsbConstants.USB_DIR_IN:
                if (mInputEndpoint == null) {
                    mInputEndpoint = endpt;
                }
                break;
            case UsbConstants.USB_DIR_OUT:
                if (mOutputEndpoint == null) {
                    mOutputEndpoint = endpt;
                }
                break;
            }
        }

        // Make sure the required endpoints were present. The original Steam Controller and the wireless dongle for it do NOT
        // actually have -- or require -- output endpoints, so we need to accept only an input one for them or else we'll fall
        // back to the Android system gamepad functionality (and lose our paddles et al).
        if (mInputEndpoint == null) {
            Log.w(TAG, "Missing required endpoint on USB device " + getDeviceName());
            mConnection.releaseInterface(iface);
            close();
            return false;
        }

        // Start listening for input
        mRunning = true;
        mInputThread = new InputThread();
        try {
            mInputThread.start();
        } catch (OutOfMemoryError | RuntimeException e) {
            // No thread could be started (the process is at its limit of threads, or of memory for their stacks): the error ended the
            // app on the thread that handles the USB permission answers (see HIDDeviceManager.initializeUSB()), and failed openDevice()
            // with the device left claimed. The device is let go of and the open fails, as it does for a device that can't be claimed.
            Log.w(TAG, "Unable to start the input thread of USB device " + getDeviceName(), e);
            close();
            return false;
        }

        return true;
    }

    @Override
    public int writeReport(byte[] report, boolean feature) {
        UsbDeviceConnection connection = beginTransfer(); // See mConnectionLock
        if (connection == null) {
            Log.w(TAG, "writeReport() called with no device connection");
            return -1;
        }
        try {
            return writeReport(connection, report, feature);
        } finally {
            endTransfer();
        }
    }

    private int writeReport(UsbDeviceConnection connection, byte[] report, boolean feature) {

        if (!mClaimed) {
            Log.w(TAG, "writeReport() called but some other process currently owns the USB device");
            return -1;
        }

        if (feature) {
            int res = -1;
            int offset = 0;
            int length = report.length;
            boolean skipped_report_id = false;
            byte report_number = report[0];

            if (report_number == 0x0) {
                ++offset;
                --length;
                skipped_report_id = true;
            }

            res = connection.controlTransfer(
                UsbConstants.USB_TYPE_CLASS | 0x01 /*RECIPIENT_INTERFACE*/ | UsbConstants.USB_DIR_OUT,
                0x09/*HID set_report*/,
                (3/*HID feature*/ << 8) | report_number,
                mInterface,
                report, offset, length,
                1000/*timeout millis*/);

            if (res < 0) {
                Log.w(TAG, "writeFeatureReport() returned " + res + " on device " + getDeviceName());
                return -1;
            }

            if (skipped_report_id) {
                ++length;
            }
            return length;
        } else {
            if (mOutputEndpoint == null)
            {
                Log.e(TAG, "Tried to write an output report to an interface with no output endpoint!");
                return -1;
            }
            int res = connection.bulkTransfer(mOutputEndpoint, report, report.length, 1000);
            if (res != report.length) {
                Log.w(TAG, "writeOutputReport() returned " + res + " on device " + getDeviceName());
            }
            return res;
        }
    }

    @Override
    public boolean readReport(byte[] report, boolean feature) {
        UsbDeviceConnection connection = beginTransfer(); // See mConnectionLock
        if (connection == null) {
            Log.w(TAG, "readReport() called with no device connection");
            return false;
        }
        try {
            return readReport(connection, report, feature);
        } finally {
            endTransfer();
        }
    }

    private boolean readReport(UsbDeviceConnection connection, byte[] report, boolean feature) {
        int res = -1;
        int offset = 0;
        int length = report.length;
        boolean skipped_report_id = false;
        byte report_number = report[0];

        if (!mClaimed) {
            if (feature) {
                return false;
            }
            return true;            
        }

        if (report_number == 0x0) {
            /* Offset the return buffer by 1, so that the report ID
               will remain in byte 0. */
            ++offset;
            --length;
            skipped_report_id = true;
        }

        res = connection.controlTransfer(
            UsbConstants.USB_TYPE_CLASS | 0x01 /*RECIPIENT_INTERFACE*/ | UsbConstants.USB_DIR_IN,
            0x01/*HID get_report*/,
            ((feature ? 3/*HID feature*/ : 1/*HID Input*/) << 8) | report_number,
            mInterface,
            report, offset, length,
            1000/*timeout millis*/);

        if (res < 0) {
            Log.w(TAG, "getFeatureReport() returned " + res + " on device " + getDeviceName());
            return false;
        }

        if (skipped_report_id) {
            ++res;
            ++length;
        }

        byte[] data;
        if (res == length) {
            data = report;
        } else {
            data = Arrays.copyOfRange(report, 0, res);
        }
        mManager.HIDDeviceReportResponse(mDeviceId, data);

        return true;
    }

    @Override
    public synchronized void close() {
        mRunning = false;
        if (mInputThread != null) {
            while (mInputThread.isAlive()) {
                mInputThread.interrupt();
                try {
                    mInputThread.join();
                } catch (InterruptedException e) {
                    // Keep trying until we're done
                }
            }
            mInputThread = null;
        }
        // Taken from further transfers, and closed once the ones still running have ended, see mConnectionLock.
        UsbDeviceConnection connection;
        synchronized (mConnectionLock) {
            connection = mConnection;
            mConnection = null;
            boolean interrupted = false;
            while (mTransfers > 0) {
                try {
                    mConnectionLock.wait();
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
        if (connection != null) {
            if (mClaimed) {
                UsbInterface iface = mDevice.getInterface(mInterfaceIndex);
                connection.releaseInterface(iface);                
            }
            connection.close();
            mClaimed = false;
        }
    }

    @Override
    public synchronized void shutdown() {
        close();
        mManager = null;
    }

    @Override
    public void setFrozen(boolean frozen) {
        synchronized (mFrozenLock) {
            mFrozen = frozen;
            mFrozenLock.notifyAll();
        }
    }

    // Release our claim on the interface while we're frozen so the system can use the device, and
    // reclaim it when we're unfrozen. This is called on the input thread so the UI thread never blocks
    // on USB calls.
    protected void waitWhileFrozen() {
        UsbInterface iface = mDevice.getInterface(mInterfaceIndex);
        if (mClaimed) {
            if (mConnection.releaseInterface(iface)) {
                mClaimed = false;
            } else {
                Log.e(TAG, "Tried to release claim on USB device, but failed!");
            }
        }

        synchronized (mFrozenLock) {
            while (mRunning && mFrozen) {
                try {
                    mFrozenLock.wait();
                } catch (InterruptedException e) {
                    // close() interrupts us when it's time to stop
                }
            }
        }

        if (mRunning && !mClaimed) {
            if (mConnection.claimInterface(iface, true)) {
                mClaimed = true;
            } else {
                Log.e(TAG, "Tried to regain claim on USB device, but failed!");
            }
        }
    }

    protected class InputThread extends Thread {
        @Override
        public void run() {
            int packetSize = mInputEndpoint.getMaxPacketSize();
            byte[] packet = new byte[packetSize];
            while (mRunning) {
                if (mFrozen) {
                    waitWhileFrozen();
                    continue;
                }

                int r;
                try
                {
                    r = mConnection.bulkTransfer(mInputEndpoint, packet, packetSize, 1000);
                }
                catch (Exception e)
                {
                    Log.v(TAG, "Exception in UsbDeviceConnection bulktransfer: " + e);
                    break;
                }
                if (r < 0) {
                    // Could be a timeout or an I/O error
                }
                if (r > 0) {
                    byte[] data;
                    if (r == packetSize) {
                        data = packet;
                    } else {
                        data = Arrays.copyOfRange(packet, 0, r);
                    }

                    if (!mFrozen) {
                        mManager.HIDDeviceInputReport(mDeviceId, data);
                    }
                }
            }
        }
    }
}
