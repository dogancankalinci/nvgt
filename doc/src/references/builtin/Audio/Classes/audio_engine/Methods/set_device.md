# set_device
Change the output device the engine plays to.

`bool audio_engine::set_device(int device);`

## Arguments:
* int device: the index of the device in the list of output devices, or -1 for the system's default device.

## Returns:
bool: true if the device was changed or is already in use, false if the index is invalid, the device couldn't be opened, or the engine has no device.

## Remarks:
Playing sounds continue on the new device. Passing -1 to an engine that already plays through the default device opens it anew, which moves playback to the system's current default on a system that doesn't do so by itself, unless the default is still the device it was opened as, which is left playing without a gap.
