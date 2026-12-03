# set_gain
Set the master gain of the engine in decibels.

`bool audio_engine::set_gain(float gain);`

## Arguments:
* float gain: the gain in decibels, where 0 is unchanged.

## Returns:
bool: true if the gain was set.

## Remarks:
The current value is available as the `gain` property. The gain is the engine's `volume` in decibels rather than a second setting: set_gain() and set_volume() set the same value, each replacing what the other set (gain = 20 * log10(volume)), as `sound_master_volume` does on the default engine. A gain below -100 is taken as -100, as it reads back; one that isn't a finite number, or above +100 dB, is refused with AUDIO_ERROR_STATE_INVALID_ARGS.
