# cutoff_frequency
The frequency in hertz away from which the filter cuts the audio.

`double audio_band_pass_filter::cutoff_frequency;`

## Remarks:
This can be changed while audio is playing, moving the centre of the band the filter lets through, such as to sweep it for a wah effect. A frequency that isn't above 0 is refused with AUDIO_ERROR_STATE_INVALID_ARGS, keeping the one it had, and one the filter can't be stable at is moved to a nearby frequency it is stable at, which then reads back.
