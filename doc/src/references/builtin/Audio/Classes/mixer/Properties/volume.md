# volume
The volume of the mixer, applied to everything in it.

`float mixer::volume;`

## Remarks:
In the default engine this is in decibels, where 0 is full volume and lower values are quieter, and in an engine you create it is a linear gain where 1 is full volume and 0 is silent. A mixer's volume multiplies the volumes of the sounds and mixers in it, so a sound at -10 decibels in a mixer at -10 decibels is heard at -20.
In decibels, a volume below -100 is taken as -100, which is as quiet as it reads back, and minus infinity as silence, which also reads back -100. A volume that is NaN or plus infinity, or a linear one that is negative or above 100000 (+100 dB), is refused with AUDIO_ERROR_STATE_INVALID_ARGS, the mixer keeping its volume.
