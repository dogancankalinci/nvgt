# pitch
The pitch and speed of everything in the mixer.

`float mixer::pitch;`

## Remarks:
In the default engine this is a percentage where 100 is normal, 50 is half speed and an octave lower and 200 twice the speed and an octave higher. In an engine you create it is a multiplier where 1 is normal. A mixer's pitch multiplies the pitches of the sounds in it.
The pitch plays held between 1/1000 and 1000 times normal (0.1 and 100000 percent), and reads back as it was set. A pitch of 0 or below, or one that isn't a finite number, is refused with AUDIO_ERROR_STATE_INVALID_ARGS, the mixer keeping its pitch.
