# wet
The volume of the reverberated sound.

`float audio_freeverb_node::wet;`

## Remarks:
The default is 1/3, which is the reverb's normal level, and higher values make it louder: 1 is three times as loud. A value whose gain, with the width, would pass the most NVGT takes, about 33000 at a width of 1, is refused, leaving the property as it was and setting `SOUNDSYSTEM_LAST_ERROR`.
