# set_listener_cone
Make a listener hear sounds differently depending on where they come from, as if it had a cone of attention.

`void audio_engine::set_listener_cone(int index, float inner_radians, float outer_radians, float outer_gain);`

## Arguments:
* int index: the number of the listener, starting at 0. Engines have one listener by default.
* float inner_radians: the angle in radians of the cone in which sounds are heard at full volume.
* float outer_radians: the angle in radians of the cone beyond which sounds are heard at the outer gain, with a smooth change between the two.
* float outer_gain: the volume of sounds outside the outer cone, as a linear gain where 1 is full volume, up to 100000 (+100 dB).

## Remarks:
An angle that is NaN, an inner angle of minus infinity, a negative gain, a gain above 100000 or a listener the engine doesn't have are ignored, leaving the cone as it was, with SOUNDSYSTEM_LAST_ERROR set to AUDIO_ERROR_STATE_INVALID_ARGS; other infinite angles are taken.
