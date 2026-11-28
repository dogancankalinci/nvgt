# set_position_3d
Places the sound in 3d space.

1. `void sound::set_position_3d(float x, float y, float z);`
2. `void sound::set_position_3d(const vector&in position);`

## Arguments (1):
* float x: the x coordinate of the sound.
* float y: the y coordinate of the sound.
* float z: the z coordinate of the sound.

## Arguments (2):
* const vector&in position: the position of the sound.

## Remarks:
Positioning adds a panner and an attenuator to the sound's or mixer's nodes; where the audio graph is too deep for them (see mixer), it isn't positioned at all: spatialization stays off, the position isn't changed, and SOUNDSYSTEM_LAST_ERROR is AUDIO_ERROR_STATE_TOO_BIG. `hrtf`, `set_3d_panner()`, `set_3d_attenuator()` and `reverb3d`, which need those nodes, are refused there the same way, the sound or mixer keeping what it had; `rolloff` and `directional_attenuation_factor` need only the spatializer node itself, so they are taken a level deeper than positioning fits, and refused, without being kept, only where even that node can't be added.
The position is in the same space as the listener's, set with sound_set_listener_position(). Setting it turns spatialization on for the sound, which, as turning it on with spatialization_enabled does, applies sound_default_3d_panner unless the sound has a panner of its own, and sound_default_3d_attenuator unless it has an attenuator of its own; loading the sound again lets go of them, so they are applied again then. A panner, attenuator, HRTF, rolloff, directional attenuation factor or reverb3d set while the sound has nothing loaded, before its first load or after close(), is kept for its next load. A sound without anything loaded is left alone by this method.

The sound's effects_chain always runs before its positioning, whichever was made first, so effects such as a reverb or a delay are placed with the sound rather than applied to it after it was panned and attenuated.
