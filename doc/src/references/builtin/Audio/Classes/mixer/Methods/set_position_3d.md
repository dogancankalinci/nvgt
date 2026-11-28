# set_position_3d
Place the mixer at a point in 3d space, so that it is heard from that point relative to the listener.

1. `void mixer::set_position_3d(float x, float y, float z);`
2. `void mixer::set_position_3d(const vector&in position);`

## Arguments:
* float x, float y, float z (1): the coordinates of the position.
* const vector&in position (2): the position.

## Remarks:
Positioning adds a panner and an attenuator to the sound's or mixer's nodes; where the audio graph is too deep for them (see mixer), it isn't positioned at all: spatialization stays off, the position isn't changed, and SOUNDSYSTEM_LAST_ERROR is AUDIO_ERROR_STATE_TOO_BIG. `hrtf`, `set_3d_panner()`, `set_3d_attenuator()` and `reverb3d`, which need those nodes, are refused there the same way, the sound or mixer keeping what it had; `rolloff` and `directional_attenuation_factor` need only the spatializer node itself, so they are taken a level deeper than positioning fits, and refused, without being kept, only where even that node can't be added.
The first call turns on `spatialization_enabled`. Everything in the mixer is then heard from this position, panned to the direction it is in and quieter with distance according to `rolloff`, `min_distance` and `max_distance`. Call this again whenever the object the mixer belongs to moves.

Position the mixer of an object rather than each of the sounds in it, see the remarks of the mixer class. If the mixer has a `shape`, the position is the position of the shape.
