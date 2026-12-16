# set_direction
Set the direction that the mixer faces, which its cone is pointed in.

1. `void mixer::set_direction(float x, float y, float z);`
2. `void mixer::set_direction(const vector&in direction);`

## Arguments:
* float x, float y, float z (1): the direction.
* const vector&in direction (2): the direction.

## Remarks:
A direction with a value that is NaN is refused with AUDIO_ERROR_STATE_INVALID_ARGS, the mixer keeping its direction; infinite values and a direction of no length are taken, as only the cone reads the direction: with no length, the cone gives its outer gain wherever the listener is.
This only matters once a cone has been set with `set_cone()`, as a mixer is otherwise heard the same way in every direction.
