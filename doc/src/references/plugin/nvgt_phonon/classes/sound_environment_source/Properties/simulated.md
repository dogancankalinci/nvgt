# simulated
Whether the direct simulation of this sound has completed at least once.

`const bool simulated;`

## Remarks:
Until then the occlusion and transmission values below hold their defaults. Before it has been simulated, no occlusion or transmission is applied to the sound, which plays as if nothing were in the way: Steam Audio reports a source that was never simulated as fully occluded, which would mute the start of every new sound. The first direct simulation, made by the environment's update(), applies them from then on.
