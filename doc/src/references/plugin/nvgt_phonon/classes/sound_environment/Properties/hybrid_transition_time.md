# hybrid_transition_time
For hybrid reflections, the time in seconds after which the convolved early reflections give way to the parametric reverb tail.

`float hybrid_transition_time;`

## Remarks:
The default is 1, the minimum is 0 and the maximum 10, the longest `reflection_duration`, past which the whole response is convolved anyway; higher values are taken as 10. This is only used when `reflection_type` is `SOUND_ENVIRONMENT_REFLECTIONS_HYBRID`.
