# volume
The master volume of the engine.

`const float audio_engine::volume;`

## Remarks:
This is a linear multiplier, where 1 is the normal level, and is read only. To change it call `set_volume()`, or `set_gain()` to give it in decibels: both set this same value, and either can raise it above 1, up to 100000 (+100 dB).
