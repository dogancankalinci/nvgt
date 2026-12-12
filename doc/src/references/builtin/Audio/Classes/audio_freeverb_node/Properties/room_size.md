# room_size
The size of the room, usually between 0 and 1, which sets how long the reverb lasts.

`float audio_freeverb_node::room_size;`

## Remarks:
The default is 0.5. Larger rooms ring out for longer. Values from -6 to 1.07 are taken, those past 1 ringing out longer still; values outside that range, where the reverb would grow without end, are treated as the nearest end.
