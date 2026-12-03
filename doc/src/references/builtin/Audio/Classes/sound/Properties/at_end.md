# at_end
Whether the sound has played to its end.

`const bool sound::at_end;`

## Remarks:
A looping sound never reaches its end, unless its source can't seek back to where its loop starts, as for some streams: it then ends after one pass (see `play_looped()`).
