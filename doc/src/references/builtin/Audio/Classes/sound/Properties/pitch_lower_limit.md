# pitch_lower_limit
Always 0.

`const double sound::pitch_lower_limit;`

## Remarks:
This exists only so that scripts written for BGT, where it was the lowest pitch a sound could be set to, still compile. NVGT has no such limit, other than that audio is never played slower than a thousandth of its normal speed, nor faster than a thousand times it (see `mixer::pitch`).
