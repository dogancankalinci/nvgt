# pause
Stop playing the sound, keeping its position so that `play()` continues from where it was.

`bool sound::pause();`

## Returns:
bool: true if the sound was paused, or wasn't playing (see remarks), false otherwise, as for a sound fed by stream_pcm().

## Remarks:
play() resumes a paused sound. A sound fed by stream_pcm() isn't paused by pause(), which returns false and leaves it playing; pause_fade() pauses one, which keeps what was queued while it is paused and plays it on from there once resumed.

A sound that isn't playing, as one stopped or never started, isn't changed: pause() returns true and the sound reads as paused, but play() starts it as it would have without the pause. One played to its end doesn't read as paused. One whose start was scheduled ahead with set_start_time() counts as playing: it is paused, and play() resumes it, to start at that time.
