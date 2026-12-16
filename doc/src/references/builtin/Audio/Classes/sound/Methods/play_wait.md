# play_wait
Play the sound and wait for it to finish before returning.

`bool sound::play_wait();`

## Returns:
bool: true once the sound has stopped playing, false if it couldn't be played, or is fed by stream_pcm(), which gives it no end to wait for (SOUNDSYSTEM_LAST_ERROR is then AUDIO_ERROR_STATE_INVALID_OPERATION). A sound playing a ring buffer or microphone it opened has no end either: it is waited for until another thread stops or pauses it.

## Remarks:
It returns as soon as the sound stops playing for any reason: at its end, or when another thread stops or pauses it, which also returns true.

Called on an audio thread, as from an audio engine's processing callback, it waits for a sound of another engine as anywhere else, holding the calling engine's audio up for the sound's length. It returns false with SOUNDSYSTEM_LAST_ERROR AUDIO_ERROR_STATE_INVALID_OPERATION for a sound of the calling engine, or of an engine mixed into it, which can't play on while it waits, and for a sound of an engine whose own processing callback is waiting for the calling engine, as the two would wait for each other for good.
