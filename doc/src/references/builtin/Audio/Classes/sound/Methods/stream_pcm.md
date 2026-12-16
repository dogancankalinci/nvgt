# stream_pcm
Queues raw audio for the sound to play, starting a stream of it on the first call.

`bool sound::stream_pcm(const float[]@ data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0);`

## Arguments:
* const float[]@ data: the samples to queue, interleaved by channel. Arrays of int, int16 and uint8, and memory_buffers of these types, are taken as well. Samples past the last whole frame are dropped. A chunk with less than a whole frame queues nothing, as the samples of a part frame at a chunk's end are dropped, and returns true. An empty one queues nothing and succeeds, except on a first call without a buffer_size, which has nothing to size the queue by and is refused the same way.
* uint sample_rate = 0: the sample rate of the audio; 0 means the engine's on the first call, and the stream's after it.
* uint channels = 0: the number of channels of the audio; 0 means the engine's on the first call, and the stream's after it.
* uint buffer_size = 0: how many frames the stream's queue holds; 0 means twice the frames given. Only the first call's counts, as the queue can't be resized.

## Returns:
bool: true if the audio was queued, false otherwise.

## Remarks:
As for `load()`, a sound where the audio graph is as deep as it can go is refused, left closed, with AUDIO_ERROR_STATE_TOO_BIG.
Audio at another rate than the engine's is resampled as a sound's pitch is, linearly and without filtering, which dulls and aliases its high frequencies; give it at the engine's rate where they matter.

The first call closes whatever the sound had loaded, makes the queue and starts playing. Later calls must give the same sample type as the first, and any sample rate or channel count they give must be the stream's, or they are refused with AUDIO_ERROR_STATE_INVALID_ARGS.

When the queue is full, the call waits for the sound to play room free. It gives up with AUDIO_ERROR_STATE_TIMEOUT when nothing has made room for a second, having queued part of the audio. While it waits, other threads can go on using the sound: stopping or pausing it means nothing makes room, so the call gives up that way, and closing it or loading something else into it ends the call at once with AUDIO_ERROR_STATE_INVALID_OPERATION, the queue going with the sound's old audio. Another thread's stream_pcm() on the same sound queues its audio after this call's. A sound that isn't playing, one fading out to a pause from pause_fade(), and a call from the processing callback of the sound's own engine, or of an engine it is mixed into, which makes no room while the call waits, take all of the audio or none of it, refusing with AUDIO_ERROR_STATE_BUSY, or AUDIO_ERROR_STATE_TOO_BIG for more than the whole queue holds.

A stream has no place in a file to tell, so its position, position_in_frames and position_in_milliseconds read 0, with AUDIO_ERROR_STATE_NOT_IMPLEMENTED, as its length reads 0.
