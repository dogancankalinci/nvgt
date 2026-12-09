# seek_frames
Move to a frame in the source.

`bool audio_data_source::seek_frames(uint64 frame_index);`

## Arguments:
* uint64 frame_index: the frame to move to.

## Returns:
bool: true if the source was moved.

## Remarks:
A frame past the end of a source whose length is known moves it to its end.
