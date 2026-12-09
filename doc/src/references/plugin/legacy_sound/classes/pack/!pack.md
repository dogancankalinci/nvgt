# pack
The legacy pack class, which reads and writes pack files in the format used by NVGT before the `pack_file` class was introduced. It is only available when the legacy_sound plugin is loaded.

`pack();`

## Remarks:
A pack is a single file that contains many other files, usually the sounds and other assets of a game. Unlike `pack_file`, a legacy pack can be opened for appending, and files can be deleted from it or replaced in place.

New projects should use the built-in `pack_file` class instead. This class is documented so that existing projects can be maintained while they are migrated.

Members without pages of their own:
* uint stream_open(const string&in pack_filename, uint offset_in_file): open a file in the pack for reading in pieces, from the given offset, returning its index, or 0xffffffff if it isn't in the pack.
* string stream_read(uint index, uint read_byte_count): read up to that many bytes from a stream, and move on past them.
* uint stream_seek(uint index, int offset, int origin): move a stream as fseek() would, origin being 0 for the start, 1 for the current position and 2 for the end, returning 1 on success and 0 if the place is outside the file. Unlike fseek(), the end of the member itself is refused: the last position a stream can be moved to is one byte before it, so a seek of 0 from the end, or to the size of the member, returns 0 and leaves the stream where it was, and a stream of an empty member can't be moved.
* uint stream_pos(uint index) and uint stream_size(uint index): a stream's position and the size of its file, 0xffffffff and 0 for an index that isn't open.
* bool stream_close(uint index): close a stream.
* bool raw_seek(int offset): move the pack's open file to an offset from its start, or from its end for a negative offset.
* bool active and uint size: whether the pack is open, and how many files it holds.
