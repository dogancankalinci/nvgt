# refresh
Refreshes the list of TTS voices installed on the system this object knows about.

Each engine lists the voices it has now, so voices installed or removed while the program runs appear or go, and the voice numbers can change.

`bool tts_voice::refresh();`

## Returns:
bool: true if the list was successfully refreshed, false otherwise.
