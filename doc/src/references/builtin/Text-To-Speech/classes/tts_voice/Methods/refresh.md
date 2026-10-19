# refresh
Refreshes the list of TTS voices installed on the system this object knows about.

Each engine lists the voices it has now, so voices installed or removed while the program runs appear or go, and the voice numbers can change.

The object also makes its list again by itself, at its next use, when an engine reports that its installed voices may have changed: on Windows when the voices in the registry change, on Android when an app is installed, removed or updated, or the app's window has focus again after the user may have changed voices in an engine's settings, and on Apple platforms when Apple reports it, from iOS 17 and macOS 14 on, or before that when the app becomes active again. The voices of an Android engine whose app was removed leave the list then. When the voice the script chose is no longer listed, the object goes back to the platform's voice.

`bool tts_voice::refresh();`

## Returns:
bool: true if the list was successfully refreshed, false otherwise.
