# legacy_sound
The legacy_sound plugin replaces NVGT's built-in sound system with the older, BASS based implementation that NVGT shipped with before its current audio engine was written. It exists so that older projects can keep running unchanged while they are migrated, and it should not be used for new projects.

To activate it, add the following lines to your script, in this order, before anything that uses the sound system:

```
#pragma namespace sound upcoming
#pragma plugin legacy_sound
```

The first line moves NVGT's own sound system into the `upcoming` namespace. Without it, the plugin's `sound_default_pack` and `sound_default_mixer` properties clash with the built-in ones, and the script doesn't compile. Including legacy_sound_pool.nvgt does both for you.

When the plugin is active, it registers its own versions of the `sound`, `mixer` and `sound_environment` classes in place of the built-in ones, along with the legacy `pack` class documented here. The built-in `pack_file` class is still available, but when the legacy sound class loads a sound from a pack, that pack must be a legacy `pack`. Includes such as menu.nvgt, number_speaker.nvgt and bgt_compat.nvgt detect the plugin with `#if plugin_legacy_sound` and switch to the legacy pack class automatically.

Packs created by the legacy `pack` class use a different file format from those created by `pack_file`, and the two classes cannot open each other's files.

Notes on the legacy classes:
* It can be loaded together with the nvgt_phonon plugin, which registers in the namespace the pragma above moves the built-in sound system into: its classes are then `upcoming::sound_environment` and so on.
* `sound.load(string& data, uint size, ...)` plays from the script's string itself rather than from a copy, so that a stream can grow by appending to it while it plays: keep the string alive, and don't shorten it or change it from another thread, while the sound uses it.
* The callbacks of `sound.load(sound_close_callback@, sound_length_callback@, sound_read_callback@, sound_seek_callback@, ...)` take lengths and offsets as uint, so a stream they serve can be at most 4 GB long. They run on BASS's threads, and stop being called once NVGT starts shutting down. The close callback isn't called: the sound lets go of its callbacks when it closes, before BASS frees the stream, so release whatever the stream reads from after closing the sound.
* A `sound_environment` turns global HRTF on when it is created, as its sounds are processed through it.
* `sound_global_hrtf` reads true from the start, but HRTF is only used once it has been set to true, or once a `sound_environment` exists: until then sounds are panned without it.
