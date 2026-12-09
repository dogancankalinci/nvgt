# sound_pool
This class provides a convenient way of managing sounds in an environment, with 1 to 3 dimensions. The sound_pool_item class holds all the information necessary for one single sound in the game world. Note that you should not make instances of the sound_pool_item class directly but always use the methods and properties provided in the sound_pool class.

`sound_pool(int default_item_size = 100);`

## Arguments:
* int default_item_size = 100: the number of sound items to be initialized by default.

## Remarks:
Besides the methods with pages of their own, the pool has these:
* play_extended_1d(), play_extended_2d(), play_extended_3d() and play_stationary_extended(): play_extended() for one number of dimensions, with or without a pack.
* bool set_sound_owner(int slot, string owner, int priority = 0) and int get_sound_by_owner(string owner, int priority = 0): tag a sound with an owner and a priority, and find the first sound whose owner starts with the given text and has that priority, or -1.
* bool update_sounds_3d(string owner, int x, int y, int z, double rotation = -1): move every sound whose owner starts with the given text, and, if rotation isn't negative, set each one's own rotation from it, given in degrees.
* bool set_sound_rotation(int slot, double rotation, vector pivit) and bool set_sounds_rotation(string owner, double rotation, vector pivit): give a sound, or every sound of an owner, a rotation of its own, subtracted from the listener's when the sound is positioned. pivit is kept but not used. This rotation is in radians, as is the listener's rotation given to update_listener_2d() and update_listener_3d().
* bool set_sounds_amp(string owner, int priority, float amp): set the volume of every sound of an owner and priority, in the units of the sounds' volume (decibels on the default engine), kept when a looping sound out of earshot is loaded again. legacy_sound_pool.nvgt's takes 0 to 1 instead.
* bool destroy_sounds(string owner): destroy every sound whose owner starts with the given text.
* bool update_sound_positioning_values(int slot, float pan_step = -1, float volume_step = -1, bool update_sound = true): change a sound's pan_step and volume_step; a negative one takes the pool's own, and update_sound applies them at once.
* The properties hrtf (true by default), occlude (true by default, kept for compatibility: neither pool uses it), mixer (null by default, the mixer new sounds play through) and pack_file (null by default, the pack new sounds load from when none is given).
