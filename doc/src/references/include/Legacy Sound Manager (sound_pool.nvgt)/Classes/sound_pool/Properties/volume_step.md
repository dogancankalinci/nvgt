# volume_step
How quickly sounds get quieter with distance: it becomes each sound's `rolloff` (see `mixer::rolloff`), the sound system's distance fade, which brings a sound to silence by 50 units, its default `max_distance`. Default is 1.0.

`float sound_pool::volume_step;`
