# max_distance
The distance from the listener beyond which looping sounds are unloaded, and loaded again once the listener comes back within it; a sound played beyond it isn't started. Default is 0, which disables this.

This doesn't make sounds audible further away: the sound system fades each positioned sound out to silence by its `max_distance`, 50 units by default (see `mixer::max_distance`), whatever this is set to.

`int sound_pool::max_distance;`
