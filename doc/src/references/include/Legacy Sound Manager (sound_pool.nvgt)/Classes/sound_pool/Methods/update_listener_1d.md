# update_listener_1d
Updates the listener coordinate in 1 dimension.

`void sound_pool::update_listener_1d(float listener_x);`

## Arguments:
* float listener_x: the X coordinate of the listener.

## Remarks:
Like `update_listener_3d()` with its `refresh_y_is_elevation` left at true, this sets the pool's `y_is_elevation`, and every sound's in it, back to the `sound_pool_default_y_elevation` global property on every call; to keep a `y_is_elevation` you set on the pool, call `update_listener_3d()` with `refresh_y_is_elevation` false instead.
