# update_listener_2d
Updates the listener coordinate in 2 dimensions.

`void sound_pool::update_listener_2d(float listener_x, float listener_y, double rotation = 0.0);`

## Arguments:
* float listener_x: the X coordinate of the listener.
* float listener_y: the Y coordinate of the listener.
* double rotation = 0.0: the rotation to use.

## Remarks:
Like `update_listener_3d()` with its `refresh_y_is_elevation` left at true, this sets the pool's `y_is_elevation`, and every sound's in it, back to the `sound_pool_default_y_elevation` global property on every call; to keep a `y_is_elevation` you set on the pool, call `update_listener_3d()` with `refresh_y_is_elevation` false instead.
