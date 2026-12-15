# get_global_decl
Get the declaration of a global variable of the module.

`const string script_module::get_global_decl(uint index, bool include_namespace = false);`

## Arguments:
* uint index: the index of the global.
* bool include_namespace = false: whether to give the namespace of a global declared in one.

## Returns:
const string: the declaration, such as `int counter`, or an empty string if the index is out of range. With include_namespace, a global declared in a namespace has it (`int game::counter`), as get_global_index_by_decl() takes it.
