/* events.cpp - Code for distributing various events from the engine E. on_key_press, on_window_focus, on_touch, etc.
 *
 * NVGT - NonVisual Gaming Toolkit
 * Copyright (c) 2022-2026 Sam Tupy
 * https://nvgt.dev
 * This software is provided "as-is", without any express or implied warranty. In no event will the authors be held liable for any damages arising from the use of this software.
 * Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
 * 1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
*/

#include <string>
#include <unordered_set>
#include <vector>
#include <Poco/Format.h>
#include <scripthelper.h>
#include "events.h"
#include "nvgt.h"
#include "nvgt_angelscript.h"

using namespace std::string_literals;

// The weak reference type of a listener object's class, looked up in its module under the build lock: the lookup starts in the module's default namespace, which ExecuteString sets for the time of a build on another thread, and the first lookup of a class's weakref<T> makes that type (see GetScriptBuildMutex).
static asITypeInfo* listener_weakref_type(asIScriptModule* mod, asITypeInfo* ot) {
	if (!mod || !ot) return nullptr;
	std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
	return mod->GetTypeInfoByDecl(Poco::format("weakref<%s::%s>", ot->GetNamespace()? std::string(ot->GetNamespace()) : "", std::string(ot->GetName())).c_str());
}

// The weak reference a listener object is held through. Its type is looked up in the class's module, which can't see weakref<T>
// when its access mask leaves out the subsystem weakref is registered under (a script_module given set_access_mask() without
// NVGT_SUBSYSTEM_GENERAL, which can still see the events): the CScriptWeakRef was made with no type, which it dereferenced (a
// crash). Such an object is refused, as one without the callback method is.
static std::shared_ptr<CScriptWeakRef> listener_weakref(asIScriptObject* obj) {
	asITypeInfo* ot = obj->GetObjectType();
	asITypeInfo* weak_type = listener_weakref_type(ot? ot->GetModule() : nullptr, ot);
	if (!weak_type) throw std::runtime_error(Poco::format("engine_event_listener instanciation for %s failed, weakref<%s> is not available to its module", std::string(ot? ot->GetName() : "unknown"), std::string(ot? ot->GetName() : "unknown")));
	return std::make_shared<CScriptWeakRef>(obj, weak_type);
}
engine_event_listener::engine_event_listener(asIScriptObject* obj, const engine_event* parent) : obj(listener_weakref(obj)), func(nullptr), is_object(true) {
	asITypeInfo* ot = obj->GetObjectType();
	{
		// The declarations are parsed in the class's module, which a build on another thread may be changing: under the build lock, as listener_weakref_type's lookup.
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
		if (ot) func = ot->GetMethodByDecl(("void "s + parent->callback_declaration()).c_str());
		if (!func && ot) func = ot->GetMethodByDecl(("bool "s + parent->callback_declaration()).c_str());
	}
	if (!func) throw std::runtime_error(Poco::format("engine_event_listener instanciation for %s failed, no void/bool %s method", std::string(ot? ot->GetName() : "unknown"), parent->callback_declaration()));
}
engine_event_listener::engine_event_listener(asIScriptFunction* func) : obj(nullptr), func(func), is_object(false) {
	// The handle given (a parameter declared T@, not T@+) is a reference the listener owns. It was never let go of, so every insert(), find() and remove() of a function kept a reference to it for good.
	asITypeInfo* weak_type = nullptr;
	// Let go of when the weak reference type's lookup or the weak reference can't be made (std::bad_alloc, no memory left): a delegate
	// of a script class was left with its reference, never let go of, as the constructor threw before anything owned it.
	try {
		if (func->GetFuncType() == asFUNC_DELEGATE) {
			asITypeInfo* ot = func->GetDelegateObjectType();
			asIScriptModule* mod = ot? ot->GetModule() : nullptr;
			if (mod) weak_type = listener_weakref_type(mod, ot);
		}
		if (weak_type) this->obj = std::make_shared<CScriptWeakRef>(func->GetDelegateObject(), weak_type);
	} catch (...) {
		func->Release();
		throw;
	}
	if (!weak_type) {
		// A function, or a delegate of a registered class's method: such a class belongs to no module to find its weak reference type in (GetModule() is null, and calling through it crashed), so the listener holds the delegate itself, and with it the object, until it is removed.
		func_ref = std::shared_ptr<asIScriptFunction>(func, [](asIScriptFunction* f) { f->Release(); });
		return;
	}
	this->func = func->GetDelegateFunction();
	func->Release();
}
engine_event_listener::~engine_event_listener() {}
bool engine_event_listener::good() const {
	if (!obj && !func) return false;
	else if (!obj) return true; // Static functions are always available.
	void* obj_strong = obj->Get();
	if (!obj_strong) return false;
	obj->GetRefType()->GetEngine()->ReleaseScriptObject(obj_strong, obj->GetRefType());
	return true;
}
bool engine_event_listener::operator==(const engine_event_listener& other) const {
	// Two delegates of the same method of the same registered object (held as they are, see the constructor) are the same listener.
	if (func != other.func) return func && other.func && func->GetFuncType() == asFUNC_DELEGATE && other.func->GetFuncType() == asFUNC_DELEGATE && func->GetDelegateFunction() == other.func->GetDelegateFunction() && func->GetDelegateObject() == other.func->GetDelegateObject();
	if (!obj && !other.obj) return true;
	if (!obj || !other.obj) return false;
	return *obj == *other.obj;
}

std::unordered_set<std::string> g_engine_event_registered_types;

engine_event::engine_event(const std::string& name, const std::string& type, const std::string& args, const asSFuncPtr& fire_func) : name(name), type(type), args(args), fire_func(fire_func) {}
std::optional<engine_event_listener> engine_event::listener_at(size_t index) const {
	std::lock_guard<std::mutex> lock(listeners_mutex);
	if (index >= listeners.size()) return std::nullopt;
	return listeners[index];
}
// A listener inserted at index, or removed from it, before the one a firing calls next moves that one up or down the list; one inserted
// at that index is called next (inserted after the listener being called, as an insert() at the end then is). clear() leaves nothing.
void engine_event::inserted_locked(size_t index) {
	for (size_t* c : cursors) if (index < *c) (*c)++;
}
void engine_event::erased_locked(size_t index) {
	for (size_t* c : cursors) if (index < *c) (*c)--;
}
void engine_event::cleared_locked() {
	for (size_t* c : cursors) *c = 0;
}
engine_event::firing_cursor::firing_cursor(engine_event* event, size_t* cursor) : event(event), cursor(cursor) {
	std::lock_guard<std::mutex> lock(event->listeners_mutex);
	try {
		event->cursors.push_back(cursor);
		listed = true;
	} catch (...) {} // No memory for it: the firing goes by index as it did, which a list changed meanwhile shifts
}
engine_event::firing_cursor::~firing_cursor() {
	if (!listed) return;
	std::lock_guard<std::mutex> lock(event->listeners_mutex);
	auto it = std::find(event->cursors.begin(), event->cursors.end(), cursor);
	if (it != event->cursors.end()) event->cursors.erase(it);
}
std::optional<engine_event_listener> engine_event::take_next(size_t& cursor) const {
	std::lock_guard<std::mutex> lock(listeners_mutex);
	if (cursor >= listeners.size()) return std::nullopt;
	return listeners[cursor++];
}
void engine_event::clean_inactive_listeners() {
	for (size_t i = 0;; i++) {
		std::optional<engine_event_listener> l = listener_at(i);
		if (!l) return;
		if (l->good()) continue; // Without the lock: good() lets go of the object it checked, which can run its destructor.
		std::optional<engine_event_listener> removed; // Destroyed after the lock is let go of.
		std::lock_guard<std::mutex> lock(listeners_mutex);
		// Only the listener checked: a destructor good() ran, or another thread, may have changed the list meanwhile, and an erase at i then took another listener out.
		if (i < listeners.size() && listeners[i] == *l) {
			removed = listeners[i];
			listeners.erase(listeners.begin() + i);
			erased_locked(i);
			i--;
		}
	}
}
int engine_event::find_locked(const engine_event_listener& listener) const {
	auto it = std::find(listeners.begin(), listeners.end(), listener);
	if (it == listeners.end()) return -1;
	return distance(listeners.begin(), it);
}
bool engine_event::insert(const engine_event_listener& listener, int index = -1) {
	std::lock_guard<std::mutex> lock(listeners_mutex);
	if (index < -1 || index > (int)listeners.size() || find_locked(listener) > -1) return false;
	if (index == -1) index = listeners.size();
	listeners.insert(listeners.begin() + index, listener);
	inserted_locked(index);
	return true;
}
bool engine_event::remove(const engine_event_listener& listener) {
	std::optional<engine_event_listener> removed; // Destroyed after the lock is let go of, see listeners_mutex.
	std::lock_guard<std::mutex> lock(listeners_mutex);
	int index = find_locked(listener); // Found and taken out at once: another thread can't shift the list in between.
	if (index < 0) return false;
	removed = listeners[index];
	listeners.erase(listeners.begin() + index);
	erased_locked(index);
	return true;
}
std::string engine_event::callback_declaration() const { return "on_"s + name + "("s + args + ")"; }
int engine_event::find(asIScriptObject* obj) const { return obj? find(engine_event_listener(obj, this)) : -1; }
int engine_event::find(asIScriptFunction* func) const { return func? find(engine_event_listener(func)) : -1; }
int engine_event::find(const engine_event_listener& listener) const {
	std::lock_guard<std::mutex> lock(listeners_mutex);
	return find_locked(listener);
}
bool engine_event::insert(asIScriptObject* obj, int index) { return obj && insert(engine_event_listener(obj, this), index); }
bool engine_event::insert(asIScriptFunction* func, int index) { return func && insert(engine_event_listener(func), index); }
bool engine_event::remove(asIScriptObject* obj) { return obj && remove(engine_event_listener(obj, this)); }
bool engine_event::remove(asIScriptFunction* func) { return func && remove(engine_event_listener(func)); }
bool engine_event::remove(unsigned int index) {
	std::optional<engine_event_listener> removed; // Destroyed after the lock is let go of, see listeners_mutex.
	std::lock_guard<std::mutex> lock(listeners_mutex);
	if (index >= listeners.size()) return false;
	removed = listeners[index];
	listeners.erase(listeners.begin() + index);
	erased_locked(index);
	return true;
}
void engine_event::clear() {
	std::vector<engine_event_listener> removed; // Destroyed after the lock is let go of, see listeners_mutex.
	std::lock_guard<std::mutex> lock(listeners_mutex);
	removed.swap(listeners);
	cleared_locked();
}
unsigned int engine_event::count() const {
	std::lock_guard<std::mutex> lock(listeners_mutex);
	return listeners.size();
}
void engine_event::angelscript_register(asIScriptEngine* engine, engine_event* global_address) {
	std::string type_name = Poco::format("engine_%s_event", type);
	if (!g_engine_event_registered_types.contains(type)) {
		std::string listener_name = Poco::format("%s_listener", type_name);
		std::string callback_name = Poco::format("%s_callback", type_name);
		std::string passthrough_callback_name = Poco::format("%s_passthrough_callback", type_name);
		std::vector<std::string> listener_types = {listener_name, callback_name, passthrough_callback_name};
		engine->RegisterInterface(listener_name.c_str());
		engine->RegisterFuncdef(Poco::format("bool %s_callback(%s)", type_name, args).c_str());
		engine->RegisterFuncdef(Poco::format("void %s_passthrough_callback(%s)", type_name, args).c_str());
		engine->RegisterObjectType(type_name.c_str(), 0, asOBJ_REF | asOBJ_NOHANDLE);
		for (const std::string& listener_type : listener_types) {
			bool is_interface = listener_type == listener_name;
			std::string t = is_interface? listener_type + "@+" : listener_type + "@";
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("int find(%s listener) const", t).c_str(), is_interface? asMETHODPR(engine_event, find, (asIScriptObject*) const, int) : asMETHODPR(engine_event, find, (asIScriptFunction*) const, int), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool insert(%s listener, int index = -1)", t).c_str(), is_interface? asMETHODPR(engine_event, insert, (asIScriptObject*, int), bool) : asMETHODPR(engine_event, insert, (asIScriptFunction*, int), bool), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool opAddAssign(%s listener)", t).c_str(), is_interface? asMETHODPR(engine_event, operator+=, (asIScriptObject*), bool) : asMETHODPR(engine_event, operator+=, (asIScriptFunction*), bool), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool remove(%s listener)", t).c_str(), is_interface? asMETHODPR(engine_event, remove, (asIScriptObject*), bool) : asMETHODPR(engine_event, remove, (asIScriptFunction*), bool), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool opSubAssign(%s listener)", t).c_str(), is_interface? asMETHODPR(engine_event, operator-=, (asIScriptObject*), bool) : asMETHODPR(engine_event, operator-=, (asIScriptFunction*), bool), asCALL_THISCALL);
		}
		engine->RegisterObjectMethod(type_name.c_str(), "bool remove(uint index)", asMETHODPR(engine_event, remove, (unsigned int), bool), asCALL_THISCALL);
		engine->RegisterObjectMethod(type_name.c_str(), Poco::format("void opCall(%s)", args).c_str(), fire_func, asCALL_THISCALL);
		engine->RegisterObjectMethod(type_name.c_str(), "void clear()", asMETHOD(engine_event, clear), asCALL_THISCALL);
		engine->RegisterObjectMethod(type_name.c_str(), "uint get_count() const property", asMETHOD(engine_event, count), asCALL_THISCALL);
		g_engine_event_registered_types.insert(type);
	}
	if (global_address) engine->RegisterGlobalProperty(Poco::format("%s on_%s", type_name, name).c_str(), (void*)global_address);
}

// Event declarations
engine_key_event on_key_press("key_press");
engine_key_event on_key_repeat("key_repeat");
engine_key_event on_key_release("key_release");
engine_character_event on_characters("characters");
engine_mouse_button_event on_mouse_button_down("mouse_button_down");
engine_mouse_button_event on_mouse_button_up("mouse_button_up");
engine_mouse_motion_event on_mouse_move("mouse_move");
engine_mouse_wheel_event on_mouse_wheel("mouse_wheel");
engine_touch_event on_touch_finger_down("touch_finger_down");
engine_touch_event on_touch_finger_up("touch_finger_up");
engine_touch_motion_event on_touch_finger_move("touch_finger_move");
engine_touch_event on_touch_finger_cancel("touch_finger_cancel");

void RegisterEvents(asIScriptEngine* engine) {
	on_key_press.angelscript_register(engine, &on_key_press);
	on_key_repeat.angelscript_register(engine, &on_key_repeat);
	on_key_release.angelscript_register(engine, &on_key_release);
	on_characters.angelscript_register(engine, &on_characters);
	on_mouse_button_down.angelscript_register(engine, &on_mouse_button_down);
	on_mouse_button_up.angelscript_register(engine, &on_mouse_button_up);
	on_mouse_move.angelscript_register(engine, &on_mouse_move);
	on_mouse_wheel.angelscript_register(engine, &on_mouse_wheel);
	on_touch_finger_down.angelscript_register(engine, &on_touch_finger_down);
	on_touch_finger_up.angelscript_register(engine, &on_touch_finger_up);
	on_touch_finger_move.angelscript_register(engine, &on_touch_finger_move);
	on_touch_finger_cancel.angelscript_register(engine, &on_touch_finger_cancel);
}
