/* events.h - event broadcasting system header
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

#include <angelscript.h>
#include <weakref.h>
#include <SDL3/SDL_touch.h>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept> // std::runtime_error, thrown by engine_event_listener::fire
#include <string>
#include <vector>
#include <Poco/Format.h> // Poco::format, used by engine_event_listener::fire
#include <angelscript_call.hpp>
#include "nvgt.h"
#include "scriptstuff.h"

// DO not instanciate manually, instances are created by engine_event.
class engine_event;
class engine_event_listener {
	std::shared_ptr<CScriptWeakRef> obj;
	asIScriptFunction* func;
	std::shared_ptr<asIScriptFunction> func_ref; // The reference to func the listener owns (a function, or a delegate it holds as it is), let go of with the last copy of the listener.
	bool is_object;
public:
	engine_event_listener(asIScriptObject* obj, const engine_event* parent);
	engine_event_listener(asIScriptFunction* func);
	~engine_event_listener();
	template<typename... Args> bool fire(Args&&... args);
	bool good() const;
	bool operator==(const engine_event_listener& other) const;
};
class engine_event {
	std::vector<engine_event_listener> listeners;
	// Guards listeners. The main thread fires the events from wait() while a script thread can insert, remove, clear or fire them,
	// and a vector changed under the firing loop (a reallocation, an erase) was a use after free. It is held only to read or change
	// the vector, never while a listener runs or a listener is destroyed: a listener let go of is copied out under the lock and
	// destroyed after it, as its last reference can be a delegate holding an object.
	mutable std::mutex listeners_mutex;
	std::string name, type, args;
	asSFuncPtr fire_func; // Set by children so they don't need to override angelscript_register.
	void clean_inactive_listeners();
	bool insert(const engine_event_listener& listener, int index);
	bool remove(const engine_event_listener& listener);
	int find_locked(const engine_event_listener& listener) const; // listeners_mutex held
	std::optional<engine_event_listener> listener_at(size_t index) const; // A copy of listeners[index], none past the end.
	// The firings in progress, each by the index in listeners of the listener it calls next (see fire()), kept right as listeners are
	// inserted and removed. listeners_mutex held for all of these.
	std::vector<size_t*> cursors;
	void inserted_locked(size_t index);
	void erased_locked(size_t index);
	void cleared_locked();
	struct firing_cursor {
		engine_event* event;
		size_t* cursor;
		bool listed = false;
		firing_cursor(engine_event* event, size_t* cursor);
		~firing_cursor();
	};
	std::optional<engine_event_listener> take_next(size_t& cursor) const; // A copy of listeners[cursor], which then moves on; none past the end.
protected:
	template <typename... Args> void fire(Args&... args) {
		clean_inactive_listeners();
		// Each listener is copied under the lock and called without it, going through the live list as before, so that a listener added
		// after the one being called (at the end, say) is called by this firing too and one removed before its turn isn't. The index is
		// kept right as the list changes (see cursors): a listener that removed itself (or one before it) shifted the rest under the index,
		// and the listener after it wasn't called for this firing (for [R, V] where R removes itself, only R ran), and one inserted before
		// the current position made the current one run again.
		size_t next = 0;
		firing_cursor cursor(this, &next);
		for (;;) {
			std::optional<engine_event_listener> l = take_next(next);
			if (!l) break;
			if (l->fire(std::forward<Args>(args)...)) break;
		}
	}
	engine_event(const std::string& name, const std::string& type, const std::string& args, const asSFuncPtr& fire_func);
public:
	std::string callback_declaration() const; // Does not include return type (usually void or bool).
	int find(asIScriptObject* obj) const;
	int find(asIScriptFunction* func) const;
	int find(const engine_event_listener& listener) const;
	bool insert(asIScriptObject* obj, int index = -1);
	bool insert(asIScriptFunction* func, int index = -1);
	bool operator+=(asIScriptObject* obj) { return insert(obj); }
	bool operator+=(asIScriptFunction* func) { return insert(func); }
	bool remove(asIScriptObject* obj);
	bool remove(asIScriptFunction* func);
	bool remove(unsigned int index);
	bool operator-=(asIScriptObject* obj) { return  remove(obj); }
	bool operator-=(asIScriptFunction* func) { return remove(func); }
	void clear();
	unsigned int count() const;
	void angelscript_register(asIScriptEngine* engine, engine_event* global_address);
};

// Must be in the header because of being a template.
// Returns true to stop the event: the listener said so, or the script is ending (exit() was called), whereupon no more listeners run. A listener aborted otherwise (the debugger's abort, an application's Abort(), a script_function.call() statement limit) returns false like any listener that didn't finish, and the event's other listeners run, as they did before; such an abort ends that listener only (see pop_nested_state()).
template<typename... Args> inline bool engine_event_listener::fire(Args&&... args) {
	asIScriptContext* ACtx = asGetActiveContext();
	if (script_callbacks_stopped(ACtx)) return true;
	void* obj_strong = obj? obj->Get() : nullptr;
	if (obj && !obj_strong || !func) return false; // Object this listener belongs to has died or we have no calling function.
	bool new_context = ACtx == NULL || ACtx->PushState() < 0;
	asIScriptContext* ctx = (new_context ? g_ScriptEngine->RequestContext() : ACtx);
	if (!ctx) {
		if (obj_strong) obj->GetRefType()->GetEngine()->ReleaseScriptObject(obj_strong, obj->GetRefType());
		throw std::runtime_error(Poco::format("engine_event::fire %s acquire context fail", std::string(func->GetDeclaration())));
	}
	if (ctx->Prepare(func) < 0) {
		new_context? g_ScriptEngine->ReturnContext(ctx) : (void)ctx->PopState();
		if (obj_strong) obj->GetRefType()->GetEngine()->ReleaseScriptObject(obj_strong, obj->GetRefType());
		throw std::runtime_error(Poco::format("engine_event::fire %s context prepare fail", std::string(func->GetDeclaration())));
	}
	if (obj_strong) ctx->SetObject(obj_strong);
	bool ret = false; // pass to next event.
	if (func->GetReturnTypeId() == asTYPEID_VOID) angelscript_call(ctx, std::forward<Args>(args)...);
	else ret = angelscript_call<bool>(ctx, std::forward<Args>(args)...);
	// The abort of a listener calling exit() is passed on to the execution that fired the event, which went on running after exit() when the nested state was popped with PopState().
	new_context? g_ScriptEngine->ReturnContext(ctx) : pop_nested_state(ctx);
	if (obj_strong) obj->GetRefType()->GetEngine()->ReleaseScriptObject(obj_strong, obj->GetRefType());
	return ret || script_callbacks_stopped(ACtx);
}


class engine_key_event : public engine_event {
public:
	engine_key_event(const std::string& name) : engine_event(name, "key", "int key", asMETHOD(engine_key_event, operator())) {}
	void operator()(int key) { fire<int>(key); }
};
class engine_mouse_button_event : public engine_event {
public:
	engine_mouse_button_event(const std::string& name) : engine_event(name, "mouse_button", "int button, int clicks", asMETHOD(engine_mouse_button_event, operator())) {}
	void operator()(int button, int clicks) { fire<int, int>(button, clicks); }
};
class engine_mouse_motion_event : public engine_event {
public:
	engine_mouse_motion_event(const std::string& name) : engine_event(name, "mouse_motion", "float x, float y, float relative_x, float relative_y", asMETHOD(engine_mouse_motion_event, operator())) {}
	void operator()(float x, float y, float relative_x, float relative_y) { fire<float, float, float, float>(x, y, relative_x, relative_y); }
};
class engine_mouse_wheel_event : public engine_event {
public:
	engine_mouse_wheel_event(const std::string& name) : engine_event(name, "mouse_wheel", "float x, float y", asMETHOD(engine_mouse_wheel_event, operator())) {}
	void operator()(float x, float y) { fire<float, float>(x, y); }
};
class engine_character_event : public engine_event {
public:
	engine_character_event(const std::string& name) : engine_event(name, "character", "string character", asMETHOD(engine_character_event, operator())) {}
	void operator()(std::string character) { fire<std::string>(character); }
};
class engine_touch_event : public engine_event {
public:
	engine_touch_event(const std::string& name) : engine_event(name, "touch", "uint64 device, const touch_finger& finger", asMETHOD(engine_touch_event, operator())) {}
	void operator()(Uint64 device, const SDL_Finger& finger) { fire<Uint64, const SDL_Finger&>(device, finger); }
};
class engine_touch_motion_event : public engine_event {
public:
	engine_touch_motion_event(const std::string& name) : engine_event(name, "touch_motion", "uint64 device, const touch_finger& finger, float relative_x, float relative_y", asMETHOD(engine_touch_motion_event, operator())) {}
	void operator()(Uint64 device, const SDL_Finger& finger, float relative_x, float relative_y) { fire<Uint64, const SDL_Finger&, float, float>(device, finger, relative_x, relative_y); }
};

// Event externs.
extern engine_key_event on_key_press;
extern engine_key_event on_key_repeat;
extern engine_key_event on_key_release;
extern engine_character_event on_characters;
extern engine_mouse_button_event on_mouse_button_down;
extern engine_mouse_button_event on_mouse_button_up;
extern engine_mouse_motion_event on_mouse_move;
extern engine_mouse_wheel_event on_mouse_wheel;
extern engine_touch_event on_touch_finger_down;
extern engine_touch_event on_touch_finger_up;
extern engine_touch_motion_event on_touch_finger_move;
extern engine_touch_event on_touch_finger_cancel;

void RegisterEvents(asIScriptEngine* engine);
