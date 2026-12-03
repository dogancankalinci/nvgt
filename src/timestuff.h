/* timestuff.h - header for datetime routines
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

#pragma once

#include <angelscript.h>
#include <algorithm>
#include <atomic>
#include <Poco/RefCountedObject.h>
#include <timer-wheel.h>
#include <unordered_map>
#include <mutex>
#include <unordered_set>
#include <vector>
#include <string>

class CScriptArray;
uint64_t ticks(bool secure = true);
uint64_t microticks(bool secure = true);

class timer_queue;
class timer_queue_item : public TimerEventInterface {
public:
	std::string id;
	asIScriptFunction* callback;
	std::string callback_data;
	uint64_t timeout; // The milliseconds set() and set_timeout() take: an int made one of 2^31 or more (about 24.8 days) negative, timeout() returned it sign-extended, and a repeating timer with one was deleted after its first run.
	uint64_t delay; // What it waits for now: the timeout, or what its callback returned.
	bool repeating;
	bool is_scheduled;
	// How many runs of its callback are going on: a callback that runs loop() again can have its own timer run again inside it (restart()
	// or set() put it back in the wheel), and the timer is kept, not deleted, until all of them have ended, see
	// timer_queue::purge_deleting_timers(). Counted in the timer, so that a run needs no memory for it (see execute()).
	int running = 0;
	timer_queue* parent;
	timer_queue_item(timer_queue* parent, const std::string& id, asIScriptFunction* callback, const std::string& callback_data, uint64_t timeout, bool repeating);
	void execute();
};
class timer_queue {
	// Script threads may set/erase timers while another thread runs loop(); the maps and wheel are not thread safe. Recursive because a timer callback re-enters erase()/schedule() on the looping thread.
	std::recursive_mutex mtx;
	TimerWheel timers;
	std::unordered_map<std::string, timer_queue_item*> timer_objects;
	// A list whose room is made by set() as timers are added: it always has room for every timer in timer_objects as well as those already
	// in it, so that erase() and reset() never need memory, see reset().
	std::vector<timer_queue_item*> deleting_timers;
	// The callbacks the timers hold (one count per timer), for the collector (enum_references()), under a lock of their own that nothing holds while script code runs: under mtx, which loop() holds while it runs timer callbacks, the collector's thread (garbage_collect_mode 3) waited for every callback of a loop() under way and collected nothing meanwhile (a callback running a menu loop stopped collection for as long as the menu ran), as get_failures() did before failures_mtx. Changed under mtx and this lock, before a callback is let go of and once one is held.
	std::mutex gc_refs_mtx;
	std::unordered_map<asIScriptFunction*, int> gc_refs;
	void gc_ref(asIScriptFunction* callback, int n);
	uint64_t last_looped;
	bool open_tick;
	int RefCount;
	std::atomic<bool> gc_flag{false}; // AddRef/release clear it on whichever script thread lets go of the object while the garbage collector sets and reads it on its own thread (garbage_collect_mode 3): atomic, with relaxed order, as the add-ons' flag (a data race as a plain bool).
	void purge_deleting_timers();
	// Scripts read failures (get_failures()) on any thread while loop() adds to it on the thread looping the queue, so it has a lock of its own, which nothing holds while script code runs: under mtx, which loop() holds while it runs timer callbacks, a read would wait for every callback of the loop() under way, and never end if one of them waited for the reading thread.
	std::mutex failures_mtx;
	std::string failures;
public:
	void add_failure(const std::string& text) {
		std::lock_guard<std::mutex> l(failures_mtx);
		failures += text;
	}
	std::string get_failures() {
		std::lock_guard<std::mutex> l(failures_mtx);
		return failures;
	}
	// Due timers loop() didn't run because the script is ending (see timer_queue_item::execute), scheduled again once it has advanced the
	// wheel. Its room is made by set() as timers are added, as for deleting_timers, so that adding to it needs no memory (see execute()).
	std::vector<timer_queue_item*> stopped_timers;
	bool owns(timer_queue_item* t) {
		auto it = timer_objects.find(t->id);
		return it != timer_objects.end() && it->second == t;
	}
	timer_queue();
	void add_ref();
	void release();
	// The garbage collector's behaviours. The timers' callbacks are references the queue holds, often delegates of the object that holds
	// the queue: a cycle the collector couldn't see while timer_queue wasn't one of its types, so such an object was never freed (its
	// destructor never ran) once the script let go of it.
	int get_ref_count() { return RefCount; }
	void set_gc_flag() { gc_flag.store(true, std::memory_order_relaxed); }
	bool get_gc_flag() { return gc_flag.load(std::memory_order_relaxed); }
	void enum_references(asIScriptEngine* engine);
	void release_all_references(asIScriptEngine* engine) { reset(); }
	void set(const std::string& id, asIScriptFunction* callback, const std::string& user_data, uint64_t timeout, bool repeating = false);
	void set_dataless(const std::string& id, asIScriptFunction* callback, uint64_t timeout, bool repeating = false) {
		set(id, callback, "", timeout, repeating);
	}
	uint64_t elapsed(const std::string& id);
	uint64_t timeout(const std::string& id);
	bool is_repeating(const std::string& id);
	bool exists(const std::string& id) {
		std::lock_guard<std::recursive_mutex> l(mtx);
		return timer_objects.find(id) != timer_objects.end();
	}
	bool restart(const std::string& id);
	bool set_timeout(const std::string& id, uint64_t timeout, bool repeating);
	bool erase(const std::string& id);
	void flush();
	CScriptArray* list_timers();
	void reset();
	void schedule(timer_queue_item* t, Tick delta) {
		std::lock_guard<std::recursive_mutex> l(mtx);
		t->delay = delta;
		return timers.schedule(t, delta);
	}
	int size() {
		std::lock_guard<std::recursive_mutex> l(mtx);
		return timer_objects.size();
	}
	bool loop(int max_timers = 0, int max_catchup = 100);
	uint64_t ticks_to_next_event(uint64_t max = 100) {
		// Under the lock as the other methods are: it walks the wheel's slots, which loop() on another thread relinks, and whose timers it deletes.
		std::lock_guard<std::recursive_mutex> l(mtx);
		return timers.ticks_to_next_event(max);
	}
};

class timer : public Poco::RefCountedObject {
	uint64_t value;
	bool paused;
	bool secure;
public:
	uint64_t accuracy;
	timer();
	timer(bool secure);
	timer(int64_t initial_value, bool secure);
	timer(int64_t initial_value, uint64_t initial_accuracy, bool secure);
	int64_t get_elapsed() const;
	bool has_elapsed(int64_t value) const;
	bool tick(int64_t value);
	void force(int64_t value);
	void adjust(int64_t value);
	void restart();
	bool get_secure() const;
	bool set_secure(bool value);
	bool get_paused() const;
	bool get_running() const;
	void toggle_pause();
	bool set_paused(bool paused);
	bool pause();
	bool resume();
};

void RegisterScriptTimestuff(asIScriptEngine* engine);
void RegisterScriptTimestuffCore(asIScriptEngine* engine);
void RegisterScriptTimeGlobals(asIScriptEngine* engine);
