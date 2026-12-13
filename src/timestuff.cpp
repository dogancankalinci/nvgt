/* timestuff.cpp - code for date/time related routines from checking the system clock to timers.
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

#include "timestuff.h"

#include <memory>
#include <Poco/Clock.h>
#include <Poco/DateTime.h>
#include <Poco/DateTimeFormat.h>
#include <Poco/DateTimeFormatter.h>
#include <Poco/DateTimeParser.h>
#include <Poco/LocalDateTime.h>
#include <Poco/Mutex.h>
#include <Poco/Timestamp.h>
#include <Poco/Timezone.h>
#include <SDL3/SDL.h>
#include <obfuscate.h>
#include <scriptarray.h> 
#include <chrono>
#include <climits>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <limits>
#include <string> 
#include "nvgt.h"
#include "pocostuff.h"  // angelscript_refcounted
#include "scriptstuff.h"
#include "nvgt_angelscript.h" // get_array_type()
#include "xplatform.h"

using namespace Poco;

Poco::Clock g_clock;
Poco::Timestamp g_secure_clock;
Poco::Timestamp g_time_cache;
Poco::DateTime g_time_values;
Poco::FastMutex g_time_mutex;
static bool g_time_cache_initialized = false;

static asIScriptContext* callback_ctx = NULL;
timer_queue_item::timer_queue_item(timer_queue *parent, const std::string &id, asIScriptFunction *callback, const std::string &callback_data, uint64_t timeout, bool repeating) : parent(parent), id(id), callback(callback), callback_data(callback_data), timeout(timeout), delay(timeout), repeating(repeating), is_scheduled(true) {}
void timer_queue_item::execute() {
	asIScriptContext *ACtx = asGetActiveContext();
	// exit() was called since the script called loop(), by a callback loop() ran (the abort it passes on to the script only takes effect once loop() returns) or by another thread: run no more callbacks. The timer stays due, for a later loop() such as one in on_exit().
	if (script_callbacks_stopped(ACtx)) {
		parent->stopped_timers.push_back(this); // Within its room, see stopped_timers.
		return;
	}
	is_scheduled = false;
	// Counted before the nested state is pushed, and on a failure the state popped if the text or the erase throws: each can throw
	// std::bad_alloc (an insertion into a container, a string), and thrown with the state pushed on the script's context, the exception
	// left loop() with that context running the callback's frames for the script's own (the clean up of loop()'s arguments went by them, a
	// crash), past the script's try/catch; a context from the pool was never given back. The failure text is still made, and the timer
	// erased, before the state is popped, as they were (the call stack in the text is the one seen there).
	// Nothing here may throw: this runs inside TimerWheel::advance(), which an exception leaves in the middle of a tick, with the other
	// timers due in the same slot left there until the wheel came round to it again (256 ticks later) and the rest of the ticks loop()
	// handed it never processed, and this timer, already taken out of the wheel, never scheduled again (listed, but it never ran again).
	// With no memory left (std::bad_alloc) that was the count of the run (an entry in a map, now the counter running), the entry in
	// stopped_timers (now within its room), or the failure's text below.
	running++;
	auto uncount = [this] {
		running--;
	};
	bool new_context = ACtx == NULL || ACtx->PushState() < 0;
	asIScriptContext *ctx = (new_context ? g_ScriptEngine->RequestContext() : ACtx);
	int rp = ctx ? ctx->Prepare(callback) : 0;
	if (!ctx || rp < 0) {
		uncount(); // Not counted yet here before, see above.
		auto give_back = [ctx, new_context] {
			if (!ctx) return;
			if (new_context)
				g_ScriptEngine->ReturnContext(ctx);
			else
				ctx->PopState();
		};
		try {
			// With no memory for the failure's text it isn't recorded, and the timer is erased all the same (see above).
			try {
				if (!ctx)
					parent->add_failure(id + "; can't get context.\r\n" + get_call_stack());
				else {
					char tmp[200];
					snprintf(tmp, 200, "%s; can't prepare; %d\r\n", id.c_str(), rp);
					parent->add_failure(tmp + get_call_stack());
				}
			} catch (...) {
			}
			parent->erase(id); // Can let go of this item.
		} catch (...) {
			give_back();
			throw;
		}
		give_back();
		return;
	}
	ctx->SetArgObject(0, &id);
	ctx->SetArgObject(1, &callback_data);
	int xr = execute_nested(ctx);
	uncount();
	// 64-bit, as the timeout is (see timer_queue_item::timeout). A callback returning 2^31 or more still asks for no delay, as it did when this was an int.
	uint64_t ms = 0;
	if (xr == asEXECUTION_FINISHED) {
		asDWORD returned = ctx->GetReturnDWord();
		ms = returned <= INT32_MAX ? returned : 0;
	} else if (!is_scheduled || xr == asEXECUTION_EXCEPTION) repeating = false;
	if (repeating && ms < 1) ms = timeout;
	if (new_context) g_ScriptEngine->ReturnContext(ctx);
	else pop_nested_state(ctx);
	if (!parent->owns(this)) return;
	if (!is_scheduled) {
		if (ms > 0) {
			parent->schedule(this, ms);
			is_scheduled = true;
		} else parent->erase(id);
	}
}
timer_queue::timer_queue() : RefCount(1), last_looped(ticks()), open_tick(false) {
}
void timer_queue::add_ref() {
	gc_flag.store(false, std::memory_order_relaxed);
	asAtomicInc(RefCount);
}
void timer_queue::release() {
	gc_flag.store(false, std::memory_order_relaxed);
	if (asAtomicDec(RefCount) < 1) {
		reset();
		delete this;
	}
}
void timer_queue::gc_ref(asIScriptFunction* callback, int n) {
	if (!callback) return;
	std::lock_guard<std::mutex> l(gc_refs_mtx);
	// A count taken away (a timer letting go of its callback, which reset() and release() do) finds the entry rather than making one, so it
	// needs no memory and can't throw (see reset()); an entry is always there for it, made when the callback was counted.
	if (n < 0) {
		auto it = gc_refs.find(callback);
		if (it != gc_refs.end() && (it->second += n) <= 0) gc_refs.erase(it);
		return;
	}
	if ((gc_refs[callback] += n) <= 0) gc_refs.erase(callback);
}
void timer_queue::enum_references(asIScriptEngine* engine) {
	// From gc_refs (see there), as set() and delete() on other threads change the timers and loop() holds mtx while callbacks run. A
	// queue being looped holds itself (see loop()), so it is never garbage while its callbacks run.
	std::lock_guard<std::mutex> l(gc_refs_mtx);
	for (const auto& r : gc_refs) {
		for (int i = 0; i < r.second; i++) engine->GCEnumCallback(r.first);
	}
}
static asITypeInfo* g_timer_queue_type = nullptr;
static timer_queue* timer_queue_factory() {
	timer_queue* q = new timer_queue();
	if (g_timer_queue_type) g_timer_queue_type->GetEngine()->NotifyGarbageCollectorOfNewObject(q, g_timer_queue_type);
	return q;
}
void timer_queue::reset() {
	std::lock_guard<std::recursive_mutex> l(mtx);
	// The list of timers to delete has room for all of them (see deleting_timers), so this needs no memory. Each timer was cancelled and
	// listed in turn, and with no memory for the next entry (std::bad_alloc) the timers listed so far stayed in timer_objects too, where the
	// next purge deleted them and the next set(), exists() or loop() used them after they were freed. And release() (the last reference,
	// often let go of by the garbage collector) and the collector's release_all_references() run this: the exception left the queue never
	// freed, and the collection that let go of it stopped midway with its lock held and itself marked as running, after which no collection
	// ran again on any thread (each found it running and gave up), so every object the collector frees stayed in memory from then on.
	for (auto it = timer_objects.begin(); it != timer_objects.end(); it++) {
		if (it->second->is_scheduled) it->second->cancel();
		deleting_timers.push_back(it->second);
	}
	timer_objects.clear();
	flush();
}
// Letting go of a timer's callback can run script code: the destructor of the object a delegate was the last to hold, which can use
// this queue again (reset() and flush() purge from inside, set() and delete() change the set). The callback was let go of in the middle
// of the walk, with the timer still in the set and still pointing to it: a purge from inside let go of the same callback again and
// deleted the timer, after which the walk deleted it a second time through an iterator the inner purge had erased. Each timer is now
// taken out of the set and deleted first, its callback let go of last, and the walk starts again from the set as it then is.
void timer_queue::purge_deleting_timers() {
	for (;;) {
		auto it = std::find_if(deleting_timers.begin(), deleting_timers.end(), [](timer_queue_item* t) { return t->running == 0; }); // One whose callback is running is left, see timer_queue_item::running.
		if (it == deleting_timers.end()) return;
		timer_queue_item* t = *it;
		deleting_timers.erase(it);
		asIScriptFunction* callback = t->callback;
		t->callback = nullptr;
		delete t;
		gc_ref(callback, -1);
		if (callback) callback->Release();
	}
}
CScriptArray* timer_queue::list_timers() {
	std::lock_guard<std::recursive_mutex> l(mtx);
	asIScriptContext *context = asGetActiveContext();
	if (context == nullptr) return nullptr;
	asIScriptEngine *engine = context->GetEngine();
	if (engine == nullptr) return nullptr;
	asITypeInfo *string_array = get_array_type("string[]");
	if (string_array == nullptr) return nullptr;
	CScriptArray *array = CScriptArray::Create(string_array);
	if (array == nullptr) return nullptr;
	for (auto it = timer_objects.begin(); it != timer_objects.end(); ++it) {
		std::string id = it->first;
		array->InsertLast(&id);
	}
	return array;
}
void timer_queue::set(const std::string &id, asIScriptFunction *callback, const std::string &callback_data, uint64_t timeout, bool repeating) {
	// The callback handle is this function's to let go of, or to give to the timer. With no memory for the timer, its place in the set,
	// the collector's count of the callback or the copy of the data (std::bad_alloc) it was kept for good, and the timer being updated was
	// left with the new callback and its old one never let go of. What can throw comes first now, and nothing is changed when it does.
	struct callback_on_throw {
		asIScriptFunction* f;
		~callback_on_throw() {
			if (f) f->Release();
		}
	} owned{callback}; // Declared before the lock, so that it lets go after it, as that can run script code (see below).
	std::lock_guard<std::recursive_mutex> l(mtx);
	if (timeout < 1) timeout = 1;
	auto it = timer_objects.find(id);
	if (it != timer_objects.end()) {
		// The old callback is let go of last, once the timer is the new one: letting go of it can run script code that uses this queue
		// (see purge_deleting_timers()), and let go of first, a destructor that deleted or reset this timer left the update to a freed
		// timer (and a reset let go of the old callback a second time).
		timer_queue_item* t = it->second;
		std::string data = callback_data;
		gc_ref(callback, 1);
		owned.f = nullptr;
		asIScriptFunction* old_callback = t->callback;
		t->callback = callback;
		t->callback_data.swap(data);
		t->timeout = timeout;
		t->repeating = repeating;
		t->is_scheduled = true;
		t->cancel();
		schedule(t, timeout);
		gc_ref(old_callback, -1);
		if (old_callback) old_callback->Release();
		return;
	}
	std::unique_ptr<timer_queue_item> item(new timer_queue_item(this, id, callback, callback_data, timeout, repeating));
	// See deleting_timers; grown by doubling, as a room of exactly what is needed made each new timer copy the whole list.
	size_t room = deleting_timers.size() + timer_objects.size() + 1;
	if (deleting_timers.capacity() < room) deleting_timers.reserve(std::max(room, deleting_timers.capacity() * 2));
	// And stopped_timers' room for every timer, see there.
	if (stopped_timers.capacity() < timer_objects.size() + 1) stopped_timers.reserve(std::max(timer_objects.size() + 1, stopped_timers.capacity() * 2));
	gc_ref(callback, 1);
	try {
		timer_objects[id] = item.get();
	} catch (...) {
		gc_ref(callback, -1);
		throw;
	}
	owned.f = nullptr;
	schedule(item.release(), timeout);
}
uint64_t timer_queue::elapsed(const std::string &id) {
	std::lock_guard<std::recursive_mutex> l(mtx);
	auto it = timer_objects.find(id);
	if (it == timer_objects.end()) return 0;
	// The wheel records the tick a timer is due to fire on, so the time it has been running is its wait (its timeout, or the
	// milliseconds its callback returned, for which this still took the timeout: a timer of 50 ms whose callback returned 400 read 0
	// for the next 350 ms, and one of 1000 whose callback returned 100 read 900 at once) less whatever is left of it. Taking the due tick away from the current one gave back the wait still to come with
	// its sign flipped, which as an unsigned value arrived as a number near the top of the range for every timer that
	// had not fired yet.
	uint64_t now = timers.now(), due = it->second->scheduled_at();
	uint64_t delay = it->second->delay;
	if (now >= due) return delay + (now - due);
	uint64_t remaining = due - now;
	return remaining >= delay ? 0 : delay - remaining;
}
uint64_t timer_queue::timeout(const std::string &id) {
	std::lock_guard<std::recursive_mutex> l(mtx);
	auto it = timer_objects.find(id);
	if (it == timer_objects.end()) return 0;
	return it->second->timeout;
}
bool timer_queue::restart(const std::string &id) {
	std::lock_guard<std::recursive_mutex> l(mtx);
	auto it = timer_objects.find(id);
	if (it == timer_objects.end()) return false;
	it->second->is_scheduled = true;
	it->second->cancel();
	// A timeout of 0 (set_timeout()) is a delay of one tick: given 0, the wheel put the timer into the slot of the tick it had already processed, where it came up only when the wheel came round to that slot again, 256 milliseconds later.
	schedule(it->second, it->second->timeout > 0 ? it->second->timeout : 1);
	return true;
}
bool timer_queue::is_repeating(const std::string &id) {
	std::lock_guard<std::recursive_mutex> l(mtx);
	auto it = timer_objects.find(id);
	if (it == timer_objects.end()) return false;
	return it->second->repeating;
}
bool timer_queue::set_timeout(const std::string &id, uint64_t timeout, bool repeating) {
	std::lock_guard<std::recursive_mutex> l(mtx);
	auto it = timer_objects.find(id);
	if (it == timer_objects.end()) return false;
	it->second->timeout = timeout;
	it->second->repeating = repeating;
	if (timeout > 0 || repeating) {
		it->second->is_scheduled = true;
		schedule(it->second, timeout > 0 ? timeout : 1); // A timeout of 0 is a delay of one tick, see restart().
	}
	return true;
}
bool timer_queue::erase(const std::string &id) {
	std::lock_guard<std::recursive_mutex> l(mtx);
	auto it = timer_objects.find(id);
	if (it == timer_objects.end()) return false;
	it->second->cancel();
	deleting_timers.push_back(it->second); // Within its room, see deleting_timers.
	timer_objects.erase(it);
	return true;
}
void timer_queue::flush() {
	std::lock_guard<std::recursive_mutex> l(mtx);
	purge_deleting_timers();
	last_looped = ticks();
}
bool timer_queue::loop(int max_timers, int max_catchup) {
	// A callback can let go of the last handle to this queue (a script replacing its timers, @q = timer_queue()), and the queue was deleted while loop() was still running that callback and went on using it. AngelScript doesn't hold the object of a registered method for the call, so loop() holds itself; declared before the lock, it is let go of after the lock is.
	struct holder {
		timer_queue* q;
		holder(timer_queue* q) : q(q) { q->add_ref(); }
		~holder() { q->release(); }
	} hold(this);
	std::lock_guard<std::recursive_mutex> l(mtx);
	purge_deleting_timers();
	// The time handed to the wheel is added to last_looped before any timer runs. Added after advance(), and only once no tick was left open, it was given to the wheel twice: by a loop() that a timer callback ran meanwhile (a modal loop inside a callback), which advanced the wheel by the same time again and left last_looped ahead of the clock, after which ticks() - last_looped wrapped around and every loop() advanced max_catchup milliseconds however little time had passed; and, after a loop() that stopped at max_timers in the middle of a tick (which still hands all of t to the wheel), by the loop() after the tick was finished.
	uint64_t t = 0;
	if (!open_tick) {
		uint64_t now = ticks();
		// ticks() is the wall clock whatever speedhack_protection says, which goes back when the system time is set back, and
		// past the time the program started wraps around to near 2^64. Time is then counted from the clock's new value: kept
		// ahead of the clock, last_looped stopped every timer until the clock got back to it (an hour for a clock set back an
		// hour), and a wrapped clock looked nearly 2^64 ms ahead, so every loop() handed the wheel max_catchup ms however
		// little time had passed. The signed difference tells a step back from a step forward.
		if (int64_t(now - last_looped) < 0) last_looped = now;
		t = now - last_looped;
		if (t > max_catchup) t = max_catchup;
		if (t <= 0) return true;
		last_looped += t;
	}
	// And a loop() run by a timer callback meanwhile goes on from where the wheel is, which advance() keeps track of: still taken for open, a tick this call was finishing had it advance the wheel by nothing and run no timer.
	open_tick = false;
	open_tick = !(max_timers > 0 ? timers.advance(t, max_timers) : timers.advance(t));
	for (timer_queue_item* item : stopped_timers) {
		if (owns(item)) timers.schedule(item, 1);
	}
	stopped_timers.clear();
	return !open_tick;
}

// The local date and time, worked out once a second and shared by every thread. The getters read it with no lock while the first
// caller of a new second rewrote it under the lock: assigning the timestamp sets the UTC fields, makeLocal() then the local ones, so a
// script thread reading meanwhile got the hour in UTC, or the day of one value and the month of the other at midnight. Each getter now
// takes a copy under the lock.
static Poco::DateTime local_time() {
	Timestamp ts;
	FastMutex::ScopedLock l(g_time_mutex);
	if (!g_time_cache_initialized || ts.epochTime() != g_time_cache.epochTime()) {
		g_time_cache = ts;
		g_time_values = ts;
		g_time_values.makeLocal(Poco::Timezone::tzd());
		g_time_cache_initialized = true;
	}
	return g_time_values;
}
void update_tm() {
	local_time();
}

int get_date_year() {
	return local_time().year();
}
int get_date_month() {
	return local_time().month();
}
std::string get_date_month_name() {
	return DateTimeFormat::MONTH_NAMES[local_time().month() - 1];
}
int get_date_day() {
	return local_time().day();
}
int get_date_weekday() {
	return local_time().dayOfWeek() + 1;
}
std::string get_date_weekday_name() {
	return DateTimeFormat::WEEKDAY_NAMES[local_time().dayOfWeek()];
}
int get_time_hour() {
	return local_time().hour();
}
int get_time_minute() {
	return local_time().minute();
}
int get_time_second() {
	return local_time().second();
}

bool speedhack_protection = true;
uint64_t secure_ticks() {
	return g_secure_clock.elapsed() / Timespan::MILLISECONDS;
}
uint64_t ticks(bool secure) {
	return (!secure ? g_clock.elapsed() : g_secure_clock.elapsed()) / Timespan::MILLISECONDS;
}
uint64_t microticks(bool secure) {
	return !secure ? g_clock.elapsed() : g_secure_clock.elapsed();
}

// timer class
uint64_t timer_default_accuracy = Timespan::MILLISECONDS;
uint64_t TIMESPAN_MICROSECONDS = 1;  // This so that all timer accuracies can have a constant named after them, Poco starts these at milliseconds.
timer::timer() : value(microticks()), accuracy(timer_default_accuracy), paused(false), secure(speedhack_protection) {}
timer::timer(bool secure) : value(microticks(secure)), accuracy(timer_default_accuracy), paused(false), secure(secure) {}
timer::timer(int64_t initial_value, bool secure) : value(int64_t(microticks(secure)) - initial_value * timer_default_accuracy), accuracy(timer_default_accuracy), paused(false), secure(secure) {}
timer::timer(int64_t initial_value, uint64_t initial_accuracy, bool secure) : value(int64_t(microticks(secure)) - initial_value * initial_accuracy), accuracy(initial_accuracy), paused(false), secure(secure) {}
int64_t timer::get_elapsed() const {
	int64_t elapsed = int64_t(paused ? value : microticks(secure) - value), divisor = int64_t(accuracy ? accuracy : 1);
	// An accuracy of 2^64 - 1 is -1 here, and the lowest int64 divided by -1 ends the program on x86 (an integer overflow trap): the quotient is the dividend negated, which wraps.
	if (divisor == -1) return int64_t(0 - uint64_t(elapsed));
	return elapsed / divisor;
}
bool timer::has_elapsed(int64_t value) const {
	return get_elapsed() >= value;
}
void timer::force(int64_t new_value) {
	paused ? value = new_value * accuracy : value = microticks(secure) - new_value * accuracy;
}
void timer::adjust(int64_t new_value) {
	paused ? value += new_value * accuracy : value -= new_value * accuracy;
}
void timer::restart() {
	value = int64_t(microticks(secure));
	paused = false;
}
bool timer::get_secure() const {
	return secure;
}
bool timer::get_paused() const {
	return paused;
}
bool timer::get_running() const {
	return !paused;
}
bool timer::pause() {
	return paused ? false : set_paused(true);
}
bool timer::resume() {
	return !paused ? false : set_paused(false);
}
void timer::toggle_pause() {
	value = microticks(secure) - value;
	paused = !paused;
}
bool timer::tick(int64_t value) {
	if (!has_elapsed(value))
		return false;
	restart();
	return true;
}
bool timer::set_paused(bool new_paused) {
	if (paused == new_paused)
		return false;
	value = int64_t(microticks(secure)) - value;
	paused = new_paused;
	return true;
}
bool timer::set_secure(bool new_secure) {
	if (secure == new_secure)
		return false;
	bool is_paused = paused;
	if (!is_paused)
		pause();
	secure = new_secure;
	if (!is_paused)
		resume();
	return true;
}

// Angelscript factories.
template <class T, typename... A> void timestuff_construct(void* mem, A... args) {
	new (mem) T(args...);
}
template <class T> void timestuff_copy_construct(void* mem, const T &obj) {
	new (mem) T(obj);
}
template <class T> void timestuff_destruct(T *obj) {
	obj->~T();
}
template <class T, typename... A> void* timestuff_factory(A... args) {
	return new T(args...);
}
template <class T, typename O> int timestuff_opCmp(T *self, O other) {
	if (*self < other)
		return -1;
	else if (*self > other)
		return 1;
	else
		return 0;
}
// Assigns one of the datetime types to a new version of itself E. the current date and time.
template <class T> void timestuff_reset(T *obj) {
	(*obj) = T();
}
DateTime* calendar_get_utc(const LocalDateTime* obj) {
	return new (angelscript_refcounted_create<DateTime>()) DateTime(obj->utc());
}
// The calendar (local date and time) of a UTC date. Poco works the time zone differential out with the C library's localtime(), which
// MSVC's runtime only has for 1970-01-01 to 3000-12-31 (UTC): calendar(datetime), a calendar from a julian day or a timestamp, and a
// calendar moved by a timespan or add_days/hours/minutes/seconds() raised "System exception: cannot get local time" on Windows for any
// instant outside that range, while calendar(1965, 5, 3) works there (Poco uses mktime() for it, which fails quietly) and Linux, macOS
// and Android have every year. Outside the range the offset calendar(year, month, day) takes there is used, the current one without
// daylight saving time, which Windows can't tell for those years either.
static LocalDateTime local_from_utc(const DateTime& utc) {
	try {
		return LocalDateTime(utc);
	} catch (const Poco::SystemException&) {
		return LocalDateTime(Timezone::utcOffset(), utc);
	}
}
// A date moved by a span, and a date set from a timestamp: a calendar is made again from the UTC date, as Poco's operators do, but
// through local_from_utc.
static void date_time_shift(DateTime& dt, const Timespan& span) { dt += span; }
static void date_time_shift(LocalDateTime& dt, const Timespan& span) { dt = local_from_utc(DateTime(dt.utcTime(), span.totalMicroseconds())); }
static void date_time_set_timestamp(DateTime& dt, const Timestamp& ts) { dt = ts; }
static void date_time_set_timestamp(LocalDateTime& dt, const Timestamp& ts) { dt = local_from_utc(DateTime(ts)); }
static LocalDateTime* calendar_from_datetime(const DateTime& utc) {
	return angelscript_refcounted_factory<LocalDateTime, const LocalDateTime&>(local_from_utc(utc));
}
static LocalDateTime* calendar_from_julian(double julian_day) {
	return angelscript_refcounted_factory<LocalDateTime, const LocalDateTime&>(local_from_utc(DateTime(julian_day)));
}
static LocalDateTime& calendar_assign_julian(LocalDateTime* dt, double julian_day) {
	return *dt = local_from_utc(DateTime(julian_day));
}
/**
 * Additional calendar methods and properties for BGT compatibility.
 * This portion contributed by Caturria, Mar 10, 2025.
*/
/**
 * Makes sure the values stored within a LocalDateTime or DateTime object are valid, and raises a script exception if not.
*/
// The month is checked when a date is set, as Poco's conversion to a julian day looks it up in a table of its own and a month far outside it read from outside the table (a crash). Other invalid values can be stored, and verify_date_time refuses them when they're read.
// Poco stores the fields of a date as shorts but computes the date's time from the ints it is given, and checks the shorts: a value that
// doesn't fit in one (hour 65541) was stored as another (hour 5) that passed the check while the time was computed from the int, so the
// fields and the time disagreed, and with one like -2147483648 the time overflowed and the weekday computed from it indexed the weekday
// names far out of range (format("%w"): a crash). Every field's valid range fits in a short, so such a value is invalid.
static bool date_time_fields_fit(int year, int month, int day, int hour, int minute, int second, int millisecond, int microsecond) {
	for (int v : {year, month, day, hour, minute, second, millisecond, microsecond})
		if (v != short(v)) return false;
	return true;
}
template <class t> t* date_time_factory(int year, int month, int day, int hour, int minute, int second, int millisecond, int microsecond) {
	if (!date_time_fields_fit(year, month, day, hour, minute, second, millisecond, microsecond)) {
		asIScriptContext* ctx = asGetActiveContext();
		if (ctx) ctx->SetException("Invalid date/time.");
		return nullptr;
	}
	return angelscript_refcounted_factory<t, int, int, int, int, int, int, int, int>(year, month, day, hour, minute, second, millisecond, microsecond);
}
// Poco's dayOfWeek() is negative for the valid dates before julian day 0 (-4713-01-01 to -4713-11-23), the remainder of a negative day
// count: the weekday property gave -6 to 0, weekday_name, format("%w") and format("%W") read the weekday names from before their array (a
// crash), and week() looked for a first weekday it never found and raised for a valid date.
static int weekday_index(int day_of_week) {
	day_of_week %= 7;
	return day_of_week < 0 ? day_of_week + 7 : day_of_week;
}
template <class t> int date_time_weekday(const t& dt) {
	return weekday_index(dt.dayOfWeek());
}
// Poco's week() with the weekday above.
template <class t> int date_time_week(const t& dt, int first_day_of_week) {
	if (first_day_of_week < 0 || first_day_of_week > 6) return dt.week(first_day_of_week); // Poco's assertion raises for it
	int base_day = 1;
	while (weekday_index(DateTime(dt.year(), 1, base_day).dayOfWeek()) != first_day_of_week) base_day++;
	int doy = dt.dayOfYear(), offs = base_day <= 4 ? 0 : 1;
	return doy < base_day ? offs : (doy - base_day) / 7 + 1 + offs;
}
// The format with %w and %W written out as the weekday's name for a date whose dayOfWeek() is negative (see weekday_index), which Poco's
// formatter would index the names with; for any other date it is Poco's own.
static std::string weekday_safe_format(const std::string& fmt, int day_of_week) {
	if (day_of_week >= 0 && day_of_week <= 6) return fmt;
	const std::string& name = DateTimeFormat::WEEKDAY_NAMES[weekday_index(day_of_week)];
	std::string out;
	for (size_t i = 0; i < fmt.size(); i++) {
		if (fmt[i] == '%' && i + 1 < fmt.size()) {
			char c = fmt[++i];
			if (c == 'w') out.append(name, 0, 3);
			else if (c == 'W') out += name;
			else {
				out += '%';
				out += c;
			}
		} else out += fmt[i];
	}
	return out;
}
static std::string datetime_format(const DateTime& dt, const std::string& fmt, int tzd) {
	return DateTimeFormatter::format(dt, weekday_safe_format(fmt, dt.dayOfWeek()), tzd);
}
static std::string calendar_format(const LocalDateTime& dt, const std::string& fmt) {
	return DateTimeFormatter::format(dt, weekday_safe_format(fmt, dt.dayOfWeek()));
}
template <class t> t& date_time_set(t& dt, int year, int month, int day, int hour, int minute, int second, int millisecond, int microsecond) {
	if (month < 1 || month > 12 || !date_time_fields_fit(year, month, day, hour, minute, second, millisecond, microsecond)) { // see date_time_fields_fit
		asGetActiveContext()->SetException("Invalid date/time.");
		return dt;
	}
	return dt.assign(year, month, day, hour, minute, second, millisecond, microsecond);
}
template <class t> bool verify_date_time(t &dt) {
	if (!DateTime::isValid(dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second(), dt.millisecond(), dt.microsecond())) {
		asGetActiveContext()->SetException("Invalid date/time.");
		return false;
	}
	return true;
}
// For both of the types they are registered for (register_date_time_extensions): they took a LocalDateTime&, and were registered for datetime
// too, whose DateTime was then read as a LocalDateTime (its first member happens to be the DateTime, which is all they read).
template <class t> std::string get_month_name(t &dt) {
	if (verify_date_time(dt))
		return DateTimeFormat::MONTH_NAMES[dt.month() - 1];
	return "";
}
template <class t> std::string get_weekday_name(t &dt) {
	if (verify_date_time(dt))
		return DateTimeFormat::WEEKDAY_NAMES[weekday_index(dt.dayOfWeek())];
	return "";
}
// Raised by the add_ methods below for a date they can't reach, as verify_date_time raises for an invalid date.
static bool add_out_of_range() {
	asIScriptContext* ctx = asGetActiveContext();
	if (ctx) ctx->SetException("Invalid date/time.");
	return false;
}

/**
 * Convenience methods for adding days, hours, minutes and seconds to a datetime or calendar.
 * The span is the signed amount of units in 64 bits. It was abs(amount) units, subtracted for a negative amount, and abs(-2147483648) is -2147483648 (undefined, in practice), so add_seconds(-2147483648) went 68 years forward and add_minutes(-2147483648) 4083 years forward; and the microseconds of a span over about 106 million days or 2.5 billion hours, or their 100-nanosecond intervals in the date, didn't fit in 64 bits and wrapped to an unrelated span, which could land on a valid date. A span longer than the whole range of valid dates (Poco's, under 15000 years) raises; any other is added, and Poco raises when the result is out of range, as before.
*/
template <class t> bool add_units(t &dt, asINT32 amount, Timespan::TimeDiff unit) {
	if (amount == 0)
		return false;
	const Timespan::TimeDiff limit = Timespan::TimeDiff(15000) * 366 * Timespan::DAYS / unit; // Its 100-nanosecond intervals added to any valid date's still fit in 64 bits.
	if (amount > limit || amount < -limit)
		return add_out_of_range();
	date_time_shift(dt, Timespan(Timespan::TimeDiff(amount) * unit)); // see local_from_utc
	return true;
}
template <class t> bool add_days(t &dt, asINT32 amount) { return add_units(dt, amount, Timespan::DAYS); }
template <class t> bool add_hours(t &dt, asINT32 amount) { return add_units(dt, amount, Timespan::HOURS); }
template <class t> bool add_minutes(t &dt, asINT32 amount) { return add_units(dt, amount, Timespan::MINUTES); }
template <class t> bool add_seconds(t &dt, asINT32 amount) { return add_units(dt, amount, Timespan::SECONDS); }

// Moves a date to the given year and month (counted from 1), keeping its day up to the end of that month (so February 29th of a year that has none becomes the 28th) and its time. The year is worked out in 64 bits and checked first: it was year() + amount in 32 bits, which add_years(2147483647) overflowed (2026 became 2025) and with add_years(-2147483648) gave a year Poco's assign() didn't refuse and left the date as it was; and add_months worked the year out in float, which for an amount near either end of the int range left a month past 12 (Poco's table of month lengths was read past its end) or overflowed.
template <class t> bool move_to_month(t &dt, asINT64 year, int month) {
	if (year < INT_MIN || year > INT_MAX || !DateTime::isValid(int(year), month, 1))
		return add_out_of_range();
	dt.assign(int(year), month, min(dt.day(), DateTime::daysOfMonth(int(year), month)), dt.hour(), dt.minute(), dt.second(), dt.millisecond(), dt.microsecond());
	return true;
}
template <class t> bool add_years(t &dt, asINT32 amount) {
	if (amount == 0)
		return false;
	return move_to_month(dt, asINT64(dt.year()) + amount, dt.month());
}
template <class t> bool add_months(t &dt, asINT32 amount) {
	if (amount == 0)
		return false;
	asINT64 months = asINT64(dt.year()) * 12 + (dt.month() - 1) + amount; // Counted from January of year 0, negative before it.
	asINT64 year = months >= 0 ? months / 12 : -((11 - months) / 12); // Rounded down.
	return move_to_month(dt, year, int(months - year * 12) + 1);
}
/**
 * 64-bit time arithmetic for scripts. Poco adds, subtracts and scales timestamps and timespans in int64 without a check, and past either
 * end (undefined, a wrap in practice) gave a time at the far other end: timestamp(MAX) + 1 was the earliest timestamp there is,
 * timespan(200000000, 0, 0, 0, 0) a negative span, the UTC time of a timestamp about 29000 years from 1970 one in 1970 (and the date made
 * from it 1970-01-01), and datetime(2000, 1, 1) + timespan(MAX) 1999-12-31. Here sums and differences stop at the end of int64 they pass,
 * the int totals of a timespan at the end of an int, and a timestamp or span that can't name a date raises "Invalid date/time." where a
 * date would be made from it.
*/
static const Int64 time_max = std::numeric_limits<Int64>::max(), time_min = std::numeric_limits<Int64>::min();
static const Int64 utc_epoch_microseconds = ((Int64(0x01b21dd2) << 32) + 0x13814000) / 10; // From 1582-10-15, where Poco's UTC time (in 100-nanosecond intervals) starts, to 1970-01-01.
static Int64 saturating_add(Int64 a, Int64 b) {
	if (b > 0 && a > time_max - b) return time_max;
	if (b < 0 && a < time_min - b) return time_min;
	return a + b;
}
static Int64 saturating_sub(Int64 a, Int64 b) {
	if (b < 0 && a > time_max + b) return time_max;
	if (b > 0 && a < time_min + b) return time_min;
	return a - b;
}
static Int64 saturating_mul(Int64 a, Int64 b) { // b > 0
	if (a > time_max / b) return time_max;
	if (a < time_min / b) return time_min;
	return a * b;
}
// n * unit + rest, with rest smaller than unit (unit > 0): rest is first given the sign of n, so that stopping the product at an end can't be undone by adding it.
static Int64 saturating_scale_add(Int64 n, Int64 unit, Int64 rest) {
	if (n > 0 && rest < 0) {
		n--;
		rest += unit;
	} else if (n < 0 && rest > 0) {
		n++;
		rest -= unit;
	}
	return saturating_add(saturating_mul(n, unit), rest);
}
static int saturating_int(Int64 value) { return value > INT_MAX ? INT_MAX : value < INT_MIN ? INT_MIN : int(value); }
static Timestamp timestamp_add(const Timestamp* ts, Int64 microseconds) { return Timestamp(saturating_add(ts->epochMicroseconds(), microseconds)); }
static Timestamp timestamp_add_span(const Timestamp* ts, const Timespan& span) { return timestamp_add(ts, span.totalMicroseconds()); }
static Timestamp timestamp_sub(const Timestamp* ts, Int64 microseconds) { return Timestamp(saturating_sub(ts->epochMicroseconds(), microseconds)); }
static Timestamp timestamp_sub_span(const Timestamp* ts, const Timespan& span) { return timestamp_sub(ts, span.totalMicroseconds()); }
static Int64 timestamp_diff(const Timestamp* ts, const Timestamp& other) { return saturating_sub(ts->epochMicroseconds(), other.epochMicroseconds()); }
static Timestamp& timestamp_add_assign(Timestamp* ts, Int64 microseconds) { return *ts = timestamp_add(ts, microseconds); }
static Timestamp& timestamp_add_assign_span(Timestamp* ts, const Timespan& span) { return *ts = timestamp_add_span(ts, span); }
static Timestamp& timestamp_sub_assign(Timestamp* ts, Int64 microseconds) { return *ts = timestamp_sub(ts, microseconds); }
static Timestamp& timestamp_sub_assign_span(Timestamp* ts, const Timespan& span) { return *ts = timestamp_sub_span(ts, span); }
static Int64 timestamp_utc_time(const Timestamp* ts) { return saturating_mul(saturating_add(ts->epochMicroseconds(), utc_epoch_microseconds), 10); }
static Int64 timestamp_elapsed(const Timestamp* ts) {
	Timestamp now;
	return timestamp_diff(&now, *ts);
}
static bool timestamp_has_elapsed(const Timestamp* ts, Int64 interval) { return timestamp_elapsed(ts) >= interval; }
static Timestamp timestamp_from_utc_time(Int64 utc) {
	// Poco subtracts its epoch first, which passed the end below about -27000 years; both values are negative there, so dividing first rounds the same way.
	if (utc < time_min + utc_epoch_microseconds * 10) return Timestamp(utc / 10 - utc_epoch_microseconds);
	return Timestamp::fromUtcTime(utc);
}
// Whether the UTC time of a timestamp fits in 64 bits, as that of every date does; Poco makes a date from that UTC time.
static bool timestamp_can_be_date(const Timestamp& ts) {
	Int64 us = ts.epochMicroseconds();
	return us <= time_max / 10 - utc_epoch_microseconds && us >= time_min / 10 - utc_epoch_microseconds;
}
static DateTime* datetime_from_timestamp(const Timestamp& ts) {
	if (!timestamp_can_be_date(ts)) {
		add_out_of_range();
		return nullptr;
	}
	return angelscript_refcounted_factory<DateTime, const Timestamp&>(ts);
}
template <class t> t& date_time_assign_timestamp(t* dt, const Timestamp& ts) {
	if (!timestamp_can_be_date(ts)) {
		add_out_of_range();
		return *dt;
	}
	date_time_set_timestamp(*dt, ts); // see local_from_utc
	return *dt;
}
static std::string timestamp_format(const Timestamp* ts, const std::string& fmt, int tzd) {
	if (!timestamp_can_be_date(*ts)) {
		add_out_of_range();
		return "";
	}
	DateTime dt(*ts);
	return DateTimeFormatter::format(dt, weekday_safe_format(fmt, dt.dayOfWeek()), tzd); // see weekday_safe_format
}
// A span longer than the whole range of valid dates raises, as add_units does; Poco raises for any other span that takes a date out of range.
static bool span_fits_dates(const Timespan& span) {
	const Timespan::TimeDiff limit = Timespan::TimeDiff(15000) * 366 * Timespan::DAYS;
	return span.totalMicroseconds() <= limit && span.totalMicroseconds() >= -limit;
}
template <class t> t* date_time_add_span(t* dt, const Timespan& span) {
	if (!span_fits_dates(span)) {
		add_out_of_range();
		return nullptr;
	}
	t moved(*dt);
	date_time_shift(moved, span); // see local_from_utc
	return angelscript_refcounted_factory<t, const t&>(moved);
}
template <class t> t* date_time_sub_span(t* dt, const Timespan& span) {
	if (!span_fits_dates(span)) {
		add_out_of_range();
		return nullptr;
	}
	t moved(*dt);
	date_time_shift(moved, Timespan(-span.totalMicroseconds())); // see local_from_utc; span_fits_dates bounds the span
	return angelscript_refcounted_factory<t, const t&>(moved);
}
template <class t> t& date_time_add_assign_span(t* dt, const Timespan& span) {
	if (!span_fits_dates(span)) {
		add_out_of_range();
		return *dt;
	}
	date_time_shift(*dt, span); // see local_from_utc
	return *dt;
}
template <class t> t& date_time_sub_assign_span(t* dt, const Timespan& span) {
	if (!span_fits_dates(span)) {
		add_out_of_range();
		return *dt;
	}
	date_time_shift(*dt, Timespan(-span.totalMicroseconds())); // see local_from_utc
	return *dt;
}
static void timespan_construct_parts(void* mem, int days, int hours, int minutes, int seconds, int microseconds) {
	Int64 rest = Int64(hours) * Timespan::HOURS + Int64(minutes) * Timespan::MINUTES + Int64(seconds) * Timespan::SECONDS + microseconds; // At most about 7.9e18, inside int64.
	new (mem) Timespan(saturating_scale_add(Int64(days) + rest / Timespan::DAYS, Timespan::DAYS, rest % Timespan::DAYS));
}
static Timespan timespan_add(const Timespan* span, Int64 microseconds) { return Timespan(saturating_add(span->totalMicroseconds(), microseconds)); }
static Timespan timespan_add_span(const Timespan* span, const Timespan& other) { return timespan_add(span, other.totalMicroseconds()); }
static Timespan timespan_sub(const Timespan* span, Int64 microseconds) { return Timespan(saturating_sub(span->totalMicroseconds(), microseconds)); }
static Timespan timespan_sub_span(const Timespan* span, const Timespan& other) { return timespan_sub(span, other.totalMicroseconds()); }
static Timespan& timespan_add_assign(Timespan* span, Int64 microseconds) { return *span = timespan_add(span, microseconds); }
static Timespan& timespan_add_assign_span(Timespan* span, const Timespan& other) { return *span = timespan_add_span(span, other); }
static Timespan& timespan_sub_assign(Timespan* span, Int64 microseconds) { return *span = timespan_sub(span, microseconds); }
static Timespan& timespan_sub_assign_span(Timespan* span, const Timespan& other) { return *span = timespan_sub_span(span, other); }
static int timespan_total_hours(const Timespan* span) { return saturating_int(span->totalMicroseconds() / Timespan::HOURS); }
static int timespan_total_minutes(const Timespan* span) { return saturating_int(span->totalMicroseconds() / Timespan::MINUTES); }
static int timespan_total_seconds(const Timespan* span) { return saturating_int(span->totalMicroseconds() / Timespan::SECONDS); }

/**
 * Computes the difference between two dates either in years, months, days, hours, minutes or seconds.
 * These also match BGT's calendar API.
*/
template <class t> Timespan make_diff_timespan(t &first, t &second) {
	if (!verify_date_time(first) || !verify_date_time(second)) {
		return Timespan();  // Script will crash anyway.
	}
	// utcTime() returns 100-nanosecond intervals, but Timespan expects microseconds
	// So we need to divide by 10 to convert from 100-nanosecond to microseconds
	// Using abs truncates to 32 bits, and we do not want that
	Int64 diff = first.utcTime() - second.utcTime();
	if (diff < 0) diff = -diff;
	return Timespan(diff / 10);
}
template <class t> asINT64 diff_days(t &first, t &second) {
	return make_diff_timespan(first, second).days();
}
// From the span's microseconds: Timespan's totalHours(), totalMinutes() and totalSeconds() are int, which cut diff_seconds of dates more than 68 years apart (1900 to 2000 gave -1139293696) and diff_minutes past 4083 years.
template <class t> asINT64 diff_hours(t &first, t &second) {
	return make_diff_timespan(first, second).totalMicroseconds() / Timespan::HOURS;
}
template <class t> asINT64 diff_minutes(t &first, t &second) {
	return make_diff_timespan(first, second).totalMicroseconds() / Timespan::MINUTES;
}
template <class t> asINT64 diff_seconds(t &first, t &second) {
	return make_diff_timespan(first, second).totalMicroseconds() / Timespan::SECONDS;
}
/**
 * The length of the year the given object is in, and how far into that year it is as a fraction of it. Used internally by diff_years.
*/
template <class t> Timespan::TimeDiff get_duration_of_year(t &dt) {
	return t(dt.year() + 1, 1, 1).utcTime() - t(dt.year(), 1, 1).utcTime();
}
template <class t> double time_since_year_start(t &dt) {
	return (dt.utcTime() - t(dt.year(), 1, 1).utcTime()) / (double)get_duration_of_year(dt);
}
/**
 * The given date and time moved to another year, February 29th becoming the 28th in a year that has none, as add_years() moves it.
 * Used internally by diff_years.
*/
template <class t> t date_in_year(t &dt, int year) {
	return t(year, dt.month(), min(dt.day(), DateTime::daysOfMonth(year, dt.month())), dt.hour(), dt.minute(), dt.second(), dt.millisecond(), dt.microsecond());
}
/**
 * The whole years from the earlier time to its last anniversary before the later one, plus the time since that anniversary as a fraction of a year, so that an anniversary gives a whole number: the fraction of the year both are in, or of either of two years of the same length, when the earlier time is no further into its year than the later one (as diff_years() always measured it there); otherwise the fraction of the year from that anniversary to the next.
*/
template <class t> double diff_years(t &first, t &second) {
	t *high, * low;
	if (first.utcTime() > second.utcTime()) {
		high = &first;
		low = &second;
	} else {
		high = &second;
		low = &first;
	}
	int years = high->year() - low->year();
	// Within one year, or between two years of the same length when the earlier time is no further into its year than the later one, the difference of how far each is into its year is the time since the last anniversary as a fraction of the year, which diff_years() gave and still gives. Only elsewhere did that go wrong: it took a year off and then added the difference instead of the rest of the year, or mixed fractions of years of different lengths, and missed whole numbers on anniversaries. There the anniversaries are counted below. (The year after 9999 can't be made, so a time in that year is always measured below.)
	if (high->year() < 9999 && get_duration_of_year(*low) == get_duration_of_year(*high)) {
		double delta = time_since_year_start(*low) - time_since_year_start(*high);
		if (years == 0 || delta <= 0)
			return years + abs(delta);
	}
	t anniversary = date_in_year(*low, low->year() + years);
	if (anniversary.utcTime() > high->utcTime())
		anniversary = date_in_year(*low, low->year() + --years);
	// The year after the last one there is, 9999, can't be made, so a year ending there is measured by the year before it instead.
	Timespan::TimeDiff year_length = anniversary.year() < 9999? date_in_year(*low, anniversary.year() + 1).utcTime() - anniversary.utcTime() : anniversary.utcTime() - date_in_year(*low, anniversary.year() - 1).utcTime();
	return years + (high->utcTime() - anniversary.utcTime()) / (double)year_length;
}
/**
 * Computes the difference between two dates in months.
*/
template <class t> asINT64 diff_months(t &first, t &second) {
	t *high, * low;
	if (first.utcTime() > second.utcTime()) {
		high = &first;
		low = &second;
	} else {
		high = &second;
		low = &first;
	}
	asINT64 months = (asINT64)(high->year() - low->year()) * 12 + high->month() - low->month();
	// The date that many months after the earlier one, its day kept up to the end of that month as add_months() keeps it, is the
	// anniversary the later date has to reach, as diff_years() measures years: compared day by day, the month add_months() gives from
	// January 31st (February 28th) wasn't counted, so diff_months() of the two was 0 where diff_years() counts February 29th to the
	// February 28th after it as a whole year.
	if (months > 0) {
		asINT64 total = asINT64(low->year()) * 12 + (low->month() - 1) + months;
		int year = int(total / 12), month = int(total % 12) + 1; // Never negative: the later date's year and month.
		t anniversary(year, month, min(low->day(), DateTime::daysOfMonth(year, month)), low->hour(), low->minute(), low->second(), low->millisecond(), low->microsecond());
		if (anniversary.utcTime() > high->utcTime())
			months--;
	}
	return months;
}
/**
 * Checks if the date held within the object is valid.
*/
template <class t> bool is_valid(t &dt) {
	return DateTime::isValid(dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second(), dt.millisecond(), dt.microsecond());
}
/**
 * Checks if the current year of the object is a leap year.
*/
template <class t> bool is_leap_year(t &dt) {
	return DateTime::isLeapYear(dt.year());
}

/**
 * Wrapper functions for DateTimeParser to handle empty strings
 * These are needed because Poco::DateTimeParser has a bug where it crashes on empty strings
 * instead of throwing an exception like it should.
 */
DateTime* parse_datetime_wrapper1(const std::string &fmt, const std::string &str, int& tzd) {
	if (str.empty()) {
		asGetActiveContext()->SetException("Cannot parse empty date/time string");
		return nullptr;
	}
	try {
		return angelscript_refcounted_factory<DateTime>(DateTimeParser::parse(fmt, str, tzd));
	} catch (const Poco::Exception& e) {
		asGetActiveContext()->SetException(e.displayText().c_str());
		return nullptr;
	}
}

DateTime* parse_datetime_wrapper2(const std::string &str, int& tzd) {
	if (str.empty()) {
		asGetActiveContext()->SetException("Cannot parse empty date/time string");
		return nullptr;
	}
	try {
		return angelscript_refcounted_factory<DateTime>(DateTimeParser::parse(str, tzd));
	} catch (const Poco::Exception& e) {
		asGetActiveContext()->SetException(e.displayText().c_str());
		return nullptr;
	}
}

/**
 * Registers the above extensions with Angelscript.
*/
#define register_add_units(x) engine->RegisterObjectMethod(classname.c_str(), "bool add_" #x "(int32 amount)", asFUNCTION(add_##x<t>), asCALL_CDECL_OBJFIRST);
#define register_diff_units(r, x) engine->RegisterObjectMethod(classname.c_str(), format(#r " diff_" #x "(const %s&in other)", classname).c_str(), asFUNCTION(diff_##x<t>), asCALL_CDECL_OBJFIRST);

template <class t> void register_date_time_extensions(asIScriptEngine *engine, std::string classname) {
	engine->RegisterObjectMethod(classname.c_str(), "string get_month_name() const property", asFUNCTION(get_month_name<t>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(classname.c_str(), "string get_weekday_name() const property", asFUNCTION(get_weekday_name<t>), asCALL_CDECL_OBJFIRST);
	register_add_units(days);
	register_add_units(hours);
	register_add_units(minutes);
	register_add_units(seconds);
	register_add_units(months);
	register_add_units(years);
	register_diff_units(int64, days);
	register_diff_units(int64, hours);
	register_diff_units(int64, minutes);
	register_diff_units(int64, seconds);
	register_diff_units(double, years);
	register_diff_units(int64, months);
	engine->RegisterObjectMethod(classname.c_str(), "bool get_valid() const property", asFUNCTION(is_valid<t>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(classname.c_str(), "bool get_leap_year()", asFUNCTION(is_leap_year<t>), asCALL_CDECL_OBJFIRST);
}
void RegisterScriptTimeGlobals(asIScriptEngine *engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_DATETIME);
	engine->RegisterGlobalFunction("int get_DATE_YEAR() property", asFUNCTION(get_date_year), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_DATE_MONTH() property", asFUNCTION(get_date_month), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_DATE_MONTH_NAME() property", asFUNCTION(get_date_month_name), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_DATE_DAY() property", asFUNCTION(get_date_day), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_DATE_WEEKDAY() property", asFUNCTION(get_date_weekday), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_DATE_WEEKDAY_NAME() property", asFUNCTION(get_date_weekday_name), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_TIME_HOUR() property", asFUNCTION(get_time_hour), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_TIME_MINUTE() property", asFUNCTION(get_time_minute), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_TIME_SECOND() property", asFUNCTION(get_time_second), asCALL_CDECL);
}

void RegisterScriptTimestuffCore(asIScriptEngine *engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_DATETIME);
	engine->RegisterGlobalFunction(_O("uint64 ticks(bool secure = false)"), asFUNCTION(ticks), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("uint64 secure_ticks()"), asFUNCTION(secure_ticks), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("uint64 microticks(bool secure = false)"), asFUNCTION(microticks), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("uint64 nanoticks()"), asFUNCTION(SDL_GetTicksNS), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("uint64 get_SYSTEM_PERFORMANCE_COUNTER() property"), asFUNCTION(SDL_GetPerformanceCounter), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("uint64 get_SYSTEM_PERFORMANCE_FREQUENCY() property"), asFUNCTION(SDL_GetPerformanceFrequency), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("void nanosleep(uint64 ns)"), asFUNCTION(SDL_DelayNS), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_OS);
	engine->RegisterGlobalFunction(_O("uint64 get_TIME_SYSTEM_RUNNING_MILLISECONDS() property"), asFUNCTION(system_running_milliseconds), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_TIMEZONE_BASE_OFFSET() property", asFUNCTION(Poco::Timezone::utcOffset), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_TIMEZONE_DST_OFFSET() property", asFUNCTIONPR(Poco::Timezone::dst, (), int), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_TIMEZONE_OFFSET() property", asFUNCTION(Poco::Timezone::tzd), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_TIMEZONE_NAME() property", asFUNCTION(Poco::Timezone::name), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_TIMEZONE_STANDARD_NAME() property", asFUNCTION(Poco::Timezone::standardName), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_TIMEZONE_DST_NAME() property", asFUNCTION(Poco::Timezone::dstName), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UNCLASSIFIED);
	engine->RegisterGlobalProperty(_O("bool speedhack_protection"), &speedhack_protection);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_TMRQ);
	int timer_queue_type_id = engine->RegisterObjectType(_O("timer_queue"), 0, asOBJ_REF | asOBJ_GC); // See timer_queue::enum_references().
	g_timer_queue_type = timer_queue_type_id >= 0 ? engine->GetTypeInfoById(timer_queue_type_id) : nullptr;
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_FACTORY, _O("timer_queue @q()"), asFUNCTION(timer_queue_factory), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_ADDREF, _O("void f()"), asMETHOD(timer_queue, add_ref), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_RELEASE, _O("void f()"), asMETHOD(timer_queue, release), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_GETREFCOUNT, _O("int f()"), asMETHOD(timer_queue, get_ref_count), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_SETGCFLAG, _O("void f()"), asMETHOD(timer_queue, set_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_GETGCFLAG, _O("bool f()"), asMETHOD(timer_queue, get_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_ENUMREFS, _O("void f(int&in)"), asMETHOD(timer_queue, enum_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer_queue"), asBEHAVE_RELEASEREFS, _O("void f(int&in)"), asMETHOD(timer_queue, release_all_references), asCALL_THISCALL);
	engine->RegisterFuncdef(_O("uint timer_callback(string timer_id, string user_data)"));
	engine->RegisterObjectMethod(_O("timer_queue"), _O("string get_failures() const property"), asMETHOD(timer_queue, get_failures), asCALL_THISCALL); // An accessor rather than the property it was, to read the text under its lock; q.failures reads as before.
	engine->RegisterObjectMethod(_O("timer_queue"), _O("void set(const string&in timer_id, timer_callback@ callback, const string&in callback_data, uint64 milliseconds, bool repeating = false)"), asMETHOD(timer_queue, set), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("void set(const string&in timer_id, timer_callback@ callback, uint64 milliseconds, bool repeating = false)"), asMETHOD(timer_queue, set_dataless), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("uint64 elapsed(const string&in timer_id) const"), asMETHOD(timer_queue, elapsed), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("uint64 timeout(const string&in timer_id) const"), asMETHOD(timer_queue, timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("bool exists(const string&in timer_id) const"), asMETHOD(timer_queue, exists), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("bool restart(const string&in timer_id)"), asMETHOD(timer_queue, restart), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("bool is_repeating(const string&in timer_id) const"), asMETHOD(timer_queue, is_repeating), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("bool set_timeout(const string&in timer_id, uint64 milliseconds, bool repeating = false)"), asMETHOD(timer_queue, set_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("bool delete(const string&in timer_id)"), asMETHOD(timer_queue, erase), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("void flush()"), asMETHOD(timer_queue, flush), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("void reset()"), asMETHOD(timer_queue, reset), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("string[]@ list_timers()"), asMETHOD(timer_queue, list_timers), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("uint size() const"), asMETHOD(timer_queue, size), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("bool loop(int max_timers = 0, int max_catchup_milliseconds = 100)"), asMETHOD(timer_queue, loop), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer_queue"), _O("uint64 ticks_to_next_event(uint64 max = 100) const"), asMETHOD(timer_queue, ticks_to_next_event), asCALL_THISCALL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_DATETIME);
	engine->RegisterObjectType(_O("timer"), 0, asOBJ_REF);
	engine->RegisterObjectBehaviour(_O("timer"), asBEHAVE_FACTORY, _O("timer@ t()"), asFUNCTION(timestuff_factory<timer>), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("timer"), asBEHAVE_FACTORY, _O("timer@ t(bool speedhack_protection)"), asFUNCTION((timestuff_factory<timer, bool>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("timer"), asBEHAVE_FACTORY, _O("timer@ t(int64 initial_elapsed, bool speedhack_protection = speedhack_protection)"), asFUNCTION((timestuff_factory<timer, int64_t, bool>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("timer"), asBEHAVE_FACTORY, _O("timer@ t(int64 initial_elapsed, uint64 accuracy, bool speedhack_protection = speedhack_protection)"), asFUNCTION((timestuff_factory<timer, int64_t, uint64_t, bool>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("timer"), asBEHAVE_ADDREF, _O("void f()"), asMETHOD(timer, duplicate), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("timer"), asBEHAVE_RELEASE, _O("void f()"), asMETHOD(timer, release), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("int64 get_elapsed() const property"), asMETHOD(timer, get_elapsed), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("void set_elapsed(int64 time_units) property"), asMETHOD(timer, force), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool has_elapsed(int64 time_units) const"), asMETHOD(timer, has_elapsed), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool tick(int64 time_units)"), asMETHOD(timer, tick), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("void force(int64 elapsed)"), asMETHOD(timer, force), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("void adjust(int64 mod_elapsed)"), asMETHOD(timer, adjust), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("void restart()"), asMETHOD(timer, restart), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool get_secure() const property"), asMETHOD(timer, get_secure), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("void set_secure(bool secure) property"), asMETHOD(timer, set_secure), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool get_paused() const property"), asMETHOD(timer, get_paused), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool get_running() const property"), asMETHOD(timer, get_running), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("void toggle_pause()"), asMETHOD(timer, toggle_pause), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool pause()"), asMETHOD(timer, pause), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool resume()"), asMETHOD(timer, resume), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("timer"), _O("bool set_paused(bool paused)"), asMETHOD(timer, set_paused), asCALL_THISCALL);
	engine->RegisterObjectProperty(_O("timer"), _O("uint64 accuracy"), asOFFSET(timer, accuracy));
	engine->RegisterGlobalProperty(_O("const int64 MICROSECONDS"), (void*)&TIMESPAN_MICROSECONDS);
	engine->RegisterGlobalProperty(_O("const int64 MILLISECONDS"), (void*)&Timespan::MILLISECONDS);
	engine->RegisterGlobalProperty(_O("const int64 SECONDS"), (void*)&Timespan::SECONDS);
	engine->RegisterGlobalProperty(_O("const int64 MINUTES"), (void*)&Timespan::MINUTES);
	engine->RegisterGlobalProperty(_O("const int64 HOURS"), (void*)&Timespan::HOURS);
	engine->RegisterGlobalProperty(_O("const int64 DAYS"), (void*)&Timespan::DAYS);
	engine->RegisterGlobalProperty(_O("uint64 timer_default_accuracy"), &timer_default_accuracy);
	angelscript_refcounted_register<LocalDateTime>(engine, "calendar");
	angelscript_refcounted_register<DateTime>(engine, "datetime");
	engine->RegisterObjectType("timespan", sizeof(Timespan), asOBJ_VALUE | asGetTypeTraits<Timespan>());
	engine->RegisterObjectType("timestamp", sizeof(Timestamp), asOBJ_VALUE | asGetTypeTraits<Timestamp>());
	engine->RegisterObjectBehaviour("timestamp", asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(timestuff_construct<Timestamp>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timestamp", asBEHAVE_CONSTRUCT, "void f(int64 microseconds)", asFUNCTION((timestuff_construct<Timestamp, Timestamp::TimeVal>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timestamp", asBEHAVE_CONSTRUCT, "void f(const timestamp&in other)", asFUNCTION(timestuff_copy_construct<Timestamp>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timestamp", asBEHAVE_DESTRUCT, "void f()", asFUNCTION(timestuff_destruct<Timestamp>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp& opAssign(const timestamp&in other)", asMETHODPR(Timestamp, operator=, (const Timestamp&), Timestamp&), asCALL_THISCALL);
	engine->RegisterObjectMethod("timestamp", "timestamp& opAssign(int64 microseconds)", asMETHODPR(Timestamp, operator=, (Int64), Timestamp&), asCALL_THISCALL);
	engine->RegisterObjectMethod("timestamp", "void update()", asMETHOD(Timestamp, update), asCALL_THISCALL);
	engine->RegisterObjectMethod("timestamp", "bool opEquals(const timestamp&in other) const", asMETHOD(Timestamp, operator==), asCALL_THISCALL);
	engine->RegisterObjectMethod("timestamp", "int opCmp(const timestamp&in other) const", asFUNCTION((timestuff_opCmp<Timestamp, const Timestamp&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp opAdd(int64 microseconds) const", asFUNCTION(timestamp_add), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp opAdd(const timespan&in value) const", asFUNCTION(timestamp_add_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp opSub(int64 microseconds) const", asFUNCTION(timestamp_sub), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp opSub(const timespan&in value) const", asFUNCTION(timestamp_sub_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "int64 opSub(const timestamp&in other) const", asFUNCTION(timestamp_diff), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp& opAddAssign(int64 microseconds)", asFUNCTION(timestamp_add_assign), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp& opAddAssign(const timespan&in value)", asFUNCTION(timestamp_add_assign_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp& opSubAssign(int64 microseconds)", asFUNCTION(timestamp_sub_assign), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "timestamp& opSubAssign(const timespan&in value)", asFUNCTION(timestamp_sub_assign_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "int64 get_UTC_time() const property", asFUNCTION(timestamp_utc_time), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "int64 get_elapsed() const property", asFUNCTION(timestamp_elapsed), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "bool has_elapsed(int64 microseconds) const", asFUNCTION(timestamp_has_elapsed), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timestamp", "int64 opImplConv() const", asMETHOD(Timestamp, raw), asCALL_THISCALL);
	engine->RegisterGlobalFunction("timestamp timestamp_from_UTC_time(int64 UTC)", asFUNCTION(timestamp_from_utc_time), asCALL_CDECL);
	engine->RegisterObjectBehaviour("timespan", asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(timestuff_construct<Timespan>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timespan", asBEHAVE_CONSTRUCT, "void f(int64 microseconds)", asFUNCTION((timestuff_construct<Timespan, Int64>)), asCALL_CDECL_OBJFIRST);
	// Taken as the script's int: as long, 8 bytes on 64-bit Linux, macOS, Android and iOS, a negative value arrived zero-extended
	// (timespan(-5, 0) was 4294967291 seconds) on x86-64, and with garbage in its upper half on 64-bit ARM.
	engine->RegisterObjectBehaviour("timespan", asBEHAVE_CONSTRUCT, "void f(int seconds, int microseconds)", asFUNCTION((timestuff_construct<Timespan, int, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timespan", asBEHAVE_CONSTRUCT, "void f(int days, int hours, int minutes, int seconds, int microseconds)", asFUNCTION(timespan_construct_parts), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timespan", asBEHAVE_CONSTRUCT, "void f(const timespan&in other)", asFUNCTION(timestuff_copy_construct<Timespan>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("timespan", asBEHAVE_DESTRUCT, "void f()", asFUNCTION(timestuff_destruct<Timespan>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan& opAssign(const timespan&in other)", asMETHODPR(Timespan, operator=, (const Timespan&), Timespan&), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "timespan& opAssign(int64 microseconds)", asMETHODPR(Timespan, operator=, (Int64), Timespan&), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "bool opEquals(const timespan&in other) const", asMETHODPR(Timespan, operator==, (const Timespan&) const, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "bool opEquals(int64 microseconds) const", asMETHODPR(Timespan, operator==, (Int64) const, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int opCmp(const timespan&in other) const", asFUNCTION((timestuff_opCmp<Timespan, const Timespan&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "int opCmp(int64 microseconds) const", asFUNCTION((timestuff_opCmp<Timespan, Int64>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan opAdd(int64 microseconds) const", asFUNCTION(timespan_add), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan opAdd(const timespan&in other) const", asFUNCTION(timespan_add_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan opSub(int64 microseconds) const", asFUNCTION(timespan_sub), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan opSub(const timespan&in other) const", asFUNCTION(timespan_sub_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan& opAddAssign(int64 microseconds)", asFUNCTION(timespan_add_assign), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan& opAddAssign(const timespan&in other)", asFUNCTION(timespan_add_assign_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan& opSubAssign(int64 microseconds)", asFUNCTION(timespan_sub_assign), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "timespan& opSubAssign(const timespan&in other)", asFUNCTION(timespan_sub_assign_span), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "int get_days() const property", asMETHOD(Timespan, days), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int get_hours() const property", asMETHOD(Timespan, hours), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int get_total_hours() const property", asFUNCTION(timespan_total_hours), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "int get_minutes() const property", asMETHOD(Timespan, minutes), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int get_total_minutes() const property", asFUNCTION(timespan_total_minutes), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "int get_seconds() const property", asMETHOD(Timespan, seconds), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int get_total_seconds() const property", asFUNCTION(timespan_total_seconds), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "int get_milliseconds() const property", asMETHOD(Timespan, milliseconds), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int64 get_total_milliseconds() const property", asMETHOD(Timespan, totalMilliseconds), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int get_microseconds() const property", asMETHOD(Timespan, microseconds), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int get_useconds() const property", asMETHOD(Timespan, useconds), asCALL_THISCALL);
	engine->RegisterObjectMethod("timespan", "int64 get_total_microseconds() const property", asMETHOD(Timespan, totalMicroseconds), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("datetime", asBEHAVE_FACTORY, "datetime@ f()", asFUNCTION(angelscript_refcounted_factory<DateTime>), asCALL_CDECL);
	engine->RegisterObjectBehaviour("datetime", asBEHAVE_FACTORY, "datetime@ f(const timestamp&in timestamp)", asFUNCTION(datetime_from_timestamp), asCALL_CDECL);
	engine->RegisterObjectBehaviour("datetime", asBEHAVE_FACTORY, "datetime@ f(double julian_day)", asFUNCTION((angelscript_refcounted_factory<DateTime, double>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour("datetime", asBEHAVE_FACTORY, "datetime@ f(int year, int month, int day, int hour = 0, int minute = 0, int second = 0, int millisecond = 0, int microsecond = 0)", asFUNCTION(date_time_factory<DateTime>), asCALL_CDECL);
	engine->RegisterObjectBehaviour("datetime", asBEHAVE_FACTORY, "datetime@ f(const datetime&in other)", asFUNCTION((angelscript_refcounted_factory<DateTime, const DateTime&>)), asCALL_CDECL);
	engine->RegisterObjectMethod("datetime", "datetime& opAssign(const datetime&in other)", asMETHODPR(DateTime, operator=, (const DateTime&), DateTime&), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "datetime& opAssign(const timestamp&in value)", asFUNCTION(date_time_assign_timestamp<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "datetime& opAssign(double julian_day)", asMETHODPR(DateTime, operator=, (double), DateTime&), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "datetime& set(int year, int month, int day, int hour = 0, int minute = 0, int second = 0, int millisecond = 0, int microsecond = 0)", asFUNCTION(date_time_set<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "int get_year() const property", asMETHOD(DateTime, year), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_yearday() const property", asMETHOD(DateTime, dayOfYear), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_month() const property", asMETHOD(DateTime, month), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int week(int first_day_of_week = 1) const", asFUNCTION(date_time_week<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "int get_weekday() const property", asFUNCTION(date_time_weekday<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "int get_day() const property", asMETHOD(DateTime, day), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_hour() const property", asMETHOD(DateTime, hour), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_hour12() const property", asMETHOD(DateTime, hourAMPM), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "bool get_AM() const property", asMETHOD(DateTime, isAM), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "bool get_PM() const property", asMETHOD(DateTime, isPM), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_minute() const property", asMETHOD(DateTime, minute), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_second() const property", asMETHOD(DateTime, second), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_millisecond() const property", asMETHOD(DateTime, millisecond), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int get_microsecond() const property", asMETHOD(DateTime, microsecond), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "double get_julian_day() const property", asMETHOD(DateTime, julianDay), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "timestamp get_timestamp() const property", asMETHOD(DateTime, timestamp), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int64 get_UTC_time() const property", asMETHOD(DateTime, utcTime), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "bool opEquals(const datetime&in other) const", asMETHOD(DateTime, operator==), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "int opCmp(const datetime&in other) const", asFUNCTION((timestuff_opCmp<DateTime, const DateTime&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "datetime@ opAdd(const timespan&in value) const", asFUNCTION(date_time_add_span<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "datetime@ opSub(const timespan&in value) const", asFUNCTION(date_time_sub_span<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "timespan opSub(const datetime&in other) const", asMETHODPR(DateTime, operator-, (const DateTime&) const, Timespan), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "datetime& opAddAssign(const timespan&in value)", asFUNCTION(date_time_add_assign_span<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "datetime& opSubAssign(const timespan&in value)", asFUNCTION(date_time_sub_assign_span<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "void make_UTC(int timezone_offset)", asMETHOD(DateTime, makeUTC), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "void make_local(int timezone_offset)", asMETHOD(DateTime, makeLocal), asCALL_THISCALL);
	engine->RegisterObjectMethod("datetime", "void reset()", asFUNCTION(timestuff_reset<DateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("bool datetime_is_leap_year(int year)", asFUNCTION(DateTime::isLeapYear), asCALL_CDECL);
	engine->RegisterGlobalFunction("int datetime_days_of_month(int year, int month)", asFUNCTION(DateTime::daysOfMonth), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool datetime_is_valid(int year, int month, int day, int hour = 0, int minute = 0, int second = 0, int millisecond = 0, int microsecond = 0)", asFUNCTION(DateTime::isValid), asCALL_CDECL);
	engine->RegisterObjectBehaviour("calendar", asBEHAVE_FACTORY, "calendar@ f()", asFUNCTION(angelscript_refcounted_factory<LocalDateTime>), asCALL_CDECL);
	engine->RegisterObjectBehaviour("calendar", asBEHAVE_FACTORY, "calendar@ f(double julian_day)", asFUNCTION(calendar_from_julian), asCALL_CDECL);
	engine->RegisterObjectBehaviour("calendar", asBEHAVE_FACTORY, "calendar@ f(int year, int month, int day, int hour = 0, int minute = 0, int second = 0, int millisecond = 0, int microsecond = 0)", asFUNCTION(date_time_factory<LocalDateTime>), asCALL_CDECL);
	engine->RegisterObjectBehaviour("calendar", asBEHAVE_FACTORY, "calendar@ f(const datetime&in value)", asFUNCTION(calendar_from_datetime), asCALL_CDECL);
	engine->RegisterObjectBehaviour("calendar", asBEHAVE_FACTORY, "calendar@ f(const calendar&in other)", asFUNCTION((angelscript_refcounted_factory<LocalDateTime, const LocalDateTime&>)), asCALL_CDECL);
	engine->RegisterObjectMethod("calendar", "calendar& opAssign(const calendar&in other)", asMETHODPR(LocalDateTime, operator=, (const LocalDateTime&), LocalDateTime&), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "calendar& opAssign(const timestamp&in value)", asFUNCTION(date_time_assign_timestamp<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "calendar& opAssign(double julian_day)", asFUNCTION(calendar_assign_julian), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "calendar& set(int year, int month, int day, int hour = 0, int minute = 0, int second = 0, int millisecond = 0, int microsecond = 0)", asFUNCTION(date_time_set<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "int get_year() const property", asMETHOD(LocalDateTime, year), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_yearday() const property", asMETHOD(LocalDateTime, dayOfYear), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_month() const property", asMETHOD(LocalDateTime, month), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int week(int first_day_of_week = 1) const", asFUNCTION(date_time_week<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "int get_weekday() const property", asFUNCTION(date_time_weekday<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "int get_day() const property", asMETHOD(LocalDateTime, day), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_hour() const property", asMETHOD(LocalDateTime, hour), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_hour12() const property", asMETHOD(LocalDateTime, hourAMPM), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "bool get_AM() const property", asMETHOD(LocalDateTime, isAM), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "bool get_PM() const property", asMETHOD(LocalDateTime, isPM), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_minute() const property", asMETHOD(LocalDateTime, minute), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_second() const property", asMETHOD(LocalDateTime, second), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_millisecond() const property", asMETHOD(LocalDateTime, millisecond), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_microsecond() const property", asMETHOD(LocalDateTime, microsecond), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "double get_julian_day() const property", asMETHOD(LocalDateTime, julianDay), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int get_tzd() const property", asMETHOD(LocalDateTime, tzd), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "datetime@ get_UTC() const property", asFUNCTION(calendar_get_utc), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "timestamp get_timestamp() const property", asMETHOD(LocalDateTime, timestamp), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int64 get_UTC_time() const property", asMETHOD(LocalDateTime, utcTime), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "bool opEquals(const calendar&in other) const", asMETHOD(LocalDateTime, operator==), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "int opCmp(const calendar&in other) const", asFUNCTION((timestuff_opCmp<LocalDateTime, const LocalDateTime&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "calendar@ opAdd(const timespan&in value) const", asFUNCTION(date_time_add_span<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "calendar@ opSub(const timespan&in value) const", asFUNCTION(date_time_sub_span<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "timespan opSub(const calendar&in other) const", asMETHODPR(LocalDateTime, operator-, (const LocalDateTime&) const, Timespan), asCALL_THISCALL);
	engine->RegisterObjectMethod("calendar", "calendar& opAddAssign(const timespan&in value)", asFUNCTION(date_time_add_assign_span<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "calendar& opSubAssign(const timespan&in value)", asFUNCTION(date_time_sub_assign_span<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "void reset()", asFUNCTION(timestuff_reset<LocalDateTime>), asCALL_CDECL_OBJFIRST);
	register_date_time_extensions<LocalDateTime>(engine, "calendar");
	register_date_time_extensions<DateTime>(engine, "datetime");
	engine->RegisterObjectMethod("timestamp", "string format(const string&in fmt, int tzd = 0xffff)", asFUNCTION(timestamp_format), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("datetime", "string format(const string&in fmt, int tzd = 0xffff)", asFUNCTION(datetime_format), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("calendar", "string format(const string&in fmt)", asFUNCTION(calendar_format), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("timespan", "string format(const string&in fmt = \"%dd %H:%M:%S.%i\")", asFUNCTIONPR(DateTimeFormatter::format, (const Timespan&, const std::string&), std::string), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("datetime@ parse_datetime(const string&in fmt, const string&in str, int& tzd)", asFUNCTION(parse_datetime_wrapper1), asCALL_CDECL);
	engine->RegisterGlobalFunction("datetime@ parse_datetime(const string&in str, int& tzd)", asFUNCTION(parse_datetime_wrapper2), asCALL_CDECL);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_ISO8601", (void*)&DateTimeFormat::ISO8601_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_ISO8601_FRAC", (void*)&DateTimeFormat::ISO8601_FRAC_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_ISO8601", (void*)&DateTimeFormat::ISO8601_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_RFC822", (void*)&DateTimeFormat::RFC822_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_RFC822", (void*)&DateTimeFormat::RFC822_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_RFC1123", (void*)&DateTimeFormat::RFC1123_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_RFC1123", (void*)&DateTimeFormat::RFC1123_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_RFC850", (void*)&DateTimeFormat::RFC850_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_RFC850", (void*)&DateTimeFormat::RFC850_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_RFC1036", (void*)&DateTimeFormat::RFC1036_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_RFC1036", (void*)&DateTimeFormat::RFC1036_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_HTTP", (void*)&DateTimeFormat::HTTP_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_HTTP", (void*)&DateTimeFormat::HTTP_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_ASCTIME", (void*)&DateTimeFormat::ASCTIME_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_ASCTIME", (void*)&DateTimeFormat::ASCTIME_REGEX);
	engine->RegisterGlobalProperty("const string DATE_TIME_FORMAT_SORTABLE", (void*)&DateTimeFormat::SORTABLE_FORMAT);
	engine->RegisterGlobalProperty("const string DATE_TIME_REGEX_SORTABLE", (void*)&DateTimeFormat::SORTABLE_REGEX);
	engine->RegisterGlobalFunction("bool datetime_is_valid_format_string(const string&in fmt)", asFUNCTION(DateTimeFormat::hasFormat), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool datetime_is_valid_format(const string&in datetime)", asFUNCTION(DateTimeFormat::isValid), asCALL_CDECL);
}

void RegisterScriptTimestuff(asIScriptEngine *engine) {
	RegisterScriptTimestuffCore(engine);
	RegisterScriptTimeGlobals(engine);
}
