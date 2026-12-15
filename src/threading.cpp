/* threading.cpp - code for wrapping threads and multithreading primatives (usually from Poco)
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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <Poco/Event.h>
#include <Poco/Format.h>
#include <Poco/Mutex.h>
#include <Poco/NamedMutex.h>
#include <Poco/RefCountedObject.h>
#include <Poco/Runnable.h>
#include <Poco/ScopedLock.h>
#include <Poco/Thread.h>
#include <Poco/ThreadPool.h>
#include <angelscript.h>
#include <scriptdictionary.h>
#include <scripthelper.h>
#include <obfuscate.h>
#include "nvgt.h"
#include "pocostuff.h"
#include "scriptstuff.h"
#include "threading.h"
#ifdef __ANDROID__
	#include <unistd.h> // gettid
#endif
using namespace Poco;

bool thread_is_main();
#ifdef __APPLE__
void apple_run_main_loop_once(); // apple.mm
#endif
bool script_thread_aborting(); // Also wait() in UI.cpp.
// A script's wait that nothing may ever end, for the time it lasts. exit() called on a script thread aborts what the main thread executes,
// which the main thread only acts on once a wait it is in ends: while it waited for an event, a thread, an async call or a pool that
// never came, the program never ended. The same goes for what a script thread executes once the script is over (see
// script_threads_stop()). ended() is true from then on, and the wait returns; the script doesn't see it return, as its context is
// aborted. A wait begun after that, by a destructor the abort runs, lasts until what it waits for comes, as before. Declared in threading.h,
// for the waits of other files (a child process, a network request).
script_wait::script_wait() : main(thread_is_main()), exits(main ? script_exit_count() : 0), aborting(!main && script_thread_aborting()) {}
bool script_wait::ended() {
	if (main ? script_exit_count() == exits : aborting || !script_thread_aborting()) return false;
	if (asIScriptContext* ctx = asGetActiveContext()) ctx->Abort();
	return true;
}
long script_wait::slice() const {
	#ifdef __APPLE__
	if (main) return 10; // See event_wait_main().
	#endif
	return main ? 20 : 100;
}
// Waits up to ms (for ever when ms is negative) for event, returning whether it was set; see script_wait for when it isn't although ms is
// negative (or that long hasn't passed). On Apple platforms the main thread runs the main run loop between the slices it waits in, see
// apple_run_main_loop_once(): a script thread's alert() there waits for the main thread to run it.
static bool event_wait_main(Event& event, long long ms, bool* ended = nullptr) {
	script_wait wait;
	auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms < 0 ? 0 : ms);
	for (;;) {
		long slice = wait.slice();
		if (ms >= 0) {
			auto now = std::chrono::steady_clock::now();
			long long left = now < until ? std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count() : 0;
			if (left < slice) slice = long(left);
		}
		if (event.tryWait(slice)) return true;
		if (ms >= 0 && std::chrono::steady_clock::now() >= until) return false;
		if (wait.ended()) {
			if (ended) *ended = true;
			return false;
		}
		#ifdef __APPLE__
		if (thread_is_main()) apple_run_main_loop_once();
		#endif
	}
}

// A number, bool or enum given to async for a parameter of another of those types, converted by its value. It was passed by its size: an int for a float parameter arrived as the bits of the int (5 as 7e-45), an int64 for a double and a float for an int likewise, and a value of another size was refused. A number converts as a direct call converts it, a bool to 1 or 0, and to a bool any value but 0 is true; an enum is read and written as its underlying type (enum E : int8 is one byte). Returns false for a type that isn't one of these.
static asINT64 real_to_int64(double d) {
	if (d != d) return 0;
	if (d >= 9223372036854775807.0) return INT64_MAX;
	if (d <= -9223372036854775808.0) return INT64_MIN;
	return asINT64(d);
}
static int enum_underlying_type(asIScriptEngine* engine, int type) {
	if (type <= asTYPEID_DOUBLE || (type & asTYPEID_MASK_OBJECT)) return type;
	asITypeInfo* ti = engine->GetTypeInfoById(type);
	return ti ? ti->GetUnderlyingTypeId() : asTYPEID_INT32;
}
static bool convert_number(asIScriptEngine* engine, int from_type, const void* from, int to_type, void* to) {
	from_type = enum_underlying_type(engine, from_type);
	to_type = enum_underlying_type(engine, to_type);
	asINT64 i = 0;
	double d = 0;
	bool real = false;
	switch (from_type) {
		case asTYPEID_BOOL: i = *(const asBYTE*)from ? 1 : 0; break;
		case asTYPEID_INT8: i = *(const asINT8*)from; break;
		case asTYPEID_INT16: i = *(const asINT16*)from; break;
		case asTYPEID_INT32: i = *(const int*)from; break;
		case asTYPEID_INT64: i = *(const asINT64*)from; break;
		case asTYPEID_UINT8: i = *(const asBYTE*)from; break;
		case asTYPEID_UINT16: i = *(const asWORD*)from; break;
		case asTYPEID_UINT32: i = *(const asDWORD*)from; break;
		case asTYPEID_UINT64: i = asINT64(*(const asQWORD*)from); break;
		case asTYPEID_FLOAT: d = *(const float*)from; real = true; break;
		case asTYPEID_DOUBLE: d = *(const double*)from; real = true; break;
		default: return false;
	}
	if (to_type == asTYPEID_BOOL) {
		*(asBYTE*)to = (real ? d != 0 : i != 0) ? 1 : 0;
		return true;
	}
	// A uint64 holds the reals from 2^63 up to 2^64, beyond an int64: they were clamped to 2^63 - 1 (1e19 arrived as 9223372036854775807, while a direct call passes 10000000000000000000).
	if (real && to_type == asTYPEID_UINT64 && d >= 9223372036854775808.0) i = asINT64(d < 18446744073709551616.0 ? asQWORD(d) : ~asQWORD(0));
	else if (real && to_type != asTYPEID_FLOAT && to_type != asTYPEID_DOUBLE) i = real_to_int64(d);
	switch (to_type) {
		case asTYPEID_INT8: *(asINT8*)to = asINT8(i); break;
		case asTYPEID_INT16: *(asINT16*)to = asINT16(i); break;
		case asTYPEID_INT32: *(int*)to = int(i); break;
		case asTYPEID_INT64: *(asINT64*)to = i; break;
		case asTYPEID_UINT8: *(asBYTE*)to = asBYTE(i); break;
		case asTYPEID_UINT16: *(asWORD*)to = asWORD(i); break;
		case asTYPEID_UINT32: *(asDWORD*)to = asDWORD(i); break;
		case asTYPEID_UINT64: *(asQWORD*)to = asQWORD(i); break;
		case asTYPEID_FLOAT: *(float*)to = real ? float(d) : from_type == asTYPEID_UINT64 ? float(asQWORD(i)) : float(i); break;
		case asTYPEID_DOUBLE: *(double*)to = real ? d : from_type == asTYPEID_UINT64 ? double(asQWORD(i)) : double(i); break;
		default: return false;
	}
	return true;
}

// Raises the failure to set up an async call's argument on the calling context, unless setting it up raised an exception of its own there:
// a script class's constructor, copy constructor or opAssign (making the object, or assigning a default value to it) runs as a nested
// call on that context, and AngelScript forwards its exception to it with its own text and line, which say why (this text, raised over
// it, said only which argument).
static void async_arg_failed(asIScriptContext* aCtx, const std::string& text) {
	if (aCtx->GetState() != asEXECUTION_EXCEPTION)
		aCtx->SetException(text.c_str());
}

// From the first thread the script starts on, its threads can read and replace the same handles at once: AngelScript's handle
// safety (asSetScriptHandleSafety, port patch fix-handle-use-across-threads) makes each handle copy one step against a
// replacement on another thread, and holds the object a method or property is used through for that use. Without it, a thread
// calling a method through a handle (an array element, a global, a member) that another thread replaced at that moment used or
// added a reference to an object the replacement had just freed (crashes in CallInterfaceMethod), and two threads replacing the
// same handle both released the old object (a thread object destroyed twice). It is turned on by the thread starting the other
// one, before that one runs, and stays on; AngelScript also turns it on when a thread nothing announced (a plugin's) runs script
// while another does. A script that never starts a thread runs without it, as before.
static void script_threads_begin() {
	asSetScriptHandleSafety(true);
}

// The thread objects NVGT makes for the script: a script's thread objects, and the thread an async call gets when it isn't given a pool. script_thread_current tells them from the Thread object Poco keeps for any other thread by this list. It told them apart by angelscript_refcounted_get's magic word, read 8 bytes before the object: memory belonging to whatever holds Poco's object (in a pool's thread, the end of its name string, which libstdc++ never writes for a name of 16 or more characters), so a 0x1234abcd left there by freed memory made thread_current hand Poco's object to the script as one it could hold and release.
static std::mutex& script_threads_mutex() {
	static auto* m = new std::mutex; // Never destroyed, like pool_links_mutex below.
	return *m;
}
static std::unordered_set<Thread*>& script_threads() {
	static auto* s = new std::unordered_set<Thread*>;
	return *s;
}
template <typename... A> static Thread* script_thread_new(A... args) {
	Thread* thread = angelscript_refcounted_factory<Thread>(args...);
	try {
		std::lock_guard<std::mutex> lock(script_threads_mutex());
		script_threads().insert(thread);
	} catch (...) {
		angelscript_refcounted_release<Thread>(thread);
		throw;
	}
	return thread;
}
static bool is_script_thread(Thread* thread) {
	std::lock_guard<std::mutex> lock(script_threads_mutex());
	return script_threads().count(thread) != 0;
}
static void thread_release(Thread* thread);
// The script engine was shut down at the end of the program with script threads still running (a worker the script never stopped, or one in
// the middle of its work when exit() was called or main() returned): they went on running the bytecode, calling the functions and using the
// global variables that had just been freed, and the program crashed as it ended, on Android, where the process lives on after the script, as
// good as always. Each run of a script thread (a thread object's, a thread_pool's and an async call's) is counted here from before it takes a
// context until it has let go of everything of the engine's. Once the script's module is discarded, so that its destructors still find the
// threads they end in order, script_threads_stop() aborts what the runs left execute and gives them a moment to end; and the engine is shut
// down only when none is left (script_threads_release_engine()), one in a long call or waiting for something for ever keeps it as it is.
class script_thread_run;
class script_runnable;
struct script_thread_runs {
	std::mutex mutex;
	std::condition_variable ended;
	script_thread_run* first = nullptr;
	std::unordered_map<ThreadPool*, std::unordered_set<script_runnable*>> started; // The tasks given to each thread_pool that its threads have yet to begin, see pool_tasks_begin().
	std::chrono::steady_clock::time_point pools_until{}; // Until when the thread_pools let go of at the program's end wait for their tasks, see pool_tasks_end().
	bool ending = false; // The script is over and its module is being discarded.
	bool stopping = false; // Nothing more is executed.
	bool waited = false; // script_threads_stop() waited its time out before.
	bool engine_gone = false;
};
static script_thread_runs& script_thread_runs_state() {
	static auto* state = new script_thread_runs; // Never destroyed: a run can end during static destruction.
	return *state;
}
// Made as the program starts: a script that started no thread first asked for it in script_threads_stop() at the program's end,
// and with no memory left then (a script that ended on running out of it) the bad_alloc ended the program.
[[maybe_unused]] static const bool script_thread_runs_made = (script_thread_runs_state(), true);
class script_thread_run;
static thread_local script_thread_run* t_script_thread_run = nullptr; // This thread's.
class script_thread_run {
	asIScriptContext* ctx = nullptr; // What it executes now.
	ThreadPool* pool; // The thread_pool it is a task of, null for another thread and once the pool has let go of the task.
	std::atomic<bool> aborting{false}; // What it executes is being aborted, see script_wait.
	script_thread_run* previous = nullptr;
	script_thread_run* next = nullptr;
	bool counted;
	friend bool script_threads_stop();
	friend bool pool_has_tasks(ThreadPool* pool);
	friend bool pool_tasks_end(ThreadPool* pool);
	friend void pool_tasks_forget(ThreadPool* pool);
	friend void pool_join_all(ThreadPool* pool);
	friend bool pool_owns_run(ThreadPool* pool, script_thread_run* run);
	friend bool script_thread_aborting();
public:
	script_thread_run(ThreadPool* pool = nullptr, script_runnable* task = nullptr) : pool(pool) {
		script_thread_runs& runs = script_thread_runs_state();
		std::lock_guard<std::mutex> lock(runs.mutex);
		if (pool) {
			auto it = runs.started.find(pool);
			if (it != runs.started.end() && it->second.erase(task) && it->second.empty()) {
				runs.started.erase(it);
				runs.ended.notify_all();
			}
		}
		counted = !runs.engine_gone;
		if (!counted) return;
		t_script_thread_run = this;
		next = runs.first;
		if (next) next->previous = this;
		runs.first = this;
	}
	~script_thread_run() {
		if (!counted) return;
		t_script_thread_run = nullptr;
		script_thread_runs& runs = script_thread_runs_state();
		std::lock_guard<std::mutex> lock(runs.mutex);
		(previous ? previous->next : runs.first) = next;
		if (next) next->previous = previous;
		runs.ended.notify_all();
	}
	script_thread_run(const script_thread_run&) = delete;
	script_thread_run& operator=(const script_thread_run&) = delete;
	bool engine_alive() const { return counted; } // False when the run began after the engine was shut down, which it must not touch.
	int execute(asIScriptContext* context) {
		script_thread_runs& runs = script_thread_runs_state();
		{
			std::lock_guard<std::mutex> lock(runs.mutex);
			if (runs.stopping) return asEXECUTION_ABORTED;
			ctx = context;
		}
		int result = context->Execute();
		std::lock_guard<std::mutex> lock(runs.mutex);
		ctx = nullptr;
		return result;
	}
};
bool script_thread_aborting() { return t_script_thread_run && t_script_thread_run->aborting; }
// Waits until ready(), which is called with the runs' lock held, returns true, at most until the given time, and returns whether it did.
template <class F> static bool script_thread_runs_wait(std::unique_lock<std::mutex>& lock, std::chrono::steady_clock::time_point until, F ready) {
	script_thread_runs& runs = script_thread_runs_state();
	while (!ready()) {
		if (std::chrono::steady_clock::now() >= until) return false;
		#ifdef __APPLE__
		if (thread_is_main()) { // See event_wait_main().
			lock.unlock();
			apple_run_main_loop_once();
			lock.lock();
			if (ready()) break;
		}
		#endif
		runs.ended.wait_for(lock, std::chrono::milliseconds(10));
	}
	return true;
}
// Whether every run has ended, waiting for it at most a quarter of a second in all.
bool script_threads_stop() {
	script_thread_runs& runs = script_thread_runs_state();
	std::unique_lock<std::mutex> lock(runs.mutex);
	runs.stopping = true;
	auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(runs.waited ? 0 : 250);
	bool all_ended = script_thread_runs_wait(lock, until, [&runs] {
		// Again each time: an abort made just before the context starts executing, or while it calls back into the script, can be dropped.
		for (script_thread_run* run = runs.first; run; run = run->next) {
			run->aborting = true;
			if (run->ctx) run->ctx->Abort();
		}
		return !runs.first;
	});
	if (!all_ended) runs.waited = true;
	return all_ended;
}
// The script's module is about to be discarded, see pool_tasks_end().
void script_threads_ending() {
	script_thread_runs& runs = script_thread_runs_state();
	std::lock_guard<std::mutex> lock(runs.mutex);
	runs.ending = true;
}
static bool script_threads_are_ending() {
	script_thread_runs& runs = script_thread_runs_state();
	std::lock_guard<std::mutex> lock(runs.mutex);
	return runs.ending || g_shutting_down;
}
// From here on no run touches the engine when true: one that still begins finds it gone.
bool script_threads_release_engine() {
	script_thread_runs& runs = script_thread_runs_state();
	std::lock_guard<std::mutex> lock(runs.mutex);
	runs.stopping = true;
	if (!runs.first) runs.engine_gone = true;
	return runs.engine_gone;
}

// A thread object can be started on one script thread while another joins it (join(), join(ms)) or asks whether it runs. Poco's Thread
// isn't made for that: its join, once the run has ended, closes the handle of the thread it reads again then and clears it, which by
// then can be the handle of the run another thread has just started; the next start() found the thread not running and started a
// second one on the same object, and the program ended (a fast fail on Windows) or crashed. Each thread object NVGT makes for a script
// has this: the start, the clean up of an ended run and the running check take the lock, and a join waits for the run's end on the
// event, which the run sets as it ends, outside the lock (a start meanwhile waits only for that clean up). Kept until the object goes.
struct script_thread_life {
	std::mutex lock;
	Event finished{Event::EVENT_MANUALRESET};
	unsigned long long starts = 0; // The runs thread_begin() has started, under the lock: see the failed start there.
	script_thread_life() { finished.set(); } // A thread never started has no run to wait for.
};
// The failed starts this thread is letting go of, innermost first (see thread_begin()): the thread object's life and the start that failed.
struct script_thread_discard_mark {
	script_thread_life* life;
	unsigned long long start;
	const script_thread_discard_mark* outer;
};
static thread_local const script_thread_discard_mark* script_thread_discarding = nullptr;
static const script_thread_discard_mark* script_thread_discard_mark_of(script_thread_life* life) {
	for (const script_thread_discard_mark* m = script_thread_discarding; m; m = m->outer)
		if (m->life == life) return m;
	return nullptr;
}
static std::mutex& script_thread_lives_mutex() {
	static auto* m = new std::mutex; // Never destroyed, like script_threads_mutex.
	return *m;
}
static std::unordered_map<Thread*, std::shared_ptr<script_thread_life>>& script_thread_lives() {
	static auto* m = new std::unordered_map<Thread*, std::shared_ptr<script_thread_life>>;
	return *m;
}
static std::shared_ptr<script_thread_life> script_thread_life_of(Thread* thread) {
	std::lock_guard<std::mutex> lock(script_thread_lives_mutex());
	std::shared_ptr<script_thread_life>& life = script_thread_lives()[thread];
	if (!life) life = std::make_shared<script_thread_life>();
	return life;
}

// We'll put the code for the highest level of nvgt's multithreading support on the top this time. This allows an nvgt user to write a line of code such as async<string> result(url_get, "https://nvgt.dev"); and after result.try_wait(ms) returns true, user can fetch result with result.value or opImplCast.
class async_result : public RefCountedObject, public Runnable {
	void* value;
	asITypeInfo* subtype;
	int subtypeid;
	Thread* task; // A pointer instead of a direct object because if an async_result object is created from a thread pool or has not yet been set up, a specific thread will not exist for it.
	std::shared_ptr<script_thread_life> task_life; // task's, whose run ends with this call's: a script can join it (thread_current in the function), see script_thread_life.
	asIScriptContext* ctx; // The angelscript context used to call the function asynchronously, stored as a property because we need to pass it between functions in this class without arguments.
	std::vector<std::pair<void*, asITypeInfo*>> value_args; // Value typed arguments must be copied before being passed to the destination function on another thread, this is because such arguments reside on the stack and so they would otherwise get destroyed when the async_result::call method unwinds but well before the destination function returns. Store pointers to such copied arguments here so they can be released later. Objects made for reference parameters (a default value) and objects passed by handle to a reference parameter, which the caller can let go of before the function runs, are held here too (a list, as the same object can be passed twice).
	std::vector<asQWORD> ref_values; // The values whose addresses reference parameters of primitive or handle types are given (8 bytes hold any primitive or a handle), sized once in call() so that the addresses stay valid until the function has run.
	std::vector<std::pair<void**, asITypeInfo*>> ref_handles; // The handles held in ref_values, released (whatever the function left there) once the call is over.
	std::string exception; // Set to an exception string if an exception is thrown from within the async function call.
	bool returns_reference; // The function returns a reference (int& f()), whose value run() reads through it.
	// The function finished and its result was taken. An empty exception string was the only sign of success, so an execution that ended in an exception whose message is empty (throw("")), or a result whose copy failed, read as a success: failed was false and the value was read from a null pointer.
	bool succeeded;
public:
	std::shared_ptr<Event> progress; // Public so that some functions in this object can be called directly from Angelscript such as wait and tryWait. Shared, as run() signals it after letting go of this object (see there).
	// The object holds its type: AngelScript frees a template instance with the last module that uses it, whatever objects of it are left (async<C@> of a class C of a module built at run time is that module's alone), and the call's own thread lets go of this object after it returned the context, which was all that kept that module, so a discard of the module and a collection on another thread in between left the destructor reading the freed type.
	async_result(asITypeInfo* t) : value(nullptr), subtype(t), subtypeid(subtype->GetSubTypeId()), progress(std::make_shared<Event>(Event::EVENT_MANUALRESET)), task(nullptr), ctx(nullptr), returns_reference(false), succeeded(false) { subtype->AddRef(); }
	~async_result() {
		release_value_args();
		if (value) {
			if (subtypeid & asTYPEID_MASK_OBJECT) subtype->GetEngine()->ReleaseScriptObject(*(void**)value, subtype->GetSubType());
			free(value);
		}
		// Last: run() can drop the last reference on the call's own thread, where the releases above can run script destructors, and thread_current there gave this object after it was freed.
		if (task) thread_release(task);
		subtype->Release();
	}
	void* get_value() {
		if (!ctx) throw NullValueException("Object not initialized");
		if (!event_wait_main(*progress, -1)) return nullptr; // See script_wait: the script is ending, and doesn't use it.
		if (!succeeded) throw Exception(exception);
		if ((subtypeid & asTYPEID_MASK_OBJECT) && !(subtypeid & asTYPEID_OBJHANDLE))
			return *(void**)value;
		else return value;
	}
	std::string get_exception() { return progress->tryWait(0) ? exception : ""; }
	void wait() {
		if (!ctx) throw NullValueException("Object not initialized");
		event_wait_main(*progress, -1); // see there
	}
	bool call(asIScriptGeneric* gen, ThreadPool* pool = nullptr) {
		asIScriptContext* aCtx = asGetActiveContext();
		asIScriptEngine* engine = aCtx->GetEngine();
		asIScriptFunction* func;
		int func_typeid = gen->GetArgTypeId(1);
		asITypeInfo* func_type = engine->GetTypeInfoById(func_typeid);
		if (!func_type || !(func_type->GetFlags() & asOBJ_FUNCDEF)) {
			aCtx->SetException("First argument to async must be a callable function");
			return false;
		}
		if (func_typeid & asTYPEID_OBJHANDLE) func = *(asIScriptFunction**)gen->GetArgAddress(1);
		else func = (asIScriptFunction*)gen->GetArgAddress(1);
		if (!func) {
			aCtx->SetException("Cannot call a null function asynchronously");
			return false;
		}
		asDWORD return_flags = 0;
		if (func->GetReturnTypeId(&return_flags) != subtypeid) {
			aCtx->SetException(format("return type of %s is incompatible with async result type %s", std::string(func->GetDeclaration()), std::string(engine->GetTypeDeclaration(subtypeid))).c_str());
			return false;
		}
		returns_reference = (return_flags & asTM_INOUTREF) != 0;
		ctx = engine->RequestContext();
		if (!ctx || ctx->Prepare(func) < 0) {
			aCtx->SetException("Async can't prepare calling context");
			if (ctx) engine->ReturnContext(ctx); // A null one (no memory for a new context) was handed to the pool's callback, which used it.
			ctx = nullptr;
			return false;
		}
		asIScriptContext* defCtx = nullptr; // We may need an extra context if we are required to evaluate expressions for default arguments.
		// A C++ exception from here until the thread is started (std::bad_alloc from a list growing or a message, with no memory left) left
		// the context, prepared with the function and holding the arguments set so far, and the context of the default arguments, never
		// given back: the function and the module it belongs to stayed held for good. They are given back then; the arguments made or held
		// so far are let go of with this object (see async_factory), and AngelScript raises the exception in the script.
		struct contexts_on_throw {
			async_result* self;
			asIScriptEngine* engine;
			asIScriptContext*& def;
			int exceptions;
			bool armed;
			~contexts_on_throw() {
				if (!armed || std::uncaught_exceptions() <= exceptions) return;
				if (self->ctx) engine->ReturnContext(self->ctx);
				self->ctx = nullptr;
				if (def) engine->ReturnContext(def);
				def = nullptr;
			}
		} unwind{this, engine, defCtx, std::uncaught_exceptions(), true};
		ref_values.assign(func->GetParamCount(), 0);
		// Room for every entry the lists can get, made before anything is taken or made: a parameter adds at most one entry to value_args or
		// ref_handles. Each entry was added after its reference was taken or its object made (AddRefScriptObject, CreateScriptObject,
		// CreateScriptObjectCopy), and a list that couldn't grow (std::bad_alloc) left that reference or object out of what this object lets
		// go of (see release_value_args): it was never let go of.
		value_args.reserve(value_args.size() + func->GetParamCount());
		ref_handles.reserve(ref_handles.size() + func->GetParamCount());
		asIScriptFunction* decl_func = get_default_args_function(func); // A delegate's default arguments are its method's, see there.
		for (unsigned int i = 0; i < func->GetParamCount(); i++) {
			// In this context, param will be the argument as being received by the calling function and arg will be the argument as being passed to this async::call function.
			int param_typeid, arg_typeid;
			asITypeInfo* param_type, * arg_type;
			asDWORD param_flags, arg_flags;
			const char* param_default;
			int success = decl_func->GetParam(i, &param_typeid, &param_flags, nullptr, &param_default);
			if (success < 0) {
				aCtx->SetException(format("Angelscript error %d while setting art %u of async call to %s", success, i, std::string(func->GetDeclaration())).c_str());
				engine->ReturnContext(ctx);
				return false;
			}
			// A reference parameter takes the address of its value. A default value or a handle was written in its place, so the function took the value for an address (a crash for a const int &in = 5) or an object's address for a handle's, and an object made for a default value was never released.
			bool by_ref = (param_flags & asTM_INOUTREF) != 0;
			bool param_is_handle = (param_typeid & asTYPEID_OBJHANDLE) != 0;
			if (gen->GetArgCount() - 2 <= i) {
				if (!param_default) {
					aCtx->SetException("Not enough arguments");
					engine->ReturnContext(ctx);
					return false;
				}
				// We must initialize the default arguments ourselves.
				if (!defCtx) defCtx = engine->RequestContext();
				if (!defCtx) {
					aCtx->SetException("Cannot attain context to evaluate default async call argument expressions");
					engine->ReturnContext(ctx);
					return false;
				}
				param_type = engine->GetTypeInfoById(param_typeid);
				bool param_is_value_object = param_typeid & asTYPEID_MASK_OBJECT && !(param_typeid & asTYPEID_OBJHANDLE);
				void* default_ref;
				if (param_is_value_object) {
					// Create a copy of the object.
					void* obj = engine->CreateScriptObject(param_type);
					if (!obj) {
						async_arg_failed(aCtx, format("Cannot create empty object for default assign of argument %u of async function call", i + 1));
						engine->ReturnContext(ctx);
						engine->ReturnContext(defCtx);
						return false;
					}
					if (by_ref) {
						value_args.emplace_back(obj, param_type); // The function only refers to it.
						ctx->SetArgAddress(i, obj);
					} else *(void**)ctx->GetAddressOfArg(i) = obj; // The function owns an object passed by value.
					default_ref = obj;
				} else if (by_ref) {
					default_ref = &ref_values[i];
					if (param_is_handle) ref_handles.emplace_back((void**)default_ref, param_type);
					ctx->SetArgAddress(i, default_ref);
				} else default_ref = ctx->GetAddressOfArg(i);
				// An &out parameter declared = void gets the room made above for its result (null was passed, which the function wrote through, and SetArgObject() refused a primitive one).
				if (std::string_view(param_default) == "void") success = asEXECUTION_FINISHED;
				else success = ExecuteString(engine, format("return %s;", std::string(param_default)).c_str(), default_ref, param_typeid, decl_func->GetModule(), defCtx, decl_func->GetNamespace()); // In the function's namespace, as the compiler evaluates it.
				// Not only a negative error: ExecuteString returns the result of the execution, and one ending in an exception (or an abort) gave no value, so the call went ahead with the argument left unset.
				if (success != asEXECUTION_FINISHED) {
					std::string why = success == asEXECUTION_EXCEPTION? ": " + std::string(defCtx->GetExceptionString()) : "";
					async_arg_failed(aCtx, format("Angelscript error %d while setting default argument %u in async call to %s%s", success, i + 1, std::string(func->GetDeclaration()), why));
					engine->ReturnContext(ctx);
					engine->ReturnContext(defCtx);
					return false;
				}
				continue;
			}
			arg_typeid = gen->GetArgTypeId(i + 2);
			arg_type = engine->GetTypeInfoById(arg_typeid);
			param_type = engine->GetTypeInfoById(param_typeid);
			success = asINVALID_ARG;
			if (arg_typeid == asTYPEID_VOID) {
				if (by_ref && param_is_handle) {
					// A null handle, held here like any other, as the function may store one there.
					ref_handles.emplace_back((void**)&ref_values[i], param_type);
					success = ctx->SetArgAddress(i, &ref_values[i]);
				} else if (by_ref) success = async_null_ref_arg(engine, i, param_typeid, param_type); // There is no value to refer to, and the function read or wrote through address 0.
				else success = ctx->SetArgAddress(i, nullptr);
			}
			else if (arg_typeid & asTYPEID_MASK_OBJECT && !(arg_type && param_type && (arg_type == param_type || arg_type->DerivesFrom(param_type) || arg_type->Implements(param_type)))) success = asINVALID_TYPE;
			else if (!(arg_typeid & asTYPEID_MASK_OBJECT) && by_ref) {
				// A number for a reference parameter: the function refers to a copy of it here, as it would to a temporary in a direct call, converted if it is of another type (see convert_number()). SetArgDWord() and the rest refused it, as they take no reference.
				if (arg_typeid == param_typeid) {
					memcpy(&ref_values[i], gen->GetArgAddress(i + 2), engine->GetSizeOfPrimitiveType(arg_typeid));
					success = ctx->SetArgAddress(i, &ref_values[i]);
				} else if (!(param_typeid & asTYPEID_MASK_OBJECT) && convert_number(engine, arg_typeid, gen->GetArgAddress(i + 2), param_typeid, &ref_values[i])) success = ctx->SetArgAddress(i, &ref_values[i]);
				else success = asINVALID_TYPE;
			} else if (!(arg_typeid & asTYPEID_MASK_OBJECT) && !(param_typeid & asTYPEID_MASK_OBJECT) && arg_typeid != param_typeid) {
				// A number, bool or enum for a parameter of another of those types, see convert_number().
				void* slot = ctx->GetAddressOfArg(i);
				success = slot && convert_number(engine, arg_typeid, gen->GetArgAddress(i + 2), param_typeid, slot)? asSUCCESS : asINVALID_TYPE;
			} else if (!(arg_typeid & asTYPEID_MASK_OBJECT) && arg_typeid > asTYPEID_DOUBLE) {
				// An enum value, passed by its size; it matched none of the types below and was refused.
				asUINT size = engine->GetSizeOfPrimitiveType(arg_typeid);
				void* value = gen->GetArgAddress(i + 2);
				if (size == 1) success = ctx->SetArgByte(i, *(asBYTE*)value);
				else if (size == 2) success = ctx->SetArgWord(i, *(asWORD*)value);
				else if (size == 8) success = ctx->SetArgQWord(i, *(asQWORD*)value);
				else success = ctx->SetArgDWord(i, *(asDWORD*)value);
			}
			else if (arg_typeid == asTYPEID_BOOL || arg_typeid == asTYPEID_INT8 || arg_typeid == asTYPEID_UINT8) success = ctx->SetArgByte(i, *(asBYTE*)gen->GetArgAddress(i + 2));
			else if (arg_typeid == asTYPEID_INT16 || arg_typeid == asTYPEID_UINT16) success = ctx->SetArgWord(i, *(asWORD*)gen->GetArgAddress(i + 2));
			else if (arg_typeid == asTYPEID_INT32 || arg_typeid == asTYPEID_UINT32) success = ctx->SetArgDWord(i, *(asDWORD*)gen->GetArgAddress(i + 2));
			else if (arg_typeid == asTYPEID_INT64 || arg_typeid == asTYPEID_UINT64) success = ctx->SetArgQWord(i, *(asQWORD*)gen->GetArgAddress(i + 2));
			else if (arg_typeid == asTYPEID_FLOAT) success = ctx->SetArgFloat(i, *(float*)gen->GetArgAddress(i + 2));
			else if (arg_typeid == asTYPEID_DOUBLE) success = ctx->SetArgDouble(i, *(double*)gen->GetArgAddress(i + 2));
			else if (arg_typeid & asTYPEID_MASK_OBJECT && arg_typeid & asTYPEID_OBJHANDLE) {
				void* obj = *(void**)gen->GetArgAddress(i + 2);
				if (by_ref && param_is_handle) {
					// A reference to a handle takes the address of a handle, held here.
					*(void**)&ref_values[i] = obj;
					if (obj) engine->AddRefScriptObject(obj, arg_type);
					ref_handles.emplace_back((void**)&ref_values[i], param_type);
					success = ctx->SetArgAddress(i, &ref_values[i]);
				} else if (!obj && !param_is_handle && by_ref) success = async_null_ref_arg(engine, i, param_typeid, param_type); // A null handle for a reference to an object, given room as null itself is (above): the function got a null reference. One for an object taken by value is passed as the null it is, as it always was: the function gets a null object, which raises "Null pointer access" in it only if it is used.
				else {
					success = ctx->SetArgObject(i, obj);
					// An object passed by value is copied by SetArgObject(), which leaves the argument null when the copy fails (the copy constructor of a script class raised an exception): the function ran with a null object.
					// With AngelScript's fix-setargobject-failed-copy it fails with asOUT_OF_MEMORY instead, which gave "Angelscript error -27 while setting argument": the same message as before.
					if (obj && !by_ref && !param_is_handle && (success == asOUT_OF_MEMORY || (success >= 0 && !*(void**)ctx->GetAddressOfArg(i)))) {
						async_arg_failed(aCtx, format("Cannot copy object for argument %u of async function call", i + 1));
						engine->ReturnContext(ctx);
						return false;
					}
					// A reference to the object: the caller's handle can be let go of before the function runs on its thread, so the object is held until the call is over.
					if (success >= 0 && by_ref && obj) {
						engine->AddRefScriptObject(obj, arg_type);
						value_args.emplace_back(obj, arg_type);
					}
				}
			} else if (arg_typeid & asTYPEID_MASK_OBJECT && param_is_handle && arg_type && (arg_type->GetFlags() & asOBJ_REF)) {
				// An object given for a handle parameter (async<int> r(f, obj) for int f(T@ h)) is the object itself, as in a direct call, held until
				// the call is over. It was a copy: the function changed the copy, not the caller's object, and an object that can't be copied (a
				// script class whose copy is deleted, a thread_event) was refused although the function only takes a handle to it.
				void* obj = gen->GetArgAddress(i + 2);
				if (by_ref) {
					*(void**)&ref_values[i] = obj;
					engine->AddRefScriptObject(obj, arg_type);
					ref_handles.emplace_back((void**)&ref_values[i], param_type);
					success = ctx->SetArgAddress(i, &ref_values[i]);
				} else success = ctx->SetArgObject(i, obj); // which holds the reference the handle takes
			} else if (arg_typeid & asTYPEID_MASK_OBJECT && !by_ref) {
				// An object for a parameter taken by value: SetArgObject() makes the function's own copy of it here, before the call returns,
				// as a direct call makes one. A copy of it was made first and that copy copied again, so the copy constructor ran twice (a
				// class counting its copies, or one whose copy changes the value, gave the function what two copies make), and the first
				// copy was only let go of once the call was over.
				success = ctx->SetArgObject(i, gen->GetArgAddress(i + 2));
				// Null when the copy failed (the copy constructor of a script class raised an exception), see above.
				if (success == asOUT_OF_MEMORY || (success >= 0 && !*(void**)ctx->GetAddressOfArg(i))) {
					async_arg_failed(aCtx, format("Cannot copy object for argument %u of async function call", i + 1));
					engine->ReturnContext(ctx);
					return false;
				}
			} else if (arg_typeid & asTYPEID_MASK_OBJECT) {
				// A reference to it: the copy is held until the call is over, as the caller's object can go before the function runs.
				void* obj = engine->CreateScriptObjectCopy(gen->GetArgAddress(i + 2), arg_type);
				if (!obj) {
					async_arg_failed(aCtx, format("Cannot copy object for argument %u of async function call", i + 1));
					engine->ReturnContext(ctx);
					return false;
				}
				if (by_ref && param_is_handle) {
					// The copy's reference is the handle the function refers to, which it may replace.
					*(void**)&ref_values[i] = obj;
					ref_handles.emplace_back((void**)&ref_values[i], param_type);
					success = ctx->SetArgAddress(i, &ref_values[i]);
				} else {
					success = ctx->SetArgObject(i, obj);
					if (success >= 0) value_args.emplace_back(obj, arg_type);
					else engine->ReleaseScriptObject(obj, arg_type);
				}
			}
			if (success < 0) {
				aCtx->SetException(format("Angelscript error %d while setting argument %u in async call to %s", success, i + 1, std::string(func->GetDeclaration())).c_str());
				engine->ReturnContext(ctx);
				return false;
			}
		}
		if (defCtx) engine->ReturnContext(defCtx);
		defCtx = nullptr;
		unwind.armed = false; // A failed start gives back what it took itself, below.
		// Finally our context is actually prepared for execution, which will take place in the thread we're about to spin up.
		duplicate(); // Insure that this object won't get destroyed while the function is executing encase the user chose not to keep a handle to the async_result.
		script_threads_begin();
		try {
			if (pool) pool->start(*this);
			else {
				task = script_thread_new();
				task_life = script_thread_life_of(task);
				task_life->finished.reset();
				task->start(*this);
			}
		} catch (...) {
			if (task_life) task_life->finished.set();
			engine->ReturnContext(ctx);
			release();
			throw;
		}
		return true;
	}
	void run() {
		script_thread_run here;
		if (!here.engine_alive()) { // Started as the program ended: nothing of the engine's is left to run or let go of.
			progress->set();
			if (task_life) task_life->finished.set();
			return;
		}
		int result = here.execute(ctx);
		// A message that couldn't be had (std::bad_alloc, no memory left) left run() with the context never given back, the arguments never
		// let go of, this object never released and progress never set: the script waiting for the value (value, wait()) waited for ever,
		// as did a join of the call's thread. The call fails then, with "Out of memory" if even that can be had.
		try {
		if (result == asEXECUTION_ABORTED) exception = "function call aborted";
		else if (result == asEXECUTION_SUSPENDED) exception = "function call suspended";
		else if (result == asEXECUTION_EXCEPTION) exception = ctx->GetExceptionString();
		else if (result == asEXECUTION_FINISHED && subtypeid == asTYPEID_VOID) succeeded = true;
		else if (result == asEXECUTION_FINISHED) {
			// Looking at and being heavily enspired from the scriptgrid addon as I write this.
			// The value is read from where the function left it: the returned object, the returned handle, or the returned number, bool or enum, of its type's size (enum E : int8 takes one byte). A function returning a reference (int& f(), string& f()) leaves the address of the value instead, which is followed here. GetReturnDWord() and the other number getters give 0 for a reference, and GetReturnObject() took a pointer out of the referenced object for the object itself: an int& gave 0, and a string& or a class& was copied from whatever the object's first bytes pointed to.
			void* ret = ctx->GetAddressOfReturnValue();
			if (ret && returns_reference) ret = *(void**)ret;
			asUINT size = (subtypeid & asTYPEID_MASK_OBJECT) ? sizeof(asPWORD) : ctx->GetEngine()->GetSizeOfPrimitiveType(subtypeid);
			value = malloc(size);
			if (!value) exception = "Out of memory"; // No room for the result, which was written through the null pointer; get_value() then raises the exception instead.
			else if ((subtypeid & ~asTYPEID_MASK_SEQNBR) && !(subtypeid & asTYPEID_OBJHANDLE)) *(void**)value = ret ? ctx->GetEngine()->CreateScriptObjectCopy(ret, subtype->GetSubType()) : nullptr;
			else if (subtypeid & asTYPEID_OBJHANDLE) {
				*(void**)value = ret ? *(void**)ret : nullptr;
				ctx->GetEngine()->AddRefScriptObject(*(void**)value, subtype->GetSubType());
			} else if (ret) memcpy(value, ret, size);
			else memset(value, 0, size);
			// The copy of a returned object is null when it failed (its copy constructor raised an exception).
			if (!value) {}
			else if ((subtypeid & ~asTYPEID_MASK_SEQNBR) && !(subtypeid & asTYPEID_OBJHANDLE) && !*(void**)value) exception = "Cannot copy the return value of async function call";
			else succeeded = true;
		}
		} catch (...) {
			succeeded = false;
			try {
				exception = "Out of memory";
			} catch (...) {
				exception.clear();
			}
		}
		ctx->GetEngine()->ReturnContext(ctx);
		release_value_args();
		// The thread lets go of this object before it signals the end: signalled first, a script that let go of the object as soon as wait() returned left the last reference to this thread, so the result (a returned object or handle) was released a moment later here, its destructor running beside the script, and a script counting its objects after the wait still saw it. Now the script's own release frees the result on its thread, unless nothing but this thread held the object, which then goes here as before.
		std::shared_ptr<Event> done = progress;
		std::shared_ptr<script_thread_life> life = task_life; // Kept: release() can delete this object.
		release();
		done->set();
		if (life) life->finished.set();
		// This thread's AngelScript data (the list of active contexts and more) was never freed, a leak with every async call made on a thread of its own, which then ends. It is freed last, after release(), which can delete this object and run script destructors here.
		asThreadCleanup();
	}
	// The argument of a reference parameter given null, or a null handle for a reference to an object: a null pointer, which the function read or wrote through (a crash), so the call was refused. It was passed, and a function not using the parameter ran as it always did: it gets room of its own instead, holding 0 or an empty object, kept until the call is over. An object of a script class isn't made, as its constructor is script code: it stays null, as it always was.
	int async_null_ref_arg(asIScriptEngine* engine, asUINT i, int param_typeid, asITypeInfo* param_type) {
		if (!(param_typeid & asTYPEID_MASK_OBJECT)) return ctx->SetArgAddress(i, &ref_values[i]);
		if (!param_type || (param_type->GetFlags() & asOBJ_SCRIPT_OBJECT)) return ctx->SetArgAddress(i, nullptr);
		void* obj = engine->CreateScriptObject(param_type);
		if (!obj) return asINVALID_TYPE; // No default constructor, or no memory: refused, as before.
		value_args.emplace_back(obj, param_type); // Room reserved for every parameter in call().
		return ctx->SetArgAddress(i, obj);
	}
	void release_value_args() {
		for (const auto& obj : value_args) g_ScriptEngine->ReleaseScriptObject(obj.first, obj.second);
		value_args.clear();
		for (const auto& h : ref_handles) {
			if (*h.first) g_ScriptEngine->ReleaseScriptObject(*h.first, h.second);
		}
		ref_handles.clear();
	}
	bool complete() { return ctx && progress->tryWait(0); }
	bool failed() { return progress->tryWait(0) && !succeeded; }
};
async_result* async_unprepared_factory(asITypeInfo* type) { return new async_result(type); }
void async_factory(asIScriptGeneric* gen) {
	asITypeInfo* ti = *(asITypeInfo**)gen->GetAddressOfArg(0);
	async_result* r = new async_result(ti);
	bool started;
	// call() throws when the thread can't be started, after giving back what it took for the call; the object itself, which nothing else holds yet, was never deleted.
	try {
		started = r->call(gen);
	} catch (...) {
		delete r;
		throw;
	}
	if (!started) delete r;
	else *(async_result**)gen->GetAddressOfReturnLocation() = r;
}

// Poco does support starting a thread by directly passing a function pointer and user data, but things like Poco's ThreadPool do not support this and so instead we opt to inherit from their Runnable class which is more unified and which works with all of Poco's multithreading mechanisms.
class script_runnable : public Runnable {
	asIScriptFunction* func;
	CScriptDictionary* args;
	Thread* thread; // May be null if started from a ThreadPool.
	std::shared_ptr<script_thread_life> life; // The thread object's, see script_thread_life; null for a pool.
	ThreadPool* pool; // Null for a thread object.
public:
	script_runnable(asIScriptFunction* func, CScriptDictionary* args, Thread* thread = nullptr, std::shared_ptr<script_thread_life> life = nullptr, ThreadPool* pool = nullptr) : func(func), args(args), thread(thread), life(life), pool(pool) {}
	void run() {
		run_function();
		delete this; // Poco wants us to keep these Runnable objects alive as long as the thread is running, meaning we must delete ourself from within the thread to avoid some other sort of cleanup machinery.
		return;
	}
	void run_function() {
		script_thread_run here(pool, this); // Keeps the engine until everything of it is let go of.
		if (here.engine_alive()) {
			asIScriptContext* ctx = func ? g_ScriptEngine->RequestContext() : nullptr;
			if (ctx) {
				if (ctx->Prepare(func) >= 0 && ctx->SetArgObject(0, args) >= 0) here.execute(ctx); // Todo: Work out what we want to do with exceptions or errors that take place in threads.
				g_ScriptEngine->ReturnContext(ctx);
			}
			if (args) args->Release();
			if (func) func->Release();
		}
		if (life) life->finished.set(); // See script_thread_life.
		if (thread) thread_release(thread);
		if (here.engine_alive()) asThreadCleanup();
	}
	// For a start that threw before any thread could run us (a pool with no free thread, a thread that is already running): run() will never come to release what we were handed, so the starter does it here.
	void discard() {
		if (args) args->Release();
		if (func) func->Release();
		if (thread) thread_release(thread);
		delete this;
	}
};

// thread_current on a thread of a thread_pool (or any thread NVGT didn't start for the script) gave the Thread object Poco keeps for
// that thread, which the pool deletes once the thread ends (idle for the pool's idle time, stop_all(), the pool destroyed): a handle
// the script kept then read freed memory. Such a thread is given a thread object of NVGT's own instead, one per thread, kept by the
// handles to it: while the thread runs, every call is passed on to Poco's object (so its name, id, priority and running are those of
// the pool's thread, as before), and once it has ended the object answers from what it last saw, running is false and join() returns.
struct pool_thread_link {
	Thread* real; // Poco's, valid while live: it is deleted only after its thread has ended, which is when live goes false.
	bool live;
	int id;
	std::string name;
	Thread::Priority priority;
	Event ended{Event::EVENT_MANUALRESET};
};
static std::mutex& pool_links_mutex() {
	static auto* m = new std::mutex; // Never destroyed: pool threads can end after the program's statics are gone.
	return *m;
}
static std::unordered_map<Thread*, std::shared_ptr<pool_thread_link>>& pool_links() {
	static auto* m = new std::unordered_map<Thread*, std::shared_ptr<pool_thread_link>>;
	return *m;
}
static void thread_release(Thread* thread) {
	angelscript_refcounted* rc = angelscript_refcounted_get(thread);
	if (!rc || asAtomicDec(rc->refcount) >= 1) return;
	{
		std::lock_guard<std::mutex> lock(pool_links_mutex());
		pool_links().erase(thread);
	}
	{
		std::lock_guard<std::mutex> lock(script_threads_mutex());
		script_threads().erase(thread);
	}
	{
		std::lock_guard<std::mutex> lock(script_thread_lives_mutex());
		script_thread_lives().erase(thread);
	}
	thread->~Thread();
	free(rc);
}
// Runs f on the link of a thread object standing for a pool's thread, under the lock that keeps Poco's object from going meanwhile; false for any other thread object.
template <class F> static bool with_pool_thread(Thread* thread, F f) {
	std::lock_guard<std::mutex> lock(pool_links_mutex());
	auto it = pool_links().find(thread);
	if (it == pool_links().end()) return false;
	f(*it->second);
	return true;
}
// Lets go of this thread's stand-in, if it has one, as the thread ends.
struct pool_thread_holder {
	Thread* stand_in = nullptr;
	std::shared_ptr<pool_thread_link> link;
	~pool_thread_holder() {
		if (!stand_in) return;
		{
			std::lock_guard<std::mutex> lock(pool_links_mutex());
			// With no memory for the copy of the name (std::bad_alloc thrown out of this destructor ended the program) the link keeps the
			// name it holds: the one it was made with or set since through the stand-in.
			try {
				link->name = link->real->getName();
			} catch (...) {
			}
			link->priority = link->real->getPriority();
			link->live = false;
			link->real = nullptr;
		}
		link->ended.set();
		thread_release(stand_in);
	}
};
static thread_local pool_thread_holder t_pool_thread;
Thread* script_thread_current() {
	Thread* thread = Thread::current();
	if (!thread || is_script_thread(thread)) return thread; // The main thread (null), or a thread the script made.
	if (!t_pool_thread.stand_in) {
		auto link = std::make_shared<pool_thread_link>();
		link->real = thread;
		link->live = true;
		link->id = thread->id();
		link->name = thread->getName();
		link->priority = thread->getPriority();
		Thread* stand_in = angelscript_refcounted_factory<Thread>();
		// Let go of when it can't be listed (std::bad_alloc from the list's new entry): it was left behind with its reference, never let go of.
		try {
			std::lock_guard<std::mutex> lock(pool_links_mutex());
			pool_links()[stand_in] = link;
		} catch (...) {
			thread_release(stand_in);
			throw;
		}
		t_pool_thread.link = link;
		t_pool_thread.stand_in = stand_in;
	}
	return t_pool_thread.stand_in; // thread@+: AngelScript adds the reference the handle holds.
}
int thread_get_id(Thread* thread) {
	int id = 0;
	return with_pool_thread(thread, [&](pool_thread_link& l) { id = l.id; }) ? id : thread->id();
}
void thread_set_priority(Thread* thread, Thread::Priority priority) {
	if (!with_pool_thread(thread, [&](pool_thread_link& l) { if (l.live) l.real->setPriority(priority); l.priority = priority; })) thread->setPriority(priority);
}
Thread::Priority thread_get_priority(Thread* thread) {
	Thread::Priority priority = Thread::PRIO_NORMAL;
	return with_pool_thread(thread, [&](pool_thread_link& l) { priority = l.live ? l.real->getPriority() : l.priority; }) ? priority : thread->getPriority();
}
void thread_set_name(Thread* thread, const std::string& name) {
	if (!with_pool_thread(thread, [&](pool_thread_link& l) { if (l.live) l.real->setName(name); l.name = name; })) thread->setName(name);
}
std::string thread_get_name(Thread* thread) {
	std::string name;
	return with_pool_thread(thread, [&](pool_thread_link& l) { name = l.live ? l.real->getName() : l.name; }) ? name : thread->getName();
}
bool thread_is_running(Thread* thread) {
	bool running = false;
	if (with_pool_thread(thread, [&](pool_thread_link& l) { running = l.live && l.real->isRunning(); })) return running;
	std::shared_ptr<script_thread_life> life = script_thread_life_of(thread);
	std::lock_guard<std::mutex> lock(life->lock); // See script_thread_life.
	return thread->isRunning();
}
void thread_wake_up(Thread* thread) {
	if (!with_pool_thread(thread, [&](pool_thread_link& l) { if (l.live) l.real->wakeUp(); })) thread->wakeUp();
}
// Waits for a pool's thread to end without touching Poco's object, which the pool deletes then.
static std::shared_ptr<pool_thread_link> pool_thread_link_of(Thread* thread) {
	std::shared_ptr<pool_thread_link> link;
	with_pool_thread(thread, [&](pool_thread_link& l) { link = pool_links()[thread]; });
	return link;
}
// Waits up to ms (for ever with -1) for the thread object's run to end and cleans up after it, see script_thread_life.
static bool script_thread_join(Thread* thread, long long ms) {
	std::shared_ptr<script_thread_life> life = script_thread_life_of(thread);
	// A destructor run by a failed start's release, joining the run that never began: done, unless a run was started since (see thread_begin()).
	if (const script_thread_discard_mark* mark = script_thread_discard_mark_of(life.get())) {
		std::lock_guard<std::mutex> lock(life->lock);
		if (life->starts == mark->start) return true;
	}
	auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms < 0 ? 0 : ms);
	int spins = 0;
	for (;;) {
		if (ms < 0) {
			if (!event_wait_main(life->finished, -1)) return false; // See script_wait.
		} else {
			auto now = std::chrono::steady_clock::now();
			long long left = now < until ? std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count() : 0;
			if (!event_wait_main(life->finished, left)) return false;
		}
		{
			std::lock_guard<std::mutex> lock(life->lock);
			if (!thread->isRunning()) {
				thread->tryJoin(0);
				return true;
			}
		}
		// The run has ended (or another has been started, whose end the next wait waits for) and its system thread is about to.
		if (ms >= 0 && std::chrono::steady_clock::now() >= until) return false;
		if (++spins < 100) Thread::yield();
		else Thread::sleep(1); // A thread object started some other way than by start() has no run setting the event.
	}
}
void thread_join(Thread* thread) {
	if (auto link = pool_thread_link_of(thread)) event_wait_main(link->ended, -1);
	else script_thread_join(thread, -1);
}

void thread_begin(Thread* thread, asIScriptFunction* func, CScriptDictionary* args) {
	if (!func) {
		if (args) args->Release();
		return;
	}
	// The function and arguments are this call's to let go of on every path, and never with the thread's lock held: their release can run
	// script destructors (an object only the arguments held), and one asking this thread object whether it runs locked that std::mutex
	// again on the thread holding it, which waits for ever with pthreads (Linux, Android, Apple; MSVC's std::mutex let it through). With
	// no memory for the thread's life or the runnable the bad_alloc left them, and the reference to the thread taken for the run, held for good.
	auto refuse = [func, args] {
		if (args) args->Release();
		func->Release();
	};
	if (pool_thread_link_of(thread)) {
		refuse();
		throw SystemException("thread already running");
	}
	std::shared_ptr<script_thread_life> life;
	try {
		life = script_thread_life_of(thread);
	} catch (...) {
		refuse();
		throw;
	}
	std::unique_lock<std::mutex> lock(life->lock); // See script_thread_life.
	// Refused here instead of by Poco, whose start() does not give back all of the memory it took when it throws for a thread that is still running. A pool's thread (see script_thread_current) is one the pool runs.
	if (thread->isRunning()) {
		lock.unlock();
		refuse();
		throw SystemException("thread already running");
	}
	// A run that has finished but was never joined is joined now; Poco's start() would otherwise replace its thread without ever joining it, so that thread would keep its stack until the process ends. Poco marks a thread as no longer running and done in one step, so this never waits, and it does nothing for a thread that was joined already.
	thread->tryJoin(0);
	script_runnable* runnable;
	try {
		runnable = new script_runnable(func, args, thread, life);
	} catch (...) {
		lock.unlock();
		refuse();
		throw;
	}
	angelscript_refcounted_duplicate<Thread>(thread); // The run's, which it (or discard()) lets go of.
	life->finished.reset();
	const unsigned long long start = ++life->starts;
	script_threads_begin();
	try {
		thread->start(*runnable);
	} catch (...) {
		// Poco throws after creating the thread only when it fails to apply a priority other than normal, and that thread then runs and frees the runnable itself; at normal priority every failure comes before a thread exists.
		if (thread->getPriority() == Thread::PRIO_NORMAL) {
			// The function, the arguments and the thread's reference are let go of before the end is signalled, as a run that ends lets go of
			// its function and arguments first: a join() on another thread returns after their destructors, as it did when all this was done
			// under the lock. They are let go of without the lock (see above), and the end is signalled under it again, unless a start() made
			// meanwhile (by such a destructor or another thread) began a run of its own, whose end that run signals. A join() of this thread
			// object made by such a destructor returns at once, as the end it would wait for comes only after the destructor.
			lock.unlock();
			script_thread_discard_mark mark{life.get(), start, script_thread_discarding};
			script_thread_discarding = &mark;
			runnable->discard();
			script_thread_discarding = mark.outer;
			lock.lock();
			if (life->starts == start) life->finished.set();
		}
		throw;
	}
}
// Poco's ThreadPool picks an idle thread under its lock and starts the task on it after letting go of the lock, while stopAll() lets
// go of and deletes every thread of the pool, busy or idle: a thread_pool's stop_all() on one script thread while another started a
// task on that pool deleted the thread the task was being started on (a crash, a use after free in Poco's PooledThread::start).
// Starts share a lock of the pool's, and stop_all() takes it alone. The locks are shared out by the pool's address and never
// destroyed (a pool can be stopped as the program ends).
static std::shared_mutex& pool_stop_lock(const ThreadPool* pool) {
	static auto* locks = new std::shared_mutex[64];
	std::uintptr_t address = reinterpret_cast<std::uintptr_t>(pool);
	return locks[((address >> 4) ^ (address >> 12)) & 63];
}
// Poco's thread pool, as it stops (stop_all(), or the last handle to it let go of), takes the task a thread of it was just given away from
// it if the thread hasn't woken up for it yet: the task never ran, and it, its function and its arguments stayed in memory. Of 100 tasks
// started on a pool let go of at once, none ran. What the pool was given is begun first now, which takes no time, as each task has a thread.
static void pool_tasks_begin(ThreadPool* pool) {
	script_thread_runs& runs = script_thread_runs_state();
	std::unique_lock<std::mutex> lock(runs.mutex);
	script_thread_runs_wait(lock, std::chrono::steady_clock::now() + std::chrono::seconds(10), [&runs, pool] { return runs.started.count(pool) == 0; });
}
// Whether the pool has tasks it has yet to begin or that haven't ended, the one this thread runs not counted. Called with the runs' lock held.
bool pool_has_tasks(ThreadPool* pool) {
	script_thread_runs& runs = script_thread_runs_state();
	if (runs.started.count(pool)) return true;
	for (script_thread_run* run = runs.first; run; run = run->next) {
		if (run->pool == pool && run != t_script_thread_run) return true;
	}
	return false;
}
// The pool stopped: what it left running after its time (Poco's 10 seconds for each thread) isn't its own any more.
void pool_tasks_forget(ThreadPool* pool) {
	script_thread_runs& runs = script_thread_runs_state();
	std::lock_guard<std::mutex> lock(runs.mutex);
	runs.started.erase(pool);
	for (script_thread_run* run = runs.first; run; run = run->next) {
		if (run->pool == pool) run->pool = nullptr;
	}
}
// A pool let go of as the program ends waited 10 seconds for each of its tasks that was still running, one after the other, as Poco's
// pool does when it goes: a game holding a pool in a global variable whose tasks run for as long as the game does took 10 seconds for
// each of them to end after exit(). As the program ends, the tasks get two seconds in all to end by themselves (a destructor that holds
// the pool can have told them to; one that waits for them itself, with join_all(), waits as long as it takes), and what is left of them
// is aborted, as what other script threads execute is by script_threads_stop(). False when one still runs after that, in a long call or
// waiting for something that never comes: the pool is left as it is until the process ends then.
bool pool_tasks_end(ThreadPool* pool) {
	script_thread_runs& runs = script_thread_runs_state();
	std::unique_lock<std::mutex> lock(runs.mutex);
	if (t_script_thread_run && t_script_thread_run->pool == pool) return false; // Let go of by a task of its own, which can't wait for itself.
	auto now = std::chrono::steady_clock::now();
	if (runs.pools_until == std::chrono::steady_clock::time_point()) runs.pools_until = now + std::chrono::seconds(2);
	auto until = std::max(runs.pools_until, now + std::chrono::milliseconds(250)); // Another pool can have used the time up.
	if (script_thread_runs_wait(lock, until, [pool] { return !pool_has_tasks(pool); })) return true;
	return script_thread_runs_wait(lock, std::chrono::steady_clock::now() + std::chrono::milliseconds(250), [&runs, pool] {
		for (script_thread_run* run = runs.first; run; run = run->next) {
			if (run->pool != pool) continue;
			run->aborting = true;
			if (run->ctx) run->ctx->Abort(); // Again each time, see script_threads_stop().
		}
		return !pool_has_tasks(pool);
	});
}
bool pool_owns_run(ThreadPool* pool, script_thread_run* run) {
	script_thread_runs& runs = script_thread_runs_state();
	std::lock_guard<std::mutex> lock(runs.mutex);
	return run->pool == pool;
}
static void thread_pool_release(ThreadPool* pool) {
	angelscript_refcounted* rc = angelscript_refcounted_get(pool);
	if (!rc || asAtomicDec(rc->refcount) >= 1) return;
	auto destroy = [pool, rc] {
		pool_tasks_begin(pool);
		pool->~ThreadPool();
		pool_tasks_forget(pool);
		free(rc);
	};
	if (script_threads_are_ending()) {
		if (pool_tasks_end(pool)) destroy();
		return;
	}
	if (t_script_thread_run && pool_owns_run(pool, t_script_thread_run)) {
		// Let go of by a task of its own (its arguments held the last handle), whose thread waited 10 seconds for itself in Poco's
		// destructor and left its object in memory. Another thread waits for the task, which is about to end.
		try {
			std::thread(destroy).detach();
			return;
		} catch (const std::exception&) {} // No thread: as before.
	}
	destroy();
}
void pool_stop_all(ThreadPool* pool) {
	std::unique_lock<std::shared_mutex> lock(pool_stop_lock(pool));
	pool_tasks_begin(pool);
	pool->stopAll();
	pool_tasks_forget(pool);
}
// Poco's joinAll() waits with the pool's lock held: a task that started another on its pool meanwhile waited for that lock, and both
// waited for ever; so did join_all() on one of the pool's own threads, which waited for itself, and then the end of the program, which
// waited for the lock. This waits for the pool's tasks without it, those they start included, and on one of the pool's own threads for the others.
void pool_join_all(ThreadPool* pool) {
	script_wait wait;
	int own = t_script_thread_run != nullptr; // See below.
	for (;;) {
		{
			script_thread_runs& runs = script_thread_runs_state();
			std::unique_lock<std::mutex> lock(runs.mutex);
			if (own && t_script_thread_run->pool != pool) own = 0;
			bool ended = false;
			script_thread_runs_wait(lock, std::chrono::steady_clock::time_point::max(), [&, pool] { return !pool_has_tasks(pool) || (ended = wait.ended()); });
			if (ended) return;
		}
		if (pool->used() <= own) break; // A task's thread is free a moment after the task has ended, and used counts it until then.
		Thread::sleep(1);
	}
	pool->collect(); // As joinAll() does.
}
// The pool thread_pool_default gives was Poco's, an object of the program's static storage whose destructor waits, as the process ends, for its tasks (see pool_tasks_end()). This one isn't destroyed.
static ThreadPool* thread_pool_default() {
	static ThreadPool* pool = angelscript_refcounted_factory<ThreadPool, std::string>("default");
	return pool;
}
// A thread_pool's arguments are checked here. Poco checks them with assertions, whose exception named the condition and the build
// machine's source file ("Assertion violation: minCapacity >= 1 && maxCapacity >= minCapacity && idleTime > 0 in file D:\a\nvgt\...
// ThreadPool.cpp, line 231") rather than the argument; add_capacity() added to the capacity as an int without a check, so
// add_capacity(2147483647) overflowed (undefined) and failed the same way; and a negative stack size was kept, after which every new
// thread of the pool failed to start on Windows ("cannot create thread") and got the smallest stack the system allows elsewhere.
static ThreadPool* thread_pool_factory(int min_capacity, int max_capacity, int idle_time, int stack_size) {
	if (min_capacity < 1) throw InvalidArgumentException("thread_pool's min_capacity must be at least 1");
	if (max_capacity < min_capacity) throw InvalidArgumentException("thread_pool's max_capacity must be at least its min_capacity");
	if (idle_time < 1) throw InvalidArgumentException("thread_pool's idle_time must be at least 1 second");
	if (stack_size < 0) throw InvalidArgumentException("thread_pool's stack_size can't be negative");
	return angelscript_refcounted_factory<ThreadPool, int, int, int, int>(min_capacity, max_capacity, idle_time, stack_size);
}
static void thread_pool_add_capacity(ThreadPool* pool, int modifier) {
	if (modifier > 0 && pool->capacity() > INT_MAX - modifier) throw InvalidArgumentException("thread_pool's capacity can't go past 2147483647");
	try {
		pool->addCapacity(modifier);
	} catch (const AssertionViolationException&) { // Checked under the pool's lock before anything changes.
		throw InvalidArgumentException("thread_pool's capacity can't go below its min_capacity");
	}
}
static void thread_pool_set_stack_size(ThreadPool* pool, int size) {
	if (size < 0) throw InvalidArgumentException("thread_pool's stack_size can't be negative");
	pool->setStackSize(size);
}
// ThreadPool throws, if at all, before it hands the runnable to a worker, so a failed start can always discard it.
template <class F> void pooled_thread_start(ThreadPool* pool, asIScriptFunction* func, CScriptDictionary* args, F start) {
	if (!func) {
		if (args) args->Release();
		return;
	}
	script_runnable* runnable;
	try {
		runnable = new script_runnable(func, args, nullptr, nullptr, pool);
	} catch (...) { // No memory: the function and arguments were never let go of, see thread_begin().
		if (args) args->Release();
		func->Release();
		throw;
	}
	script_thread_runs& runs = script_thread_runs_state();
	try {
		std::shared_lock<std::shared_mutex> lock(pool_stop_lock(pool)); // See pool_stop_lock().
		{
			std::lock_guard<std::mutex> runs_lock(runs.mutex);
			runs.started[pool].insert(runnable); // See pool_tasks_begin().
		}
		script_threads_begin();
		start(*runnable);
	} catch (...) {
		{
			std::lock_guard<std::mutex> runs_lock(runs.mutex);
			auto it = runs.started.find(pool);
			if (it != runs.started.end()) {
				it->second.erase(runnable);
				if (it->second.empty()) runs.started.erase(it);
			}
			runs.ended.notify_all();
		}
		runnable->discard();
		throw;
	}
}
void pooled_thread_begin(ThreadPool* pool, asIScriptFunction* func, CScriptDictionary* args) {
	pooled_thread_start(pool, func, args, [pool](Runnable& r) { pool->start(r); });
}
void pooled_thread_begin(ThreadPool* pool, asIScriptFunction* func, CScriptDictionary* args, const std::string& name) {
	pooled_thread_start(pool, func, args, [pool, &name](Runnable& r) { pool->start(r, name); });
}
void pooled_thread_begin(ThreadPool* pool, asIScriptFunction* func, CScriptDictionary* args, Thread::Priority priority) {
	pooled_thread_start(pool, func, args, [pool, priority](Runnable& r) { pool->startWithPriority(priority, r); });
}
void pooled_thread_begin(ThreadPool* pool, asIScriptFunction* func, CScriptDictionary* args, const std::string& name, Thread::Priority priority) {
	pooled_thread_start(pool, func, args, [pool, priority, &name](Runnable& r) { pool->startWithPriority(priority, r, name); });
}

// STL atomics support (thanks @ethindp)!
template<typename...> inline constexpr bool always_false = false;
template <class T, typename... A> void atomics_construct(void* mem, A... args) {
	new (mem) T(args...);
}
template <class T> void atomics_destruct(T* obj) {
	obj->~T();
}
template<typename T> bool is_always_lock_free(T* obj) {
	return obj->is_always_lock_free;
}
// An atomic's wait() waited in std::atomic::wait, which nothing can end but a notify after a change: exit() called on a script thread
// while the main thread waited there never ended the program (the event, thread, async and pool waits end then, see script_wait), and
// a script thread waiting there at the end kept the engine. Every atomic waits here instead, on one condition variable they all share, in
// the slices script_wait looks between; notify_one() and notify_all() wake every waiter, each of which goes on waiting unless its atomic
// changed. The value is compared by its bytes, as std::atomic::wait does (-0.0 and 0.0 differ, a NaN equals itself).
static std::mutex& atomic_wait_mutex() {
	static auto* m = new std::mutex; // Never destroyed, like script_threads_mutex.
	return *m;
}
static std::condition_variable& atomic_wait_changed() {
	static auto* c = new std::condition_variable;
	return *c;
}
static void atomic_wake() {
	std::lock_guard<std::mutex> lock(atomic_wait_mutex());
	atomic_wait_changed().notify_all();
}
template <class F> static void atomic_wait_while(F unchanged) {
	script_wait wait;
	std::unique_lock<std::mutex> lock(atomic_wait_mutex());
	while (unchanged()) {
		if (wait.ended()) return;
		atomic_wait_changed().wait_for(lock, std::chrono::milliseconds(wait.slice()));
		#ifdef __APPLE__
		if (thread_is_main()) { // See event_wait_main().
			lock.unlock();
			apple_run_main_loop_once();
			lock.lock();
		}
		#endif
	}
}
template<typename atomic_type, typename T> void atomic_wait(const atomic_type* obj, T old, std::memory_order order) {
	atomic_wait_while([&] {
		T value = obj->load(order);
		return std::memcmp(&value, &old, sizeof(T)) == 0;
	});
}
static void atomic_flag_wait(const std::atomic_flag* obj, bool old, std::memory_order order) {
	atomic_wait_while([&] { return obj->test(order) == old; });
}
template<typename T> void atomic_notify_one(T* obj) {
	obj->notify_one();
	atomic_wake();
}
// AngelScript compiles a++ and a-- to opPostInc() and opPostDec() without arguments, unlike C++'s operator++(int).
template<typename T> void atomic_notify_all(T* obj) {
	obj->notify_all();
	atomic_wake();
}
template<typename atomic_type, typename T> T atomic_post_inc(atomic_type* obj) { return (*obj)++; }
template<typename atomic_type, typename T> T atomic_post_dec(atomic_type* obj) { return (*obj)--; }
template<typename T>
consteval const char* as_script_int_name() {
	static_assert(std::is_integral_v<T> && !std::is_same_v<T, bool>);
	if constexpr(!std::is_floating_point_v<T>) {
	constexpr auto s = std::is_signed_v<T>;
	if	  constexpr (sizeof(T) == 1)
		return s ? "int8"  : "uint8";
	else if constexpr (sizeof(T) == 2)
		return s ? "int16" : "uint16";
	else if constexpr (sizeof(T) == 4)
		return s ? "int"   : "uint";
	else if constexpr (sizeof(T) == 8)
		return s ? "int64" : "uint64";
	else
		static_assert(always_false<T>, "value_type has no matching AngelScript primitive");
} else {
if (sizeof(T) == 4)
return "float";
else if (sizeof(T) == 8)
return "double";
else
static_assert(always_false<T>, "value_type has no matching AngelScript primitive");
}
}
template<typename atomic_type, typename divisible_type> void register_atomic_type(asIScriptEngine* engine, const std::string& type_name, const std::string& regular_type_name) {
	// The following functions are available on all atomic types
	// An atomic that needs more than 4-byte alignment (the 8-byte ones: atomic_int64, atomic_uint64, atomic_double) is flagged
	// asOBJ_APP_CLASS_ALIGN8, which AngelScript (with its fix-align8-value-type-layout patch) honours by putting a declared
	// variable of such a type on the heap and a script class member of it at an 8-byte offset. AngelScript aligns value types
	// to 4 bytes otherwise, so `int x; atomic_int64 a;` and `class C { int x; atomic_int64 a; }` put the atomic at an address
	// that was 4 mod 8, and its first operation crashed with SIGBUS on ARMv8.0 and ARMv7 Android devices.
	engine->RegisterObjectType(type_name.c_str(), sizeof(atomic_type), asOBJ_VALUE | asOBJ_POD | asGetTypeTraits<atomic_type>() | (alignof(atomic_type) > 4 ? asOBJ_APP_CLASS_ALIGN8 : 0));
	engine->RegisterObjectBehaviour(type_name.c_str(), asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(atomics_construct<atomic_type>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour(type_name.c_str(), asBEHAVE_DESTRUCT, "void f()", asFUNCTION(atomics_destruct<atomic_type>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type_name.c_str(), "bool is_lock_free() const", asMETHODPR(atomic_type, is_lock_free, () const noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("void store(%s val, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name).c_str(), asMETHODPR(atomic_type, store, (divisible_type, std::memory_order) noexcept, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opAssign(%s val)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, operator=, (divisible_type) noexcept, divisible_type), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s load(memory_order order = MEMORY_ORDER_SEQ_CST) const", regular_type_name).c_str(), asMETHODPR(atomic_type, load, (std::memory_order) const noexcept, divisible_type), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opImplConv() const", regular_type_name).c_str(), asMETHODPR(atomic_type, operator divisible_type, () const noexcept, divisible_type), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s exchange(%s desired, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, exchange, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool compare_exchange_weak(%s& expected, %s desired, memory_order success, memory_order failure)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, compare_exchange_weak, (divisible_type&, divisible_type, std::memory_order, std::memory_order) noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool compare_exchange_weak(%s& expected, %s desired, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, compare_exchange_weak, (divisible_type&, divisible_type, std::memory_order) noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool compare_exchange_strong(%s& expected, %s desired, memory_order success, memory_order failure)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, compare_exchange_strong, (divisible_type&, divisible_type, std::memory_order, std::memory_order) noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("bool compare_exchange_strong(%s& expected, %s desired, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, compare_exchange_strong, (divisible_type&, divisible_type, std::memory_order) noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(type_name.c_str(), Poco::format("void wait(%s old, memory_order order = MEMORY_ORDER_SEQ_CST) const", regular_type_name).c_str(), asFUNCTION((atomic_wait<atomic_type, divisible_type>)), asCALL_CDECL_OBJFIRST);
engine->RegisterObjectMethod(type_name.c_str(), "void notify_one()", asFUNCTION(atomic_notify_one<atomic_type>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type_name.c_str(), "void notify_all()", asFUNCTION(atomic_notify_all<atomic_type>), asCALL_CDECL_OBJFIRST);
	// Begin type-specific atomics
if constexpr((std::is_integral_v<divisible_type>
#ifdef __cpp_lib_atomic_float
		|| std::is_floating_point_v<divisible_type>
#endif
		) && !std::is_same_v<divisible_type, bool>) {
		engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_add(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_add, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
		engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_sub(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_sub, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
		#ifdef __cpp_lib_atomic_min_max // Only available in C++26 mode or later
		if constexpr(std::is_integral_v<divisible_type>) {
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_max(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_max, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
		engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_min(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_min, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
	}
		#endif
		engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opAddAssign(%s arg)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, operator+=, (divisible_type) noexcept, divisible_type), asCALL_THISCALL);
		engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opSubAssign(%s arg)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, operator-=, (divisible_type) noexcept, divisible_type), asCALL_THISCALL);
		if constexpr(std::is_integral_v<divisible_type>) {
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opPreInc()", regular_type_name).c_str(), asMETHODPR(atomic_type, operator++, () noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opPostInc()", regular_type_name).c_str(), asFUNCTION((atomic_post_inc<atomic_type, divisible_type>)), asCALL_CDECL_OBJFIRST);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opPreDec()", regular_type_name).c_str(), asMETHODPR(atomic_type, operator--, () noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opPostDec()", regular_type_name).c_str(), asFUNCTION((atomic_post_dec<atomic_type, divisible_type>)), asCALL_CDECL_OBJFIRST);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_and(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_and, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_or(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_or, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s fetch_xor(%s arg, memory_order order = MEMORY_ORDER_SEQ_CST)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, fetch_xor, (divisible_type, std::memory_order) noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opAndAssign(%s arg)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, operator&=, (divisible_type) noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opOrAssign(%s arg)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, operator|=, (divisible_type) noexcept, divisible_type), asCALL_THISCALL);
			engine->RegisterObjectMethod(type_name.c_str(), Poco::format("%s opXorAssign(%s arg)", regular_type_name, regular_type_name).c_str(), asMETHODPR(atomic_type, operator^=, (divisible_type) noexcept, divisible_type), asCALL_THISCALL);
		}
	}
	engine->RegisterObjectMethod(type_name.c_str(), "bool get_is_always_lock_free() property", asFUNCTION(is_always_lock_free<atomic_type>), asCALL_CDECL_OBJFIRST);
}

void RegisterAtomics(asIScriptEngine* engine) {
	// Memory order
	engine->RegisterEnum("memory_order");
	engine->RegisterEnumValue("memory_order", "MEMORY_ORDER_RELAXED", static_cast<std::underlying_type_t<std::memory_order>>(std::memory_order_relaxed));
	engine->RegisterEnumValue("memory_order", "MEMORY_ORDER_ACQUIRE", static_cast<std::underlying_type_t<std::memory_order>>(std::memory_order_acquire));
	engine->RegisterEnumValue("memory_order", "MEMORY_ORDER_RELEASE", static_cast<std::underlying_type_t<std::memory_order>>(std::memory_order_release));
	engine->RegisterEnumValue("memory_order", "MEMORY_ORDER_ACQ_REL", static_cast<std::underlying_type_t<std::memory_order>>(std::memory_order_acq_rel));
	engine->RegisterEnumValue("memory_order", "MEMORY_ORDER_SEQ_CST", static_cast<std::underlying_type_t<std::memory_order>>(std::memory_order_seq_cst));
	// Atomic flag
	engine->RegisterObjectType("atomic_flag", sizeof(std::atomic_flag), asOBJ_VALUE | asOBJ_POD | asGetTypeTraits<std::atomic_flag>());
	engine->RegisterObjectBehaviour("atomic_flag", asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(atomics_construct<std::atomic_flag>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("atomic_flag", asBEHAVE_DESTRUCT, "void f()", asFUNCTION(atomics_destruct<std::atomic_flag>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("atomic_flag", "void clear(memory_order order = MEMORY_ORDER_SEQ_CST)", asMETHODPR(std::atomic_flag, clear, (std::memory_order), void), asCALL_THISCALL);
	engine->RegisterObjectMethod("atomic_flag", "bool test(memory_order order = MEMORY_ORDER_SEQ_CST) const", asMETHODPR(std::atomic_flag, test, (std::memory_order) const noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod("atomic_flag", "bool test_and_set(memory_order order = MEMORY_ORDER_SEQ_CST)", asMETHODPR(std::atomic_flag, test_and_set, (std::memory_order) noexcept, bool), asCALL_THISCALL);
	engine->RegisterObjectMethod("atomic_flag", "void wait(bool old, memory_order order = MEMORY_ORDER_SEQ_CST) const", asFUNCTION(atomic_flag_wait), asCALL_CDECL_OBJFIRST); // See atomic_wait().
	engine->RegisterObjectMethod("atomic_flag", "void notify_one()", asFUNCTION(atomic_notify_one<std::atomic_flag>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("atomic_flag", "void notify_all()", asFUNCTION(atomic_notify_all<std::atomic_flag>), asCALL_CDECL_OBJFIRST);
	register_atomic_type<std::atomic_int, int>(engine, "atomic_int", "int");
	register_atomic_type<std::atomic_uint, unsigned int>(engine, "atomic_uint", "uint");
	register_atomic_type<std::atomic_int8_t, std::int8_t>(engine, "atomic_int8", "int8");
	register_atomic_type<std::atomic_uint8_t, std::uint8_t>(engine, "atomic_uint8", "uint8");
	register_atomic_type<std::atomic_int16_t, std::int16_t>(engine, "atomic_int16", "int16");
	register_atomic_type<std::atomic_uint16_t, std::uint16_t>(engine, "atomic_uint16", "uint16");
	register_atomic_type<std::atomic_int32_t, std::int32_t>(engine, "atomic_int32", "int32");
	register_atomic_type<std::atomic_uint32_t, std::uint32_t>(engine, "atomic_uint32", "uint32");
	register_atomic_type<std::atomic_int64_t, std::int64_t>(engine, "atomic_int64", "int64");
	register_atomic_type<std::atomic_uint64_t, std::uint64_t>(engine, "atomic_uint64", "uint64");
	register_atomic_type<std::atomic_bool, bool>(engine, "atomic_bool", "bool");
#ifdef __cpp_lib_atomic_lock_free_type_aliases
	register_atomic_type<std::atomic_signed_lock_free, std::atomic_signed_lock_free::value_type>(engine, "atomic_signed_lock_free", as_script_int_name<std::atomic_signed_lock_free::value_type>());
	register_atomic_type<std::atomic_unsigned_lock_free, std::atomic_unsigned_lock_free::value_type>(engine, "atomic_unsigned_lock_free", as_script_int_name<std::atomic_unsigned_lock_free::value_type>());
#endif
	register_atomic_type<std::atomic<float>, float>(engine, "atomic_float", "float");
	register_atomic_type<std::atomic<double>, double>(engine, "atomic_double", "double");
	engine->RegisterGlobalFunction("void atomic_thread_fence(memory_order order)", asFUNCTION(std::atomic_thread_fence), asCALL_CDECL);
}

// A scoped lock (mutex_lock, rw_write_lock...) holds the reference to its mutex that its constructor is given until it is destroyed, and lets go of it after unlocking. The constructor's parameter is declared T@, not T@+, so the reference is the constructor's to keep or let go of: it was never let go of, so every lock leaked a reference to its mutex (a 32-bit count, which after 2^31 locks of one mutex wrapped and freed the mutex while still in use), and a lock of a null rw_lock dereferenced null.
template <class L, class T> struct script_scoped_lock {
	T* target;
	L lock;
	template <typename... A> script_scoped_lock(T* target, A... args) : target(target), lock(*target, args...) {}
};
template <class L, class T, typename... A> void script_scoped_lock_construct(void* mem, T* target, A... args) {
	if (!target) throw NullPointerException("cannot lock a null handle");
	try {
		new (mem) script_scoped_lock<L, T>(target, args...);
	} catch (...) {
		angelscript_refcounted_release<T>(target); // Not locked (a timeout), so nothing holds it.
		throw;
	}
}
template <class L, class T> void script_scoped_lock_destruct(script_scoped_lock<L, T>* mem) {
	T* target = mem->target;
	mem->~script_scoped_lock<L, T>(); // Unlocks first.
	angelscript_refcounted_release<T>(target);
}
template <class T> void script_scoped_lock_unlock(script_scoped_lock<ScopedLockWithUnlock<T>, T>* mem) {
	mem->lock.unlock();
}
// Poco takes the script's uint milliseconds as a long, 4 bytes on Windows and 32-bit targets, where 2^31 and more became negative: a wait of
// 4294967295 ms (meant as for ever) ended at once, a lock(ms) timed out at once, a thread_sleep() on a script thread returned at once and join(ms)
// returned false at once. The longest time a long holds (24.8 days there) is waited instead; it is one less, as Poco's Windows waits add 1.
long poco_ms(unsigned int ms) {
	return long(std::min<unsigned long long>(ms, (unsigned long long)LONG_MAX - 1));
}
template <class T> void mutex_lock_ms(T* mutex, unsigned int ms) {
	mutex->lock(poco_ms(ms));
}
template <class T> bool mutex_try_lock_ms(T* mutex, unsigned int ms) {
	return mutex->tryLock(poco_ms(ms));
}
// mutex_lock(m, ms) and fast_mutex_lock(m, ms) gave the uint to Poco's ScopedLockWithUnlock(M&, long) as it was, so they still timed out at once for 2^31 ms and more there (4294967295 included) while another thread held the mutex.
template <class L, class T> void script_scoped_lock_construct_ms(void* mem, T* target, unsigned int ms) {
	script_scoped_lock_construct<L, T, long>(mem, target, poco_ms(ms));
}
bool thread_sleep(unsigned int ms) {
	script_wait wait;
	auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
	for (long long left = poco_ms(ms);;) {
		long slice = long(std::min<long long>(left, wait.slice()));
		if (!Thread::current()) Thread::sleep(slice);
		else if (!Thread::trySleep(slice)) return false;
		left = std::chrono::duration_cast<std::chrono::milliseconds>(until - std::chrono::steady_clock::now() + std::chrono::microseconds(999)).count(); // Rounded up: never shorter than asked.
		if (left < 1 || wait.ended()) return true;
	}
}
// The script's uint fits the OS thread id on every target (a Windows DWORD, a Linux pid_t, an Apple mach port), but Poco returns it
// as a long, which is 8 bytes on 64-bit Linux and Apple targets. Poco has no implementation for Android (it returns 0 for every
// thread there), so the id comes from gettid() on Android.
unsigned int thread_current_id() {
	#ifdef __ANDROID__
	return (unsigned int)gettid();
	#else
	return (unsigned int)Thread::currentOsTid();
	#endif
}
bool thread_try_join(Thread* thread, unsigned int ms) {
	if (auto link = pool_thread_link_of(thread)) return event_wait_main(link->ended, poco_ms(ms));
	return script_thread_join(thread, ms); // See script_thread_life.
}
void event_wait(Event* event) {
	event_wait_main(*event, -1);
}
void event_wait_ms(Event* event, unsigned int ms) {
	bool ended = false;
	if (!event_wait_main(*event, poco_ms(ms), &ended) && !ended) throw TimeoutException(); // as Poco's wait(ms) did
}
bool event_try_wait(Event* event, unsigned int ms) {
	return event_wait_main(*event, poco_ms(ms));
}
bool async_try_wait(async_result* result, unsigned int ms) {
	return event_wait_main(*result->progress, poco_ms(ms));
}

// mutex, fast_mutex, named_mutex and spinlock_mutex keep which thread holds them and how many times, so that unlock() by a thread that doesn't hold one (it is unlocked, or another thread locked it) raises on every platform. Poco's unlock() went straight to the system: on Windows, LeaveCriticalSection by another thread while one held the mutex let a third thread in beside the holder, silently, and an unlock of an unlocked one did nothing; POSIX's recursive mutex raised "cannot unlock mutex" for both, and its non-recursive fast mutex unlocked it whoever held it. Locking is Poco's as before: recursive for mutex, and for fast_mutex where the system's is (Windows). named_mutex and spinlock_mutex were Poco's own until round 45: another thread's unlock() of a spinlock_mutex let a third thread in beside the holder, and an unlock() of a named_mutex nobody here held did nothing on Windows but raised the count of the POSIX semaphore behind it, after which two holders got in.
// A lock wait (a mutex's, an rw_lock's, the scripts' global lock) that the script is ending can end, see script_wait: lock() waited in the
// system's (or Poco's) lock, which nothing ends but the holder letting go, so exit() called on a script thread while the main thread waited
// for a mutex another thread kept never ended the program, and a script thread waiting so at the end kept the engine (script_threads_stop()
// waits a quarter of a second). The wait raises this then; the script doesn't see it, as its context is aborted.
static void script_lock_wait_ended() {
	throw SystemException("the script is ending");
}
template <class T> class script_mutex : public T {
	std::atomic<std::thread::id> owner{}; // A thread compares it only with its own id, which only it stores.
	unsigned int count = 0; // Changed only by the thread holding the mutex.
	// A thread that can't take the mutex at once waits on freed, which unlock() signals, in script_wait's slices (see
	// script_lock_wait_ended()): Poco's timed tryLock polls every 5 ms on Windows, which would slow every handover. A named mutex's other
	// holders can be other processes, whose unlock signals nothing here: it is tried again every 10 ms.
	std::mutex gate;
	std::condition_variable freed;
	unsigned int waiters = 0; // Under gate.
	void acquired() {
		if (count++ == 0) owner.store(std::this_thread::get_id(), std::memory_order_relaxed);
	}
	// Takes the mutex, waiting until the time given (or for ever); false when that time came first.
	bool take(bool timed, std::chrono::steady_clock::time_point until) {
		if (T::tryLock()) {
			acquired();
			return true;
		}
		script_wait waiting;
		std::unique_lock<std::mutex> lock(gate);
		waiters++;
		for (;;) {
			if (T::tryLock()) break;
			auto now = std::chrono::steady_clock::now();
			if (timed && now >= until) {
				waiters--;
				return false;
			}
			if (waiting.ended()) {
				waiters--;
				lock.unlock();
				script_lock_wait_ended();
			}
			long slice = waiting.slice();
			if constexpr (std::is_same<T, NamedMutex>::value) slice = std::min(slice, 10L);
			auto wake = now + std::chrono::milliseconds(slice);
			freed.wait_until(lock, timed && until < wake ? until : wake);
			#ifdef __APPLE__
			if (thread_is_main()) { // See event_wait_main().
				lock.unlock();
				apple_run_main_loop_once();
				lock.lock();
			}
			#endif
		}
		waiters--;
		lock.unlock();
		acquired();
		return true;
	}
	static std::chrono::steady_clock::time_point deadline(long milliseconds) {
		return std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds > 0 ? milliseconds : 0);
	}
public:
	using T::T; // named_mutex's name.
	void lock() { take(false, {}); }
	void lock(long milliseconds) {
		if (!take(true, deadline(milliseconds))) throw TimeoutException(); // As Poco's lock(ms).
	}
	bool tryLock() {
		if (!T::tryLock()) return false;
		acquired();
		return true;
	}
	bool tryLock(long milliseconds) { return take(true, deadline(milliseconds)); }
	void unlock() {
		// A mutex that isn't locked is left alone, as the documentation says; one held by another thread can't be unlocked here, on any
		// platform (Windows let it through, which broke the other thread's mutual exclusion; POSIX Poco threw).
		std::thread::id cur = owner.load(std::memory_order_relaxed);
		if (cur == std::thread::id()) return;
		if (cur != std::this_thread::get_id()) throw SystemException("cannot unlock mutex");
		if (--count == 0) owner.store(std::thread::id(), std::memory_order_relaxed);
		T::unlock();
		std::lock_guard<std::mutex> lock(gate); // See freed.
		if (waiters) freed.notify_all();
	}
};

// rw_lock is NVGT's own, so that it behaves the same on every platform. It was Poco's RWLock, which on Android (RWLock_Android.h) is one plain
// mutex: two readers excluded each other, try_read_lock failed while another thread read, and a thread taking a read lock twice, or two reading
// threads waiting for each other, deadlocked. On Windows and with glibc an unlock() with nothing locked broke it for good: no write lock got in
// again. Readers share it and a writer has it alone. A thread waiting to write keeps new readers out, as on Windows, so that readers can't keep a
// writer waiting for ever, but a thread that already reads gets in again (it would wait for itself; on Windows it did while a writer waited).
// Locking it in a way that would wait for itself for ever (a read or write lock while holding the write lock, the write lock while reading)
// raises, as glibc did for a write lock taken twice. unlock() lets go of the thread's write lock or one of its read locks; a thread holding
// none lets go of the write lock or a read lock another thread holds, as Windows did (a lock handed to another thread to unlock), and with
// nothing locked it does nothing, as mutex.unlock() does.
class script_rw_lock {
	typedef std::vector<std::pair<std::thread::id, unsigned int>> reader_list;
	std::mutex state_mutex;
	std::condition_variable changed;
	std::thread::id writer; // The thread holding the write lock, std::thread::id() when none does.
	unsigned int writers_waiting = 0;
	reader_list readers; // The threads holding read locks, each with how many it holds.
	reader_list::iterator reader(std::thread::id thread) {
		return std::find_if(readers.begin(), readers.end(), [thread](const reader_list::value_type& r) { return r.first == thread; });
	}
	// Waits on changed until ready(), in script_wait's slices: see script_lock_wait_ended().
	template <class F> void wait_until(std::unique_lock<std::mutex>& lock, F ready) {
		if (ready()) return;
		script_wait waiting;
		while (!ready()) {
			if (waiting.ended()) script_lock_wait_ended();
			changed.wait_for(lock, std::chrono::milliseconds(waiting.slice()));
			#ifdef __APPLE__
			if (thread_is_main()) { // See event_wait_main().
				lock.unlock();
				apple_run_main_loop_once();
				lock.lock();
			}
			#endif
		}
	}
public:
	void read_lock() {
		std::thread::id me = std::this_thread::get_id();
		std::unique_lock<std::mutex> lock(state_mutex);
		if (writer == me) throw SystemException("cannot lock reader/writer lock");
		reader_list::iterator r = reader(me);
		if (r != readers.end()) {
			if (r->second == UINT_MAX) throw SystemException("cannot lock reader/writer lock");
			r->second++;
			return;
		}
		wait_until(lock, [this] { return writer == std::thread::id() && writers_waiting == 0; });
		readers.emplace_back(me, 1);
	}
	bool try_read_lock() {
		std::thread::id me = std::this_thread::get_id();
		std::lock_guard<std::mutex> lock(state_mutex);
		if (writer != std::thread::id()) return false;
		reader_list::iterator r = reader(me);
		if (r != readers.end()) {
			if (r->second == UINT_MAX) return false;
			r->second++;
			return true;
		}
		if (writers_waiting) return false;
		readers.emplace_back(me, 1);
		return true;
	}
	void write_lock() {
		std::thread::id me = std::this_thread::get_id();
		std::unique_lock<std::mutex> lock(state_mutex);
		if (writer == me || reader(me) != readers.end()) throw SystemException("cannot lock reader/writer lock");
		writers_waiting++;
		try {
			wait_until(lock, [this] { return writer == std::thread::id() && readers.empty(); });
		} catch (...) {
			writers_waiting--;
			changed.notify_all(); // The readers it kept out.
			throw;
		}
		writers_waiting--;
		writer = me;
	}
	bool try_write_lock() {
		std::lock_guard<std::mutex> lock(state_mutex);
		if (writer != std::thread::id() || !readers.empty()) return false;
		writer = std::this_thread::get_id();
		return true;
	}
	// Lets go of the write lock or a read lock the thread holds, or with others_too, when it holds none, of another thread's.
	void release(std::thread::id thread, bool others_too) {
		std::lock_guard<std::mutex> lock(state_mutex);
		reader_list::iterator r = reader(thread);
		if (writer == thread) writer = std::thread::id();
		else if (r != readers.end()) {
			if (--r->second == 0) readers.erase(r);
		} else if (!others_too) return;
		else if (writer != std::thread::id()) writer = std::thread::id();
		else if (!readers.empty()) {
			if (--readers.back().second == 0) readers.pop_back();
		} else return;
		changed.notify_all();
	}
	void unlock() { release(std::this_thread::get_id(), true); }
};
// acquire_exclusive_lock() and the others (see RegisterScriptstuff() in scriptstuff.cpp) share one of these, never destroyed, so that a thread
// still holding or asking for it while the program exits finds it alive. It was a std::shared_mutex: release_exclusive_lock() or
// release_shared_lock() with nothing held ended the program on Windows (STATUS_RESOURCE_NOT_OWNED, which no script catch sees) and was
// undefined elsewhere, and the exclusive lock taken twice, or while holding the shared one, waited for ever. Now it behaves as rw_lock does.
static script_rw_lock& script_global_lock() {
	static script_rw_lock* lock = new script_rw_lock();
	return *lock;
}
void script_acquire_exclusive_lock() { script_global_lock().write_lock(); }
void script_release_exclusive_lock() { script_global_lock().unlock(); }
void script_acquire_shared_lock() { script_global_lock().read_lock(); }
void script_release_shared_lock() { script_global_lock().unlock(); }
// rw_scoped_lock, rw_read_lock and rw_write_lock lock when made. Destroyed, by whichever thread, they let go of the lock the thread that made
// them holds, or of none if it holds none any more: Poco's unlocked once more whatever had happened, so after an unlock by hand that took another
// thread's lock or, with nothing locked, broke the lock.
class script_rw_hold {
	script_rw_lock& target;
	std::thread::id holder;
public:
	script_rw_hold(script_rw_lock& target, bool write) : target(target), holder(std::this_thread::get_id()) {
		if (write) target.write_lock();
		else target.read_lock();
	}
	~script_rw_hold() {
		try {
			target.release(holder, false);
		} catch (...) {}
	}
	script_rw_hold(const script_rw_hold&) = delete;
	script_rw_hold& operator=(const script_rw_hold&) = delete;
};
struct script_rw_read_hold : script_rw_hold {
	script_rw_read_hold(script_rw_lock& target) : script_rw_hold(target, false) {}
};
struct script_rw_write_hold : script_rw_hold {
	script_rw_write_hold(script_rw_lock& target) : script_rw_hold(target, true) {}
};

template <class T> void RegisterMutexType(asIScriptEngine* engine, const std::string& type) {
	angelscript_refcounted_register<T>(engine, type.c_str());
	if constexpr(std::is_same<T, script_mutex<NamedMutex>>::value) engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ m(const string&in name)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const std::string&>)), asCALL_CDECL);
	else {
		engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ m()", type).c_str(), asFUNCTION(angelscript_refcounted_factory<T>), asCALL_CDECL);
		engine->RegisterObjectMethod(type.c_str(), _O("void lock(uint milliseconds)"), asFUNCTION(mutex_lock_ms<T>), asCALL_CDECL_OBJFIRST);
		engine->RegisterObjectMethod(type.c_str(), _O("bool try_lock(uint milliseconds)"), asFUNCTION(mutex_try_lock_ms<T>), asCALL_CDECL_OBJFIRST);
	}
	engine->RegisterObjectMethod(type.c_str(), _O("void lock()"), asMETHODPR(T, lock, (), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), _O("bool try_lock()"), asMETHODPR(T, tryLock, (), bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), _O("void unlock()"), asMETHOD(T, unlock), asCALL_THISCALL);
	typedef script_scoped_lock<ScopedLockWithUnlock<T>, T> lock_type;
	engine->RegisterObjectType(format("%s_lock", type).c_str(), sizeof(lock_type), asOBJ_VALUE | asGetTypeTraits<lock_type>());
	engine->RegisterObjectBehaviour(format("%s_lock", type).c_str(), asBEHAVE_CONSTRUCT, format("void f(%s@ target)", type).c_str(), asFUNCTION((script_scoped_lock_construct<ScopedLockWithUnlock<T>, T>)), asCALL_CDECL_OBJFIRST);
	if constexpr(!std::is_same<T, script_mutex<NamedMutex>>::value) engine->RegisterObjectBehaviour(format("%s_lock", type).c_str(), asBEHAVE_CONSTRUCT, format("void f(%s@ target, uint milliseconds)", type).c_str(), asFUNCTION((script_scoped_lock_construct_ms<ScopedLockWithUnlock<T>, T>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour(format("%s_lock", type).c_str(), asBEHAVE_DESTRUCT, "void f()", asFUNCTION((script_scoped_lock_destruct<ScopedLockWithUnlock<T>, T>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(format("%s_lock", type).c_str(), _O("void unlock()"), asFUNCTION(script_scoped_lock_unlock<T>), asCALL_CDECL_OBJFIRST);
}

static std::thread::id g_main_thread_id;
bool thread_is_main() { return std::this_thread::get_id() == g_main_thread_id; }

void RegisterThreading(asIScriptEngine* engine) {
	g_main_thread_id = std::this_thread::get_id();
	engine->RegisterEnum("thread_priority");
	engine->RegisterEnumValue("thread_priority", "THREAD_PRIORITY_LOWEST", Thread::Priority::PRIO_LOWEST);
	engine->RegisterEnumValue("thread_priority", "THREAD_PRIORITY_LOW", Thread::Priority::PRIO_LOW);
	engine->RegisterEnumValue("thread_priority", "THREAD_PRIORITY_NORMAL", Thread::Priority::PRIO_NORMAL);
	engine->RegisterEnumValue("thread_priority", "THREAD_PRIORITY_HIGH", Thread::Priority::PRIO_HIGH);
	engine->RegisterEnumValue("thread_priority", "THREAD_PRIORITY_HIGHEST", Thread::Priority::PRIO_HIGHEST);
	engine->RegisterObjectType("thread", 0, asOBJ_REF);
	engine->RegisterObjectBehaviour("thread", asBEHAVE_ADDREF, "void f()", asFUNCTION(angelscript_refcounted_duplicate<Thread>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("thread", asBEHAVE_RELEASE, "void f()", asFUNCTION(thread_release), asCALL_CDECL_OBJFIRST); // See script_thread_current.
	engine->RegisterGlobalFunction("bool get_thread_is_main() property", asFUNCTION(thread_is_main), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("uint thread_current_id()"), asFUNCTION(thread_current_id), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("void thread_yield()"), asFUNCTION(Thread::yield), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("bool thread_sleep(uint ms)"), asFUNCTION(thread_sleep), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("thread@+ get_thread_current() property"), asFUNCTION(script_thread_current), asCALL_CDECL);
	engine->RegisterFuncdef(_O("void thread_callback(dictionary@ args)"));
	engine->RegisterObjectBehaviour(_O("thread"), asBEHAVE_FACTORY, _O("thread@ t()"), asFUNCTION(script_thread_new<>), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("thread"), asBEHAVE_FACTORY, _O("thread@ t(const string&in name)"), asFUNCTION((script_thread_new<const std::string&>)), asCALL_CDECL);
	engine->RegisterObjectMethod(_O("thread"), _O("int get_id() const property"), asFUNCTION(thread_get_id), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("void set_priority(thread_priority priority) property"), asFUNCTION(thread_set_priority), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("thread_priority get_priority() const property"), asFUNCTION(thread_get_priority), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("void set_name(const string&in name) property"), asFUNCTION(thread_set_name), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("string get_name() const property"), asFUNCTION(thread_get_name), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("void join()"), asFUNCTION(thread_join), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("bool join(uint ms)"), asFUNCTION(thread_try_join), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("bool get_running() const property"), asFUNCTION(thread_is_running), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("void start(thread_callback@ routine, dictionary@ args = null)"), asFUNCTION(thread_begin), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread"), _O("void wake_up()"), asFUNCTION(thread_wake_up), asCALL_CDECL_OBJFIRST);
	RegisterMutexType<script_mutex<Mutex>>(engine, "mutex");
	RegisterMutexType<script_mutex<FastMutex>>(engine, "fast_mutex");
	RegisterMutexType<script_mutex<NamedMutex>>(engine, "named_mutex");
	RegisterMutexType<script_mutex<SpinlockMutex>>(engine, "spinlock_mutex");
	angelscript_refcounted_register<script_rw_lock>(engine, "rw_lock");
	engine->RegisterObjectBehaviour(_O("rw_lock"), asBEHAVE_FACTORY, _O("rw_lock@ l()"), asFUNCTION(angelscript_refcounted_factory<script_rw_lock>), asCALL_CDECL);
	engine->RegisterObjectMethod(_O("rw_lock"), _O("void read_lock()"), asMETHOD(script_rw_lock, read_lock), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("rw_lock"), _O("bool try_read_lock()"), asMETHOD(script_rw_lock, try_read_lock), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("rw_lock"), _O("void write_lock()"), asMETHOD(script_rw_lock, write_lock), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("rw_lock"), _O("bool try_write_lock()"), asMETHOD(script_rw_lock, try_write_lock), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("rw_lock"), _O("void unlock()"), asMETHOD(script_rw_lock, unlock), asCALL_THISCALL);
	engine->RegisterObjectType("rw_scoped_lock", sizeof(script_scoped_lock<script_rw_hold, script_rw_lock>), asOBJ_VALUE | asGetTypeTraits<script_scoped_lock<script_rw_hold, script_rw_lock>>());
	engine->RegisterObjectBehaviour("rw_scoped_lock", asBEHAVE_CONSTRUCT, "void f(rw_lock@ lock, bool write)", asFUNCTION((script_scoped_lock_construct<script_rw_hold, script_rw_lock, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("rw_scoped_lock", asBEHAVE_DESTRUCT, "void f()", asFUNCTION((script_scoped_lock_destruct<script_rw_hold, script_rw_lock>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectType("rw_read_lock", sizeof(script_scoped_lock<script_rw_read_hold, script_rw_lock>), asOBJ_VALUE | asGetTypeTraits<script_scoped_lock<script_rw_read_hold, script_rw_lock>>());
	engine->RegisterObjectBehaviour("rw_read_lock", asBEHAVE_CONSTRUCT, "void f(rw_lock@ target)", asFUNCTION((script_scoped_lock_construct<script_rw_read_hold, script_rw_lock>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("rw_read_lock", asBEHAVE_DESTRUCT, "void f()", asFUNCTION((script_scoped_lock_destruct<script_rw_read_hold, script_rw_lock>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectType("rw_write_lock", sizeof(script_scoped_lock<script_rw_write_hold, script_rw_lock>), asOBJ_VALUE | asGetTypeTraits<script_scoped_lock<script_rw_write_hold, script_rw_lock>>());
	engine->RegisterObjectBehaviour("rw_write_lock", asBEHAVE_CONSTRUCT, "void f(rw_lock@ target)", asFUNCTION((script_scoped_lock_construct<script_rw_write_hold, script_rw_lock>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("rw_write_lock", asBEHAVE_DESTRUCT, "void f()", asFUNCTION((script_scoped_lock_destruct<script_rw_write_hold, script_rw_lock>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterEnum("thread_event_type");
	engine->RegisterEnumValue("thread_event_type", "THREAD_EVENT_MANUAL_RESET", Event::EVENT_MANUALRESET);
	engine->RegisterEnumValue("thread_event_type", "THREAD_EVENT_AUTO_RESET", Event::EVENT_AUTORESET);
	angelscript_refcounted_register<Event>(engine, "thread_event");
	engine->RegisterObjectBehaviour("thread_event", asBEHAVE_FACTORY, "thread_event@ e(thread_event_type type = THREAD_EVENT_AUTO_RESET)", asFUNCTION((angelscript_refcounted_factory<Event, Event::EventType>)), asCALL_CDECL);
	engine->RegisterObjectMethod(_O("thread_event"), _O("void set()"), asMETHOD(Event, set), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("thread_event"), _O("void wait()"), asFUNCTION(event_wait), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread_event"), _O("void wait(uint ms)"), asFUNCTION(event_wait_ms), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread_event"), _O("bool try_wait(uint ms)"), asFUNCTION(event_try_wait), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread_event"), _O("void reset()"), asMETHOD(Event, reset), asCALL_THISCALL);
	engine->RegisterObjectType("thread_pool", 0, asOBJ_REF);
	engine->RegisterObjectBehaviour("thread_pool", asBEHAVE_ADDREF, "void f()", asFUNCTION(angelscript_refcounted_duplicate<ThreadPool>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("thread_pool", asBEHAVE_RELEASE, "void f()", asFUNCTION(thread_pool_release), asCALL_CDECL_OBJFIRST); // See pool_tasks_end().
	engine->RegisterObjectBehaviour("thread_pool", asBEHAVE_FACTORY, format("thread_pool@ p(int min_capacity = 2, int max_capacity = 16, int idle_time = 60, int stack_size = %d)", POCO_THREAD_STACK_SIZE).c_str(), asFUNCTION(thread_pool_factory), asCALL_CDECL);
	engine->RegisterObjectMethod("thread_pool", "void add_capacity(int modifier)", asFUNCTION(thread_pool_add_capacity), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("thread_pool", "int get_capacity() const property", asMETHOD(ThreadPool, capacity), asCALL_THISCALL);
	engine->RegisterObjectMethod("thread_pool", "void set_stack_size(int size) property", asFUNCTION(thread_pool_set_stack_size), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("thread_pool", "int get_stack_size() const property", asMETHOD(ThreadPool, getStackSize), asCALL_THISCALL);
	engine->RegisterObjectMethod("thread_pool", "int get_used() const property", asMETHOD(ThreadPool, used), asCALL_THISCALL);
	engine->RegisterObjectMethod("thread_pool", "int get_allocated() const property", asMETHOD(ThreadPool, allocated), asCALL_THISCALL);
	engine->RegisterObjectMethod("thread_pool", "int get_available() const property", asMETHOD(ThreadPool, available), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("thread_pool"), _O("void start(thread_callback@ routine, dictionary@ args = null)"), asFUNCTIONPR(pooled_thread_begin, (ThreadPool*, asIScriptFunction*, CScriptDictionary*), void), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread_pool"), _O("void start(thread_callback@ routine, dictionary@ args, thread_priority priority)"), asFUNCTIONPR(pooled_thread_begin, (ThreadPool*, asIScriptFunction*, CScriptDictionary*, Thread::Priority), void), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread_pool"), _O("void start(thread_callback@ routine, dictionary@ args, const string&in name)"), asFUNCTIONPR(pooled_thread_begin, (ThreadPool*, asIScriptFunction*, CScriptDictionary*, const std::string&), void), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("thread_pool"), _O("void start(thread_callback@ routine, dictionary@ args, const string&in name, thread_priority priority)"), asFUNCTIONPR(pooled_thread_begin, (ThreadPool*, asIScriptFunction*, CScriptDictionary*, const std::string&, Thread::Priority), void), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("thread_pool", "void stop_all()", asFUNCTION(pool_stop_all), asCALL_CDECL_OBJFIRST); // See pool_stop_lock().
	engine->RegisterObjectMethod("thread_pool", "void join_all()", asFUNCTION(pool_join_all), asCALL_CDECL_OBJFIRST); // See there.
	engine->RegisterObjectMethod("thread_pool", "void collect()", asMETHOD(ThreadPool, collect), asCALL_THISCALL);
	engine->RegisterObjectMethod("thread_pool", "const string& get_name() const property", asMETHOD(ThreadPool, name), asCALL_THISCALL);
	engine->RegisterGlobalFunction(_O("thread_pool& get_thread_pool_default() property"), asFUNCTION(thread_pool_default), asCALL_CDECL);
	engine->RegisterObjectType("async<class T>", 0, asOBJ_REF | asOBJ_TEMPLATE);
	engine->RegisterObjectBehaviour("async<T>", asBEHAVE_FACTORY, "async<T>@ f(int&in)", asFUNCTION(async_unprepared_factory), asCALL_CDECL);
	std::string filler; // It would seem for now that the best way is to register as many factories as we support number of arguments+1, for a couple of reasons too long to explain in a comment.
	for (int i = 0; i < 16; i++) {
		filler += "const ?&in";
		engine->RegisterObjectBehaviour("async<T>", asBEHAVE_FACTORY, std::string(std::string("async<T>@ f(int&in, ") + filler + ")").c_str(), asFUNCTION(async_factory), asCALL_GENERIC);
		filler += ", ";
	}
	engine->RegisterObjectBehaviour("async<T>", asBEHAVE_ADDREF, "void f()", asMETHODPR(async_result, duplicate, () const, void), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("async<T>", asBEHAVE_RELEASE, "void f()", asMETHODPR(async_result, release, () const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod("async<T>", "const T& get_value() property", asMETHOD(async_result, get_value), asCALL_THISCALL);
	engine->RegisterObjectMethod("async<T>", "bool get_complete() const property", asMETHOD(async_result, complete), asCALL_THISCALL);
	engine->RegisterObjectMethod("async<T>", "bool get_failed() const property", asMETHOD(async_result, failed), asCALL_THISCALL);
	engine->RegisterObjectMethod("async<T>", "string get_exception() const property", asMETHOD(async_result, get_exception), asCALL_THISCALL);
	engine->RegisterObjectMethod("async<T>", "void wait()", asMETHOD(async_result, wait), asCALL_THISCALL);
	engine->RegisterObjectMethod("async<T>", "bool try_wait(uint ms)", asFUNCTION(async_try_wait), asCALL_CDECL_OBJFIRST);
	RegisterAtomics(engine);
}
