/* scriptstuff.cpp - angelscript subscripting implementation code and various scripting related routines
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

#define NOMINMAX
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string_view>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>
#ifdef _WIN32
	#include <windows.h>
#endif
#include <obfuscate.h>
#include <Poco/Util/Application.h>
#include <Poco/Exception.h>
#include <Poco/Format.h>
#include <Poco/Path.h>
#include <Poco/Thread.h>
#include <scriptany.h>
#include <scriptarray.h>
#include <scriptdictionary.h>
#include <scripthandle.h>
#include <scripthelper.h>
#include "datastreams.h"
#include "nvgt.h"
#include "scriptstuff.h"
#include "timestuff.h"

// The seemingly pointless few lines of code that follow are just a bit of structure that can be used to aid in some types of debugging if needed. Extra code can be added temporarily in the line callback that sets any needed info in the g_DebugInfo string which can easily be read by a c debugger.
std::string g_DebugInfo;
void debug_callback(asIScriptContext* ctx, void* obj) {
}

std::atomic<int> g_GCMode{2};
// The thread of mode 3 is owned here and stopped (joined) by garbage_collect_stop_thread() before the script's module is
// discarded and before the engine is shut down. It went on collecting every 5 ms through the program's end: on an engine being
// shut down and then on a null g_ScriptEngine (a crash at exit), running script destructors after the subsystems they use were
// gone. It also deleted its own Poco::Thread and cleared the pointer with nothing ordering that against
// set_garbage_collect_mode(3) on the script's thread, which could then find the thread still there and start none.
static Poco::Thread* g_GCThread = nullptr; // Guarded by gc_thread_mutex(), as is g_GCThreadRunning.
static bool g_GCThreadRunning = false;
static std::atomic<bool> g_GCThreadStopped{false};
static std::mutex& gc_thread_mutex() {
	alignas(std::mutex) static unsigned char storage[sizeof(std::mutex)]; // Never destroyed: set_garbage_collect_mode() can be called by a destructor run late in the program's end. Not on the heap: first made at the program's end (garbage_collect_stop_thread()) with no memory left, the bad_alloc ended the program.
	static std::mutex* m = new (storage) std::mutex;
	return *m;
}
std::atomic<asQWORD> g_GCAutoFullTime{ticks()};
static std::atomic<bool> g_GCFullRequested{false}; // garbage_collect() in mode 3, see garbage_collect_action().
std::atomic<unsigned int> g_GCAutoFrequency{300000};
void garbage_collect(bool full = true) {
	// One step of both kinds, as the automatic modes take (garbage_collect_action()). It was a detection step only: objects reach the list detection walks, and garbage is freed, only in destruction steps, so in mode 1 (manual) a script calling this regularly, as the documentation asks, never had a new cycle found or any garbage freed by it.
	if (!full && g_GCMode < 3)
		g_ScriptEngine->GarbageCollect(asGC_ONE_STEP);
	else if (full && g_GCMode < 3)
		g_ScriptEngine->GarbageCollect(asGC_FULL_CYCLE);
	else if (full && g_GCMode == 3)
		g_GCFullRequested = true;
}
void garbage_collect_action() {
	// A full collection garbage_collect() asked for in mode 3, run by its thread: it ran one more step only (by moving the
	// periodic second step forward), so garbage_collect() did no full collection in that mode, as it does in the others.
	if (g_GCFullRequested.exchange(false)) {
		g_ScriptEngine->GarbageCollect(asGC_FULL_CYCLE);
		return;
	}
	g_ScriptEngine->GarbageCollect(asGC_ONE_STEP);
	if (ticks() - g_GCAutoFullTime > g_GCAutoFrequency) {
		g_ScriptEngine->GarbageCollect(asGC_ONE_STEP);
		g_GCAutoFullTime = ticks();
	}
}
void garbage_collect_thread(void* user) {
	Poco::Thread::sleep(10);
	for (;;) {
		while (g_GCMode == 3 && !g_GCThreadStopped) {
			Poco::Thread::sleep(5);
			if (g_GCMode == 3 && !g_GCThreadStopped) garbage_collect_action();
		}
		std::lock_guard<std::mutex> lock(gc_thread_mutex());
		if (g_GCMode == 3 && !g_GCThreadStopped) continue; // Mode 3 was set again while this was ending: it goes on.
		g_GCThreadRunning = false;
		break;
	}
	asThreadCleanup(); // The AngelScript data of a thread that ran script destructors.
}
void garbage_collect_stop_thread() {
	Poco::Thread* thread;
	{
		std::lock_guard<std::mutex> lock(gc_thread_mutex());
		g_GCThreadStopped = true;
		thread = g_GCThread;
		g_GCThread = nullptr;
	}
	if (thread) {
		thread->join();
		delete thread;
	}
}
int get_garbage_collect_mode() {
	return g_GCMode;
}
bool set_garbage_collect_mode(int m) {
	if (m < 1 || m > 3) return false;
	std::lock_guard<std::mutex> lock(gc_thread_mutex());
	g_GCMode = m;
	// No thread once the script has ended (garbage_collect_stop_thread()); mode 3 is then only recorded.
	if (m == 3 && !g_GCThreadRunning && !g_GCThreadStopped) {
		// A thread that ended when mode 1 or 2 was set has left the lock for good and only returns: joined at once.
		if (g_GCThread) {
			g_GCThread->join();
			delete g_GCThread;
			g_GCThread = nullptr;
		}
		Poco::Thread* thread = new Poco::Thread;
		asSetScriptHandleSafety(true); // Its collections run script destructors beside the script, see script_threads_begin() in threading.cpp.
		try {
			thread->start(garbage_collect_thread);
		} catch (...) {
			delete thread;
			throw;
		}
		g_GCThread = thread;
		g_GCThreadRunning = true;
	}
	return true;
}
unsigned int get_garbage_collect_auto_frequency() {
	return g_GCAutoFrequency;
}
bool set_garbage_collect_auto_frequency(unsigned int freq) {
	if (freq < 2000 || freq > 86400000) return false;
	g_GCAutoFrequency = freq;
	return true;
}

std::map<asIScriptFunction*, std::chrono::high_resolution_clock::time_point> profiler_cache;
bool is_profiling;
std::chrono::high_resolution_clock::time_point profiler_ticks;
std::chrono::high_resolution_clock::time_point profiler_start = std::chrono::high_resolution_clock::now();
asIScriptFunction* profiler_last_func;
int profiler_current_line = 0;
const char* profiler_current_section = NULL;
// The declarations of the functions in the profile, taken when each is first seen, as it runs. generate_profile() read them from the functions themselves, and one freed since (a compile_function() one let go, a discarded module's) was read after it was freed.
static std::map<asIScriptFunction*, std::string> profiler_decls;
// The profiler's state is written by the line callback of every context, on whichever thread runs it: with no lock, two threads running script while profiling inserted into the maps at once and corrupted them (and generate_profile() read them meanwhile). Held for every use of the state above; recursive, as generate_profile() resets it with the lock held. The line callback reads profiler_running first, without the lock, so that a script that isn't profiled doesn't take it for every line.
static std::recursive_mutex profiler_mutex;
static std::atomic<bool> profiler_running{false};
// The entry of func in the profile, made with initial (and its declaration taken) if there is none.
static std::chrono::high_resolution_clock::time_point& profiler_entry(asIScriptFunction* func, std::chrono::high_resolution_clock::time_point initial) {
	auto it = profiler_cache.find(func);
	if (it != profiler_cache.end()) return it->second;
	if (func) {
		const char* decl = func->GetDeclaration(true, true, true);
		profiler_decls[func] = decl ? decl : "";
	}
	return profiler_cache.emplace(func, initial).first->second;
}

void profiler_callback(asIScriptContext* ctx, void* obj) {
	if (!profiler_running.load(std::memory_order_relaxed)) return;
	// Nor a context marked OWN_CALLBACK_CONTEXT_USER_DATA (see scriptarray.h and nvgt_line_callback), which the profiler never saw: its time was the calling function's, as a generator's range() run by shuffle(rng) was main()'s.
	if (ctx->GetUserData(OWN_CALLBACK_CONTEXT_USER_DATA)) return;
	int col;
	const char* section = NULL;
	int line = ctx->GetLineNumber(0, &col, &section);
	/*
	const char* section;
	int line, col;
	line=ctx->GetLineNumber(0, &col, &section);
	char tmp[MAX_PATH];
	snprintf(tmp, MAX_PATH, "%s %d\r\n", section, line);
	FILE* f=fopen("debug.txt", "ab");
	fputs(tmp, f);
	fclose(f);
	*/
	auto t = std::chrono::high_resolution_clock::now();
	asIScriptFunction* sfunc = ctx->GetSystemFunction();
	asIScriptFunction* func = (sfunc != NULL ? sfunc : ctx->GetFunction());
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	if (!is_profiling) return;
	profiler_current_line = line;
	profiler_current_section = section;
	auto elapsed = t - profiler_ticks;
	profiler_ticks = t;
	if (func == profiler_last_func) {
		profiler_entry(func, profiler_start) += elapsed;
		return;
	}
	// The time since the last line was spent by the function that ran it, the one that is now calling or returning to func:
	// it was added to func, so the work of the statement that makes a call (its arguments, such as callee(slow())) was counted
	// to the callee, and that of a return statement to the caller. func's entry is made now, while it runs, so that its
	// declaration is taken before it can be freed (see profiler_decls).
	if (profiler_last_func != NULL)
		profiler_entry(profiler_last_func, profiler_start) += elapsed;
	profiler_entry(func, profiler_start);
	profiler_last_func = func;
}
void reset_profiler() {
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	profiler_cache.clear();
	profiler_decls.clear();
	profiler_ticks = std::chrono::high_resolution_clock::now();
	profiler_start = std::chrono::high_resolution_clock::now();
	profiler_last_func = NULL;
	prepare_profiler();
}
void prepare_profiler() {
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	if (!is_profiling) return;
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return;
	profiler_last_func = ctx->GetFunction();
	profiler_entry(profiler_last_func, profiler_start) = profiler_start;
}
void start_profiling() {
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	if (is_profiling) return;
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return;
	is_profiling = true;
	profiler_running = true;
	reset_profiler();
}
void stop_profiling() {
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	asIScriptContext* ctx = asGetActiveContext();
	if (!is_profiling || !ctx)
		return;
	is_profiling = false;
	profiler_running = false;
}
// After a callback a map filter ran (see map_area::is_unfiltered), the next line isn't counted to the callback's function.
void profiler_forget_last_function() {
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	profiler_last_func = NULL;
}
static bool profiler_results_sort(asIScriptFunction* f1, asIScriptFunction* f2) {
	return profiler_cache[f1] > profiler_cache[f2];
}
std::string generate_profile(bool reset = true) {
	std::lock_guard<std::recursive_mutex> lock(profiler_mutex);
	if (profiler_cache.size() < 1) return "";
	std::vector<asIScriptFunction*> results;
	results.reserve(profiler_cache.size());
	for (auto const& i : profiler_cache)
		results.push_back(i.first);
	std::sort(results.begin(), results.end(), profiler_results_sort);
	int size = results.size();
	char tmp[128];
	unsigned int total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::high_resolution_clock::now() - profiler_start).count();
	snprintf(tmp, 128, "total functions called: %d\r\ntotal execution time: %ums\r\n\r\n", size, total_ms);
	std::string output(tmp);
	for (int i = 0; i < size; i++) {
		char text[4096];
		if (!results[i]) continue;
		const char* decl = profiler_decls[results[i]].c_str(); // See profiler_decls.
		float ms = std::chrono::duration_cast<std::chrono::milliseconds>(profiler_cache[results[i]] - profiler_start).count();
		float p = total_ms ? (ms / total_ms) * 100.0 : 0.0; // A profile taken within a millisecond of its start has a total of 0 ms, and every share was 0/0, printed as nan.
		snprintf(text, 4096, "%s: %.0fms (%.3f%%)\r\n", decl, ms, p);
		output += text;
	}
	if (reset) reset_profiler();
	return output;
}

// A call stack deeper than twice this lists only its innermost and its outermost calls, this many each, with the number of the calls between them. Every call listed costs time and memory (about 1.7 microseconds and 135 bytes), and the exception callback lists the stack of every exception, caught ones too: an exception raised and caught in each call of a recursion 4000 calls deep took 7 seconds, in time growing with the square of the depth, and the listing of a stack a million calls deep (a runaway recursion's "Stack overflow") would take 135 MB.
const asUINT CALL_STACK_LISTED_ENDS = 50;
std::string get_call_stack_ctx(asIScriptContext* ctx) {
	asUINT size = ctx->GetCallstackSize();
	char tmp[4096];
	snprintf(tmp, 4096, "Call stack size: %u\r\n\r\n", size);
	std::string stack = tmp;
	for (asUINT i = 0; i < size; i++) {
		if (size > 2 * CALL_STACK_LISTED_ENDS && i == CALL_STACK_LISTED_ENDS) {
			snprintf(tmp, 4096, "(%u calls not listed)\r\n\r\n", size - 2 * CALL_STACK_LISTED_ENDS);
			stack += tmp;
			i = size - CALL_STACK_LISTED_ENDS - 1;
			continue;
		}
		const char* section = nullptr;
		int line = 0, col = 0;
		asIScriptFunction* func = ctx->GetFunction(i);
		line = ctx->GetLineNumber(i, &col, &section);
		if (func) {
			const char* decl = func->GetDeclaration();
			if (!decl) decl = "(unknown)";
			if (!section) section = "(unknown)";
			snprintf(tmp, 4096, "Function: %s\r\nFile: %s\r\n", decl, section);
		} else {
			if (!section) section = "(unknown)";
			snprintf(tmp, 4096, "Function: (unknown)\r\nFile: %s\r\n", section);
		}
		stack += tmp;
		if (line) {
			snprintf(tmp, 4096, "Line: %d (%d)\r\n", line, col);
			stack += tmp;
		}
		stack += "\r\n";
	}
	return stack;
}
// Ends a script call made as a nested call of the script's own context (PushState()). exit() aborts the script's context, so a
// callback calling it ends the nested execution as aborted, which consumes the abort; it was dropped here, and the script
// went on running after exit() (with the manager no longer holding its context, see ExecuteScript). The abort is passed
// on to the interrupted execution, as AngelScript's own nested calls do. Only an abort meant for the whole execution is: exit()'s,
// a script thread's or pool task's being stopped (script_threads_stop(), a pool let go of), any made while the program shuts down
// (g_shutting_down: exit(), or the end of the program, which aborts the Android permission callbacks still running), and that of a
// script_function.call() statement limit exceeded on this context (an outer call's, which ends that call's function). Any other
// abort of the callback alone (the console debugger's "a", a plugin's Abort()) ends the callback only and the script goes on, as it
// always did before abort passing was added.
bool script_thread_aborting(); // threading.cpp
static bool call_limit_aborted(asIScriptContext* ctx); // below
void pop_nested_state(asIScriptContext* ctx) {
	bool aborted = ctx->GetState() == asEXECUTION_ABORTED;
	ctx->PopState();
	if (aborted && (script_callbacks_stopped(ctx) || script_thread_aborting() || g_shutting_down || call_limit_aborted(ctx))) ctx->Abort();
}
// Runs a script callback for a registered function, which is usually a nested call of the script's own context (the one
// calling that function). A nested execution can't be left suspended: the context manager's sleep() or yield() in the
// callback suspended it, and the nested state was then popped while suspended, which left the callback's frames on the call
// stack where PopState() expects the nested call's marker and restored the interrupted execution from them (a crash once the
// callback had called another function). It is resumed until it ends, as AngelScript's own nested calls are, so such a sleep()
// or yield() returns at once.
int execute_nested(asIScriptContext* ctx) {
	int r;
	while ((r = ctx->Execute()) == asEXECUTION_SUSPENDED) {}
	return r;
}
std::string get_call_stack() {
	return get_call_stack_ctx(asGetActiveContext());
}
int get_call_stack_size() {
	asIScriptContext* ctx = asGetActiveContext();
	return ctx->GetCallstackSize();
}
std::string get_script_current_function() {
	asIScriptContext* ctx = asGetActiveContext();
	asIScriptFunction* func = ctx->GetFunction();
	if (!func)
		return "";
	return func->GetDeclaration();
}
std::string get_script_current_file() {
	asIScriptContext* ctx = asGetActiveContext();
	const char* section = NULL;
	ctx->GetLineNumber(0, NULL, &section);
	if (section) return std::string(section);
	return "";
}
int get_script_current_line() {
	asIScriptContext* ctx = asGetActiveContext();
	return ctx->GetLineNumber();
}
std::string get_script_executable() {
	return Poco::Util::Application::instance().config().getString("application.path");
}
std::string get_script_path() {
	if (!script_compiled()) return g_scriptpath;
	return Poco::Path(get_script_executable()).makeAbsolute().makeParent().toString();
}
std::string get_function_signature(void* function, int type_id) {
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return "";
	asIScriptEngine* engine = ctx ? ctx->GetEngine() : g_ScriptEngine;
	asITypeInfo* t = engine->GetTypeInfoById(type_id);
	asIScriptFunction* sig = t? t->GetFuncdefSignature() : nullptr;
	if (!sig) {
		ctx->SetException("not a function");
		return "";
	}
	if (type_id & asTYPEID_OBJHANDLE) {
		asIScriptFunction* handle = *(asIScriptFunction**)function;
		if (!handle) {
			ctx->SetException("null function handle");
			return "";
		}
		return handle->GetDeclaration();
	}
	else
		return sig->GetDeclaration();
}
bool script_compiled() {
	#ifdef NVGT_STUB
	return true;
	#else
	return false;
	#endif
}
void dump_angelscript_engine_configuration(datastream* output) {
	#ifndef NVGT_STUB
	if (!output || !output->get_ostr()) return;
	WriteConfigToStream(g_ScriptEngine, *output->get_ostr());
	#endif
}
void script_assert(bool expr, const std::string& failtext = "") {
	if (!expr) throw Poco::AssertionViolationException(failtext);
}

void script_message_callback(const asSMessageInfo* msg, void* param) {
	if (!param)
		return;
	CScriptArray* messages = (CScriptArray*)param;
	const char* type = "ERROR: ";
	if (msg->type == asMSGTYPE_WARNING)
		type = "WARNING: ";
	else if (msg->type == asMSGTYPE_INFORMATION)
		type = "INFO: ";
	char buffer[8192];
	snprintf(buffer, 8192, "file: %s\r\nline: %d (%d)\r\n%s: %s\r\n\r\n", msg->section, msg->row, msg->col, type, msg->message);
	std::string buffer_str = buffer; // Damn it g++
	if (msg->type == asMSGTYPE_ERROR)
		messages->InsertLast(&buffer_str);
}
const asPWORD SCRIPT_MODULE_STATEMENT_LIMIT_USERDATA = 0x4e565354; // Key for the default statement limit stored directly in a module's user data pointer, so that every script_module object for the same module sees the same value and it needs no cleanup.
struct script_function_call_data {
	// 64 bits: a module's default is a uint (script_module::max_statement_count), whose values of 2^31 and more were read into an int as
	// negative ones, which mean no limit, so a module limited to 3000000000 statements had none.
	asINT64 max_statement_count;
	asINT64 current_statement_count;
	bool exceeded; // The limit ended the call: aborted rather than suspended, as a nested call can't be left suspended (see execute_nested), and not passed on to the caller.
	asIScriptContext* ctx; // The call's own context, once it has one.
	// The limit aborted the call's own context (or a nested call made on it, which passes the abort on to it), so that the call's execution ending as aborted is the limit's doing. Exceeded on another context (an argument's copy, a script random generator, a destructor the garbage collector runs on a pooled context as the function's execution ends), the limit aborts only that one, and an abort the call's own execution ends with came from elsewhere: exit()'s was dropped as the limit's, the script went on after exit(), and no later exit() ended it, as the context manager had already let go of its context.
	bool aborted_ctx;
	script_function_call_data* outer; // The call on this thread that this one was made in, whose statements this one's are too.
};
// The innermost script_function.call() running on this thread, whose statements are counted by every context's line callback (see script_function_call_count_statement).
static thread_local script_function_call_data* g_script_function_call = nullptr;
// Whether the statement limit of a script_function.call() running on this thread aborted ctx (see script_function_call_count_statement):
// that abort is meant for the call's whole function, which a nested call made in it passes it on to (pop_nested_state).
static bool call_limit_aborted(asIScriptContext* ctx) {
	for (script_function_call_data* d = g_script_function_call; d; d = d->outer) {
		if (d->aborted_ctx && d->ctx == ctx) return true;
	}
	return false;
}
// Makes a call the innermost one on this thread until end(), which comes before the call cleans up (see script_function_call), or until it returns.
struct script_function_call_scope {
	script_function_call_data& data;
	bool active;
	script_function_call_scope(script_function_call_data& data) : data(data), active(true) { g_script_function_call = &data; }
	void end() {
		if (!active) return;
		g_script_function_call = data.outer;
		active = false;
	}
	// Makes the call the innermost one again after end(), for script code that is still the call's: the copy of a value the function returned, made once args has been emptied (see script_function_call). The calls made while it was ended have ended too, so the outer one is innermost again.
	void resume() {
		if (active) return;
		g_script_function_call = &data;
		active = true;
	}
	~script_function_call_scope() { end(); }
};
// Adds to the reason a copy or a default value of a call failed when the call's statement limit cut it short.
static void add_statement_limit_reason(std::string& reason, const script_function_call_data& data) {
	if (!data.exceeded) return;
	reason += ": maximum statement count of ";
	reason += std::to_string(data.max_statement_count);
	reason += " exceeded";
}
// Stores the final value of an &out or &inout argument in script_function.call()'s result. A number is kept as an int64 or a double, as the script's own dictionary::set() keeps it. (The return value keeps the type the function returns, as it always did; get() reads any number type as an int64 or a double, see OtherNumberToInt64 in scriptdictionary.cpp.)
static void set_call_result(CScriptDictionary* d, const std::string& key, void* value, int type_id) {
	switch (type_id) {
		case asTYPEID_INT8: d->Set(key, asINT64(*(asINT8*)value)); break;
		case asTYPEID_INT16: d->Set(key, asINT64(*(asINT16*)value)); break;
		case asTYPEID_INT32: d->Set(key, asINT64(*(int*)value)); break;
		case asTYPEID_UINT8: d->Set(key, asINT64(*(asBYTE*)value)); break;
		case asTYPEID_UINT16: d->Set(key, asINT64(*(asWORD*)value)); break;
		case asTYPEID_UINT32: d->Set(key, asINT64(*(asDWORD*)value)); break;
		case asTYPEID_UINT64: d->Set(key, asINT64(*(asQWORD*)value)); break;
		case asTYPEID_FLOAT: d->Set(key, double(*(float*)value)); break;
		default: d->Set(key, value, type_id);
	}
}
// Unpins the args dictionary's objects script_function.call() gave reference parameters of a value type, once the function can no longer use them, and releases those that the dictionary let go of during the call (see ScriptDictPinValueObject).
static void unpin_arguments(std::vector<std::pair<void*, asITypeInfo*>>& pinned) {
	for (auto& o : pinned) {
		if (ScriptDictUnpinValueObject(g_ScriptEngine, o.first)) g_ScriptEngine->ReleaseScriptObject(o.first, o.second);
	}
	pinned.clear();
}
// Releases what script_function.call() made for reference parameters, once the function can no longer use it.
static void release_made_arguments(std::vector<std::pair<void*, asITypeInfo*>>& objects, std::vector<std::pair<void**, asITypeInfo*>>& handles) {
	for (auto& o : objects) g_ScriptEngine->ReleaseScriptObject(o.first, o.second);
	for (auto& h : handles) {
		if (*h.first) g_ScriptEngine->ReleaseScriptObject(*h.first, h.second);
	}
	objects.clear();
	handles.clear();
}
// Reads a number of the args dictionary for a parameter of a number type, converted as a direct call converts a number. The dictionary holds every integer as an int64 and every real as a double, as the script's dictionary::set() stores them, and GetValue() converts those only to an int64, a double, a bool or an enum: a parameter of any other number type (uint, int8, uint16, uint64...) was refused with a type mismatch, only int and float were converted here.
static asINT64 call_real_to_int64(double d) {
	if (d != d) return 0;
	if (d >= 9223372036854775807.0) return INT64_MAX;
	if (d <= -9223372036854775808.0) return INT64_MIN;
	return asINT64(d);
}
static bool get_call_number(CScriptDictionary::CIterator& k, void* dest, int type_id) {
	if (k.GetValue(dest, type_id)) return true;
	if (type_id == asTYPEID_VOID || type_id == asTYPEID_BOOL || type_id > asTYPEID_DOUBLE) return false; // GetValue() handles every bool and enum
	bool real = k.GetTypeId() == asTYPEID_DOUBLE || k.GetTypeId() == asTYPEID_FLOAT;
	asINT64 i = 0;
	double d = 0;
	if (real ? !k.GetValue(d) : !k.GetValue(i)) {
		// An int or a float parameter, the two number types call() converted from the start, takes a value the dictionary can't convert to a number (a string, an object, a handle, a number kept under another type) as the 0 that conversion gives, as it always did, and the call is made. Any other number type refuses it, as before.
		if (type_id == asTYPEID_INT32) {
			*(int*)dest = 0;
			return true;
		}
		if (type_id == asTYPEID_FLOAT) {
			*(float*)dest = 0;
			return true;
		}
		return false;
	}
	// A uint64 holds the reals from 2^63 up to 2^64, beyond an int64: they were clamped to 2^63 - 1 (1e19 arrived as 9223372036854775807, while a direct call passes 10000000000000000000).
	if (real && type_id == asTYPEID_UINT64 && d >= 9223372036854775808.0) i = asINT64(d < 18446744073709551616.0 ? asQWORD(d) : ~asQWORD(0));
	// An int parameter has always taken a real as the dictionary converts it to an int64 (what an int64 parameter still gets, through GetValue() above), cut to 32 bits: a real beyond the int64 range gave 0 on x86 (the conversion's INT64_MIN), which call_real_to_int64's clamp turned into -1.
	else if (real && type_id == asTYPEID_INT32) {
		if (!k.GetValue(i)) return false;
	}
	else if (real && type_id != asTYPEID_FLOAT) i = call_real_to_int64(d);
	switch (type_id) {
		case asTYPEID_INT8: *(asINT8*)dest = asINT8(i); break;
		case asTYPEID_INT16: *(asINT16*)dest = asINT16(i); break;
		case asTYPEID_INT32: *(int*)dest = int(i); break;
		case asTYPEID_UINT8: *(asBYTE*)dest = asBYTE(i); break;
		case asTYPEID_UINT16: *(asWORD*)dest = asWORD(i); break;
		case asTYPEID_UINT32: *(asDWORD*)dest = asDWORD(i); break;
		case asTYPEID_UINT64: *(asQWORD*)dest = asQWORD(i); break;
		// An integer for a float goes through a double, as call() always converted it: directly, an int64 beyond 2^53 can round to the other neighbouring float.
		case asTYPEID_FLOAT: *(float*)dest = real ? float(d) : float(double(i)); break;
		default: return false;
	}
	return true;
}
// Whether script_function.call() can hold a reference to an object of this type while the call lasts. A scoped type's release behaviour destroys the object (it has no addref, and AddRefScriptObject() does nothing for it), so letting go of such an object given for a reference parameter destroyed the args dictionary's own.
static bool call_can_hold(asITypeInfo* type) {
	return type && (type->GetFlags() & asOBJ_REF) && !(type->GetFlags() & (asOBJ_NOCOUNT | asOBJ_SCOPED));
}
// Runs a function's clean up (f) when a C++ exception leaves the scope it is declared in, unless it was disarmed first, see script_function_call.
template <class F> struct call_unwind_guard {
	F& f;
	bool armed;
	~call_unwind_guard() {
		if (armed) f();
	}
};
// A delegate (an object's method made into a function) has its method's parameters but not their default values, and the method of a script class it is made of is a virtual one, which has none either: they were missing for a call of a delegate. They are those of the method's implementation in its class, as the compiler takes them for a direct call, evaluated where that was declared.
asIScriptFunction* get_default_args_function(asIScriptFunction* func) {
	if (func && func->GetFuncType() == asFUNC_DELEGATE && func->GetDelegateFunction()) func = func->GetDelegateFunction();
	if (func && func->GetFuncType() == asFUNC_VIRTUAL && func->GetObjectType()) {
		asITypeInfo* type = func->GetObjectType();
		for (asUINT i = 0; i < type->GetMethodCount(); i++) {
			if (type->GetMethodByIndex(i, true) != func) continue;
			if (asIScriptFunction* real = type->GetMethodByIndex(i, false)) return real;
			break;
		}
	}
	return func;
}
CScriptDictionary* script_function_call(asIScriptFunction* func, CScriptDictionary* args, CScriptArray* errors = NULL, int max_statement_count = 0) {
	std::string failure_reason = "";
	std::string callstack1 = "";
	std::string callstack2 = "";
	// The engine's messages for this thread (a default value that doesn't compile) go to errors until the call ends, see CScriptMessageSink: the engine's message callback was replaced with one for errors and then cleared, which also gave the messages of other threads' builds to errors (two threads added to it at once) and took NVGT's own callback away.
	CScriptMessageSink message_sink(script_message_callback, errors);
	asINT64 statement_limit = max_statement_count;
	if (statement_limit == 0 && func->GetModule()) statement_limit = (asDWORD)(asPWORD)func->GetModule()->GetUserData(SCRIPT_MODULE_STATEMENT_LIMIT_USERDATA); // 0 means use the default of the function's module, whereas a negative value means no limit. The default is the module's uint, see script_function_call_data.
	script_function_call_data call_data {statement_limit, 0, false, nullptr, false, g_script_function_call};
	// Every statement run on this thread from here until the results are gathered is the call's, whatever context runs it: the copy constructor or opAssign copying an argument or the result (run on a context of their own, as the call's is already prepared), a default value, a callback run on a context of its own, a script random generator. Only the call's own context and its defaults counted, so a copy that never ended hung the script whatever the limit.
	script_function_call_scope scope(call_data);
	// The values passed to reference parameters, which the arguments point to, so they last until the call returns (8 bytes hold any primitive or a handle).
	std::vector<asQWORD> ref_values;
	// What reference parameters are given, released once the call is over: objects made here (a copy of an argument of a value type, a default value, room for an &out result) or held here (an argument of a reference type), and the handles held in ref_values.
	std::vector<std::pair<void*, asITypeInfo*>> made_objects;
	std::vector<std::pair<void**, asITypeInfo*>> made_handles;
	// The args dictionary's own objects given to reference parameters of a value type, pinned until the call is over (see unpin_arguments).
	std::vector<std::pair<void*, asITypeInfo*>> pinned_objects;
	// Where each &out or &inout argument's value is once the function has returned (parameter index, address, type id), given back in the result under the argument's number.
	std::vector<std::tuple<asUINT, void*, int>> out_args;
	// Room for every entry the lists can get, made before anything is taken or made: a parameter adds at most one entry to made_objects or
	// made_handles, and one to out_args. Each entry was added after its reference was taken or its object made (AddRefScriptObject,
	// CreateScriptObjectCopy, CreateScriptObject), and a list that couldn't grow (std::bad_alloc, no memory left) left that reference or
	// object out of what the clean up lets go of: it was never let go of. And with no memory for these lists, as for ref_values before,
	// the references to args and errors this function was given (see failure) were never let go of; nothing else is taken yet, and they
	// are let go of as they are (args isn't emptied, as it wasn't).
	try {
		ref_values.assign(func->GetParamCount(), 0);
		made_objects.reserve(func->GetParamCount());
		made_handles.reserve(func->GetParamCount());
		pinned_objects.reserve(func->GetParamCount());
		out_args.reserve(func->GetParamCount());
	} catch (...) {
		if (args) args->Release();
		if (errors) errors->Release();
		throw;
	}
	asIScriptContext* defCtx = nullptr; // Evaluates default arguments, as async does.
	asIScriptContext* ACtx = asGetActiveContext();
	bool new_context = ACtx == NULL || ACtx->PushState() < 0;
	asIScriptContext* ctx = (new_context ? g_ScriptEngine->RequestContext() : ACtx);
	call_data.ctx = ctx;
	CScriptDictionary* results = nullptr; // The result, once it is made.
	// The call's clean up when it fails (see failure below): the nested state popped or the context given back, and what the call made, was
	// given or holds let go of.
	auto clean_up = [&] {
		// The result, when an exception came once it was made: let go of first, under the call's statement limit, as when the limit was
		// exceeded copying it (see below).
		if (results) {
			results->Release();
			results = nullptr;
		}
		// The destructors run as the call cleans up (of the aborted function's locals, of the arguments made for it) aren't statements of the call, and run whole.
		scope.end();
		if (ctx) {
			if (new_context) {
				ctx->Unprepare();
				g_ScriptEngine->ReturnContext(ctx);
			} else if (call_data.aborted_ctx && !script_callbacks_stopped(ACtx)) {
				// Our own abort, which ends the called function only, unless exit() was called too (see script_function_call_data::aborted_ctx). One made after the function's last suspend point, by a callback or a call() that the destructor of a local makes as the function returns, didn't end it: it finished with the abort still pending, which PopState() hands on to the interrupted execution, as AngelScript does with a late abort (exit()'s must reach the script), and the script that called call() ended there. A context prepared again once unprepared has no request pending.
				if (ctx->GetState() == asEXECUTION_FINISHED) {
					ctx->Unprepare();
					ctx->Prepare(func);
				}
				ctx->PopState();
			} else pop_nested_state(ctx);
			ctx = nullptr;
		}
		if (defCtx) {
			g_ScriptEngine->ReturnContext(defCtx);
			defCtx = nullptr;
		}
		unpin_arguments(pinned_objects);
		release_made_arguments(made_objects, made_handles);
		if (args) {
			args->DeleteAll();
			args->Release();
			args = NULL;
		}
		message_sink.End();
		if (errors) {
			errors->Release();
			errors = NULL;
		}
	};
	// A C++ exception from here until the call has cleaned up (std::bad_alloc from a string, a list or the result's dictionary, with no
	// memory left) left this function with the nested state still pushed on the script's context: its execution went on with the
	// called function's frames for its own, the clean up of the call's arguments went by them (a crash), and the script's try/catch
	// never saw the exception. Or the context from the pool, the arguments made for the call and the handles it was given were never
	// let go of. The call is cleaned up then too, and AngelScript raises the exception in the script, as for any registered function.
	call_unwind_guard<decltype(clean_up)> unwind{clean_up, true};
	if (!ctx) {
		failure_reason = "ERROR: Failed to acquire context.";
		goto failure;
	}
	if (ctx->Prepare(func) < 0) {
		failure_reason = "ERROR: Failed to prepare context.";
		goto failure;
	}
	asUINT param_count;
	param_count = func->GetParamCount();
	asIScriptFunction* decl_func;
	decl_func = get_default_args_function(func);
	for (asUINT p = 0; p < param_count; p++) {
		int arg_type_id;
		asDWORD arg_tmods;
		const char* arg_default = nullptr;
		if (decl_func->GetParam(p, &arg_type_id, &arg_tmods, nullptr, &arg_default) < 0) {
			failure_reason = "ERROR: Can't read parameter ";
			failure_reason += std::to_string(p + 1);
			goto failure;
		}
		// The argument of a reference parameter is the address of the value: a copy in ref_values or made here, or an object held here (see below). The value was put there instead: the function took a number for an address (a crash, and with int64 &out a write through it), int &in and float &in were refused by SetArgDWord()/SetArgFloat() and the call failed, and a handle reference got the object's address where a handle's belongs.
		bool by_ref;
		by_ref = (arg_tmods & asTM_INOUTREF) != 0;
		bool is_value_object;
		is_value_object = (arg_type_id & asTYPEID_MASK_OBJECT) && !(arg_type_id & asTYPEID_OBJHANDLE);
		if (args) {
			CScriptDictionary::CIterator k = args->find(std::to_string(p + 1));
			if (k != args->end()) {
				void* arg_value = ctx->GetAddressOfArg(p);
				if (!arg_value) {
					failure_reason = "ERROR: Trying to pass too many arguments.";
					goto failure;
				}
				if ((arg_type_id & asTYPEID_MASK_OBJECT)) {
					int value_type_id = k.GetTypeId();
					const void* o = k.GetAddressOfValue();
					void* obj = (value_type_id & asTYPEID_OBJHANDLE)? *(void**)o : (void*)o;
					asITypeInfo* value_type = g_ScriptEngine->GetTypeInfoById(value_type_id);
					asITypeInfo* arg_type = g_ScriptEngine->GetTypeInfoById(arg_type_id);
					bool compatible = value_type && arg_type && (value_type == arg_type || value_type->DerivesFrom(arg_type) || value_type->Implements(arg_type));
					if (!compatible || (!obj && !(arg_type_id & asTYPEID_OBJHANDLE))) {
						failure_reason = "ERROR: Type mismatch for parameter ";
						failure_reason += std::to_string(p + 1);
						goto failure;
					}
					// A reference parameter can't be left with only the dictionary holding its value: the function can reach the dictionary (when it is passed a handle to it, or a global holds one) and empty or change it, which freed a value the function was still using (the dictionary may hold the only reference to an object, and a value type's object is the dictionary's own), and an assignment to a handle parameter, even an &in one, released the dictionary's object behind its back. A handle goes in ref_values, and an object of a reference type is the object itself, each held by call() until the call is over. An object of a value type is the dictionary's own, as it always was, so that the function and the dictionary see the same value while it runs (a change to an &inout parameter shows in the dictionary at once): it is pinned until the call is over, which keeps the dictionary from freeing it (see ScriptDictPinValueObject). The result of an &out or &inout one is read from there.
					if (by_ref && (arg_type_id & asTYPEID_OBJHANDLE)) {
						*(void**)&ref_values[p] = obj;
						if (obj) g_ScriptEngine->AddRefScriptObject(obj, value_type);
						made_handles.emplace_back((void**)&ref_values[p], arg_type); // Released as the parameter's type, which is what the function may leave there.
						ctx->SetArgAddress(p, &ref_values[p]);
						if (arg_tmods & asTM_OUTREF) out_args.emplace_back(p, &ref_values[p], arg_type_id);
					} else if (by_ref && (arg_type->GetFlags() & asOBJ_VALUE)) {
						ScriptDictPinValueObject(g_ScriptEngine, obj);
						pinned_objects.emplace_back(obj, arg_type);
						ctx->SetArgAddress(p, obj);
						if (arg_tmods & asTM_OUTREF) out_args.emplace_back(p, obj, arg_type_id);
					} else if (by_ref) {
						if (call_can_hold(value_type)) {
							g_ScriptEngine->AddRefScriptObject(obj, value_type);
							made_objects.emplace_back(obj, value_type);
						}
						ctx->SetArgAddress(p, obj);
						if (arg_tmods & asTM_OUTREF) {
							// Given back as it was given: a handle to the object, or a copy of it.
							if (value_type_id & asTYPEID_OBJHANDLE) {
								*(void**)&ref_values[p] = obj;
								out_args.emplace_back(p, &ref_values[p], value_type_id);
							} else out_args.emplace_back(p, obj, value_type_id);
						}
					} else {
						// An object passed by value is copied from the dictionary's object (or the object of its handle), and copying a script class runs its code (a copy constructor or opAssign), which can empty the dictionary: the object being copied was freed under the copy. It is held while it is copied and let go of once the copy is made, as the function has a copy of its own: the dictionary's object then lives as long as the dictionary keeps it, as it always did. Held until the call was over, one the function deleted from args (reaching it through a global or a handle) was destroyed only after the function had returned, not when it was deleted. A handle parameter gets a reference at once.
						struct copy_source_hold {
							void* obj;
							asITypeInfo* type;
							~copy_source_hold() {
								if (obj) g_ScriptEngine->ReleaseScriptObject(obj, type);
							}
						} source_hold{nullptr, value_type};
						if (!(arg_type_id & asTYPEID_OBJHANDLE) && obj && call_can_hold(value_type)) {
							g_ScriptEngine->AddRefScriptObject(obj, value_type);
							source_hold.obj = obj;
						}
						int set_result = ctx->SetArgObject(p, obj);
						// SetArgObject() leaves the argument null when the copy fails (the copy constructor of a script class raised an exception, which is lost), and the function ran with a null object while the call reported no error.
						// With AngelScript's fix-setargobject-failed-copy it fails instead, and leaves the context unprepared, for which GetAddressOfArg() gives null: that was read here (a crash on every such copy). Checked first.
						if (set_result < 0 || (!(arg_type_id & asTYPEID_OBJHANDLE) && !*(void**)ctx->GetAddressOfArg(p))) {
							failure_reason = "ERROR: Can't copy the value of parameter ";
							failure_reason += std::to_string(p + 1);
							add_statement_limit_reason(failure_reason, call_data);
							goto failure;
						}
					}
				} else if (by_ref) {
					void* value = &ref_values[p];
					if (!get_call_number(k, value, arg_type_id)) {
						failure_reason = "ERROR: Type mismatch for parameter ";
						failure_reason += std::to_string(p + 1);
						goto failure;
					}
					ctx->SetArgAddress(p, value);
					if (arg_tmods & asTM_OUTREF) out_args.emplace_back(p, value, arg_type_id);
				} else if (!get_call_number(k, arg_value, arg_type_id)) {
					// GetValue() fails for a value that isn't a number too (a string or an object for an int parameter), which left val unset and passed whatever it held.
					failure_reason = "ERROR: Type mismatch for parameter ";
					failure_reason += std::to_string(p + 1);
					goto failure;
				}
				continue;
			}
		}
		// No value for it in args. It gets its default, evaluated as the script compiler would and as async does (the user's decision). One without a default is left 0, null or empty, as a parameter left out always was: a number or a handle passed by value is 0 or null; a reference parameter gets room of its own holding 0, a null handle or an empty object (it was a null pointer, which the function read or wrote through: a crash), whose final value comes back in the result when it is &out or &inout; an object passed by value is an empty one (it was a null object). Nor is an object of a script class made for one without a default, which runs its constructor: it stays null, as it always was. An object that can't be made (no default constructor, no memory) fails the call.
		{
			bool has_default = arg_default && std::string_view(arg_default) != "void";
			asITypeInfo* arg_type = g_ScriptEngine->GetTypeInfoById(arg_type_id);
			void* target = nullptr;
			if (is_value_object) {
				if (has_default || (arg_type && !(arg_type->GetFlags() & asOBJ_SCRIPT_OBJECT))) {
					void* obj = g_ScriptEngine->CreateScriptObject(arg_type);
					if (!obj) {
						failure_reason = "ERROR: Can't create a value for parameter ";
						failure_reason += std::to_string(p + 1);
						add_statement_limit_reason(failure_reason, call_data);
						goto failure;
					}
					if (by_ref) {
						made_objects.emplace_back(obj, arg_type);
						ctx->SetArgAddress(p, obj);
					} else *(void**)ctx->GetAddressOfArg(p) = obj; // The function owns an object passed by value, as if it were a copy made by SetArgObject().
					target = obj;
				}
			} else if (by_ref) {
				target = &ref_values[p];
				if (arg_type_id & asTYPEID_OBJHANDLE) made_handles.emplace_back((void**)target, arg_type);
				ctx->SetArgAddress(p, target);
			} else target = ctx->GetAddressOfArg(p);
			if (target && (arg_tmods & asTM_OUTREF)) out_args.emplace_back(p, target, arg_type_id);
			if (!has_default || !target) continue;
			// A default is evaluated as part of the call, so the statements it runs count towards the call's limit (and those of the calls it is made in), as the call's own do (see above).
			if (!defCtx) defCtx = g_ScriptEngine->RequestContext();
			int dr;
			// In the function's namespace, where the compiler evaluates it: a default naming something of that namespace failed to compile.
			dr = defCtx? ExecuteString(g_ScriptEngine, (std::string("return ") + arg_default + ";").c_str(), target, arg_type_id, decl_func->GetModule(), defCtx, decl_func->GetNamespace()) : asERROR;
			if (dr != asEXECUTION_FINISHED) {
				failure_reason = "ERROR: Can't evaluate the default value of parameter ";
				failure_reason += std::to_string(p + 1);
				if (dr == asEXECUTION_EXCEPTION) {
					failure_reason += ": ";
					failure_reason += defCtx->GetExceptionString();
				} else add_statement_limit_reason(failure_reason, call_data);
				goto failure;
			}
		}
	}
	if (defCtx) {
		g_ScriptEngine->ReturnContext(defCtx);
		defCtx = nullptr;
	}
	// A copy that reached the limit was cut short, and an opAssign cut short leaves an object only partly copied: the function isn't run.
	if (call_data.exceeded) {
		failure_reason = "maximum statement count of " + std::to_string(call_data.max_statement_count) + " exceeded";
		goto failure;
	}
	// NVGT's line callback, which counts the call's statements: every context NVGT makes has it, and one made elsewhere gets it here.
	ctx->SetLineCallback(asFUNCTION(nvgt_line_callback), NULL, asCALL_CDECL);
	int xr;
	xr = execute_nested(ctx);
	if (xr != asEXECUTION_FINISHED) {
		if (xr == asEXECUTION_EXCEPTION) {
			char msg[4096];
			const char* section = nullptr;
			int col;
			const char* decl = ctx->GetExceptionFunction()->GetDeclaration();
			const char* exc = ctx->GetExceptionString();
			int line = ctx->GetExceptionLineNumber(&col, &section);
			if (!section) section = "(unknown)"; // compiled games keep no section names
			snprintf(msg, 4096, "Exception: %s in %s %s at line %d, %d", exc, section, decl, line, col);
			failure_reason = msg;
		} else if (call_data.exceeded) {
			char msg[128];
			snprintf(msg, 128, "maximum statement count of %lld exceeded", (long long)call_data.max_statement_count);
			failure_reason = msg;
		}
		callstack1 = get_call_stack_ctx(ctx);
		if (ctx != ACtx)
			callstack2 = get_call_stack_ctx(ACtx);
		goto failure;
	}
	// The result: the return value under "0" and the final value of each &out or &inout argument under its own number, which the caller's dictionary holds in place of the arguments it was given. The &out values and a returned reference are gathered before anything is released, as an &out value can be the dictionary's own and a returned reference can point to an argument. A value returned by value goes in once args has been emptied (see below).
	results = CScriptDictionary::Create(g_ScriptEngine);
	if (!results) { // No memory for it: the dictionary add-on raised "Out of memory" (it was constructed at null before).
		failure_reason = "ERROR: Out of memory";
		goto failure;
	}
	for (auto& out : out_args) set_call_result(results, std::to_string(std::get<0>(out) + 1), std::get<1>(out), std::get<2>(out));
	asDWORD ret_tmods;
	int ret_type_id;
	ret_type_id = func->GetReturnTypeId(&ret_tmods);
	bool ret_by_value;
	ret_by_value = ret_type_id != asTYPEID_VOID && !(ret_tmods & asTM_INOUTREF);
	if (ret_type_id != asTYPEID_VOID && !ret_by_value) {
		void* ret = ctx->GetAddressOfReturnValue();
		// For a function returning a reference that is where the reference is kept, not the value it refers to, which was read from there: an int & gave the reference's low bits, a string & a string taken from the reference itself.
		if (ret && (ret_tmods & asTM_INOUTREF)) ret = *(void**)ret;
		// Kept under the type the function returns, as it always was (print() and serialize() show that type, a uint64 above 2^63 included); get() reads it as an int64 or a double (see OtherNumberToInt64 in scriptdictionary.cpp), which it couldn't before.
		if (ret) results->Set("0", ret, ret_type_id);
	}
	// Copying a result runs script code too (a script class's copy constructor or opAssign): results cut short by the limit are incomplete, and the call fails.
	if (call_data.exceeded) {
		results->Release();
		results = nullptr;
		failure_reason = "maximum statement count of " + std::to_string(call_data.max_statement_count) + " exceeded";
		goto failure;
	}
	// What follows is the call's clean up, which runs no statement of the call (see failure): emptying args releases the caller's objects, whose destructors ran under the limit and failed a call whose function had completed.
	scope.end();
	// What call() made or held for the arguments is let go of before args is emptied, as the results are already gathered: the args dictionary's objects that call() held while the function ran then die as args is emptied, before the results go in and before the nested state is popped, as they always did, rather than after both.
	unpin_arguments(pinned_objects);
	release_made_arguments(made_objects, made_handles);
	if (args) {
		args->DeleteAll();
		*args = *results;
	} else if (results->GetSize() > 0) {
		args = results;
		results = nullptr;
	}
	if (results) {
		results->Release();
		results = nullptr;
	}
	// A value the function returned by value is the context's own until the nested state is popped, and goes into args only once args has been emptied, as it always did. Gathered with the &out values, it was copied twice when an args dictionary was given (into the results, then from them into args, that first copy then destroyed: a script class's constructor or copy constructor, opAssign and destructor ran once more each), and before args' own values were let go of. Its copy runs script code that is the call's, as before: counted towards the call's limit, and a copy cut short fails the call.
	if (ret_by_value) {
		void* ret = ctx->GetAddressOfReturnValue();
		if (ret) {
			if (!args) {
				args = CScriptDictionary::Create(g_ScriptEngine);
				if (!args) { // No memory for it, see results above.
					failure_reason = "ERROR: Out of memory";
					goto failure;
				}
			}
			scope.resume();
			// Kept under the type the function returns, as it always was (print() and serialize() show that type, a uint64 above 2^63 included); get() reads it as an int64 or a double (see OtherNumberToInt64 in scriptdictionary.cpp), which it couldn't before.
			args->Set("0", ret, ret_type_id);
			scope.end();
			if (call_data.exceeded) {
				failure_reason = "maximum statement count of " + std::to_string(call_data.max_statement_count) + " exceeded";
				goto failure;
			}
		}
	}
	unwind.armed = false;
	if (new_context) g_ScriptEngine->ReturnContext(ctx);
	else pop_nested_state(ctx);
	message_sink.End();
	if (errors)
		errors->Release();
	return args;
failure:
	// The destructors run as the call cleans up aren't statements of the call, see clean_up.
	scope.end();
	if (errors != NULL && failure_reason != "") {
		errors->InsertLast(&failure_reason);
		errors->InsertLast(&callstack1);
		errors->InsertLast(&callstack2);
	}
	unwind.armed = false;
	clean_up();
	return NULL;
}
static bool function_matches_signature(asIScriptFunction* func, asIScriptFunction* sig) {
	asDWORD func_flags, sig_flags;
	if (func->GetObjectType() || func->GetReturnTypeId(&func_flags) != sig->GetReturnTypeId(&sig_flags) || func_flags != sig_flags || func->GetParamCount() != sig->GetParamCount()) return false;
	for (asUINT i = 0; i < func->GetParamCount(); i++) {
		int func_type, sig_type;
		if (func->GetParam(i, &func_type, &func_flags) < 0 || sig->GetParam(i, &sig_type, &sig_flags) < 0 || func_type != sig_type || func_flags != sig_flags) return false;
	}
	return true;
}
bool script_function_retrieve(asIScriptFunction* func, asIScriptFunction** out_func, int type_id) {
	asITypeInfo* ti = g_ScriptEngine->GetTypeInfoById(type_id);
	asIScriptFunction* sig = ti? ti->GetFuncdefSignature() : nullptr;
	if ((type_id & asTYPEID_OBJHANDLE) && sig && function_matches_signature(func, sig)) {
		*out_func = func;
		func->AddRef();
		return true;
	}
	return false;
}
int script_function_get_line(asIScriptFunction* func) {
	const char* section = nullptr;
	int row, col;
	if (!func || func->GetDeclaredAt(&section, &row, &col) < 0) return -1;
	return row;
}
std::string script_function_get_decl(asIScriptFunction* func, bool include_object_name = true, bool include_namespace = true, bool include_param_names = false) {
	if (!func) return "";
	return std::string(func->GetDeclaration(include_object_name, include_namespace, include_param_names));
}
std::string script_function_get_decl_property(asIScriptFunction* func) { return script_function_get_decl(func); }
std::string script_function_get_name(asIScriptFunction* func) {
	if (!func) return "";
	return std::string(func->GetName());
}
std::string script_function_get_namespace(asIScriptFunction* func) {
	if (!func) return "";
	return std::string(func->GetNamespace());
}
// A function loaded from bytecode saved without debug information (every game compiled in release mode, a module given get_bytecode(true)) has no section name: GetDeclaredAt() succeeds and gives null, of which a string was made (a crash on Windows and Apple platforms, an exception elsewhere).
std::string script_function_get_declared_at(asIScriptFunction* func, int* row, int* col) {
	const char* script = nullptr;
	if (!func || func->GetDeclaredAt(&script, row, col) < 0) return "";
	return script ? std::string(script) : "";
}
std::string script_function_get_script_property(asIScriptFunction* func) {
	const char* script = nullptr;
	int row, col;
	if (!func || func->GetDeclaredAt(&script, &row, &col) < 0) return "";
	return script ? std::string(script) : ""; // See script_function_get_declared_at().
}
// Whether the execution running on ctx began in a script class's destructor, whose name the compiler starts with '~'. That is the function the execution was prepared with, which the context keeps for its current nested call (the state registers of level 0). It was found by walking the call stack down to the marker of the nested call, a step per frame at every statement of a call with a limit: a function recursing without end inside such a call ran in time growing with the square of the limit (80000 statements took 13 seconds instead of milliseconds).
static bool executing_script_destructor(asIScriptContext* ctx) {
	asIScriptFunction* first = nullptr;
	ctx->GetStateRegisters(0, nullptr, &first, nullptr, nullptr, nullptr, nullptr, nullptr);
	return first && first->GetFuncType() == asFUNC_SCRIPT && first->GetName()[0] == '~';
}
// Counts a statement run on this thread, by any context, towards the limits of the script_function.call()s running on it (see script_function_call). nvgt_line_callback, every context's line callback, calls it.
void script_function_call_count_statement(asIScriptContext* ctx) {
	script_function_call_data* data = g_script_function_call;
	if (!data) return;
	// AngelScript calls the line callback once more as an execution ends (aborted, suspended, finished), which is no statement. Counted as one, at the limit it marked the call as exceeded when exit() had ended it, and script_function_call took exit()'s abort for its own and dropped it: the script went on, and as the context manager had already let go of its context, a later exit() did nothing. And with the call just finished, its Abort() stayed pending on the script's context and ended the script at its next sleep() or yield().
	if (ctx->GetState() != asEXECUTION_ACTIVE) return;
	// Only calls with a limit count, and with none on this thread the call stack isn't walked below.
	script_function_call_data* limited = data;
	while (limited && limited->max_statement_count < 1) limited = limited->outer;
	if (!limited) return;
	// A script class's destructor runs whole and uncounted, with the functions it calls, as one run while the call cleans up does. Counted, a destructor run past the limit was aborted at its first statement, and as AngelScript marks a destructor called before running it, its body never ran: that of garbage the collector destroys as the function's execution ends (the caller's too, made before the call), for one. A callback such a destructor makes (a sort comparison) is an execution of its own, and counts.
	if (executing_script_destructor(ctx)) return;
	// A statement of this call is one of every call it was made in too, so their limits are counted here as well. A limit exceeded by an outer call aborts this one, which passes the abort on to that call (see pop_nested_state), or, in a context of its own, has it end at that call's next statement.
	for (script_function_call_data* d = limited; d; d = d->outer) {
		if (d->max_statement_count < 1) continue;
		// Tested before counting: counted first, a limit of 2147483647 could never be exceeded, and its 2^31st statement overflowed the int.
		if (d->current_statement_count >= d->max_statement_count) {
			d->exceeded = true;
			if (ctx == d->ctx) d->aborted_ctx = true;
			ctx->Abort();
			return;
		}
		d->current_statement_count++;
	}
}
class script_module_bytecode_stream : public asIBinaryStream {
	std::string data;
	int cursor;
public:
	script_module_bytecode_stream(const std::string& code = "") : data(code), cursor(0) {}
	void set(const std::string& code) {
		data = code;
		cursor = 0;
	}
	std::string get() {
		return data;
	}
	int Write(const void* ptr, asUINT size) {
		data.append((char*)ptr, size);
		return size;
	}
	int Read(void* ptr, asUINT size) {
		// A read the bytecode can't fill is an error to the loader, as the end is: given the part that was there, AngelScript's loader went on with the rest of the request unwritten (it only stops at a negative result).
		if (cursor >= data.size() || data.size() - cursor < size) return -1;
		memcpy(ptr, data.data() + cursor, size);
		cursor += size;
		return size;
	}
};
// A rebuild (Build() or LoadByteCode()) lets go of the module's old global variables, under the build lock that
// both take (see GetScriptBuildMutex). The objects they held were destroyed there, and a destructor is script code: one
// waiting for another thread that needs the lock (an async<T> calling a module lookup, call() with default values, a type
// made by get_array_type) waited for good, and so did the rebuild (a global of a shared class whose destructor waited for an
// async<int>). The objects the globals hold are held here for the time of the rebuild, so the rebuild only lets go of its
// references, and the last ones are let go of once the lock is released, where the destructors can wait. Covered: handles,
// objects of reference types (script classes, arrays, dictionaries, any), function handles, and the object a ref or a
// dictionaryValue global holds; value types' destructors are application code that doesn't run scripts.
class rebuild_hold {
	std::vector<std::pair<void*, asITypeInfo*>> held;
	void hold(void* obj, asITypeInfo* type) {
		if (!obj || !type) return;
		if (type->GetFlags() & (asOBJ_SCOPED | asOBJ_NOCOUNT)) return; // no reference to take (a scoped type's release destroys it)
		// Listed before the reference is taken: with no memory for a longer list the std::bad_alloc left the build with the reference
		// taken and never let go of (the object and everything it held stayed for good).
		held.emplace_back(obj, type);
		g_ScriptEngine->AddRefScriptObject(obj, type);
	}
public:
	rebuild_hold() {}
	rebuild_hold(const rebuild_hold&) = delete;
	rebuild_hold& operator=(const rebuild_hold&) = delete;
	// Called under the build lock, before the rebuild.
	void take(asIScriptModule* mod) {
		if (!mod) return;
		for (asUINT i = 0; i < mod->GetGlobalVarCount(); i++) {
			int type_id = 0;
			if (mod->GetGlobalVar(i, nullptr, nullptr, &type_id) < 0 || !(type_id & asTYPEID_MASK_OBJECT)) continue;
			void* address = mod->GetAddressOfGlobalVar(i);
			asITypeInfo* type = g_ScriptEngine->GetTypeInfoById(type_id);
			if (!address || !type) continue;
			asDWORD flags = type->GetFlags();
			if (type_id & asTYPEID_OBJHANDLE) hold(*(void**)address, type);
			else if (flags & (asOBJ_REF | asOBJ_FUNCDEF)) hold(address, type); // GetAddressOfGlobalVar gives the object itself
			else if ((flags & asOBJ_ASHANDLE) && std::string(type->GetName()) == "ref") {
				CScriptHandle* handle = static_cast<CScriptHandle*>(address);
				hold(handle->GetRef(), handle->GetType());
			} else if ((flags & asOBJ_ASHANDLE) && std::string(type->GetName()) == "dictionaryValue") {
				CScriptDictValue* value = static_cast<CScriptDictValue*>(address);
				int value_type_id = value->GetTypeId();
				asITypeInfo* value_type = (value_type_id & asTYPEID_MASK_OBJECT) ? g_ScriptEngine->GetTypeInfoById(value_type_id) : nullptr;
				if (value_type && (value_type->GetFlags() & (asOBJ_REF | asOBJ_FUNCDEF)))
					hold((value_type_id & asTYPEID_OBJHANDLE) ? *(void* const*)value->GetAddressOfValue() : const_cast<void*>(value->GetAddressOfValue()), value_type);
			}
		}
	}
	// Destroyed after the build lock is released (declared before it).
	~rebuild_hold() {
		for (auto& h : held) g_ScriptEngine->ReleaseScriptObject(h.first, h.second);
	}
};
// See script_module::decl_refused().
static std::unordered_set<std::string>* g_decl_types_seen = nullptr;
static size_t g_decl_type_levels = 0;
static const size_t g_max_decl_type_levels = 1024;
// Every use of a module through a script_module, and script_get_module(), holds this lock. AngelScript's module isn't made to be
// used by two threads at once, and scripts reach one from any thread: a section added while another thread built the module
// (AddScriptSection on the builder that Build() deletes), two builds or two discards of one module, a module discarded or
// rebuilt while another thread read its functions or globals, and a script_module's name changed while another thread looked it
// up, crashed. Each script_module looked its module up by name with no lock, on every use. The lock is recursive: a global's
// initializer (reset_globals()) or destructor (discard(), script_get_module() replacing a module) is script code, which can use a
// module again; that code runs with the lock held, so it mustn't wait for another thread using a module. A build takes the build
// lock (see GetScriptBuildMutex) after this one, never the other way round.
static std::recursive_mutex& script_module_mutex() {
	static auto* m = new std::recursive_mutex; // Never destroyed: a script thread can still use a module as the program ends.
	return *m;
}
class script_module {
	std::string mod_name;
	// Only with script_module_mutex() held, once for each use: the module can be discarded or replaced between two lookups.
	asIScriptModule* get_mod() { return g_ScriptEngine->GetModule(mod_name.c_str(), asGM_ONLY_IF_EXISTS); }
	int RefCount;
	bool exists;
public:
	script_module(asIScriptModule* module, bool e) {
		mod_name = module->GetName();
		exists = e;
		RefCount = 1;
	}
	void AddRef() {
		asAtomicInc(RefCount);
	}
	void Release() {
		if (asAtomicDec(RefCount) < 1)
			delete this;
	}
	int add_section(const std::string& name, const std::string& code, int line_offset = 0) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return asNO_MODULE;
		return mod->AddScriptSection(name.c_str(), code.c_str(), code.size(), line_offset);
	}
	int build(CScriptArray* errors) {
		// This thread's messages go to errors (see CScriptMessageSink), and the build waits for another thread's (see GetScriptBuildMutex).
		int result;
		{
			rebuild_hold old_globals; // See rebuild_hold; destroyed after the locks below.
			std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
			asIScriptModule* mod = get_mod();
			if (!mod) result = asNO_MODULE; // The handle given for errors is still this function's to let go of, as on every other path.
			else {
				CScriptMessageSink message_sink(script_message_callback, errors);
				std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
				old_globals.take(mod);
				result = mod->Build();
			}
		}
		if (errors)
			errors->Release();
		return result;
	}
	std::string get_bytecode(bool release) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return "";
		script_module_bytecode_stream b;
		if (mod->SaveByteCode(&b, release) < 0) return "";
		return b.get();
	}
	int set_bytecode(const std::string& code, bool* release = NULL, CScriptArray* errors = NULL) {
		if (release) *release = false; // An &out parameter (debug_info_was_stripped), given uninitialized: see datastream::read(T&).
		int ret;
		{
			rebuild_hold old_globals; // See build().
			std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
			asIScriptModule* mod = get_mod();
			if (!mod) ret = asNO_MODULE;
			else {
				CScriptMessageSink message_sink(script_message_callback, errors); // See build().
				std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
				old_globals.take(mod);
				script_module_bytecode_stream b(code);
				ret = mod->LoadByteCode(&b, release);
			}
		}
		if (errors)
			errors->Release();
		return ret;
	}
	int reset_globals(CScriptArray* errors) {
		std::unique_lock<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex(): the initialisation, script code, runs with it held.
		asIScriptModule* mod = get_mod();
		if (!mod) {
			lock.unlock();
			if (errors)
				errors->Release();
			return asNO_MODULE;
		}
		CScriptMessageSink message_sink(script_message_callback, errors); // See build(). No build lock: the globals' initialisation is script code.
		asIScriptContext* ctx = g_ScriptEngine->RequestContext();
		if (!ctx) {
			lock.unlock();
			std::string err = "ERROR: failed to acquire context";
			if (errors)
				errors->InsertLast(&err);
			message_sink.End();
			if (errors)
				errors->Release();
			return asERROR;
		}
		int result = mod->ResetGlobalVars(ctx);
		lock.unlock();
		message_sink.End();
		if (ctx) {
			ctx->Unprepare();
			g_ScriptEngine->ReturnContext(ctx);
		}
		if (errors)
			errors->Release();
		return result;
	}
	int bind_all_imported_functions() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return asNO_MODULE;
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex()); // Each import is looked up by its declaration in the module it comes from, as get_function_by_decl() does (see get_function_by_name()).
		return mod->BindAllImportedFunctions();
	}
	int bind_imported_function(asUINT index, asIScriptFunction* func) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return asNO_MODULE;
		if (!func)
			return asNO_FUNCTION;
		return mod->BindImportedFunction(index, func);
	}
	asIScriptFunction* compile_function(const std::string& section_name, const std::string& code, CScriptArray* errors, bool add_to_module = false, asDWORD line_offset = 0) {
		asIScriptFunction* out_ptr = NULL;
		int result = asNO_MODULE;
		{
			std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
			asIScriptModule* mod = get_mod();
			if (mod) {
				CScriptMessageSink message_sink(script_message_callback, errors); // See build().
				std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
				result = mod->CompileFunction(section_name.c_str(), code.c_str(), line_offset, (add_to_module ? asCOMP_ADD_TO_MODULE : 0), &out_ptr);
			}
		}
		if (result < 0) {
			if (errors) errors->Release();
			return NULL;
		}
		if (errors) errors->Release();
		return out_ptr;
	}
	int compile_global(const std::string& section_name, const std::string& code, CScriptArray* errors, asDWORD line_offset = 0) {
		int result;
		{
			std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
			asIScriptModule* mod = get_mod();
			if (!mod) result = asNO_MODULE;
			else {
				CScriptMessageSink message_sink(script_message_callback, errors); // See build().
				std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
				result = mod->CompileGlobalVar(section_name.c_str(), code.c_str(), line_offset);
			}
		}
		if (errors) errors->Release();
		return result;
	}
	// compile_global() was declared without its errors parameter until the errors array was added before line_offset; this keeps
	// calls written for the old declaration that pass a line offset compiling.
	int compile_global_at(const std::string& section_name, const std::string& code, asDWORD line_offset) { return compile_global(section_name, code, nullptr, line_offset); }
	// Under the lock and with one lookup, as every other use (see get_mod()): the module was looked up twice without it, so one another thread
	// discarded in between was null at the second lookup (a crash), or a module made in its place got the value.
	asDWORD get_max_statement_count() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return 0;
		return (asDWORD)(asPWORD)mod->GetUserData(SCRIPT_MODULE_STATEMENT_LIMIT_USERDATA);
	}
	void set_max_statement_count(asDWORD count) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (mod) mod->SetUserData((void*)(asPWORD)count, SCRIPT_MODULE_STATEMENT_LIMIT_USERDATA);
	}
	void discard() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex(): the globals' destructors, script code, run with it held.
		asIScriptModule* mod = get_mod();
		if (!mod) return;
		mod->Discard();
	}
	asDWORD get_function_count() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return 0;
		return mod->GetFunctionCount();
	}
	asDWORD get_global_count() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return 0;
		return mod->GetGlobalVarCount();
	}
	asDWORD get_imported_function_count() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return 0;
		return mod->GetImportedFunctionCount();
	}
	asDWORD set_access_mask(asDWORD mask) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return 0;
		return mod->SetAccessMask(mask);
	}
	// The functions found are given with the reference the script's handle holds, added under the lock: added by AngelScript
	// after the return (script_function@+), it came after the lock, by when another thread could have rebuilt or discarded the
	// module and freed the function.
	static asIScriptFunction* add_ref(asIScriptFunction* func) {
		if (func) func->AddRef();
		return func;
	}
	asIScriptFunction* get_function_by_index(int index) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return NULL;
		return add_ref(mod->GetFunctionByIndex(index));
	}
	// A lookup by name or declaration starts in the module's default namespace, which ExecuteString sets for the time of a build (a default value of script_function.call() or async<T> evaluated on another thread), so it takes the build lock (see GetScriptBuildMutex); a declaration can also make a type.
	asIScriptFunction* get_function_by_name(const std::string& name) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return NULL;
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
		return add_ref(mod->GetFunctionByName(name.c_str()));
	}
	// A declaration is parsed in time that doubles with each template argument nested in it: 22 levels took 3.5 seconds, and 26 didn't end in 45. And every type it names is made in the engine and stays, one per level, array brackets included: three lookups of 1500 [] left 200 MB. A declaration is often data here, and no real one nests this deep.
	static bool decl_nests_too_deep(const std::string& decl) {
		int depth = 0, brackets = 0;
		for (char c : decl) {
			if (c == '<' && ++depth > 12) return true;
			if (c == '>') depth--;
			if (c == '[') {
				if (depth + ++brackets > 12) return true;
			} else if (c != ']' && c != ' ') brackets = 0;
		}
		return false;
	}
	// The template types a declaration names that no lookup made yet, written as it writes them. Only a lookup that finds nothing can be what made a type, as a function or variable found has its types already.
	static bool decl_new_types(const std::string& decl, std::vector<std::string>& types, size_t& levels) {
		std::string type;
		levels = g_decl_type_levels;
		for (size_t i = 0; i <= decl.size(); i++) {
			char c = i < decl.size() ? decl[i] : ',';
			if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
			if (c != ',' && c != '(' && c != ')') {
				type += c;
				if (type.size() > 2048) return false;
				continue;
			}
			if (type.find_first_of("<[") != std::string::npos && !g_decl_types_seen->count(type)) {
				levels += std::count(type.begin(), type.end(), '<') + std::count(type.begin(), type.end(), '[');
				types.push_back(type);
			}
			type.clear();
		}
		return levels <= g_max_decl_type_levels;
	}
	// Different types are the other way to fill the engine from data, each lookup making a few, so what lookups that found nothing have made is limited as deserialize() limits it (see type_by_decl() in serialize.cpp). Both of these need the build lock.
	static bool decl_refused(const std::string& decl, std::vector<std::string>& types) {
		if (!g_decl_types_seen) g_decl_types_seen = new std::unordered_set<std::string>; // Never destroyed: a script thread can still be here as the program ends.
		size_t levels;
		return decl_nests_too_deep(decl) || !decl_new_types(decl, types, levels);
	}
	static void decl_found_nothing(const std::vector<std::string>& types) {
		for (const std::string& type : types) {
			g_decl_type_levels += std::count(type.begin(), type.end(), '<') + std::count(type.begin(), type.end(), '[');
			g_decl_types_seen->insert(type);
		}
	}
	asIScriptFunction* get_function_by_decl(const std::string& name) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod) return NULL;
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
		std::vector<std::string> types;
		if (decl_refused(name, types)) return NULL;
		asIScriptFunction* func = mod->GetFunctionByDecl(name.c_str());
		if (!func) decl_found_nothing(types);
		return add_ref(func);
	}
	const std::string get_imported_function_decl(asDWORD index) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return "";
		const char* result = mod->GetImportedFunctionDeclaration(index);
		if (!result) return "";
		return std::string(result);
	}
	int get_imported_function_index(const std::string& decl) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return asNO_MODULE;
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex()); // The declaration is parsed as get_function_by_decl() parses one (see get_function_by_name()).
		std::vector<std::string> types;
		if (decl_refused(decl, types)) return asINVALID_DECLARATION;
		int index = mod->GetImportedFunctionIndexByDecl(decl.c_str());
		if (index < 0) decl_found_nothing(types);
		return index;
	}
	const std::string get_imported_function_module(asDWORD index) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return "";
		const char* result = mod->GetImportedFunctionSourceModule(index);
		if (!result) return "";
		return std::string(result);
	}
	CScriptAny* get_global(asDWORD index) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex(): a copy of a script class, script code, is made with it held.
		asIScriptModule* mod = get_mod();
		if (!mod)
			return NULL;
		const char* name;
		int type_id;
		if (mod->GetGlobalVar(index, &name, NULL, &type_id) < 0)
			return NULL;
		void* ref = mod->GetAddressOfGlobalVar(index);
		if (!ref) return NULL;
		// An any keeps a number as an int64 or a double, as any.store() does for a script (see CScriptAny::Store), and retrieves it as
		// either. A global of another number type (int, uint8, float...) was handed over under its own type, which no retrieve() takes:
		// every form gave false and 0, and the add-on's assertion ended a debug build.
		asINT64 integer;
		double real;
		switch (type_id) {
			case asTYPEID_INT8: integer = *(asINT8*)ref; return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_INT16: integer = *(asINT16*)ref; return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_INT32: integer = *(int*)ref; return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_UINT8: integer = *(asBYTE*)ref; return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_UINT16: integer = *(asWORD*)ref; return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_UINT32: integer = *(asDWORD*)ref; return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_UINT64: integer = asINT64(*(asQWORD*)ref); return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
			case asTYPEID_FLOAT: real = *(float*)ref; return new CScriptAny(&real, asTYPEID_DOUBLE, g_ScriptEngine);
		}
		// An enum is an integer too, read as its underlying type (enum E : int8 takes one byte, enum E : uint64 eight): it was handed over
		// under the module's enum type, which the script can't name (another module's), so no retrieve() could read it.
		if (!(type_id & asTYPEID_MASK_OBJECT) && type_id > asTYPEID_DOUBLE) {
			asITypeInfo* enum_type = g_ScriptEngine->GetTypeInfoById(type_id);
			switch (enum_type ? enum_type->GetUnderlyingTypeId() : asTYPEID_INT32) {
				case asTYPEID_INT8: integer = *(asINT8*)ref; break;
				case asTYPEID_INT16: integer = *(asINT16*)ref; break;
				case asTYPEID_INT64: integer = *(asINT64*)ref; break;
				case asTYPEID_UINT8: integer = *(asBYTE*)ref; break;
				case asTYPEID_UINT16: integer = *(asWORD*)ref; break;
				case asTYPEID_UINT32: integer = *(asDWORD*)ref; break;
				case asTYPEID_UINT64: integer = asINT64(*(asQWORD*)ref); break;
				default: integer = *(int*)ref; break;
			}
			return new CScriptAny(&integer, asTYPEID_INT64, g_ScriptEngine);
		}
		return new CScriptAny(ref, type_id, g_ScriptEngine);
	}
	// Without its namespace unless asked for, as it always was ("int g" for ns::g); with it ("int ns::g"), it is what
	// get_global_index_by_decl() takes and a function's decl gives, which "int g" isn't for a global in a namespace.
	const std::string get_global_decl(asDWORD index, bool include_namespace) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return "";
		const char* result = mod->GetGlobalVarDeclaration(index, include_namespace);
		if (!result) return "";
		return std::string(result);
	}
	int get_global_index_by_decl(const std::string& decl) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return asNO_MODULE;
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex()); // See get_function_by_name().
		std::vector<std::string> types;
		if (decl_refused(decl, types)) return asINVALID_DECLARATION;
		int index = mod->GetGlobalVarIndexByDecl(decl.c_str());
		if (index < 0) decl_found_nothing(types);
		return index;
	}
	int get_global_index_by_name(const std::string& decl) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return asNO_MODULE;
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex()); // See get_function_by_name().
		return mod->GetGlobalVarIndexByName(decl.c_str());
	}
	const std::string get_global_name(asDWORD index) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return "";
		const char* result;
		if (mod->GetGlobalVar(index, &result) < 0) return "";
		if (!result) return "";
		return std::string(result);
	}
	const std::string get_name() {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex().
		asIScriptModule* mod = get_mod();
		if (!mod)
			return "";
		const char* result = mod->GetName();
		if (!result) return "";
		return std::string(result);
	}
	void set_name(const std::string& name) {
		std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex(): mod_name is read by every use on any thread.
		asIScriptModule* mod = get_mod();
		if (!mod) return;
		// Not another module's name: two modules of one name, every script_module of that name found the first (the engine's lookup),
		// and the other could no longer be reached, used or discarded until the program ended.
		asIScriptModule* named = g_ScriptEngine->GetModule(name.c_str(), asGM_ONLY_IF_EXISTS);
		if (named && named != mod) {
			if (asIScriptContext* ctx = asGetActiveContext()) ctx->SetException(("a module named '" + name + "' already exists").c_str());
			return;
		}
		mod->SetName(name.c_str());
		mod_name = name;
	}
};
script_module* script_get_module(const std::string& name, int mode) {
	std::lock_guard<std::recursive_mutex> lock(script_module_mutex()); // See script_module_mutex(): asGM_ALWAYS_CREATE discards the module it replaces.
	bool exists = false;
	if (mode != asGM_ALWAYS_CREATE) exists = g_ScriptEngine->GetModule(name.c_str(), asGM_ONLY_IF_EXISTS) != NULL;
	asIScriptModule* mod = g_ScriptEngine->GetModule(name.c_str(), (asEGMFlags)mode);
	if (!mod) return NULL;
	return new script_module(mod, exists);
}
void RegisterScripting(asIScriptEngine* engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_SCRIPTING);
	engine->RegisterObjectType(_O("script_function"), 0, asOBJ_REF);
	engine->RegisterObjectBehaviour(_O("script_function"), asBEHAVE_ADDREF, _O("void f()"), asMETHOD(asIScriptFunction, AddRef), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("script_function"), asBEHAVE_RELEASE, _O("void f()"), asMETHOD(asIScriptFunction, Release), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("dictionary@ call(dictionary@ args, string[]@ errors = null, int max_statement_count = 0)"), asFUNCTION(script_function_call), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("dictionary@ opCall(dictionary@ args, string[]@ errors = null, int max_statement_count = 0)"), asFUNCTION(script_function_call), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool retrieve(?&out)"), asFUNCTION(script_function_retrieve), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("string get_declared_at(int& row, int& column)"), asFUNCTION(script_function_get_declared_at), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("string get_decl(bool include_object_name, bool include_namespace = true, bool include_param_names = true)"), asFUNCTION(script_function_get_decl), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("string get_decl() property"), asFUNCTION(script_function_get_decl_property), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("string get_name() property"), asFUNCTION(script_function_get_name), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("string get_namespace() property"), asFUNCTION(script_function_get_namespace), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("string get_script() property"), asFUNCTION(script_function_get_script_property), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("int get_line() property"), asFUNCTION(script_function_get_line), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_explicit() property"), asMETHOD(asIScriptFunction, IsExplicit), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_final() property"), asMETHOD(asIScriptFunction, IsFinal), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_override() property"), asMETHOD(asIScriptFunction, IsOverride), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_private() property"), asMETHOD(asIScriptFunction, IsPrivate), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_property() property"), asMETHOD(asIScriptFunction, IsProperty), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_protected() property"), asMETHOD(asIScriptFunction, IsProtected), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_read_only() property"), asMETHOD(asIScriptFunction, IsReadOnly), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_function"), _O("bool get_is_shared() property"), asMETHOD(asIScriptFunction, IsShared), asCALL_THISCALL);
	engine->RegisterObjectType(_O("script_module"), 0, asOBJ_REF);
	engine->RegisterObjectBehaviour(_O("script_module"), asBEHAVE_ADDREF, _O("void f()"), asMETHOD(script_module, AddRef), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("script_module"), asBEHAVE_RELEASE, _O("void f()"), asMETHOD(script_module, Release), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("uint get_max_statement_count() const property"), asMETHOD(script_module, get_max_statement_count), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("void set_max_statement_count(uint count) property"), asMETHOD(script_module, set_max_statement_count), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int add_section(const string&in name, const string&in code, uint line_offset=0)"), asMETHOD(script_module, add_section), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int build(string[]@ errors=null)"), asMETHOD(script_module, build), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("string get_bytecode(bool strip_debug_info)"), asMETHOD(script_module, get_bytecode), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int set_bytecode(const string&in code, bool&out debug_info_was_stripped, string[]@ errors=null)"), asMETHOD(script_module, set_bytecode), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int reset_globals(string[]@ errors=null)"), asMETHOD(script_module, reset_globals), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int bind_all_imported_functions()"), asMETHOD(script_module, bind_all_imported_functions), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int bind_imported_function(uint index, script_function@+ func)"), asMETHOD(script_module, bind_imported_function), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int compile_global(const string&in section_name, const string&in code, string[]@ errors=null, uint line_offset=0)"), asMETHOD(script_module, compile_global), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int compile_global(const string&in section_name, const string&in code, uint line_offset)"), asMETHOD(script_module, compile_global_at), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("script_function@ compile_function(const string&in section_name, const string&in code, string[]@ errors=null, bool add_to_module=false, uint line_offset=0)"), asMETHOD(script_module, compile_function), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("void discard()"), asMETHOD(script_module, discard), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("script_function@ get_function_by_decl(const string&in decl)"), asMETHOD(script_module, get_function_by_decl), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("script_function@ get_function_by_index(uint index)"), asMETHOD(script_module, get_function_by_index), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("script_function@ get_function_by_name(const string&in name)"), asMETHOD(script_module, get_function_by_name), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("any@ get_global(uint index)"), asMETHOD(script_module, get_global), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("const string get_global_decl(uint index, bool include_namespace = false)"), asMETHOD(script_module, get_global_decl), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int get_global_index_by_decl(const string&in decl)"), asMETHOD(script_module, get_global_index_by_decl), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int get_global_index_by_name(const string&in name)"), asMETHOD(script_module, get_global_index_by_name), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("const string get_global_name(uint index)"), asMETHOD(script_module, get_global_name), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("uint get_function_count()"), asMETHOD(script_module, get_function_count), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("uint get_global_count()"), asMETHOD(script_module, get_global_count), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("uint get_imported_function_count()"), asMETHOD(script_module, get_imported_function_count), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("uint set_access_mask(uint mask)"), asMETHOD(script_module, set_access_mask), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("const string get_imported_function_decl(uint index)"), asMETHOD(script_module, get_imported_function_decl), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("int get_imported_function_index(const string&in decl)"), asMETHOD(script_module, get_imported_function_index), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("const string get_imported_function_module(uint index)"), asMETHOD(script_module, get_imported_function_module), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("string get_name() property"), asMETHOD(script_module, get_name), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("script_module"), _O("void set_name(const string&in name) property"), asMETHOD(script_module, set_name), asCALL_THISCALL);
	engine->RegisterGlobalFunction(_O("script_module@ script_get_module(const string&in name, int mode=1)"), asFUNCTION(script_get_module), asCALL_CDECL);
}

// acquire_exclusive_lock() and the others were AngelScript's own global lock (asAcquireExclusiveLock), which
// AngelScript and its add-ons take themselves, without recursion, inside ordinary script operations: the first weak
// reference to a script object (asCScriptObject::GetWeakRefFlag), an object's user data, the first array of a type with
// comparisons (CScriptArray::Precache) and every string constant a build or a function's release adds or removes
// (CStdStringFactory). A script holding the lock across any of these waited for itself for good (weakref<T> w(obj) between
// acquire_exclusive_lock() and release_exclusive_lock() never returned), and a shared holder blocked them on every thread.
// Scripts now share a reader/writer lock of their own, which nothing else takes: an rw_lock, defined in threading.cpp (see
// script_global_lock() there).
void script_acquire_exclusive_lock();
void script_release_exclusive_lock();
void script_acquire_shared_lock();
void script_release_shared_lock();
void RegisterScriptstuff(asIScriptEngine* engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UNCLASSIFIED);
	engine->RegisterGlobalProperty("const bool profiler_is_running", &is_profiling);
	engine->RegisterGlobalFunction("int get_garbage_collect_mode() property", asFUNCTION(get_garbage_collect_mode), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_garbage_collect_mode(int mode) property", asFUNCTION(set_garbage_collect_mode), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_garbage_collect_auto_frequency() property", asFUNCTION(get_garbage_collect_auto_frequency), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_garbage_collect_auto_frequency(int frequency) property", asFUNCTION(set_garbage_collect_auto_frequency), asCALL_CDECL);
	engine->RegisterGlobalFunction("void garbage_collect(bool full = true)", asFUNCTION(garbage_collect), asCALL_CDECL);
	engine->RegisterGlobalFunction("void start_profiling()", asFUNCTION(start_profiling), asCALL_CDECL);
	engine->RegisterGlobalFunction("void stop_profiling()", asFUNCTION(stop_profiling), asCALL_CDECL);
	engine->RegisterGlobalFunction("void reset_profiler()", asFUNCTION(reset_profiler), asCALL_CDECL);
	engine->RegisterGlobalFunction("string generate_profile(bool reset = true)", asFUNCTION(generate_profile), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->RegisterGlobalFunction("string get_call_stack() property", asFUNCTION(get_call_stack), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_call_stack_size() property", asFUNCTION(get_call_stack_size), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_SCRIPT_CURRENT_FUNCTION() property", asFUNCTION(get_script_current_function), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_SCRIPT_CURRENT_FILE() property", asFUNCTION(get_script_current_file), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_SCRIPT_CURRENT_LINE() property", asFUNCTION(get_script_current_line), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_SCRIPT_MAIN_PATH() property", asFUNCTION(get_script_path), asCALL_CDECL);
	engine->RegisterGlobalFunction("void assert(bool expression, const string&in fail_text = \"\")", asFUNCTION(script_assert), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UNCLASSIFIED);
	engine->RegisterGlobalFunction("string get_SCRIPT_EXECUTABLE() property", asFUNCTION(get_script_executable), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_SCRIPT_COMPILED() property", asFUNCTION(script_compiled), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_function_signature(?&in)", asFUNCTION(get_function_signature), asCALL_CDECL);
	// A lock of the scripts' own, see script_lock().
	engine->RegisterGlobalFunction("void acquire_exclusive_lock()", asFUNCTION(script_acquire_exclusive_lock), asCALL_CDECL);
	engine->RegisterGlobalFunction("void release_exclusive_lock()", asFUNCTION(script_release_exclusive_lock), asCALL_CDECL);
	engine->RegisterGlobalFunction("void acquire_shared_lock()", asFUNCTION(script_acquire_shared_lock), asCALL_CDECL);
	engine->RegisterGlobalFunction("void release_shared_lock()", asFUNCTION(script_release_shared_lock), asCALL_CDECL);
	engine->RegisterGlobalFunction("void script_dump_engine_configuration(datastream@+ output)", asFUNCTION(dump_angelscript_engine_configuration), asCALL_CDECL);
	RegisterScripting(engine);
}
