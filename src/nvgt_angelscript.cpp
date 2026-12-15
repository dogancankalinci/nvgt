/* nvgt_angelscript.cpp - Angelscript integration code
 * This contains much of the code that revolves around Angelscript specifically. Random amounts of this code were initially taken from the Angelscript asrun and asbuild samples before being heavily modified for our purposes.
 * I wrote much of this at the beginning of nvgt's development and haven't touched it enough since, such that parts of this could definetly be cleaner.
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
#include "UI.h"
#include "network.h"
#include <atomic>
#include <exception>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <angelscript.h>
#include <Poco/DateTime.h>
#include <Poco/Environment.h>
#include <Poco/Exception.h>
#include <Poco/File.h>
#include <Poco/FileStream.h>
#include <Poco/StreamCopier.h>
#include <Poco/Glob.h>
#include <Poco/Mutex.h>
#include <Poco/Path.h>
#include <Poco/Runnable.h>
#include <Poco/String.h>
#include <Poco/Thread.h>
#include <Poco/Timestamp.h>
#include <sstream>
#include <Poco/UnbufferedStreamBuf.h>
#include <zlib.h>
#include <Poco/Util/Application.h>
#include <SDL3/SDL.h>
#include "nvgt_angelscript.h"
#include "bundling.h"
#include "compression.h"
#include "cppmath.h"
#include "crypto.h"
#include "datastreams.h"
#include "events.h"
#include "graphics.h"
#include "hash.h"
#include "iap.h"
#include "midi_in.h"
#include "input.h"
#include "internet.h"
#include "library.h"
#include "map.h"
#include "misc_functions.h"
#include "nvgt.h"
#ifndef NVGT_USER_CONFIG
	#include "nvgt_config.h"
#else
	#include "../user/nvgt_config.h"
#endif
#include "nvgt_plugin.h"
#include "pack.h"
#include "pathfinder.h"
#include "combination.h"
#include "pocostuff.h"
#include "uuid.h"
#include "mail.h"
#include "random.h"
#include "jolt.h"
#include "scriptstuff.h"
#include "serialize.h"
#include "sound.h"
#include "system_fingerprint.h"
#include "threading.h"
#include "timestuff.h"
#include "tonesynth.h"
#include "tts.h"
#include "version.h"
#include "xplatform.h"

#ifndef NVGT_STUB
	#include "scriptbuilder.h"
	#include "debugger.h"
#endif
#include "scriptstdstring.h"
#include "print_func.h"
#include "scriptany.h"
#include "scriptarray.h"
#include "scriptdictionary.h"
#include "filesystem.h"
#include "scriptgrid.h"
#include "scripthandle.h"
#include "scripthelper.h"
#include "scriptmathcomplex.h"
#include "contextmgr.h"
#include "weakref.h"
#include "anticheat.h"
#ifndef NVGT_STUB
	int PragmaCallback(const std::string &pragmaText, CScriptBuilder &builder, void* /*userParam*/);
#endif
asIScriptContext* RequestContextCallback(asIScriptEngine *engine, void* /*param*/);
void ReturnContextCallback(asIScriptEngine *engine, asIScriptContext *ctx, void* /*param*/);
void ExceptionHandlerCallback(asIScriptContext *ctx, void* obj);

using namespace std;
using namespace Poco;
using namespace Poco::Util;

CContextMgr* g_ctxMgr = nullptr;
Mutex g_ctxMgrMutex; // exit() on a script thread uses the manager while the main thread may be deleting it once the script ended.
#ifndef NVGT_STUB
	CDebugger* g_dbg = nullptr;
#endif
int g_bcCompressionLevel = 9;
// The call stack of the last exception raised on this thread, which a catch block reads as last_exception_call_stack. One string for every thread was written by two script threads at once when both raised an exception (heap corruption), and read by one while another wrote it.
thread_local string g_last_exception_callstack;
string get_last_exception_callstack() { return g_last_exception_callstack; }
vector<asIScriptContext*> g_ctxPool;
Mutex g_ctxPoolMutex;
vector<string> g_IncludeDirs;
vector<string> g_IncludeScripts;
std::string g_CommandLine;
CScriptArray* g_command_line_args = 0;
bool g_debug = true;         // Whether script has been compiled with extra debug information in the bytecode, true by default because source runs contain such information.
std::atomic<bool> g_ASDebugBreak(false); // If the angelscript debugger is in use, user can ctrl+c to perform a manual break. Set by the console's control handler thread.
asIScriptEngine* g_ScriptEngine = NULL;
std::string g_command_line;
int g_LastError;
std::atomic<int> g_retcode{0};
bool g_initialising_globals = true;
std::atomic<bool> g_shutting_down{false};
std::string g_stub = "";
bool g_script_uses_iap = false;
bool g_script_uses_microphone = false;
bool g_script_uses_midi = false; // the script calls midi_input_*: Apple targets get a _midi stub (CoreMIDI), see bundling.cpp
std::string g_scriptpath = "";
std::string g_platform = "auto";
bool g_make_console = false;
std::unordered_map<std::string, asITypeInfo*> g_TypeInfoCache;
Timestamp g_script_build_time;
unordered_map<string, string> g_system_namespaces;
vector<string> g_pending_plugins;

class NVGTBytecodeStream : public asIBinaryStream {
	unsigned char* content;
	z_stream zstr;
	int cursor;
	int written_size;
	int alloc_size;
	const int buffer_size = 32 * 1024;
	#ifndef NVGT_STUB
	void grow_output() {
		alloc_size *= 2;
		content = (unsigned char*)realloc(content, alloc_size);
		zstr.next_out = (Bytef*)(content + zstr.total_out);
		zstr.avail_out = alloc_size - zstr.total_out;
	}
	#endif

public:
	NVGTBytecodeStream() {
		content = NULL;
		memset(&zstr, 0, sizeof(z_stream));
		zstr.data_type = -1;
		cursor = 0;
		written_size = 0;
		alloc_size = 0;
	}
	~NVGTBytecodeStream() {
		if (zstr.data_type == -1)
			return;
		#ifndef NVGT_STUB
		deflateEnd(&zstr);
		#else
		inflateEnd(&zstr);
		#endif
	}
	#ifndef NVGT_STUB
	int Write(const void* ptr, asUINT size) {
		if (!content) {
			content = (unsigned char*)malloc(buffer_size);
			zstr.data_type = 0;
			deflateInit(&zstr, g_bcCompressionLevel);
			zstr.next_out = (Bytef*)content;
			cursor = 0;
			written_size = 0;
			alloc_size = buffer_size;
			zstr.avail_out = alloc_size;
		}
		written_size += size;
		if (written_size > alloc_size) grow_output();
		zstr.next_in = (Bytef*)ptr;
		zstr.avail_in = size;
		while (zstr.avail_in > 0) {
			// deflate() takes no input while the output buffer is full. Doubled once per Write, the buffer could fill during a Write bigger than that (a long string constant compressing badly, like a few hundred KB of base64 or text) with input still to go, and this loop spun for ever: the compile hung.
			if (zstr.avail_out == 0) grow_output();
			deflate(&zstr, Z_NO_FLUSH);
		}
		cursor += size;
		return size;
	}
	#else
	int Write(const void* ptr, asUINT size) {
		return -1;
	}
	#endif
	int Read(void* ptr, asUINT size) {
		zstr.next_out = (Bytef*)ptr;
		zstr.avail_out = size;
		inflate(&zstr, Z_SYNC_FLUSH);
		// All of the data is given to inflate() at once, so it fills the request unless the bytecode ended (or is corrupt). That is an error to the reader: without it, a corrupt count or length made AngelScript's loader read on past the end, getting whatever was in its own buffers, instead of failing there.
		size -= zstr.avail_out;
		cursor += size;
		return zstr.avail_out ? -1 : int(size);
	}
	void reset_cursor() {
		cursor = 0; // This storage area holds more than bytecode, and after extra non-bytecode data is read, we may need to reset the variable keeping track of the number of bytes read encase we need to use that information later for debugging angelscript bytecode load failures which only provide an offset of bytes read in the stream as debug info. We don't store our non-bytecode data at the end of the stream to avoid any imagined edgecase where Angelscript could read a few less bytes than it's written during compilation thus making such data inaccessible.
	}
	// Receives raw bytes read from a compiled executable for decryption and decompression. code is the malloc()ed block holding them, of size bytes; angelscript_bytecode_decrypt() may realloc() it (it takes the pointer by reference), so code is updated to the block the caller must free. Returns false for data that doesn't decrypt to a size within the block.
	bool set(unsigned char*& code, int size) {
		written_size = angelscript_bytecode_decrypt(code, size, size);
		content = code;
		if (written_size < 0 || written_size > size) return false;
		zstr.data_type = 0;
		inflateInit(&zstr);
		zstr.next_in = (Bytef*)content;
		zstr.avail_in = written_size;
		return true;
	}
	#ifndef NVGT_STUB
	// ZLib compress and encrypt the bytecode for saving to a compiled binary. Encryption is handled by function angelscript_bytecode_encrypt in nvgt_config.h. If that function needs to change the size of the data, it should realloc() the data and store the new pointer in its code argument (a reference), which this stream then returns.
	int get(unsigned char** code) {
		if (zstr.avail_out < buffer_size) {
			alloc_size += buffer_size;
			zstr.avail_out += buffer_size;
			content = (unsigned char*)realloc(content, alloc_size);
		}
		zstr.next_out = (Bytef*)(content + zstr.total_out);
		// Z_FINISH writes out what deflate() still holds, up to a block of 16K symbols (40 KB and more of long-distance matches), so it runs until the stream ends, growing the buffer whenever it fills: called once with the 32 KB of room above, it could leave the end of the bytecode unwritten.
		while (deflate(&zstr, Z_FINISH) == Z_OK) grow_output();
		// angelscript_bytecode_encrypt() takes the pointer by reference, so a realloc() it makes is followed here. A config written for the old signature, taking the pointer by value, still compiles (content binds to either) but its realloc() of a moved block would leave this stream holding the freed one, so 256 bytes stay free: more than the default's padding (16) and the generated config's prefixes and padding (up to 208) add.
		if (alloc_size - int(zstr.total_out) < 256) {
			alloc_size = int(zstr.total_out) + 256;
			content = (unsigned char*)realloc(content, alloc_size);
		}
		written_size = zstr.total_out;
		written_size = angelscript_bytecode_encrypt(content, written_size, alloc_size);
		*code = content;
		return written_size;
	}
	#endif
};
// Since we will likely want to store more in this encrypted data section than just bytecode, create a c++ iostream around the above class. If this had been written when I had more experience, the above class would be written around an existing iostream instead and indeed this is likely to happen at some point.
class nvgt_bytecode_stream_iostream_buf : public UnbufferedStreamBuf {
public:
	nvgt_bytecode_stream_iostream_buf(NVGTBytecodeStream *stream) : stream(stream) {}

private:
	int readFromDevice() {
		char c;
		if (stream->Read(&c, 1) != 1)
			return char_traits::eof();
		return charToInt(c); // A plain `return c` sign-extends byte 0xFF to -1 == eof() on signed-char platforms, truncating the read.
	}
	int writeToDevice(char c) { return stream->Write(&c, 1); }
	NVGTBytecodeStream* stream;
};
class nvgt_bytecode_stream_ios : public virtual std::ios {
public:
	nvgt_bytecode_stream_ios(NVGTBytecodeStream *stream) : _buf(stream) { poco_ios_init(&_buf); }
	nvgt_bytecode_stream_iostream_buf* rdbuf() { return &_buf; }

protected:
	nvgt_bytecode_stream_iostream_buf _buf;
};
class nvgt_bytecode_istream : public nvgt_bytecode_stream_ios, public std::istream {
public:
	nvgt_bytecode_istream(NVGTBytecodeStream *stream) : nvgt_bytecode_stream_ios(stream), std::istream(&_buf) {}
};
class nvgt_bytecode_ostream : public nvgt_bytecode_stream_ios, public std::ostream {
public:
	nvgt_bytecode_ostream(NVGTBytecodeStream *stream) : nvgt_bytecode_stream_ios(stream), std::ostream(&_buf) {}
};

string g_scriptMessagesWarn;
string g_scriptMessagesErr;
string g_scriptMessagesLine0;
string g_scriptMessagesInfo;
int g_scriptMessagesErrNum;
// The engine writes messages on whichever thread builds or runs script, so the buffers above are written under this lock (and are taken under it to be shown).
static Mutex g_scriptMessagesMutex;
void ShowAngelscriptMessages() {
	string messagesErr, messagesWarn, messagesLine0;
	int messagesErrNum;
	{
		ScopedLock<Mutex> lock(g_scriptMessagesMutex);
		if (g_scriptMessagesErr == "" && g_scriptMessagesWarn == "" && g_scriptMessagesLine0 == "")
			return;
		messagesErr = g_scriptMessagesErr;
		messagesWarn = g_scriptMessagesWarn;
		messagesLine0 = g_scriptMessagesLine0;
		messagesErrNum = g_scriptMessagesErrNum;
		g_scriptMessagesErr = g_scriptMessagesWarn = g_scriptMessagesLine0 = ""; // Clear out the message buffers such that only new messages will be displayed upon a second call to this function.
	}
	#ifdef _WIN32
	if (Util::Application::instance().config().hasOption("application.gui")) {
		if (messagesErrNum)
			info_box("Compilation error", "", (g_ScriptEngine->GetEngineProperty(asEP_COMPILER_WARNINGS) == 2 ? messagesWarn : "") + (messagesErr != "" ? messagesErr : messagesLine0));
		else
			info_box("Compilation warnings", "", messagesWarn);
	} else {
	#endif
		if (messagesErrNum) message((g_ScriptEngine->GetEngineProperty(asEP_COMPILER_WARNINGS) == 2 ? messagesWarn : "") + (messagesErr != "" ? messagesErr : messagesLine0), "Compilation error");
		else message(messagesWarn, "Compilation warnings");
		#ifdef _WIN32
	} // endif gui
		#endif
}

void MessageCallback(const asSMessageInfo *msg, void* param) {
	// A message of a build that gathers its own (script_function.call(), script_module's builds, the debugger) goes to it, if the build is this thread's: see CScriptMessageSink.
	if (DeliverToScriptMessageSink(msg)) return;
	ScopedLock<Mutex> lock(g_scriptMessagesMutex);
	string type = "ERROR";
	if (msg->type == asMSGTYPE_WARNING)
		type = "WARNING";
	else if (msg->type == asMSGTYPE_INFORMATION)
		type = "INFO";
	else
		g_scriptMessagesErrNum += 1;
	std::string buffer = format(Util::Application::instance().config().getString("application.compilation_message_template", "file: %s\r\nline: %u (%u)\r\n%s: %s\r\n") + "\r\n"s, string(msg->section), uint32_t(msg->row > 0 ? msg->row : 0), uint32_t(msg->col > 0 ? msg->col : 0), string(type), string(msg->message));
	if (msg->type == asMSGTYPE_INFORMATION)
		g_scriptMessagesInfo = buffer;
	else if (msg->type == asMSGTYPE_ERROR) {
		if (msg->row != 0)
			g_scriptMessagesErr += g_scriptMessagesInfo + buffer;
		// The engine also writes here while the script runs (a failed Prepare(), a misused call), and nothing empties this buffer but a
		// failed build's report: a message written every frame grew it for as long as the game ran. Its start is what that report shows.
		else if (g_scriptMessagesLine0.size() < 65536)
			g_scriptMessagesLine0 += g_scriptMessagesInfo + buffer;
	} else
		g_scriptMessagesWarn += g_scriptMessagesInfo + buffer;
}
#ifndef NVGT_STUB
// The debugger (CDebugger) is used by one thread at a time. Every context's line callback runs it, on every thread that runs
// script code (async<T>, thread pools, the debugger's own evaluations), and debug_break() and the breakpoint functions can be
// called from any of them: its breakpoint list, the function breakpoints it turns into line breakpoints, its step state and
// the console were changed by two threads at once. A thread that stops at a breakpoint holds the lock while it takes
// commands, so the others wait at their next line (all of the script stops, as in other debuggers). Recursive: an expression
// the e command evaluates runs line callbacks on the same thread. Never destroyed, as threads can still run script code while
// static objects are torn down.
static std::recursive_mutex& debugger_mutex() {
	alignas(std::recursive_mutex) static unsigned char storage[sizeof(std::recursive_mutex)]; // Not on the heap: with no memory left the bad_alloc ended the program.
	static std::recursive_mutex* m = new (storage) std::recursive_mutex;
	return *m;
}
#endif
void nvgt_line_callback(asIScriptContext *ctx, void* obj) {
	#ifndef NVGT_STUB
	// Not in a context marked OWN_CALLBACK_CONTEXT_USER_DATA (see scriptarray.h: the comparisons of == and find() on a context of their own, a script random generator's choice() and shuffle()), which had no line callback before its statements were counted towards a script_function.call()'s limit: the debugger never stopped there. Given the line callback, a breakpoint in such code stopped the script, and a step over or out of a line calling it (a.shuffle(rng)) stopped in it, as that context's call stack is shorter than the script's.
	if (g_dbg && !ctx->GetUserData(OWN_CALLBACK_CONTEXT_USER_DATA)) {
		std::lock_guard<std::recursive_mutex> dbg_lock(debugger_mutex());
		if (g_ASDebugBreak.exchange(false)) {
			cout << "user debug break" << endl;
			g_dbg->TakeCommands(ctx);
		}
		g_dbg->LineCallback(ctx);
	}
	#endif
	profiler_callback(ctx, obj);
	#ifndef NVGT_STUB
	if (g_dbg && g_dbg->IsTakingCommands()) return; // An expression the debugger evaluates while stopped (its e command) isn't the script's: it ended a call() whose statement limit it reached.
	#endif
	script_function_call_count_statement(ctx);
}
#ifndef NVGT_STUB
int IncludeCallback(const char* filename, const char* sectionname, CScriptBuilder *builder, void* param) {
	builder->DefineWord("include"); // In scriptbuilder, #if has already been checked for the main section before it's #include directives are parsed, so if this word is set, we're certainly handling an include.
	#ifdef NVGT_MOBILE
	// Including scripts on mobile platforms that use content URIs and sandboxing is far from ideal, we're currently restricted to assets bundled with the NVGT runner which must be accessed via file_get_contents at this time.
	string include_text = file_get_contents(filename);
	if (!include_text.empty())
		return builder->AddSectionFromMemory(Path(filename).makeAbsolute().toString(Path::PATH_UNIX).c_str() + 1, include_text.c_str());
	#endif
	File include_file;
	try {
		Path include = Path(sectionname).parent().append(filename).makeAbsolute();
		include_file = include;
		if (include_file.exists() && include_file.isFile())
			return builder->AddSectionFromFile(include.toString().c_str());
		for (int i = 0; i < g_IncludeDirs.size(); i++) {
			include = Path(g_IncludeDirs[i]).append(filename).makeAbsolute();
			include_file = include;
			if (include_file.exists() && include_file.isFile())
				return builder->AddSectionFromFile(include.toString().c_str());
		}
	} catch (Exception &e) {
	} // Might be wildcards.
	try {
		set<string> includes;
		Glob::glob(Path(sectionname).parent().append(filename), includes, Glob::GLOB_DOT_SPECIAL | Glob::GLOB_FOLLOW_SYMLINKS | Glob::GLOB_CASELESS);
		if (includes.size() == 0)
			Glob::glob(Path(filename).makeAbsolute(), includes, Glob::GLOB_DOT_SPECIAL | Glob::GLOB_FOLLOW_SYMLINKS | Glob::GLOB_CASELESS);
		for (int i = 0; i < g_IncludeDirs.size(); i++) {
			if (includes.size() == 0)
				Glob::glob(Path(g_IncludeDirs[i]).append(filename), includes, Glob::GLOB_DOT_SPECIAL | Glob::GLOB_FOLLOW_SYMLINKS | Glob::GLOB_CASELESS);
		}
		for (const std::string &i : includes) {
			include_file = i;
			if (include_file.exists() && include_file.isFile())
				builder->AddSectionFromFile(i.c_str());
		}
		if (includes.size() > 0)
			return 1; // So that the below failure message won't execute.
	} catch (Exception &e) {
		message(e.displayText().c_str(), "exception while finding includes");
	}
	builder->GetEngine()->WriteMessage(filename, 0, 0, asMSGTYPE_ERROR, "unable to locate this include");
	return -1;
}
#endif
void TranslateException(asIScriptContext *ctx, void* /*userParam*/) {
	try {
		throw;
	} catch (Exception &e) {
		// The text of a Poco exception is made in a std::string, and with no memory for it the bad_alloc left this callback, the catch
		// block AngelScript calls it from and Execute(), past the script's own try/catch, with the context left active. The exception is
		// then raised with the name of the exception's class, which needs no memory.
		try {
			ctx->SetException(e.displayText().c_str());
		} catch (...) {
			ctx->SetException(e.what());
		}
	} catch (std::exception &e) {
		ctx->SetException(e.what());
	} catch (...) {
	}
}
static std::atomic<bool> g_exit_called{false}; // exit() was called, whose code ExecuteScript() then returns whenever it was.
// How many times exit() was called. A context the pool hands out after it remembers the count (as user data), so a registered function can tell whether exit() was called since the context calling it began: see script_callbacks_stopped().
static std::atomic<asPWORD> g_exit_count{0};
static const asPWORD EXIT_COUNT_USER_DATA = 2001; // Not in the range the add-ons reserve (1000-1999).
void Exit(int retcode = 0) {
	g_shutting_down = true;
	g_retcode = retcode;
	g_exit_called = true;
	g_exit_count++;
	ScopedLock<Mutex> l(g_ctxMgrMutex); // Recursive, as the destructors AbortAll() runs on this thread can call exit() again.
	if (g_ctxMgr) g_ctxMgr->AbortAll(); // Gone once the script ended, while the destructors that discarding its module runs can still call exit(). Called on a script thread, it only aborts what the main thread is executing and leaves the rest to it.
}
asPWORD script_exit_count() { return g_exit_count; }
bool thread_is_main(); // threading.cpp
bool script_thread_aborting(); // threading.cpp
// Whether a registered function that runs script callbacks one after another, called by ctx, must run no more of them: exit() was called since ctx began (by a callback, by a thread, or by the script), so ctx is ending. Passing the abort on (pop_nested_state) isn't enough to stop them, as the next nested call puts it aside until it returns, and a callback with a context of its own isn't aborted at all. A context taken from the pool after exit() was called, like the one on_exit() or a destructor runs in, runs its callbacks.
bool script_callbacks_stopped(asIScriptContext* ctx) {
	// exit() ends what the main thread executes. A script thread (a thread object's, a pool's or an async call's run) goes on after it, until the script is over (script_threads_stop()), and so do the callbacks its registered functions run, as they always did: stopped by the exit count, a thread sorting or finding a path while on_exit() waited for it got an unsorted array or no path. It runs no more of them once what it executes is being aborted.
	if (!thread_is_main()) return ctx && script_thread_aborting();
	asPWORD exits = g_exit_count;
	return exits && ctx && asPWORD(ctx->GetUserData(EXIT_COUNT_USER_DATA)) != exits;
}
asUINT GetTimeCallback() {
	return ticks();
}

// The text of a compiled script file, read again to look for what the build needs to know (in-app purchases, the microphone). Through
// Poco, which takes the UTF-8 path on Windows too: std::ifstream took it in the ANSI code page there, so a script in a folder with a
// letter outside it read as empty, its in-app purchases and microphone weren't noticed, and the game was built with the wrong stub
// or without the microphone usage description. "" for a section that isn't a file.
static std::string read_section_source(const std::string& section_name) {
	try {
		Poco::FileInputStream sf(section_name);
		std::string src;
		Poco::StreamCopier::copyToString(sf, src);
		return src;
	} catch (const std::exception&) {
		return "";
	}
}
// By default, NVGT tries to change the process's current working directory to something sane such as the script or executable's containing folder, the resources directory in a compiled MacOS app etc.
void auto_chdir() {
	LayeredConfiguration &config = Application::instance().config();
	if (config.has("app.no_auto_chdir")) return;
	try {
		#ifndef NVGT_STUB
		// Try to change to the directory containing the selected script.
		ChDir(g_scriptpath);
		#elif defined(__APPLE__)
		// Change to the resources directory if a bundled app, else executable's current dir.
		if (Environment::has("MACOS_BUNDLED_APP")) ChDir(Path(config.getString("application.dir")).parent().pushDirectory("Resources").toString());
		else ChDir(config.getString("application.dir"));
		#elif !defined(NVGT_MOBILE)
		ChDir(config.getString("application.dir"));
		#endif
	} catch (...) {} // If it fails, so be it.
}

// A user may want to namespace an enntire NVGT subsystem, for example to replace it with a plugin, for code organization etc.
std::string get_system_namespace(const std::string& system) {
	if (g_system_namespaces.find(system) != g_system_namespaces.end()) return g_system_namespaces[system];
	else return "";
}
inline void system_namespace(const string& system = "") {
	g_ScriptEngine->SetDefaultNamespace(get_system_namespace(system).c_str());
}

int PreconfigureEngine(asIScriptEngine* engine) {
	// This part of engine configuration happens right at program launch, where as everything else is deferred until after the script loads so that the script can influence how the engine is configured. Separation needed because for example a CScriptArray is created during command line argument processing at which time the array addon must have been registered.
	engine->SetMessageCallback(asFUNCTION(MessageCallback), 0, asCALL_CDECL);
	engine->SetTranslateAppExceptionCallback(asFUNCTION(TranslateException), 0, asCALL_CDECL);
	engine->SetEngineProperty(asEP_ALLOW_UNSAFE_REFERENCES, true);
	engine->SetEngineProperty(asEP_INIT_GLOBAL_VARS_AFTER_BUILD, false);
	engine->SetEngineProperty(asEP_MEMBER_INIT_MODE, 0);
	engine->SetEngineProperty(asEP_BOOL_CONVERSION_MODE, true);
	engine->SetEngineProperty(asEP_ENABLE_VALUE_TYPED_COMPOUND_PROPERTY_ACCESSORS, true); // Scoped SIMD types such as vector and aabb expose x/y/z through accessors, and scripts expect v.x += 1 to work.
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->BeginConfigGroup("core");
	RegisterStdString(engine);
	RegisterScriptAny(engine);
	RegisterScriptArray(engine, true);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("random");
	RegisterScriptRandom(engine); // Must be done here because functions in this module register array methods and that won't work after array template types are instantiated.
	engine->EndConfigGroup();
	RegisterStdStringUtils(engine);
	RegisterScriptDictionary(engine);
	engine->BeginConfigGroup("datastreams");
	RegisterScriptDatastreams(engine);
	engine->EndConfigGroup();
	engine->RegisterObjectType("pack_interface", 0, asOBJ_REF);
	engine->RegisterObjectType("json_object", 0, asOBJ_REF);
	engine->RegisterObjectType("json_array", 0, asOBJ_REF);
	engine->RegisterObjectType("var", 0, asOBJ_REF);
	return 0;
}
// Registrations in the following function are usually done in alphabetical order, with some exceptions involving one subsystem depending on another. For example the internet subsystem registers functions that take timespans, meaning that timestuff gets registered before internet.
int ConfigureEngine(asIScriptEngine *engine) {
	engine->BeginConfigGroup("core");
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	RegisterScriptGrid(engine);
	RegisterScriptHandle(engine);
	RegisterScriptMath(engine);
	RegisterScriptMathComplex(engine);
	RegisterScriptCombination(engine);
	RegisterScriptWeakRef(engine);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_TERMINAL);
	Print::asRegister(engine);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	RegisterExceptionRoutines(engine);
	engine->RegisterGlobalFunction("string get_last_exception_call_stack() property", asFUNCTION(get_last_exception_callstack), asCALL_CDECL);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->BeginConfigGroup("physics");
	RegisterJolt(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_DATA);
	engine->BeginConfigGroup("compression");
	RegisterScriptCompression(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("crypto");
	RegisterScriptCrypto(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_DATA);
	engine->BeginConfigGroup("hash");
	RegisterScriptHash(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_INPUT);
	engine->BeginConfigGroup("input");
	RegisterInput(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("events");
	RegisterEvents(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("library");
	RegisterScriptLibrary(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("map");
	RegisterScriptMap(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("misc");
	RegisterMiscFunctions(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_NET);
	engine->BeginConfigGroup("network");
	RegisterScriptNetwork(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_SPEECH);
	engine->BeginConfigGroup("screen_reader");
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_FS);
	engine->BeginConfigGroup("pack");
	RegisterScriptPack(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_PATHFINDER);
	engine->BeginConfigGroup("pathfinder");
	RegisterScriptPathfinder(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->BeginConfigGroup("poco");
	RegisterPocostuff(engine);
	RegisterUUID(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("subscripting");
	RegisterScriptstuff(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_OS);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->BeginConfigGroup("serialization");
	RegisterSerializationFunctions(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("xplatform");
	RegisterXplatform(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_SOUND);
	engine->BeginConfigGroup("sound");
	system_namespace("sound");
	RegisterSoundsystem(engine);
	system_namespace();
	engine->EndConfigGroup();
	engine->BeginConfigGroup("tonesynth");
	RegisterScriptTonesynth(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UNCLASSIFIED);
	engine->BeginConfigGroup("system_fingerprint");
	RegisterSystemFingerprintFunction(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_OS);
	engine->BeginConfigGroup("core");
	engine->RegisterGlobalFunction("void exit(int retcode=0)", asFUNCTION(Exit), asCALL_CDECL);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("threading");
	RegisterThreading(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("time");
	RegisterScriptTimestuffCore(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("time_globals");
	RegisterScriptTimeGlobals(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("internet");
	RegisterInternet(engine);
	RegisterMail(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_FS);
	engine->BeginConfigGroup("filesystem");
	RegisterScriptFileSystemFunctions(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_SPEECH);
	engine->BeginConfigGroup("tts");
	RegisterTTSVoice(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("ui");
	RegisterGraphics(engine);
	RegisterUI(engine);
	engine->EndConfigGroup();
	g_ctxMgr = new CContextMgr();
	g_ctxMgr->SetGetTimeCallback(GetTimeCallback);
	engine->BeginConfigGroup("unsorted");
	RegisterUnsorted(engine);
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->BeginConfigGroup("iap");
	RegisterIAP(engine);
	engine->EndConfigGroup();
	engine->BeginConfigGroup("midi_in");
	RegisterMidiIn(engine); // MIDI keyboards on Android and iOS / macOS (midi_in.cpp)
	engine->EndConfigGroup();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UNCLASSIFIED);
	g_ctxMgr->RegisterThreadSupport(engine);
	g_ctxMgr->RegisterCoRoutineSupport(engine);
	engine->SetContextCallbacks(RequestContextCallback, ReturnContextCallback, 0);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	register_anticheat(engine);
	return 0;
}
#ifndef NVGT_STUB
// The following function translates various configuration options into Angelscript engine properties.
void ConfigureEngineOptions(asIScriptEngine *engine) {
	LayeredConfiguration &config = Application::instance().config();
	if (config.hasOption("scripting.allow_multiline_strings"))
		engine->SetEngineProperty(asEP_ALLOW_MULTILINE_STRINGS, true);
	if (config.hasOption("scripting.allow_unicode_identifiers"))
		engine->SetEngineProperty(asEP_ALLOW_UNICODE_IDENTIFIERS, true);
	if (config.hasOption("scripting.allow_implicit_handle_types"))
		engine->SetEngineProperty(asEP_ALLOW_IMPLICIT_HANDLE_TYPES, true);
	if (config.hasOption("scripting.disallow_empty_list_elements"))
		engine->SetEngineProperty(asEP_DISALLOW_EMPTY_LIST_ELEMENTS, true);
	if (config.hasOption("scripting.disallow_global_vars"))
		engine->SetEngineProperty(asEP_DISALLOW_GLOBAL_VARS, true);
	if (config.hasOption("scripting.disallow_value_assign_for_ref_type"))
		engine->SetEngineProperty(asEP_DISALLOW_VALUE_ASSIGN_FOR_REF_TYPE, true);
	if (config.hasOption("scripting.disable_integer_division"))
		engine->SetEngineProperty(asEP_DISABLE_INTEGER_DIVISION, true);
	if (config.hasOption("scripting.use_character_literals"))
		engine->SetEngineProperty(asEP_USE_CHARACTER_LITERALS, true);
	if (config.hasOption("scripting.ignore_duplicate_shared_interface"))
		engine->SetEngineProperty(asEP_IGNORE_DUPLICATE_SHARED_INTF, true);
	if (config.hasOption("scripting.private_prop_as_protected"))
		engine->SetEngineProperty(asEP_PRIVATE_PROP_AS_PROTECTED, true);
	if (config.hasOption("scripting.expand_default_array_to_template"))
		engine->SetEngineProperty(asEP_EXPAND_DEF_ARRAY_TO_TMPL, true);
	if (config.hasOption("scripting.require_enum_scope"))
		engine->SetEngineProperty(asEP_REQUIRE_ENUM_SCOPE, true);
	if (config.hasOption("scripting.do_not_optimize_bytecode"))
		engine->SetEngineProperty(asEP_OPTIMIZE_BYTECODE, false);
	if (config.hasOption("scripting.disable_bool_conversion_mode"))
		engine->SetEngineProperty(asEP_BOOL_CONVERSION_MODE, false);
	if (config.hasOption("scripting.disable_script_class_gc"))
		engine->SetEngineProperty(asEP_DISABLE_SCRIPT_CLASS_GC, true);
	if (config.hasOption("scripting.disable_foreach"))
		engine->SetEngineProperty(asEP_FOREACH_SUPPORT, false);
	// A nested call (a registered function running a script callback: an array sort calling opCmp, a script class destructor, a plugin's callback) takes native stack for each level, and scripts run on threads of 1 MB (the Windows main thread and script threads) or less (512 KB secondary threads on macOS and iOS). With 10000 the "Too many nested calls" exception was never reached: a runaway nested recursion overflowed the native stack first and the program died (nvgt.exe after 300 to 500 levels of nested sorts). 100 is AngelScript's own default, chosen for that reason.
	engine->SetEngineProperty(asEP_MAX_NESTED_CALLS, config.getInt("scripting.max_nested_calls", 100));
	engine->SetEngineProperty(asEP_MAX_STACK_SIZE, config.getInt("scripting.max_stack_size", 0));
	// How deep script function calls may go (recursion). Unlimited, a runaway recursion never ended in a "Stack overflow" exception: with the call stack growing 10 calls at a time it slowed down more and more (160000 calls took half a minute), and with it growing geometrically (AngelScript port patch as-29) it takes memory as fast as it runs until none is left. A million calls take a fraction of a second and about 110 MB.
	engine->SetEngineProperty(asEP_MAX_CALL_STACK_SIZE, config.getInt("scripting.max_call_stack_size", 1000000));
	engine->SetEngineProperty(asEP_INIT_STACK_SIZE, config.getInt("scripting.init_stack_size", 4096));
	engine->SetEngineProperty(asEP_INIT_CALL_STACK_SIZE, config.getInt("scripting.init_call_stack_size", 10));
	engine->SetEngineProperty(asEP_PROPERTY_ACCESSOR_MODE, config.getInt("scripting.property_accessor_mode", 3));
	engine->SetEngineProperty(asEP_COMPILER_WARNINGS, config.getInt("scripting.compiler_warnings", 0)); // We must disable these by default for the sake of the megabytes of bgt code that exists.
	engine->SetEngineProperty(asEP_HEREDOC_TRIM_MODE, config.getInt("scripting.heredoc_trim_mode", 1));
	engine->SetEngineProperty(asEP_ALTER_SYNTAX_NAMED_ARGS, config.getInt("scripting.alter_syntax_named_args", 2));
	engine->SetEngineProperty(asEP_MEMBER_INIT_MODE, config.getInt("scripting.member_init_mode", 0));
	engine->SetEngineProperty(asEP_ALWAYS_IMPL_DEFAULT_CONSTRUCT, config.getInt("scripting.always_impl_default_construct", 0));
	engine->SetEngineProperty(asEP_ALWAYS_IMPL_DEFAULT_COPY, config.getInt("scripting.always_impl_default_copy", 0));
	engine->SetEngineProperty(asEP_ALWAYS_IMPL_DEFAULT_COPY_CONSTRUCT, config.getInt("scripting.always_impl_default_copy_construct", 0));
}
int CompileScript(asIScriptEngine *engine, const string &scriptFile) {
	g_pending_plugins.clear();
	Path global_include(Path(Path::self()).parent().append("include"));
	g_IncludeDirs.push_back(global_include.toString());
	if (!g_debug)
		engine->SetEngineProperty(asEP_BUILD_WITHOUT_LINE_CUES, true);
	if (g_platform == "auto")
		determine_compile_platform(); // Insure that platform defines work whether compiling or executing a script.
	CScriptBuilder builder;
	builder.SetIncludeCallback(IncludeCallback, 0);
	builder.SetPragmaCallback(PragmaCallback, 0);
	if (builder.StartNewModule(engine, "nvgt_game") < 0)
		return -1;
	if (g_platform != "auto") builder.DefineWord(g_platform.c_str());
	if (g_platform == "ios" || g_platform == "android") builder.DefineWord("mobile");
	else builder.DefineWord("desktop");
	// The midi_input_* functions (midi_in.cpp) are registered everywhere, but only Android, iOS and macOS have a backend, so
	// only there the word nvgt_midi_input is defined: scripts that must also build with older engines test it with #if,
	// and on Windows / Linux such a script keeps its own path (winmm through the library object, or none).
	if (g_platform == "android" || g_platform == "ios" || g_platform == "mac") builder.DefineWord("nvgt_midi_input");
	asIScriptModule *mod = builder.GetModule();
	if (mod)
		mod->SetAccessMask(NVGT_SUBSYSTEM_EVERYTHING);
	try {
		if (builder.AddSectionFromFile(scriptFile.c_str()) < 0)
			return -1;
		for (unsigned int i = 0; i < g_IncludeScripts.size(); i++) {
			if (builder.AddSectionFromFile(g_IncludeScripts[i].c_str()) < 0)
				return -1;
		}
		if (ConfigureEngine(engine) < 0) return -1;
		for (const auto& plugin_name : g_pending_plugins) {
			string errmsg = "failed to load plugin";
			if (!load_nvgt_plugin(plugin_name, &errmsg)) {
				engine->WriteMessage(plugin_name.c_str(), -1, -1, asMSGTYPE_ERROR, errmsg.c_str());
				return -1;
			}
		}
		g_pending_plugins.clear();
		if (builder.BuildModule() < 0) {
			engine->WriteMessage(scriptFile.c_str(), 0, 0, asMSGTYPE_ERROR, "Script failed to build");
			return -1;
		}
		// Do not let the script compile if it contains no entry point.
		if (!mod)
			return -1;
		// Detect IAP usage by tokenizing every compiled section with AngelScript's own tokenizer.
		// This correctly skips comments and string literals, and matches only actual identifiers
		// against the exact set of global functions registered under the "iap" config group.
		{
			std::set<std::string> iap_names;
			for (asUINT fi = 0; fi < (asUINT)engine->GetGlobalFunctionCount(); fi++) {
				asIScriptFunction* f = engine->GetGlobalFunctionByIndex(fi);
				std::string fname = f->GetName();
				if (fname.size() >= 4 && fname.compare(0, 4, "iap_") == 0)
					iap_names.insert(fname);
			}
			for (asUINT si = 0; si < builder.GetSectionCount() && !g_script_uses_iap; si++) {
				std::string section_name = builder.GetSectionName(si);
				if (section_name.empty()) continue;
				std::string src = read_section_source(section_name);
				const char* p = src.c_str();
				asUINT rem = (asUINT)src.size();
				while (rem > 0 && !g_script_uses_iap) {
					asUINT tlen = 0;
					asETokenClass tc = engine->ParseToken(p, rem, &tlen);
					if (tlen == 0) break;
					if (tc == asTC_IDENTIFIER && tlen >= 4 && p[0] == 'i' && p[1] == 'a' && p[2] == 'p' && p[3] == '_')
						if (iap_names.count(std::string(p, tlen)))
							g_script_uses_iap = true;
					p += tlen;
					rem -= tlen;
				}
			}
		}
		// Detect MIDI input usage the same way as IAP above: an identifier that is one of the registered midi_input_*
		// functions. On iOS and macOS the bundler then picks the _midi stub, the only one that links CoreMIDI.
		{
			std::set<std::string> midi_names;
			for (asUINT fi = 0; fi < (asUINT)engine->GetGlobalFunctionCount(); fi++) {
				std::string fname = engine->GetGlobalFunctionByIndex(fi)->GetName();
				if (fname.size() >= 11 && fname.compare(0, 11, "midi_input_") == 0)
					midi_names.insert(fname);
			}
			for (asUINT si = 0; si < builder.GetSectionCount() && !g_script_uses_midi && !midi_names.empty(); si++) {
				std::string section_name = builder.GetSectionName(si);
				if (section_name.empty()) continue;
				std::string src = read_section_source(section_name);
				const char* p = src.c_str();
				asUINT rem = (asUINT)src.size();
				while (rem > 0 && !g_script_uses_midi) {
					asUINT tlen = 0;
					asETokenClass tc = engine->ParseToken(p, rem, &tlen);
					if (tlen == 0) break;
					if (tc == asTC_IDENTIFIER && tlen >= 11 && memcmp(p, "midi_input_", 11) == 0)
						if (midi_names.count(std::string(p, tlen)))
							g_script_uses_midi = true;
					p += tlen;
					rem -= tlen;
				}
			}
		}
		// Detect microphone usage by scanning for the "microphone" identifier in compiled sections.
		if (engine->GetTypeInfoByName("microphone")) {
			for (asUINT si = 0; si < builder.GetSectionCount() && !g_script_uses_microphone; si++) {
				std::string section_name = builder.GetSectionName(si);
				if (section_name.empty()) continue;
				std::string src = read_section_source(section_name);
				const char* p = src.c_str();
				asUINT rem = (asUINT)src.size();
				while (rem > 0 && !g_script_uses_microphone) {
					asUINT tlen = 0;
					asETokenClass tc = engine->ParseToken(p, rem, &tlen);
					if (tlen == 0) break;
					if (tc == asTC_IDENTIFIER && tlen == 10 && memcmp(p, "microphone", 10) == 0)
						g_script_uses_microphone = true;
					p += tlen;
					rem -= tlen;
				}
			}
		}
		asIScriptFunction *func = mod->GetFunctionByDecl("int main()");
		if (!func)
			func = mod->GetFunctionByDecl("void main()");
		if (!func) {
			g_scriptMessagesInfo = "";
			engine->WriteMessage(scriptFile.c_str(), 0, 0, asMSGTYPE_ERROR, "No entry point found (either 'int main()' or 'void main()'.)");
			return -1;
		}
	} catch (Exception &e) {
		engine->WriteMessage(scriptFile.c_str(), 0, 0, asMSGTYPE_ERROR, e.displayText().c_str());
		return -1;
	} catch (exception &e) {
		engine->WriteMessage(scriptFile.c_str(), 0, 0, asMSGTYPE_ERROR, e.what());
		return -1;
	}
	return 0;
}
int SaveCompiledScript(asIScriptEngine *engine, unsigned char** output) {
	asIScriptModule *mod = engine->GetModule("nvgt_game", asGM_ONLY_IF_EXISTS);
	if (mod == 0)
		return -1;
	NVGTBytecodeStream codestream;
	nvgt_bytecode_ostream ostr(&codestream);
	BinaryWriter bw(ostr);
	serialize_nvgt_plugins(bw);
	bw << int(g_system_namespaces.size());
	for (const auto& ns : g_system_namespaces) bw << ns.first << ns.second;
	for (int i = 0; i < asEP_LAST_PROPERTY; i++)
		bw.write7BitEncoded(UInt64(engine->GetEngineProperty(asEEngineProp(i))));
	// The compile timestamp is embedded in the payload; allow pinning it (build.source_date_epoch, in
	// unix seconds) so the compiled output is reproducible/byte-identical across builds.
	{ Poco::Int64 sde = Application::instance().config().getInt64("build.source_date_epoch", 0);
	  bw << (sde ? Timestamp::fromEpochTime((std::time_t)sde).raw() : Timestamp().raw()); }
	bw << Application::instance().config().has("app.no_auto_chdir");
	if (mod->SaveByteCode(&codestream, !g_debug) < 0)
		return -1;
	return codestream.get(output);
}
#ifndef NVGT_MOBILE
class CompileExecutableTask : public Runnable {
	// NVGT shows a status window as compilation is proceeding. That window must be pulled for events on the main thread so it won't hang, but compilation requires a lot of I/O. Thus we run compilation on a worker thread while the main thread pumps the status window and SDL events. Any dialogs shown during compilation (success message, install questions etc.) are dispatched to the main thread via SDL_RunOnMainThread inside nvgt_compilation_output::finalize().
	string script_file;
	asIScriptEngine* engine;
	SharedPtr<Thread> worker;
public:
	SharedPtr<nvgt_compilation_output> output;
	bool fail, isUI, quiet;
	CompileExecutableTask(asIScriptEngine *engine, const string &script_file) : fail(false), isUI(Util::Application::instance().config().has("application.gui")), quiet(Util::Application::instance().config().has("application.quiet") || Util::Application::instance().config().has("application.QUIET")), engine(engine), script_file(script_file), output(nvgt_init_compilation(script_file, false)) {}
	void run() {
		try {
			output->set_status("compiling...");
			if (CompileScript(g_ScriptEngine, script_file.c_str()) < 0) { fail = true; return; }
			output->prepare();
			unsigned char* code = NULL;
			int code_size = SaveCompiledScript(engine, &code); // Signed: a failure (-1) must not pass the check below as a size of 4 GB.
			if (code_size < 1) {
				engine->WriteMessage(script_file.c_str(), 0, 0, asMSGTYPE_ERROR, format("failed to retrieve bytecode while trying to compile %s", output->get_output_file()).c_str());
				fail = true;
				return;
			}
			// Freed however write_payload() ends: an exception from it (a write error) left the bytecode allocated.
			std::unique_ptr<unsigned char, decltype(&free)> code_hold(code, &free);
			output->write_payload(code, code_size);
			code_hold.reset();
			output->finalize();
		} catch (Exception &e) {
			if (!output->get_error_text().empty()) engine->WriteMessage(script_file.c_str(), 0, 0, asMSGTYPE_ERROR, format("failed to compile %s, %s, %s", output->get_output_file(), output->get_error_text(), e.displayText()).c_str());
			else engine->WriteMessage(script_file.c_str(), 0, 0, asMSGTYPE_ERROR, format("failed to compile %s, %s", output->get_output_file(), e.displayText()).c_str());
			fail = true;
		} catch (std::exception& e) {
			// Not Poco's (std::bad_alloc, a std::string length error): it left this thread through Poco's thread entry, which only reports it,
			// with fail still false, so a build that stopped part way, with no product, was reported a success.
			engine->WriteMessage(script_file.c_str(), 0, 0, asMSGTYPE_ERROR, format("failed to compile %s, %s", output->get_output_file(), string(e.what())).c_str());
			fail = true;
		}
	}
	bool next() {
		worker = new Thread();
		worker->start(*this);
		while (!worker->tryJoin(5)) {
			string status = output->get_status();
			if (!quiet && !status.empty()) {
				if (isUI) {
					// show_window()'s function, which adds the reference the script's handle holds: dropped here, every status shown kept one,
					// so DestroyNVGTWindow() below never freed the window object.
					if (game_window* window = ShowNVGTWindow(status)) window->release();
				}
				else cout << status << endl;
			}
			if (isUI) refresh_window();
		}
		DestroyNVGTWindow();
		return !fail;
	}
};
#endif
int CompileExecutable(asIScriptEngine *engine, const string &scriptFile) {
	#ifdef NVGT_MOBILE
	return -1; // Executable compilation is not supported on this platform, no need to compile this.
	#else
	if (g_platform == "auto") determine_compile_platform();
	if (g_platform == "auto") return -1; // Cannot compile for this platform.
	CompileExecutableTask t(engine, scriptFile);
	if (!t.next()) return -1;
	return 0;
	#endif // !NVGT_MOBILE
}
#else
// code is the malloc()ed block holding the payload; decrypting it may move it (see NVGTBytecodeStream::set), so the caller frees code as this function leaves it.
int LoadCompiledScript(asIScriptEngine *engine, unsigned char*& code, asUINT size) {
	asIScriptModule *mod = engine->GetModule("nvgt_game", asGM_ALWAYS_CREATE);
	if (mod == 0)
		return -1;
	mod->SetAccessMask(NVGT_SUBSYSTEM_EVERYTHING);
	NVGTBytecodeStream codestream;
	if (size < 1 || !codestream.set(code, size)) return -1;
	nvgt_bytecode_istream istr(&codestream);
	BinaryReader br(istr);
	vector<string> plugins;
	if (!read_serialized_nvgt_plugins(br, plugins)) return -1;
	int ns_count;
	br >> ns_count;
	for (int i = 0; i < ns_count; i++) {
		string k, v;
		br >> k >> v;
		g_system_namespaces[k] = v;
	}
	if (ConfigureEngine(engine) < 0) return -1;
	for (const string& name : plugins) { // Plugins are loaded after the engine is configured as they are when running from source, so that a plugin can register types depending on builtin ones such as those of the sound system.
		string errmsg = Poco::format("Unable to load %s, exiting.", name);
		if (!load_nvgt_plugin(name, &errmsg)) {
			message(errmsg, "error");
			return -1;
		}
	}
	for (int i = 0; i < asEP_LAST_PROPERTY; i++) {
		UInt64 val;
		br.read7BitEncoded(val);
		engine->SetEngineProperty(asEEngineProp(i), asPWORD(val));
	}
	Int64 build_time;
	br >> build_time;
	g_script_build_time = build_time;
	bool no_auto_chdir;
	br >> no_auto_chdir;
	if (no_auto_chdir) Application::instance().config().setString("app.no_auto_chdir", "");
	codestream.reset_cursor(); // Angelscript can produce bytecode load failures as a result of user misconfigurations or bugs, and such failures only include an offset of bytes read maintained by Angelscript internally. The solution in such cases is to breakpoint NVGTBytecodeStream::Read if cursor is greater than the offset given, then one can get more debug info. For that to work, we make sure that the codestream's variable that tracks number of bytes written does not include the count of those written by engine properties, plugins etc. We could theoretically store such data at the end of the stream instead of the beginning and avoid this, but then we are trusting Angelscript to read exactly the number of bytes it's written, and since I don't know how much of a gamble that is, I opted for this instead.
	if (mod->LoadByteCode(&codestream, &g_debug) < 0)
		return -1;
	// engine->SetEngineProperty(asEP_PROPERTY_ACCESSOR_MODE, 2);
	return 0;
}
int LoadCompiledExecutable(asIScriptEngine *engine) {
	#ifdef __ANDROID__
	// On Android, bytecode is stored as assets/bytecode.bin inside the APK — use SDL to read it.
	SDL_IOStream* sdl_io = SDL_IOFromFile("bytecode.bin", "rb");
	if (!sdl_io) return -1;
	Sint64 sdl_size = SDL_GetIOSize(sdl_io);
	if (sdl_size < 4) { SDL_CloseIO(sdl_io); return -1; }
	std::string sdl_content(sdl_size, '\0');
	// A short read leaves the rest of the buffer zeroed, which the checks below can't tell from data.
	size_t sdl_read = SDL_ReadIO(sdl_io, &sdl_content[0], sdl_size);
	SDL_CloseIO(sdl_io);
	if (sdl_read != size_t(sdl_size)) return -1;
	std::istringstream fs(sdl_content, std::ios::binary);
	BinaryReader br(fs);
	UInt32 data_location, code_size;
	fs.seekg(-4, std::ios::end);
	br >> data_location;
	fs.seekg(data_location);
	if (!load_embedded_packs(br)) return -1;
	br.read7BitEncoded(code_size);
	code_size ^= NVGT_BYTECODE_NUMBER_XOR;
	// The size comes from the file: a corrupt one can be larger than the decryption takes (an int) or than can be allocated, and reading into a null block would write through it.
	if (code_size < 1 || code_size > 0x7fffffff) return -1;
	unsigned char* code = (unsigned char*)malloc(code_size);
	if (!code) return -1;
	br.readRaw((char*)code, code_size);
	if (!fs.good()) {
		// The payload is missing or truncated, as the desktop branch below checks: the rest of the buffer was never written, and the bytecode was decrypted and loaded from whatever it held (the default decryption takes the padding's length from its last byte).
		free(code);
		return -1;
	}
	int r = LoadCompiledScript(engine, code, code_size);
	free(code);
	return r;
	#else
	FileInputStream fs(get_data_location());
	BinaryReader br(fs);
	UInt32 data_location, code_size;
	#ifdef _WIN32
	fs.seekg(60);
	// READ the PE header location
	DWORD header_location;
	br >> header_location;
	fs.seekg(header_location);
	UInt32 sig;
	br >> sig;
	if (sig != IMAGE_NT_SIGNATURE)
		return -1;
	IMAGE_FILE_HEADER ih;
	br.readRaw(reinterpret_cast<char*>(&ih), sizeof(IMAGE_FILE_HEADER));
	// Skip the optional header
	fs.seekg(ih.SizeOfOptionalHeader, ios::cur);
	DWORD offset = 0;
	for (int i = 0; i < ih.NumberOfSections; i++) {
		IMAGE_SECTION_HEADER sh;
		br.readRaw(reinterpret_cast<char*>(&sh), sizeof(IMAGE_SECTION_HEADER));
		if (sh.PointerToRawData + sh.SizeOfRawData > offset)
			offset = sh.PointerToRawData + sh.SizeOfRawData;
	}
	data_location = offset;
	#else
	fs.seekg(-4, std::ios::end);
	br >> data_location;
	#endif
	fs.seekg(data_location);
	if (!load_embedded_packs(br)) return -1;
	br.read7BitEncoded(code_size);
	code_size ^= NVGT_BYTECODE_NUMBER_XOR;
	// The size comes from the file: a corrupt one can be larger than the decryption takes (an int) or than can be allocated, and reading into a null block would write through it.
	if (code_size < 1 || code_size > 0x7fffffff) return -1;
	unsigned char* code = (unsigned char*)malloc(code_size);
	if (!code) return -1;
	br.readRaw((char*)code, code_size);
	if (!fs.good()) {
		// The payload is missing or truncated, for example because a resource editor rewrote the executable and dropped the data after its last section. Decrypting whatever is in the buffer would write past it and corrupt the heap, so fail cleanly instead.
		free(code);
		return -1;
	}
	fs.close();
	int r = LoadCompiledScript(engine, code, code_size);
	free(code);
	return r;
	#endif // __ANDROID__
}
#endif
// Shows a script exception that nothing caught, offering to copy it, or prints it to stderr when there is a console to show it.
static void report_unhandled_exception(asIScriptContext *ctx) {
	string exc = GetExceptionInfo(ctx, true);
	if (is_console_available()) {
		if (!Util::Application::instance().config().hasOption("application.QUIET")) fprintf(stderr, "unhandled exception\n%s\n", exc.c_str());
		return;
	}
	string msg = exc + "\r\nCopy to clipboard?";
	int c = question("unhandled exception", msg, false, SDL_MESSAGEBOX_ERROR);
	if (c == 1)
		ClipboardSetText(exc);
}
// Whether the module is still one of the engine's: a script can discard its own (script_get_module("nvgt_game", 0).discard(), or asking for that name with asGM_ALWAYS_CREATE), and it can be deleted any time after that.
static bool module_is_live(asIScriptEngine *engine, asIScriptModule *mod) {
	for (asUINT i = 0; i < engine->GetModuleCount(); i++) {
		if (engine->GetModuleByIndex(i) == mod) return true;
	}
	return false;
}
// Again before the engine is shut down, for the contexts of the script threads that ended since the module was discarded.
void release_context_pool() {
	ScopedLock<Mutex> l(g_ctxPoolMutex);
	for (asIScriptContext *pooled : g_ctxPool) pooled->Release();
	g_ctxPool.clear();
}
// The context manager's ExecuteScripts() returns at once while every script it runs is in sleep(), and the loops below called it again
// straight away: sleep(2000) on the main thread kept a processor core busy for the two seconds. They wait until the first sleeping script
// is due, a few milliseconds at a time, so that an exit() on a script thread (which the manager acts on in ExecuteScripts()) is still
// acted on at once.
static void wait_for_sleeping_scripts() {
	asUINT idle = g_ctxMgr->GetTimeUntilNextWake();
	if (idle) Poco::Thread::sleep(idle > 5 ? 5 : idle);
}
// Lets the module go once the script ended or failed to start. Engines can outlive it, and their processing callbacks, which run on audio threads, take contexts from the pool, so they are stopped first; the destructors that discarding runs use pooled contexts too, so the pool is emptied after.
static void discard_module(asIScriptEngine *engine, asIScriptModule *mod) {
	script_threads_ending();
	garbage_collect_stop_thread(); // Its collections run script destructors, which use the sounds and the rest stopped or freed from here on.
	sound_stop_script_callbacks();
	{
		ScopedLock<Mutex> l(g_ctxMgrMutex);
		if (g_ctxMgr) {
			delete g_ctxMgr;
			g_ctxMgr = 0;
		}
	}
	// A second Discard() of a module the script discarded put it in the engine's list of discarded modules twice, and deleting it left a freed module in the list, read at once by this collection (a crash as the script ended).
	if (module_is_live(engine, mod)) mod->Discard();
	engine->GarbageCollect();
	script_threads_stop(); // See there. Not before the module's destructors have run, which can be what ends the script's threads, and waits for them.
	release_context_pool();
}
// False when the script couldn't run or failed (an exception nothing caught, a failed start), for the caller to report; true when it ended
// with a code of its own, which goes in exit_code. That code is any int: exit(-1) and int main() returning -1 were taken for a failure,
// the program ended with EXIT_SOFTWARE (or EXIT_DATAERR when compiled) instead of the code the script gave, after the script messages
// gathered at run time were shown as a failed build's.
bool ExecuteScript(asIScriptEngine *engine, const string &scriptFile, int &exit_code) {
	exit_code = 0;
	auto_chdir();
	asIScriptModule *mod = engine->GetModule("nvgt_game", asGM_ONLY_IF_EXISTS);
	if (!mod)
		return false;
	mod->SetAccessMask(NVGT_SUBSYSTEM_EVERYTHING);
	asIScriptFunction *func = mod->GetFunctionByDecl("int main()");
	if (!func)
		func = mod->GetFunctionByDecl("void main()");
	if (!func) {
		g_scriptMessagesInfo = "";
		engine->WriteMessage(scriptFile.c_str(), 0, 0, asMSGTYPE_ERROR, "No entry point found (either 'int main()' or 'void main()'.)");
		return false;
	}
	// main() is held until the module is let go of. A script can discard its own module (script_get_module("nvgt_game", 0).discard(), in
	// preglobals() for one), and a discarded module is deleted, with main() and its other functions, by the first garbage collection that
	// finds none of them in use, on whatever thread runs it (a script thread, the collector's in mode 3): between the executions that hold
	// it (preglobals(), the globals' initialisation, main(), on_exit()) the module and main() were then read here after they were freed
	// (ResetGlobalVars(), AddContext(), GetReturnTypeId(), GetFunctionByDecl()). Let go of before discard_module(), whose collection
	// deletes the discarded module as it did.
	struct function_hold {
		asIScriptFunction *f;
		explicit function_hold(asIScriptFunction *f) : f(f) { f->AddRef(); }
		~function_hold() { let_go(); }
		void let_go() {
			if (f) f->Release();
			f = nullptr;
		}
	} main_hold(func);
	asIScriptFunction *prefunc = mod->GetFunctionByDecl("bool preglobals()");
	asIScriptContext *ctx = engine->RequestContext();
	if (!ctx)
		return false;
	if (prefunc) {
		int r = ctx->Prepare(prefunc) < 0? -1 : ctx->Execute();
		if (r == asEXECUTION_EXCEPTION) report_unhandled_exception(ctx); // As an exception in main() is, rather than reading the missing return value as false and ending silently.
		if (r < 0 || r == asEXECUTION_EXCEPTION) {
			engine->ReturnContext(ctx);
			return false;
		}
		if (!ctx->GetReturnByte()) {
			engine->ReturnContext(ctx);
			exit_code = g_exit_called ? g_retcode.load() : 0; // exit() called by preglobals() before it returned false, which it can't abort (see below): its code, as on the other paths.
			return true;
		}
		engine->ReturnContext(ctx);
		if (g_exit_called) { // exit() ends the script before main(), which it can't abort, as preglobals() doesn't run under the context manager.
			exit_code = g_retcode;
			return true;
		}
	}
	if (mod->ResetGlobalVars(0) < 0) {
		// In this case any extra information is printed as an info message, we usually filter those out.
		g_scriptMessagesErr += g_scriptMessagesInfo;
		// The globals made before the failure are released now, as after a run, rather than when the script engine shuts down, after the window, sound and screen reader support are gone.
		main_hold.let_go();
		discard_module(engine, mod);
		return false;
	}
	if (g_exit_called) { // Called while the globals were made, which nothing aborts either.
		main_hold.let_go();
		discard_module(engine, mod);
		exit_code = g_retcode;
		return true;
	}
	ShowAngelscriptMessages(); // Display any warnings or extra info if the user has asked for it.
	g_initialising_globals = false;
	ctx = g_ctxMgr->AddContext(engine, func, true);
	if (!ctx) { // Its Prepare() failed, e.g. main() needs more stack than scripting.max_stack_size allows; the null context was used below.
		g_scriptMessagesInfo = "";
		engine->WriteMessage(scriptFile.c_str(), 0, 0, asMSGTYPE_ERROR, "Unable to prepare the entry point for execution (does it need more stack than scripting.max_stack_size allows?)");
		main_hold.let_go();
		discard_module(engine, mod);
		return false;
	}
	#ifndef NVGT_STUB
	if (g_dbg) {
		std::lock_guard<std::recursive_mutex> dbg_lock(debugger_mutex()); // See debugger_mutex().
		cout << "Debugging, waiting for commands. Type 'h' for help." << endl;
		g_dbg->TakeCommands(ctx);
	}
	#endif
	while (g_ctxMgr->ExecuteScripts())
		wait_for_sleeping_scripts();
	int r = ctx->GetState();
	int retcode = 0;
	bool failed = false;
	if (r != asEXECUTION_FINISHED) {
		// Runtime errors go to stderr when there is a console to show them, such as when running nvgt.exe or the binary inside a macOS app bundle from a terminal, so automated runs aren't left waiting on a message box. nvgtw, a windowed game or an app opened from Finder still shows one.
		bool console = is_console_available(), silent = Util::Application::instance().config().hasOption("application.QUIET");
		if (r == asEXECUTION_EXCEPTION) {
			report_unhandled_exception(ctx);
			failed = true;
		} else if (r == asEXECUTION_ABORTED || g_exit_called) // exit() from a script thread before main() first ran aborts the context the manager hasn't executed yet, whose state stays prepared.
			retcode = g_retcode;
		else {
			if (console) {
				if (!silent) fputs("script terminated unexpectedly\n", stderr);
			} else alert("script terminated", "script terminated unexpectedly");
			failed = true;
		}
	} else {
		if (func->GetReturnTypeId() == asTYPEID_INT32)
			retcode = *(int*)ctx->GetAddressOfReturnValue();
		else
			retcode = 0;
	}
	// Added to be kept, so the manager leaves giving it back to us however it ended, after exit() too: its AbortAll() aborts but doesn't give back a kept context. It used to, so the context was given back here only when exit() hadn't been called, and while still running if exit() was called by the script, where the pool could hand it out before its execution ended and this read the state of another use. After the debugger's abort it was never given back.
	g_ctxMgr->DoneWithContext(ctx);
	asIScriptFunction *outfunc = module_is_live(engine, mod) ? mod->GetFunctionByDecl("void on_exit()") : nullptr; // See module_is_live(): a module the script discarded has lost its globals, and may be gone.
	// Run as main() is, so that sleep() and yield() in it resume rather than leave it suspended for good; the manager gives the context back when it is done, as it is added without being kept.
	if (outfunc && g_ctxMgr->AddContext(engine, outfunc)) {
		while (g_ctxMgr->ExecuteScripts())
			wait_for_sleeping_scripts();
	}
	main_hold.let_go();
	discard_module(engine, mod);
	if (g_exit_called) { // Also from on_exit(), a destructor or a thread still running once main() returned.
		exit_code = g_retcode;
		return true;
	}
	exit_code = retcode;
	return !failed;
}

#ifndef NVGT_STUB
int PragmaCallback(const string &pragmaText, CScriptBuilder &builder, void* /*userParam*/) {
	asIScriptEngine *engine = builder.GetEngine();
	LayeredConfiguration &config = Application::instance().config();
	asUINT pos = 0;
	asUINT length = 0;
	string cleanText;
	while (pos < pragmaText.size()) {
		asETokenClass tokenClass = engine->ParseToken(pragmaText.c_str() + pos, 0, &length);
		if (tokenClass == asTC_IDENTIFIER || tokenClass == asTC_KEYWORD || tokenClass == asTC_VALUE) {
			string token = pragmaText.substr(pos, length);
			if (tokenClass == asTC_VALUE) {
				// May be a string, trim quotes
				if (token.starts_with("\"")) token.erase(0, 1);
				if (token.ends_with("\"")) token.pop_back();
			}
			cleanText += " " + token;
		}
		if (tokenClass == asTC_UNKNOWN) return -1;
		pos += length;
	}
	if (cleanText.empty()) return -1; // "#pragma" with nothing after it: erasing the leading space of an empty string ran memmove over SIZE_MAX bytes with libstdc++.
	cleanText.erase(cleanText.begin());
	// Each name is matched with the space after it: "#pragma document" with nothing after it threw out_of_range (reported as "invalid string position"), and "#pragma documentation x" added the asset "tion x".
	if (cleanText.starts_with("include ")) {
		cleanText.erase(0, 8);
		g_IncludeDirs.insert(g_IncludeDirs.begin(), cleanText);
	} else if (cleanText.starts_with("stub ")) g_stub = cleanText.substr(5);
	else if (cleanText.starts_with("embed ")) embed_pack(cleanText.substr(6), Path(cleanText.substr(6)).getFileName());
	else if (cleanText.starts_with("asset $")) add_game_asset_to_bundle(cleanText.substr(7), GAME_ASSET_UNCOMPRESSED);
	else if (cleanText.starts_with("asset ")) add_game_asset_to_bundle(cleanText.substr(6));
	else if (cleanText.starts_with("document ")) add_game_asset_to_bundle(cleanText.substr(9), GAME_ASSET_DOCUMENT);
	else if (cleanText.starts_with("plugin ")) {
		string plugin_name = cleanText.substr(7);
		if (find(g_pending_plugins.begin(), g_pending_plugins.end(), plugin_name) == g_pending_plugins.end())
			g_pending_plugins.push_back(plugin_name);
		builder.DefineWord(Poco::format("plugin_%s", plugin_name).c_str());
	} else if (cleanText.starts_with("compiled_basename ")) {
		string bn = cleanText.substr(18);
		if (bn == "*") config.remove("build.output_basename");
		else config.setString("build.output_basename", bn);
	} else if (cleanText.starts_with("bytecode_compression ")) {
		g_bcCompressionLevel = strtol(cleanText.substr(21).c_str(), NULL, 10);
		if (g_bcCompressionLevel < 0 || g_bcCompressionLevel > 9)
			return -1;
	} else if (cleanText.starts_with("config ")) {
		int sep = cleanText.find("=");
		string key, value;
		if (sep == string::npos) key = trim(cleanText.substr(7));
		else {
			key = trim(cleanText.substr(7, sep - 7));
			value = trim(cleanText.substr(sep + 1));
		}
		config.setString(key, value);
	} else if (cleanText.starts_with("namespace ")) {
		string ns = cleanText.substr(10);
		int space = ns.rfind(" ");
		if (space == string::npos) return -1;
		g_system_namespaces[ns.substr(0, space)] = ns.substr(space + 1);
	} else if (cleanText.starts_with("microphone_usage_description ")) config.setString("build.microphone_usage_description", cleanText.substr(29));
	else if (cleanText.starts_with("camera_usage_description ")) config.setString("build.camera_usage_description", cleanText.substr(25));
	else if (cleanText.starts_with("icon ")) config.setString("build.icon", cleanText.substr(5));
	else if (cleanText.starts_with("ios_signing_identity ")) config.setString("build.ios_signing_p12", cleanText.substr(21));
	else if (cleanText.starts_with("ios_signing_password ")) config.setString("build.ios_signing_password", cleanText.substr(21));
	else if (cleanText.starts_with("ios_provisioning_profile ")) config.setString("build.ios_provisioning_profile", cleanText.substr(25));
	else if (cleanText == "console") config.setString("build.windows_console", "");
	else if (cleanText == "no_auto_chdir") config.setString("app.no_auto_chdir", "");
	else return -1;
	return 0;
}
// angelscript debugger stuff taken from asrun sample.
std::string StringToString(void* obj, int /* expandMembers */, CDebugger* /* dbg */) {
	std::string *val = reinterpret_cast<std::string*>(obj);
	std::stringstream s;
	s << "(len=" << val->length() << ") \"";
	if (val->length() < 240)
		s << *val << "\"";
	else
		s << val->substr(0, 240) << "...";
	return s.str();
}
std::string ArrayToString(void* obj, int expandMembers, CDebugger *dbg) {
	CScriptArray *arr = reinterpret_cast<CScriptArray*>(obj);
	std::stringstream s;
	s << "(len=" << arr->GetSize() << ")";
	if (expandMembers > 0) {
		s << " [";
		for (asUINT n = 0; n < arr->GetSize(); n++) {
			s << dbg->ToString(arr->At(n), arr->GetElementTypeId(), expandMembers - 1, arr->GetArrayObjectType()->GetEngine());
			if (n < arr->GetSize() - 1)
				s << ", ";
		}
		s << "]";
	}
	return s.str();
}
std::string DictionaryToString(void* obj, int expandMembers, CDebugger *dbg) {
	CScriptDictionary *dic = reinterpret_cast<CScriptDictionary*>(obj);
	std::stringstream s;
	s << "(len=" << dic->GetSize() << ")";
	if (expandMembers > 0) {
		s << " [";
		asUINT n = 0;
		for (CScriptDictionary::CIterator it = dic->begin(); it != dic->end(); it++, n++) {
			s << "[" << it.GetKey() << "] = ";
			const void* val = it.GetAddressOfValue();
			int typeId = it.GetTypeId();
			asIScriptContext *ctx = asGetActiveContext();
			s << dbg->ToString(const_cast<void*>(val), typeId, expandMembers - 1, ctx ? ctx->GetEngine() : 0);
			if (n < dic->GetSize() - 1)
				s << ", ";
		}
		s << "]";
	}
	return s.str();
}
std::string DateTimeToString(void* obj, int expandMembers, CDebugger *dbg) {
	Poco::DateTime *dt = reinterpret_cast<Poco::DateTime*>(obj);
	std::stringstream s;
	s << "{" << dt->year() << "-" << dt->month() << "-" << dt->day() << " ";
	s << dt->hour() << ":" << dt->minute() << ":" << dt->second() << "}";
	return s.str();
}
std::string Vector3ToString(void* obj, int expandMembers, CDebugger *dbg) {
	vector3 *v = reinterpret_cast<vector3*>(obj);
	return "vector(" + std::to_string(v->GetX()) + ", " + std::to_string(v->GetY()) + ", " + std::to_string(v->GetZ()) + ")";
}
#ifdef _WIN32
BOOL WINAPI debugger_ctrlc(DWORD event) {
	if ((event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) || !g_dbg || g_dbg->IsTakingCommands())
		return FALSE;
	g_ASDebugBreak = true;
	return TRUE;
}
#endif
void InitializeDebugger(asIScriptEngine *engine) {
	#ifdef _WIN32
	SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");
	SetConsoleCtrlHandler(debugger_ctrlc, TRUE);
	;
	#endif
	g_dbg = new CDebugger();
	g_dbg->SetEngine(engine);
	g_dbg->RegisterToStringCallback(engine->GetTypeInfoByName("string"), StringToString);
	g_dbg->RegisterToStringCallback(engine->GetTypeInfoByName("array"), ArrayToString);
	g_dbg->RegisterToStringCallback(engine->GetTypeInfoByName("dictionary"), DictionaryToString);
	g_dbg->RegisterToStringCallback(engine->GetTypeInfoByName("datetime"), DateTimeToString);
	g_dbg->RegisterToStringCallback(engine->GetTypeInfoByName("vector"), Vector3ToString);
}
void asDebugBreak() {
	if (!g_dbg)
		return;
	std::lock_guard<std::recursive_mutex> dbg_lock(debugger_mutex()); // See debugger_mutex().
	cout << "script debug break" << endl;
	g_dbg->TakeCommands(asGetActiveContext());
}
void asDebuggerAddFileBreakpoint(const std::string &file, int line) {
	if (!g_dbg)
		return;
	std::lock_guard<std::recursive_mutex> dbg_lock(debugger_mutex()); // See debugger_mutex().
	g_dbg->AddFileBreakPoint(file, line);
}
void asDebuggerAddFuncBreakpoint(const std::string &func) {
	if (!g_dbg)
		return;
	std::lock_guard<std::recursive_mutex> dbg_lock(debugger_mutex()); // See debugger_mutex().
	g_dbg->AddFuncBreakPoint(func);
}
#else
void asDebugBreak() {} // Debugger not present for compiled executables.
void asDebuggerAddFileBreakpoint(const std::string &file, int line) {}
void asDebuggerAddFuncBreakpoint(const std::string &func) {}
#endif

asIScriptContext* RequestContextCallback(asIScriptEngine *engine, void* /*param*/) {
	asIScriptContext *ctx = 0;
	int pool_size = 0;
	{
		ScopedLock<Mutex> l(g_ctxPoolMutex);
		pool_size = g_ctxPool.size();
		if (pool_size) {
			ctx = g_ctxPool.back();
			g_ctxPool.pop_back();
		}
	}
	if (!pool_size) {
		ctx = engine->CreateContext(); // Null when there was no memory for it, which every caller of RequestContext() checks for: the callbacks were set on it all the same (a crash).
		if (ctx) {
			ctx->SetExceptionCallback(asFUNCTION(ExceptionHandlerCallback), NULL, asCALL_CDECL);
			ctx->SetLineCallback(asFUNCTION(nvgt_line_callback), NULL, asCALL_CDECL);
		}
	}
	if (ctx) {
		asPWORD exits = g_exit_count;
		if (exits) ctx->SetUserData((void*)exits, EXIT_COUNT_USER_DATA); // See script_callbacks_stopped().
	}
	return ctx;
}
void ReturnContextCallback(asIScriptEngine *engine, asIScriptContext *ctx, void* /*param*/) {
	if (!ctx) return; // What RequestContext() gave when there was no memory for a context, handed back by a failure path (async<T>'s): it was used, where the engine's own ReturnContext() checks for it.
	// A context ExecuteString prepared with a function it built (a default value of script_function.call() or async<T>) holds that function, which is released once the context is unprepared, under the build lock: see EXECUTESTRING_CONTEXT_USER_DATA.
	asIScriptFunction* execute_string_func = static_cast<asIScriptFunction*>(ctx->SetUserData(nullptr, EXECUTESTRING_CONTEXT_USER_DATA));
	// A context given back suspended can't be unprepared, and pooled like that, every later request got a context Prepare() refused; aborting it lets it be. One still running, as when exit() makes the manager give back the context calling it, can't be either way, and is pooled to be prepared again once it has stopped.
	if (ctx->Unprepare() < 0 && ctx->GetState() == asEXECUTION_SUSPENDED) {
		ctx->Abort();
		ctx->Unprepare();
	}
	if (execute_string_func) {
		std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
		execute_string_func->Release();
	}
	ctx->SetUserData(nullptr, 1002); // The context manager's pointer (CONTEXT_MGR in contextmgr.cpp), which it sets each time it takes a context: kept, sleep() or yield() in a later user of the context, such as a destructor run after the manager is deleted, reached the deleted manager.
	if (g_exit_count) ctx->SetUserData(nullptr, EXIT_COUNT_USER_DATA);
	ScopedLock<Mutex> l(g_ctxPoolMutex);
	// With no memory for a larger pool the bad_alloc left this callback, through the engine's ReturnContext() into whatever gave the
	// context back (a destructor, a registered function's clean up), and the context was lost. It is let go of instead, as the engine
	// does with no callback set, unless it is still running (see above), which only the pool can keep.
	try {
		g_ctxPool.push_back(ctx);
	} catch (...) {
		if (ctx->GetState() != asEXECUTION_ACTIVE) ctx->Release();
	}
}
void ExceptionHandlerCallback(asIScriptContext *ctx, void* obj) {
	// Not for a context marked so (see scriptarray.h), which had no exception callback: the exception of a comparison that find() or == ran there and let go of didn't take the place of the call stack get_last_exception_call_stack gave.
	if (ctx->GetUserData(OWN_CALLBACK_CONTEXT_USER_DATA)) return;
	// The call stack of the context raising the exception, not of asGetActiveContext(): a pooled context whose Prepare() fails (a function needing more stack than scripting.max_stack_size allows) raises a stack overflow before it runs, when no context may be active at all (preglobals(), or a destructor run when the module is discarded), and with another context active that context's call stack was recorded instead.
	// Building the call stack's text can run out of memory, as when the exception is the add-on's "Out of memory": the bad_alloc left
	// the engine through the catch blocks that called this callback, past the script's own try/catch, and ended the script
	// without cleaning its stack. The exception is still raised, with no call stack recorded.
	try {
		g_last_exception_callstack = get_call_stack_ctx(ctx);
	} catch (...) {
		g_last_exception_callstack.clear();
	}
}

// Registered functions on every script thread ask for array types, and the first asking for a declaration makes its type (an
// array type is made when it is first named): looked up and filled with no lock, the cache was read on one thread while another
// thread's insertion rehashed it, two insertions corrupted it, and two threads made template instances in the engine at once.
// The cache is used under a lock of its own, and a type missing from it is looked up under the build lock, which keeps the
// making of types to one thread at a time with every other build NVGT makes (see GetScriptBuildMutex); a type found in the
// cache doesn't wait for another thread's build.
static Mutex g_TypeInfoCacheMutex;
asITypeInfo* get_array_type(const std::string &decl) {
	{
		ScopedLock<Mutex> lock(g_TypeInfoCacheMutex);
		auto it = g_TypeInfoCache.find(decl);
		if (it != g_TypeInfoCache.end()) return it->second;
	}
	std::lock_guard<std::recursive_mutex> build_lock(GetScriptBuildMutex());
	asITypeInfo *t = g_ScriptEngine->GetTypeInfoByDecl(decl.c_str());
	if (!t)
		return nullptr;
	ScopedLock<Mutex> lock(g_TypeInfoCacheMutex);
	g_TypeInfoCache[decl] = t;
	return t;
}
// As of Angelscript 2.38.0, we need a custom dictionary method to retrieve strings because our string class has constructors for int and double, causing dictionary::get(string, ?&out) to throw a multiple defined signature error.
bool script_dictionary_get_string(CScriptDictionary* dict, const std::string& key, std::string* value) {
	return dict->Get(key, value, g_ScriptEngine->GetStringFactory());
}

// Try not to register things here unless absolutely no other place can be found for them.
void RegisterUnsorted(asIScriptEngine *engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->RegisterGlobalProperty("const string NVGT_VERSION", (void*)&NVGT_VERSION);
	engine->RegisterGlobalProperty("const string NVGT_VERSION_COMMIT_HASH", (void*)&NVGT_VERSION_COMMIT_HASH);
	engine->RegisterGlobalProperty("const string NVGT_VERSION_BUILD_TIME", (void*)&NVGT_VERSION_BUILD_TIME);
	engine->RegisterGlobalProperty("const uint NVGT_VERSION_BUILD_TIMESTAMP", (void*)&NVGT_VERSION_BUILD_TIMESTAMP);
	engine->RegisterGlobalProperty("const int NVGT_VERSION_MAJOR", (void*)&NVGT_VERSION_MAJOR);
	engine->RegisterGlobalProperty("const int NVGT_VERSION_MINOR", (void*)&NVGT_VERSION_MINOR);
	engine->RegisterGlobalProperty("const int NVGT_VERSION_PATCH", (void*)&NVGT_VERSION_PATCH);
	engine->RegisterGlobalProperty("const string NVGT_VERSION_TYPE", (void*)&NVGT_VERSION_TYPE);
	engine->RegisterGlobalFunction("void debug_break()", asFUNCTION(asDebugBreak), asCALL_CDECL);
	engine->RegisterGlobalFunction("void debug_add_file_breakpoint(const string&in filename, int line)", asFUNCTION(asDebuggerAddFileBreakpoint), asCALL_CDECL);
	engine->RegisterGlobalFunction("void debug_add_func_breakpoint(const string&in function_name)", asFUNCTION(asDebuggerAddFuncBreakpoint), asCALL_CDECL);
	engine->RegisterGlobalProperty("const string[]@ ARGS", &g_command_line_args);
	engine->RegisterGlobalProperty("const timestamp SCRIPT_BUILD_TIME", &g_script_build_time);
	//engine->RegisterObjectMethod("dictionary", "bool get(const string&in key, string&out value) const", asFUNCTION(script_dictionary_get_string), asCALL_CDECL_OBJFIRST);
}
