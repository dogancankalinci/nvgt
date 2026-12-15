/* xplatform.cpp - code and routines that compile on multiple platforms
 * The intent of this module is to reduce the number of preprocessor platform checks in other parts of NVGT's codebase, and to provide a common place for small bits of platform compatibility code that could otherwise cause clutter.
 * It also contains some function registrations (mostly from SDL3) to ease cross platform development. If a function's effect might dramatically change or even be available on certain platforms it is OK to register it here unless it fits better somewhere else.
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

#include <SDL3/SDL.h>
#ifndef _WIN32
#include <dlfcn.h>
#endif
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <string>
#include <unordered_set>
#include <vector>
#include <Poco/Clock.h>
#include <Poco/Environment.h>
#include <Poco/File.h>
#include <Poco/Path.h>
#include <Poco/String.h>
#include <Poco/Thread.h>
#include <Poco/Util/Application.h>
#include <obfuscate.h>
#include <angelscript.h>
#include "nvgt.h"
#include "xplatform.h"
#ifdef __APPLE__
#include "apple.h"
#endif

using namespace Poco;

bool running_on_mobile() {
	#if defined(__ANDROID__) || defined(__APPLE__) && TARGET_OS_IPHONE
		return true;
	#else
		return false;
	#endif
}
#ifndef NVGT_STUB
void determine_compile_platform() {
	if (g_platform != "auto") return;
	#ifdef _WIN32
	g_platform = "windows";
	#elif defined(__linux__)
	g_platform = "linux";
	#elif defined(__APPLE__)
	g_platform = "mac"; // Todo: detect difference between IOS and macos (need to look up the correct macros).
	#elif defined(__ANDROID__)
	g_platform = "android";
	#endif
	// else compilation is not supported on this platform.
}
void xplatform_correct_path_to_stubs(Poco::Path& stubpath) {
	#ifdef __APPLE__ // Stub may be in Resources directory of an app bundle.
	if (!File(stubpath).exists() && !icompare(stubpath[stubpath.depth() -2], "MacOS") && !icompare(stubpath[stubpath.depth() -3], "Contents")) stubpath.makeParent().makeParent().pushDirectory("Resources").pushDirectory("stub");
	#endif
}
std::string get_nvgt_lib_directory(const std::string& platform) {
	// The directory containing the libraries for the NVGT currently running is usually just called lib, while all other directories are lib_platform. In any case try to return an absolute path to the libraries given a platform.
	std::string dir;
	bool apple_bundle = File(Path(Path::self()).makeParent().makeParent().pushDirectory("Frameworks").toString()).exists();
	if (platform == "windows") dir = Poco::Environment::isWindows()? "lib" : "lib_windows";
	else if (platform == "mac") dir = Environment::os() == POCO_OS_MAC_OS_X? (apple_bundle? "Frameworks" : "lib") : "lib_mac";
	else if (platform == "linux") dir = Poco::Environment::os() == POCO_OS_LINUX? "lib" : "lib_linux";
	else if (platform == "android") dir = "lib_android";
	else if (platform == "ios") dir = "lib_ios"; // plugin dylibs and the frameworks they need, embedded into the .app by the bundler.
	else return ""; // libs not applicable for this platform.
	Path result(Path::self());
	result.makeParent();
	#ifdef __APPLE__
		if (apple_bundle) {
			result.makeParent();
			if (platform != "mac") result.append("Resources");
		}
	#endif
	result.pushDirectory(dir);
	return result.toString();
}
#else // NVGT_STUB
std::string get_data_location() {
	std::string executable = Poco::Util::Application::instance().commandPath();
	#if defined(__ANDROID__)
	// The payload is packaged as assets/bytecode.bin rather than appended to libgame.so, which is how the multi-ABI android build works. SDL routes a relative path through the asset manager, matching how LoadCompiledExecutable opens the same file.
	return "bytecode.bin";
	#elif defined(__APPLE__)
		#ifndef NVGT_MOBILE
		Path payload_file = Path(Util::Application::instance().commandPath()).makeParent().makeParent().append("Resources/exec");
		#else
		Path payload_file = Path(Util::Application::instance().commandPath()).makeParent().append("exec");
		#endif
		payload_file.makeFile();
		return (Poco::Environment::has("MACOS_BUNDLED_APP") || running_on_mobile()) && File(payload_file).exists()? payload_file.toString() : executable;
	#else
		return executable;
	#endif
}
#endif

#if defined(__APPLE__) || defined(__ANDROID__)
// The following code allows nvgt's compiler to open files sent to it from finder or other android apps. SDL handles the needed event for us, so we just need to snatch it from the event queue before our normal cross platform sdl event handling takes over after the nvgt script has begun executing.
void InputInit(); // Forward declared from input.cpp
void InputDestroy();
std::string event_requested_file() {
	#ifdef __APPLE__
		if (!Poco::Environment::has("MACOS_BUNDLED_APP")) return ""; // This will certainly not happen outside of the app bundle.
	#endif
	InputInit();
	std::string result;
	Poco::Clock timeout;
	bool old_dropfile_state = SDL_EventEnabled(SDL_EVENT_DROP_FILE);
	SDL_SetEventEnabled(SDL_EVENT_DROP_FILE, true);
	while (!timeout.isElapsed(50000)) {
		Poco::Thread::sleep(5);
		SDL_Event e;
		SDL_PumpEvents();
		if (SDL_PeepEvents(&e, 1, SDL_GETEVENT, SDL_EVENT_DROP_FILE, SDL_EVENT_DROP_FILE) < 1) continue;
		result = e.drop.data;
		break;
	}
	SDL_SetEventEnabled(SDL_EVENT_DROP_FILE, old_dropfile_state);
	InputDestroy();
	return result;
}
#endif
#ifdef __ANDROID__
std::string android_get_main_shared_object() {
	std::string p;
	Dl_info inf;
	if (dladdr((void*)android_get_main_shared_object, &inf)) p = inf.dli_fname;
	return p;
}
#endif

#if defined(__APPLE__)
// VoiceOver announcements made from another script thread follow the window's focus, see voice_over_speak().
void lost_window_focus_platform() { voice_over_window_focus_changed(); }
void regained_window_focus_platform() { voice_over_window_focus_changed(); }
#elif !defined(_WIN32)
// Dummy versions of functions that are currently only implemented on windows. If some of these get defined on other platforms, this define can be made more complex to avoid the dummy versions clashing.
void lost_window_focus_platform() {}
void regained_window_focus_platform() {}
#endif

// Whether path names a file; a name that doesn't make a valid path (Poco throws for it) names none.
static bool font_file_exists(const std::string& path) {
	try {
		File f(path);
		return f.exists() && f.isFile();
	} catch (...) {
		return false;
	}
}
std::string get_font_path(const std::string& name) {
	// A font file of that name or path is used as it is, whatever its extension. Only a name ending in ".ttf" was, and every other one
	// got ".ttf" added: no .otf or .ttc font (a collection, as most of macOS's and Windows' CJK fonts are) or ".TTF" file could be
	// opened, and on Windows such a path was then joined to the font folder, which made get_font() throw "Bad path syntax".
	static const char* extensions[] = {".ttf", ".otf", ".ttc"};
	if (font_file_exists(name)) return name;
	for (const char* ext : extensions) {
		if (font_file_exists(name + ext)) return name + ext;
	}
	// A bare name (no folder in it) is looked for in the platform's system font folders.
	static const char* font_dirs[] = {
		#ifdef _WIN32
		"C:/Windows/Fonts/",
		#elif defined(__APPLE__)
		"/Library/Fonts/",
		"/System/Library/Fonts/",
		"/System/Library/Fonts/Supplemental/",
		#elif defined(__ANDROID__)
		"/system/fonts/",
		"/system/font/",
		#else // Linux and other Unix-likes
		"/usr/share/fonts/truetype/",
		"/usr/share/fonts/",
		"/usr/local/share/fonts/",
		#endif
		nullptr
	};
	if (name.find('/') == std::string::npos && name.find('\\') == std::string::npos) {
		for (int i = 0; font_dirs[i]; i++) {
			std::string candidate = std::string(font_dirs[i]) + name;
			if (font_file_exists(candidate)) return candidate;
			for (const char* ext : extensions) {
				if (font_file_exists(candidate + ext)) return candidate + ext;
			}
		}
	}
	// Couldn't resolve: as before, the name with ".ttf" (unless it has it), and the caller handles the error.
	if (name.size() >= 4 && name.substr(name.size() - 4) == ".ttf") return name;
	return name + ".ttf";
}

// Anything below this point is function registrations.
// Usually this involves defining no-op versions of functions that are only available on certain platforms, though can sometimes include wrappers as well to get around char* and other things that we can't directly register.
#ifndef SDL_PLATFORM_LINUX
bool SDL_SetLinuxThreadPriority(Sint64 threadID, int priority) { return false; }
bool SDL_SetLinuxThreadPriorityAndPolicy(Sint64 threadID, int priority, int schedPolicy) { return false; }
#endif
#ifndef SDL_PLATFORM_ANDROID
int SDL_GetAndroidSDKVersion() { return -1; }
bool SDL_IsChromebook() { return false; }
bool SDL_IsDeXMode() { return false; }
void SDL_SendAndroidBackButton() {}
bool request_android_permission(const std::string& permission, asIScriptFunction* callback, const std::string& callback_data) {
	if (callback) callback->Release();
	return false;
}
void android_permission_requests_shutdown() {}
bool show_android_toast(const std::string& message, int duration, int gravity, int x_offset, int y_offset) { return false; }
std::string get_directory_appdata() {
	return Path::configHome();
}
std::string get_directory_temp() {
	return Path::temp();
}
#else
#include <android/looper.h>
#include <sys/timerfd.h>
#include <cerrno>
#include <unistd.h>
// The answer to a request comes on the Java UI thread (SDL calls the callback from nativePermissionResult, out of a list SDL_Quit
// doesn't clear), or at once on the requesting thread when the permission is already granted. It could come after the script had
// ended and the engine was shut down (the user answering late, or Android cancelling the request when the activity finishes), and
// the callback then asked a null g_ScriptEngine for a context and released a function the engine had freed; one answered during the
// shut down ran while the engine was being destroyed. android_permission_requests_shutdown(), called before the engine goes, lets go
// of the callbacks still waiting, aborts the ones running and waits for them; an answer after it only frees the request's data.
struct android_permission_request_callback_data;
struct android_permission_requests_state {
	std::mutex mutex;
	std::condition_variable idle;
	std::unordered_set<android_permission_request_callback_data*> waiting; // With a callback, not answered yet.
	std::unordered_set<asIScriptContext*> executing; // Contexts running a callback now.
	int running = 0; // Callbacks between taking a context and letting go of their function.
	bool engine_gone = false;
};
static android_permission_requests_state& android_permission_requests() {
	static auto* state = new android_permission_requests_state; // Never destroyed: an answer can come during static destruction.
	return *state;
}
struct android_permission_request_callback_data {
	asIScriptFunction* func;
	const bool with_callback; // func can't tell once android_permission_requests_shutdown() has let go of it.
	std::string callback_data;
	Event completed;
	bool was_granted;
	std::string permission; // The answer kept for the main thread, see android_permission_request_callback.
	bool own_thread = false; // Run on a thread started for it, whose AngelScript data execute() frees.
	bool abandoned = false; // Without a callback, not waited for (see request_android_permission()): the answer only frees the data. UI thread only.
	bool retry_hand_over = false; // Left to the retry timer to be handed to the main thread, see android_permission_request_deliver(); set before it is left there.
	android_permission_request_callback_data(asIScriptFunction* func, const std::string& callback_data) : func(func), with_callback(func != nullptr), callback_data(callback_data), was_granted(false) {}
	void execute(std::string permission, bool granted) {
		was_granted = granted;
		if (!with_callback) {
			completed.set();
			return;
		}
		android_permission_requests_state& state = android_permission_requests();
		asIScriptContext* ctx = nullptr;
		asIScriptContext* unlisted = nullptr;
		{
			std::lock_guard<std::mutex> lock(state.mutex);
			state.waiting.erase(this);
			if (state.engine_gone) return; // android_permission_requests_shutdown() let go of func.
			ctx = g_ScriptEngine->RequestContext();
			// Listed before the callback counts as running. With no memory to list the context, the bad_alloc left here with running
			// raised for good, which android_permission_requests_shutdown() then waited for for ever, the context was never given back,
			// and the exception went on into SDL's C code, or ended the callback's own thread. Such a context is given back unused below,
			// and the callback isn't run, as when no context can be had at all.
			if (ctx) {
				try {
					state.executing.insert(ctx);
				} catch (...) {
					unlisted = ctx;
					ctx = nullptr;
				}
			}
			state.running++;
		}
		if (unlisted) g_ScriptEngine->ReturnContext(unlisted);
		bool prepared = ctx && ctx->Prepare(func) >= 0 && ctx->SetArgObject(0, &permission) >= 0 && ctx->SetArgByte(1, granted) >= 0 && ctx->SetArgObject(2, &callback_data) >= 0;
		if (prepared) {
			std::lock_guard<std::mutex> lock(state.mutex);
			prepared = !state.engine_gone; // An Abort() before Execute() is dropped by Prepare(): don't start one the shut down already asked to stop.
		}
		if (prepared) ctx->Execute();
		if (ctx) {
			{
				std::lock_guard<std::mutex> lock(state.mutex);
				state.executing.erase(ctx);
			}
			g_ScriptEngine->ReturnContext(ctx); // None when the pool couldn't make one, which NVGT's ReturnContextCallback can't take.
		}
		func->Release();
		func = nullptr;
		if (own_thread) asThreadCleanup(); // Before running drops: the shut down waits for that, and the engine can go once it has.
		{
			std::lock_guard<std::mutex> lock(state.mutex);
			state.running--;
		}
		state.idle.notify_all();
		completed.set();
	}
};
static void android_permission_request_run(void* raw_data) {
	android_permission_request_callback_data* data = reinterpret_cast<android_permission_request_callback_data*>(raw_data);
	data->execute(data->permission, data->was_granted);
	delete data;
}
static void android_permission_request_run_on_own_thread(android_permission_request_callback_data* data);
static void android_permission_request_deliver(android_permission_request_callback_data* data);
// The callbacks that run on a thread of their own (one answered while no window is open, or one SDL couldn't hand to the main thread) run one
// after another on such a thread, in the order they came to it. They ran on Java's UI thread, where the answers come, until script code there
// was found to hold up the application's input and drawing (and for good with an alert() in it): there one ended before the next answer was even
// taken, so no two of them ever ran at the same time or out of their order, and a later answer handed to the main thread (see
// android_permission_request_hand_over_run()) waits for them in the same way. A thread for each callback ran them all at once instead. Under the
// mutex.
struct android_permission_request_serial {
	std::mutex mutex;
	std::condition_variable progress;
	std::deque<android_permission_request_callback_data*> queue; // Oldest first.
	bool draining = false; // A thread runs the queue, or has been started to.
	unsigned long long queued = 0; // The callbacks ever put in the queue.
	unsigned long long done = 0; // Those of them that have run.
};
static android_permission_request_serial& android_permission_serial() {
	static auto* serial = new android_permission_request_serial; // Never destroyed, as the requests' state isn't.
	return *serial;
}
// Runs the queue on this thread until it is empty. own: this thread is the callbacks' own, whose AngelScript data execute() frees after each.
static void android_permission_serial_drain(bool own) {
	android_permission_request_serial& serial = android_permission_serial();
	for (;;) {
		android_permission_request_callback_data* data;
		{
			std::lock_guard<std::mutex> lock(serial.mutex);
			if (serial.queue.empty()) {
				serial.draining = false;
				return;
			}
			data = serial.queue.front();
			serial.queue.pop_front();
		}
		data->own_thread = own;
		android_permission_request_run(data); // Frees the data.
		{
			std::lock_guard<std::mutex> lock(serial.mutex);
			serial.done++;
		}
		serial.progress.notify_all();
	}
}
// Under the mutex: makes sure a thread runs the queue, starting one unless one does; false when none does and none could be started (the
// process at its limit of threads, or of memory for their stacks). A thread started here waits for the mutex before it looks at the queue.
static bool android_permission_serial_drainer_locked(android_permission_request_serial& serial) {
	if (serial.draining) return true;
	try {
		std::thread([] { android_permission_serial_drain(true); }).detach();
	} catch (...) {
		return false;
	}
	serial.draining = true;
	return true;
}
// Runs the queue here, unless a thread runs it already.
static void android_permission_serial_drain_here(bool own) {
	android_permission_request_serial& serial = android_permission_serial();
	{
		std::lock_guard<std::mutex> lock(serial.mutex);
		if (serial.draining) return;
		serial.draining = true;
	}
	android_permission_serial_drain(own);
}
static bool android_permission_retry_serial_later();
// Gets the queue a thread when it has callbacks and none runs it: a second later from the retry timer when none can be started now, or here
// when no timer can be had either, as a callback whose own thread couldn't start was run.
static void android_permission_serial_kick() {
	android_permission_request_serial& serial = android_permission_serial();
	{
		std::lock_guard<std::mutex> lock(serial.mutex);
		if (serial.queue.empty() || android_permission_serial_drainer_locked(serial)) return;
	}
	if (!android_permission_retry_serial_later()) android_permission_serial_drain_here(false);
}
// Callbacks are listed for the main thread, and each answer's own thread hands the main thread the list's callbacks and waits until it has run
// them. Handed over from the UI thread without waiting, as they were, a callback still queued when SDL's events quit (destroy_window(), which
// quits SDL's video and with it its events, or SDL_Quit()) was dropped by SDL without being run: the script never got the answer, and the
// request's data with its callback's string stayed allocated for good. Waiting tells the thread SDL cancelled its hand-over, and the callbacks
// still listed then get threads of their own, as callbacks SDL refuses because its events are quitting or gone do. The main thread takes the
// callbacks listed when a hand-over runs and runs them in the order the answers came, as SDL runs what it has queued for that thread when it
// gets to them; one that comes meanwhile is run by its own hand-over (by the event processing of a loop with wait() in a callback, as before).
// A single thread that handed each over and waited for it to end kept every later answer from the script for as long as a callback ran.
// Under the mutex.
struct android_permission_request_hand_over {
	std::mutex mutex;
	std::vector<android_permission_request_callback_data*> listed; // Oldest first.
	int retrying = 0; // Left to the retry timer because their hand-over thread couldn't start; later ones wait behind them, to keep the order.
};
static android_permission_request_hand_over& android_permission_hand_over() {
	static auto* hand_over = new android_permission_request_hand_over; // Never destroyed, as the requests' state isn't.
	return *hand_over;
}
// Callbacks whose thread couldn't start (the process at its limit of threads, or of memory for their stacks) get their thread a second
// later, from the looper of the thread the answer came on, Java's UI thread, and again each second until one starts. They ran on the UI
// thread instead: script code that held its input and drawing up for as long as it ran, long enough to be reported as not responding (what
// running them on a thread of their own avoids), and for good with an alert() in it, whose dialog only that thread can answer. The timer is
// made on the first such failure and stays on that looper, so that its file descriptor number never goes back to the process while the
// looper may still watch it. Callbacks whose hand-over thread couldn't start (see android_permission_request_deliver()) wait for the same
// timer, to be handed to the main thread then. Under the mutex.
struct android_permission_request_retries {
	std::mutex mutex;
	std::vector<android_permission_request_callback_data*> waiting;
	bool serial = false; // The queue of the callbacks run one after another waits for a thread, see android_permission_serial_kick().
	int timer = -1;
};
static android_permission_request_retries& android_permission_retries() {
	static auto* retries = new android_permission_request_retries; // Never destroyed, as the requests' state isn't.
	return *retries;
}
static int android_permission_retry_due(int fd, int events, void* unused) {
	uint64_t expirations;
	while (read(fd, &expirations, sizeof(expirations)) < 0 && errno == EINTR) {}
	android_permission_request_retries& retries = android_permission_retries();
	std::vector<android_permission_request_callback_data*> due;
	bool serial;
	{
		std::lock_guard<std::mutex> lock(retries.mutex);
		due.swap(retries.waiting);
		serial = retries.serial;
		retries.serial = false;
	}
	if (serial) android_permission_serial_kick(); // Before the callbacks below, which came after those queued.
	int hand_overs = 0;
	for (android_permission_request_callback_data* data : due) hand_overs += data->retry_hand_over;
	if (hand_overs) {
		android_permission_request_hand_over& hand_over = android_permission_hand_over();
		std::lock_guard<std::mutex> lock(hand_over.mutex);
		hand_over.retrying -= hand_overs; // All of them at once, so that the first can go before those behind it.
	}
	for (android_permission_request_callback_data* data : due) {
		bool hand_over = data->retry_hand_over;
		data->retry_hand_over = false;
		if (hand_over) android_permission_request_deliver(data);
		else android_permission_request_run_on_own_thread(data);
	}
	return 1; // Stays watched, for the next failure.
}
// Under the retries' mutex: makes the timer unless it is there; false when none can be had (no looper on this thread, no file descriptor).
static bool android_permission_retry_timer_locked(android_permission_request_retries& retries) {
	if (retries.timer < 0) {
		ALooper* looper = ALooper_forThread();
		if (!looper) return false;
		int timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
		if (timer < 0) return false;
		if (ALooper_addFd(looper, timer, ALOOPER_POLL_CALLBACK, ALOOPER_EVENT_INPUT, android_permission_retry_due, nullptr) != 1) {
			close(timer);
			return false;
		}
		retries.timer = timer;
	}
	return true;
}
static void android_permission_retry_arm_locked(android_permission_request_retries& retries) {
	itimerspec due = {};
	due.it_value.tv_sec = 1;
	timerfd_settime(retries.timer, 0, &due, nullptr);
}
// Leaves the callback to the timer, or returns false when no timer can be had (no looper on this thread, no file descriptor).
static bool android_permission_retry_later(android_permission_request_callback_data* data) {
	android_permission_request_retries& retries = android_permission_retries();
	std::lock_guard<std::mutex> lock(retries.mutex);
	if (!android_permission_retry_timer_locked(retries)) return false;
	try {
		retries.waiting.push_back(data);
	} catch (...) {
		return false;
	}
	android_permission_retry_arm_locked(retries);
	return true;
}
// Leaves getting the queue a thread to the timer, see android_permission_serial_kick(); false when no timer can be had.
static bool android_permission_retry_serial_later() {
	android_permission_request_retries& retries = android_permission_retries();
	std::lock_guard<std::mutex> lock(retries.mutex);
	if (!android_permission_retry_timer_locked(retries)) return false;
	retries.serial = true;
	android_permission_retry_arm_locked(retries);
	return true;
}
// Runs the callback on a thread of its own, after the callbacks that came to one before it (see android_permission_request_serial), a moment
// later when no thread can be started now (see android_permission_retry_later()), or where it is when neither can be done.
static void android_permission_request_run_on_own_thread(android_permission_request_callback_data* data) {
	android_permission_request_serial& serial = android_permission_serial();
	{
		std::unique_lock<std::mutex> lock(serial.mutex);
		try {
			serial.queue.push_back(data);
		} catch (...) {
			// No memory to queue it: by itself, a moment later or here, as one whose thread couldn't start was.
			lock.unlock();
			data->own_thread = false;
			if (!android_permission_retry_later(data)) android_permission_request_run(data);
			return;
		}
		serial.queued++;
		if (android_permission_serial_drainer_locked(serial)) return;
	}
	if (!android_permission_retry_serial_later()) android_permission_serial_drain_here(false);
}
static thread_local bool android_permission_hand_over_thread = false;
static void android_permission_request_run_on_main_thread(void* raw_declined) {
	// SDL_RunOnMainThread() runs it here at once when SDL's events have quit meanwhile: left to the hand-over thread, see there.
	if (android_permission_hand_over_thread) {
		*reinterpret_cast<bool*>(raw_declined) = true;
		return;
	}
	android_permission_request_hand_over& hand_over = android_permission_hand_over();
	std::vector<android_permission_request_callback_data*> due;
	{
		std::lock_guard<std::mutex> lock(hand_over.mutex);
		due.swap(hand_over.listed);
	}
	for (android_permission_request_callback_data* data : due) android_permission_request_run(data); // Each frees its data.
}
// serial_before: the callbacks that had come to the queue of those run one after another when this one was listed, which end first (see
// android_permission_request_serial).
static void android_permission_request_hand_over_run(unsigned long long serial_before) {
	android_permission_hand_over_thread = true;
	{
		android_permission_request_serial& serial = android_permission_serial();
		std::unique_lock<std::mutex> lock(serial.mutex);
		serial.progress.wait(lock, [&serial, serial_before] { return serial.done >= serial_before; });
	}
	bool declined = false;
	if (SDL_RunOnMainThread(android_permission_request_run_on_main_thread, &declined, true) && !declined) return;
	// Cancelled, refused or run here (see above): the callbacks still listed, this one's among them unless the main thread took it with an
	// earlier one's, get threads of their own: they go to the queue of those run one after another, in their order, which this thread runs
	// when no other does (it is as much their own, and goes once done: execute() cleans up after each).
	android_permission_request_hand_over& hand_over = android_permission_hand_over();
	std::vector<android_permission_request_callback_data*> left;
	{
		std::lock_guard<std::mutex> lock(hand_over.mutex);
		left.swap(hand_over.listed);
	}
	if (left.empty()) return;
	android_permission_request_serial& serial = android_permission_serial();
	bool drained;
	{
		std::lock_guard<std::mutex> lock(serial.mutex);
		size_t queued = 0;
		try {
			for (; queued < left.size(); queued++) serial.queue.push_back(left[queued]);
		} catch (...) {
			// No memory to queue the rest: run here in their order, once the queue has run.
		}
		serial.queued += queued;
		left.erase(left.begin(), left.begin() + queued);
		drained = android_permission_serial_drainer_locked(serial);
	}
	if (!drained) android_permission_serial_drain_here(true);
	if (!left.empty()) {
		{
			android_permission_request_serial& serial = android_permission_serial();
			std::unique_lock<std::mutex> lock(serial.mutex);
			serial.progress.wait(lock, [&serial] { return serial.queue.empty() && !serial.draining; });
		}
		for (android_permission_request_callback_data* data : left) {
			data->own_thread = true;
			android_permission_request_run(data);
		}
	}
}
bool game_window_open(); // UI.cpp
enum android_permission_hand_over_result {
	ANDROID_PERMISSION_HANDED_OVER,
	ANDROID_PERMISSION_NO_WINDOW, // No window is open: the callback gets a thread of its own, see android_permission_request_deliver().
	ANDROID_PERMISSION_HAND_OVER_LATER // It can't be left to a hand-over thread now, see below.
};
// ANDROID_PERMISSION_HAND_OVER_LATER when the callback can't be left to a hand-over thread now: none could be started, there was no memory to
// list the callback, or callbacks that came before it wait for the retry timer (whether a window is open or not, to keep the order). Whether a
// window is open is asked under the mutex, which android_permission_hand_overs_windowless() takes once the last window has closed: asked
// before, a window that closed between the answer and the listing (or after the listing, before the thread SDL takes for its main one processed
// events again) left the callback listed for a thread that processes no events any more.
static android_permission_hand_over_result android_permission_request_hand_over_to_main_thread(android_permission_request_callback_data* data) {
	android_permission_request_hand_over& hand_over = android_permission_hand_over();
	std::lock_guard<std::mutex> lock(hand_over.mutex);
	if (hand_over.retrying > 0) return ANDROID_PERMISSION_HAND_OVER_LATER;
	if (!game_window_open()) return ANDROID_PERMISSION_NO_WINDOW;
	try {
		hand_over.listed.push_back(data);
	} catch (...) {
		return ANDROID_PERMISSION_HAND_OVER_LATER;
	}
	unsigned long long serial_before;
	{
		android_permission_request_serial& serial = android_permission_serial();
		std::lock_guard<std::mutex> lock(serial.mutex);
		serial_before = serial.queued;
	}
	try {
		std::thread(android_permission_request_hand_over_run, serial_before).detach();
	} catch (...) {
		hand_over.listed.pop_back(); // Still last: listed under this lock.
		return ANDROID_PERMISSION_HAND_OVER_LATER;
	}
	return ANDROID_PERMISSION_HANDED_OVER;
}
// Called by UI.cpp as the last window closes (game_window::close(), game_windows_quit()), after the count game_window_open() reads went to
// none: the callbacks listed for the main thread and not taken by it yet get threads of their own, as one answered with no window open does.
// Each was listed while a window was open, for the thread SDL takes for its main one, which processes events (where SDL runs what is handed to
// it) only while a window is: when the window closed before that thread processed events again (destroy_window() right after a wait(), with
// joysticks keeping SDL's events up), the callback waited for the next window, for good for a script waiting for the answer before it shows
// one. Their hand-overs stay queued in SDL, and find nothing listed when the main thread runs them, or SDL cancels them as its events quit. One
// whose thread can't start stays listed, for its hand-over, as before. No callback runs here, under the caller's locks.
void android_permission_hand_overs_windowless() {
	android_permission_request_hand_over& hand_over = android_permission_hand_over();
	std::lock_guard<std::mutex> lock(hand_over.mutex);
	std::vector<android_permission_request_callback_data*>& listed = hand_over.listed;
	if (listed.empty()) return;
	// To the queue of those run one after another, in the order they came (see android_permission_request_serial), unless no thread runs it and
	// none can be started (or there is no memory to queue them): then they stay listed, for their hand-overs.
	android_permission_request_serial& serial = android_permission_serial();
	std::lock_guard<std::mutex> serial_lock(serial.mutex);
	size_t moved = 0;
	try {
		for (; moved < listed.size(); moved++) serial.queue.push_back(listed[moved]);
	} catch (...) {
		// The rest stay listed.
	}
	if (moved && !android_permission_serial_drainer_locked(serial)) {
		serial.queue.erase(serial.queue.end() - moved, serial.queue.end()); // Ours, last: queued under this lock. Smaller: allocates nothing.
		return;
	}
	serial.queued += moved;
	listed.erase(listed.begin(), listed.begin() + moved); // Smaller: allocates nothing.
}
// SDL_RunOnMainThread() runs the callback at once, on the calling thread, when SDL's events aren't initialized or SDL takes that thread for its
// main one, which is so on the UI thread while no window is open: SDL_SetMainReady() ran in onCreate, there, and the thread that starts video
// takes the part over only while video is up. The callback then ran on the UI thread after all, before the script showed a window or after it
// closed the last one, so it gets a thread of its own then, as it does if SDL couldn't queue it. So it does too while SDL's events are up with
// no window open (SDL's video started by a clipboard call before show_window(), its events kept by joysticks after destroy_window()): the
// thread SDL takes for its main one then processes no events (wait() doesn't without a window), and the callback waited, for good if no window
// was shown again, which a script waiting for the answer before it shows one never did. One that comes while callbacks that came before it wait
// for the retry timer to be handed to the main thread waits behind them all the same, to keep the order. On the UI thread (also from the
// retry timer).
static void android_permission_request_deliver(android_permission_request_callback_data* data) {
	if (SDL_WasInit(SDL_INIT_EVENTS) && !SDL_IsMainThread()) {
		android_permission_hand_over_result handed = android_permission_request_hand_over_to_main_thread(data); // Asks whether a window is open.
		if (handed == ANDROID_PERMISSION_HANDED_OVER) return;
		if (handed == ANDROID_PERMISSION_HAND_OVER_LATER) {
			// Handed over a second later, still to the main thread then; when no timer can be had either, from here without a wait, as before
			// (SDL then drops it should its events quit before the main thread runs it).
			android_permission_request_hand_over& hand_over = android_permission_hand_over();
			data->retry_hand_over = true;
			{
				std::lock_guard<std::mutex> lock(hand_over.mutex);
				hand_over.retrying++; // Before the timer can see it, so that the count never drops below zero.
			}
			if (android_permission_retry_later(data)) return;
			data->retry_hand_over = false;
			{
				std::lock_guard<std::mutex> lock(hand_over.mutex);
				hand_over.retrying--;
			}
			if (SDL_RunOnMainThread(android_permission_request_run, data, false)) return;
		}
	}
	android_permission_request_run_on_own_thread(data);
}
// The request the calling thread is submitting to SDL (SDL_RequestAndroidPermission() in request_android_permission()), whose answer, when
// SDL gives it before it returns, is that thread's to run, see android_permission_request_callback().
static thread_local android_permission_request_callback_data* android_permission_request_submitting = nullptr;
void android_permission_request_callback(void* raw_data, const char* permission, bool granted) {
	android_permission_request_callback_data* data = reinterpret_cast<android_permission_request_callback_data*>(raw_data);
	// Without a callback, request_android_permission waits for the answer and frees the data, unless it couldn't wait for it.
	if (!data->with_callback) {
		if (data->abandoned) {
			delete data;
			return;
		}
		data->execute(permission, granted);
		return;
	}
	// With one nothing waits for the answer, and the request's data is freed once the callback has run. A later answer comes on the Java UI
	// thread, where the callback ran script code at the same time as the script's main thread and its other threads, on a thread no script
	// made, and held up the UI thread, which handles the application's input and drawing, for as long as it ran (long enough, and Android
	// reports the application as not responding). It is run on the main thread instead, at its next event processing (wait(),
	// refresh_window()), as SDL runs what other threads hand to that thread. An answer SDL gives at once, before SDL_RequestAndroidPermission()
	// returns (the permission was granted already), still runs on the thread that asked, as it did. Only then: the thread that asked was
	// told apart from the others alone, and a request made on the UI thread itself (by a callback NVGT could start no thread for, see
	// android_permission_request_run_on_own_thread()) has its later answer come on that same thread too, which then ran the callback there.
	data->permission = permission ? permission : "";
	data->was_granted = granted;
	if (android_permission_request_submitting == data) {
		android_permission_request_run(data);
		return;
	}
	android_permission_request_deliver(data);
}
bool request_android_permission(const std::string& permission, asIScriptFunction* callback, const std::string& callback_data) {
	android_permission_request_callback_data* data = new android_permission_request_callback_data(callback, callback_data);
	android_permission_requests_state& state = android_permission_requests();
	if (callback) {
		// The callback can run on a thread of its own beside the script (no window open, see android_permission_request_deliver()): handle
		// safety is turned on here, on the script's thread before that thread can run it, as for the script's own threads
		// (script_threads_begin() in threading.cpp). Left to AngelScript, which turns it on as such a thread starts executing, an
		// instruction the script's thread was in the middle of then still read a handle the callback could replace and free.
		asSetScriptHandleSafety(true);
		bool engine_gone;
		{
			std::lock_guard<std::mutex> lock(state.mutex);
			engine_gone = state.engine_gone;
			if (!engine_gone) state.waiting.insert(data); // Before SDL is asked: the answer can come at once, or on the UI thread before SDL returns.
		}
		if (engine_gone) { // A script destructor run by the engine's shut down: its callback could never run.
			callback->Release();
			delete data;
			return false;
		}
	}
	android_permission_request_submitting = data; // See there: the answer SDL gives before it returns
	bool result = SDL_RequestAndroidPermission(permission.c_str(), android_permission_request_callback, data);
	android_permission_request_submitting = nullptr; // A request with a callback can have been answered and its data freed by now: not read again
	// A request SDL couldn't submit never gets an answer (SDL calls no callback then): the call without a callback waited for one for good, and with one the data and the callback's reference were never let go of.
	if (!result) {
		if (callback) {
			bool released;
			{
				std::lock_guard<std::mutex> lock(state.mutex);
				released = state.waiting.erase(data) == 0; // android_permission_requests_shutdown() let go of it meanwhile.
			}
			if (!released) callback->Release();
		}
		delete data;
		return false;
	}
	if (!callback) {
		if (gettid() != getpid()) data->completed.wait();
		else if (!data->completed.tryWait(0)) {
			// On Android's UI thread (a permission callback NVGT could start no thread for runs there, see above), where the answer comes
			// (SDLActivity.onRequestPermissionsResult()) only after this returns, unless SDL gave it at once (a permission granted already):
			// the wait never ended, and the app stopped responding for good. The request goes on, and the call answers false (not granted
			// now), as for a request SDL couldn't submit; its answer, on this same thread later, only frees the request's data.
			data->abandoned = true;
			return false;
		}
		result = data->was_granted;
		delete data;
	}
	return result;
}
void android_permission_requests_shutdown() {
	android_permission_requests_state& state = android_permission_requests();
	std::vector<asIScriptFunction*> callbacks;
	{
		std::lock_guard<std::mutex> lock(state.mutex);
		state.engine_gone = true;
		for (android_permission_request_callback_data* data : state.waiting) {
			callbacks.push_back(data->func);
			data->func = nullptr;
		}
		state.waiting.clear();
		for (asIScriptContext* ctx : state.executing) ctx->Abort();
	}
	for (asIScriptFunction* func : callbacks) func->Release(); // Unlocked: a delegate's object can run a script destructor.
	std::unique_lock<std::mutex> lock(state.mutex);
	state.idle.wait(lock, [&state] { return state.running == 0; });
}
bool show_android_toast(const std::string& message, int duration, int gravity, int x_offset, int y_offset) {
	return SDL_ShowAndroidToast(message.c_str(), duration, gravity, x_offset, y_offset);
}
// SDL gives null when it can't get the path (a Java exception), which made a std::string from a null pointer (a crash): an empty string instead.
std::string get_directory_appdata() {
	const char* path = SDL_GetAndroidInternalStoragePath();
	return path ? path : "";
}
std::string get_directory_temp() {
	const char* path = SDL_GetAndroidCachePath();
	return path ? path : "";
}
#endif
void RegisterXplatform(asIScriptEngine* engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_OS);
	engine->RegisterGlobalFunction("bool set_linux_thread_priority(int64 thread_id, int priority)", asFUNCTION(SDL_SetLinuxThreadPriority), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool set_linux_thread_priority_and_policy(int64 thread_id, int priority, int policy)", asFUNCTION(SDL_SetLinuxThreadPriorityAndPolicy), asCALL_CDECL);
	engine->RegisterGlobalFunction("void android_send_back_button()", asFUNCTION(SDL_SendAndroidBackButton), asCALL_CDECL);
	engine->RegisterFuncdef("void android_permission_request_callback(string permission, bool granted, string user_data)");
	engine->RegisterGlobalFunction("bool android_request_permission(const string&in permission, android_permission_request_callback@ callback = null, const string&in callback_data = \"\")", asFUNCTION(request_android_permission), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool android_show_toast(const string&in message, int duration, int gravity = -1, int x_offset = 0, int y_offset = 0)", asFUNCTION(show_android_toast), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_GENERAL);
	engine->RegisterGlobalFunction("int get_ANDROID_SDK_VERSION() property", asFUNCTION(SDL_GetAndroidSDKVersion), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_system_is_chromebook() property", asFUNCTION(SDL_IsChromebook), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_system_is_DeX_mode() property", asFUNCTION(SDL_IsDeXMode), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_system_is_tablet() property", asFUNCTION(SDL_IsTablet), asCALL_CDECL);
	//engine->RegisterGlobalFunction("bool get_system_is_tv() property", asFUNCTION(SDL_IsTV), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string get_DIRECTORY_APPDATA() property"), asFUNCTION(get_directory_appdata), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string get_DIRECTORY_TEMP() property"), asFUNCTION(get_directory_temp), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_system_is_mobile() property", asFUNCTION(running_on_mobile), asCALL_CDECL);
}
