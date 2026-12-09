/* UI.cpp - Various user interface routines and code for the management of an sdl window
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

#include <chrono>
#include <angelscript.h>
#include "tts.h"
#include "xplatform.h"
#ifdef _WIN32
	#include "win.h"
	#include "InputBox.h"
#elif defined(__APPLE__)
	#include <IOKit/IOKitLib.h>
	#ifndef NVGT_MOBILE
	#include <IOKit/IOCFBundle.h>
	#endif
	#include <CoreFoundation/CoreFoundation.h>
	#include "apple.h"
#elif defined(__ANDROID__)
	#include <android/native_window.h>
	#include <jni.h>
	#include <stdexcept>
	#include "android.h"
#else
	// Following commented includes are for determining user idle time using x11 screensaver extension. Disabled for now until viability of linking with this library is established or until we fix the idle_ticks() function to use dlopen/dlsym and friends.
	//#include <X11/Xlib.h>
	//#include <X11/extensions/scrnsaver.h>
#endif
#ifndef _WIN32
	#include <sys/time.h>
#endif
#include <SDL3/SDL.h>
#include <obfuscate.h>
#include <thread.h>
#include <algorithm>
#include <cmath>
#include <string>
#include <unordered_set>
#include <unordered_map>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <vector>
#include <Poco/StringTokenizer.h>
#include <Poco/SynchronizedObject.h>
#include <Poco/Thread.h>
#include <Poco/Environment.h>
#include <Poco/Platform.h>
#include <Poco/UnicodeConverter.h>
#include <Poco/Util/Application.h>
#include <Poco/Format.h>
#include "input.h"
#include "misc_functions.h"
#include "scriptstuff.h"
#include "nvgt_angelscript.h" // get_array_type()
#include "timestuff.h"
#include "UI.h"
#if defined(__APPLE__) || (!defined(__ANDROID__) && (defined(__linux__) || defined(__unix__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__))) || defined(__ANDROID__)
	#include <unistd.h>
	#include <cstdio>
#endif
#include "anticheat.h"

int message_box(const std::string& title, const std::string& text, const std::vector<std::string>& buttons, unsigned int mb_flags) {
	// Start with the buttons.
	std::vector<SDL_MessageBoxButtonData> sdlbuttons;
	for (int i = 0; i < buttons.size(); i++) {
		const std::string& btn = buttons[i];
		int skip = 0;
		unsigned int button_flag = 0;
		if (!btn.empty() && !btn[0]) continue; // Don't show this button while still increasing button ID, useful for disabling options without modifying result checking code that may contain magic button ID numbers.
		if (btn.substr(0, 1) == "`") {
			button_flag |= SDL_MESSAGEBOX_BUTTON_RETURNKEY_DEFAULT;
			skip += 1;
		}
		if (btn.substr(skip, 1) == "~") {
			button_flag |= SDL_MESSAGEBOX_BUTTON_ESCAPEKEY_DEFAULT;
			skip += 1;
		}
		SDL_MessageBoxButtonData& sdlbtn = sdlbuttons.emplace_back();
		sdlbtn.flags = button_flag;
		sdlbtn.buttonID = i + 1;
		sdlbtn.text = buttons[i].c_str() + skip;
	}
	SDL_MessageBoxData box = {mb_flags, window_thread_sdl_window(), title.c_str(), text.c_str(), int(sdlbuttons.size()), sdlbuttons.data(), NULL};
	int ret;
	if (!SDL_ShowMessageBox(&box, &ret)) return -1;
	return ret;
}
int message_box_script(const std::string& title, const std::string& text, CScriptArray* buttons, unsigned int flags) {
	if (!buttons) return -1;
	std::vector<std::string> v_buttons(buttons->GetSize());
	for (unsigned int i = 0; i < buttons->GetSize(); i++) v_buttons[i] = (*(std::string*)(buttons->At(i)));
	return message_box(title, text, v_buttons, flags);
}
int alert(const std::string& title, const std::string& text, bool can_cancel, unsigned int flags) {
	std::vector<std::string> buttons = {can_cancel ? "`OK" : "`~OK"};
	if (can_cancel) buttons.push_back("~Cancel");
	return message_box(title, text, buttons, flags);
}
int question(const std::string& title, const std::string& text, bool can_cancel, unsigned int flags) {
	std::vector<std::string> buttons = {"`Yes", "No"};
	if (can_cancel) buttons.push_back("~Cancel");
	return message_box(title, text, buttons, flags);
}
void message(const std::string& text, const std::string& header) { // Usually used internally by NVGT's c++ code to print an error first to stdout if that's available, then to a message box if that's enabled.
	std::string tmp = header;
	tmp += ": ";
	tmp += text;
	if (Poco::Util::Application::instance().config().hasOption("application.gui")) {
		alert(header, text);
		return;
	} else printf("%s\n", tmp.c_str());
}
// The clipboard functions are called on any thread. SDL's clipboard lives in its video device, which destroy_window() (SDL_VideoQuit())
// frees, and their InputInit() starts the video subsystem, whose counts SDL changes with no lock: a script thread reading or setting the
// clipboard as the window's thread destroyed the window used the device as it was freed. SDL also changes the clipboard's state (the
// data and its types) as the window's thread handles events: on Windows when the window gains the focus, on macOS and iOS when another
// program changes the clipboard, on X11 and Wayland as other programs ask for it. So the clipboard calls, destroy_window(), the end of the
// program and the window thread's event pumping all take this lock.
// On Windows NVGT doesn't use SDL's clipboard (see ClipboardGetText() below), and its clipboard calls don't take this lock. A thread that
// waits for this lock on Windows still handles the messages sent to its windows meanwhile: making or destroying a window on one thread
// can send messages to the windows of another, whose thread, waiting here, would never handle them. The lock goes to its waiters in
// turn, so that a script thread calling the clipboard in a loop can't keep the window's thread from its events.
namespace {
struct video_mutex_state {
	std::mutex mutex;
	std::condition_variable released;
	unsigned long long next_ticket = 0, now_serving = 0;
	std::thread::id owner;
	int depth = 0;
	#ifdef _WIN32
	HANDLE released_event = CreateEventW(nullptr, TRUE, FALSE, nullptr); // set as the lock goes, reset by the waiter whose turn it is
	#endif
};
video_mutex_state& video_mutex() {
	static auto* state = new video_mutex_state; // never destroyed: script threads can still use the clipboard at the program's end
	return *state;
}
}
video_lock::video_lock() {
	video_mutex_state& state = video_mutex();
	std::unique_lock<std::mutex> lock(state.mutex);
	if (state.depth && state.owner == std::this_thread::get_id()) {
		state.depth++;
		return;
	}
	const unsigned long long ticket = state.next_ticket++;
	while (state.now_serving != ticket) {
		#ifdef _WIN32
		lock.unlock();
		MsgWaitForMultipleObjects(1, &state.released_event, FALSE, 10, QS_SENDMESSAGE);
		MSG msg;
		PeekMessageW(&msg, nullptr, 0, 0, PM_NOREMOVE | PM_QS_SENDMESSAGE);
		lock.lock();
		#else
		state.released.wait(lock);
		#endif
	}
	state.owner = std::this_thread::get_id();
	state.depth = 1;
	#ifdef _WIN32
	ResetEvent(state.released_event);
	#endif
}
// Whether the calling thread holds the video lock, see system_tray_deferred().
static bool video_lock_held_here() {
	video_mutex_state& state = video_mutex();
	std::lock_guard<std::mutex> lock(state.mutex);
	return state.depth && state.owner == std::this_thread::get_id();
}
video_lock::~video_lock() {
	video_mutex_state& state = video_mutex();
	std::lock_guard<std::mutex> lock(state.mutex);
	if (--state.depth) return;
	state.owner = std::thread::id();
	state.now_serving++;
	state.released.notify_all();
	#ifdef _WIN32
	SetEvent(state.released_event);
	#endif
}
#ifdef _WIN32
// On Windows NVGT reads and writes the clipboard itself, as SDL does it (the text as CF_UNICODETEXT, up to its first NUL character, with
// every "\n" that doesn't follow a "\r" written as "\r\n"), but opened with no window. SDL opened it with its window, which made that
// window the clipboard's owner, and every later EmptyClipboard(), of any thread or program, then sent WM_DESTROYCLIPBOARD to the window
// and waited until the window's thread handled it: a window thread waiting in join() for a script thread that set the clipboard never
// did, and both hung. With no owner no message goes to a window of NVGT's, and no SDL state is used, so these need no lock and work on
// any thread, with or without a window or a message pump.
static bool open_clipboard() {
	for (int attempt = 0;; attempt++) { // another program may have it open for a moment; SDL tries 3 times too
		if (OpenClipboard(nullptr)) return true;
		if (attempt == 2) return false;
		Sleep(10);
	}
}
// The conversions go in pieces that fit an int, each ending on a whole character.
static std::string clipboard_utf8(const wchar_t* text, size_t size) {
	std::string result;
	while (size) {
		size_t piece = size < (1u << 30) ? size : (1u << 30);
		if (piece < size && IS_HIGH_SURROGATE(text[piece - 1])) piece--;
		int len = WideCharToMultiByte(CP_UTF8, 0, text, int(piece), nullptr, 0, nullptr, nullptr);
		if (len <= 0) break;
		size_t at = result.size();
		result.resize(at + len);
		WideCharToMultiByte(CP_UTF8, 0, text, int(piece), &result[at], len, nullptr, nullptr);
		text += piece;
		size -= piece;
	}
	return result;
}
static std::wstring clipboard_utf16(const char* text, size_t size) {
	std::wstring result;
	while (size) {
		size_t piece = size < (1u << 30) ? size : (1u << 30);
		for (int back = 0; piece < size && back < 3 && (text[piece] & 0xC0) == 0x80; back++) piece--;
		int len = MultiByteToWideChar(CP_UTF8, 0, text, int(piece), nullptr, 0);
		if (len <= 0) break;
		size_t at = result.size();
		result.resize(at + len);
		MultiByteToWideChar(CP_UTF8, 0, text, int(piece), &result[at], len);
		text += piece;
		size -= piece;
	}
	return result;
}
std::string ClipboardGetText() {
	std::string text;
	if (!open_clipboard()) return text;
	if (HANDLE data = GetClipboardData(CF_UNICODETEXT)) { // Windows makes CF_UNICODETEXT of CF_TEXT and CF_OEMTEXT when that's all there is
		if (const wchar_t* str = (const wchar_t*)GlobalLock(data)) {
			text = clipboard_utf8(str, wcsnlen(str, GlobalSize(data) / sizeof(wchar_t)));
			GlobalUnlock(data);
		}
	}
	CloseClipboard();
	return text;
}
bool ClipboardSetText(const std::string& text) {
	std::wstring wide = clipboard_utf16(text.c_str(), strlen(text.c_str()));
	size_t size = wide.size();
	for (size_t i = 0; i < wide.size(); i++) {
		if (wide[i] == L'\n' && (i == 0 || wide[i - 1] != L'\r')) size++;
	}
	if (!open_clipboard()) return false;
	EmptyClipboard();
	bool result = true;
	if (size) {
		HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, (size + 1) * sizeof(wchar_t));
		wchar_t* dst = mem ? (wchar_t*)GlobalLock(mem) : nullptr;
		if (dst) {
			for (size_t i = 0; i < wide.size(); i++) {
				if (wide[i] == L'\n' && (i == 0 || wide[i - 1] != L'\r')) *dst++ = L'\r';
				*dst++ = wide[i];
			}
			*dst = 0;
			GlobalUnlock(mem);
		}
		if (!dst || !SetClipboardData(CF_UNICODETEXT, mem)) { // on success the clipboard owns the memory
			if (mem) GlobalFree(mem);
			result = false;
		}
	}
	CloseClipboard();
	return result;
}
#else
std::string ClipboardGetText() {
	video_lock lock;
	InputInit();
	char* r = SDL_GetClipboardText();
	// SDL gives "" when it can't read the clipboard, and null when even that copy can't be allocated: a std::string made from null is undefined (a crash).
	std::string cb_text(r ? r : "");
	SDL_free(r);
	return cb_text;
}
bool ClipboardSetText(const std::string& text) {
	video_lock lock; // see ClipboardGetText()
	InputInit();
	// SDL3 returns true on success here, unlike the SDL2 convention of 0, so comparing against 0 reported failure for
	// every clipboard write that actually went through.
	return SDL_SetClipboardText(text.c_str());
}
#endif
bool ClipboardSetRawText(const std::string& text) {
	#ifdef _WIN32
	if (!open_clipboard())
		return false;
	EmptyClipboard();
	if (text == "") {
		CloseClipboard();
		return true;
	}
	HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
	char* cbText = hMem ? (char*)GlobalLock(hMem) : nullptr;
	if (!cbText) {
		if (hMem) GlobalFree(hMem);
		CloseClipboard();
		return false;
	}
	memcpy(cbText, text.c_str(), text.size());
	cbText[text.size()] = 0;
	GlobalUnlock(hMem);
	bool result = SetClipboardData(CF_TEXT, hMem) != nullptr; // on success the clipboard owns the memory
	if (!result) GlobalFree(hMem);
	CloseClipboard();
	return result;
	#else
	return FALSE;
	#endif
}
class nvgt_file_dialog_info : public Poco::SynchronizedObject {
public:
	std::string data;
	bool failed = false;
	std::string error;
};
// SDL calls this on whichever thread the platform answers on: on Android the Java UI thread (onActivityResult), where the error's message
// box waited for a button that only that same thread could deliver, so the app stopped responding for good. The error is kept here, read
// on this thread since SDL keeps it per thread, and simple_file_dialog() shows it on the thread that opened the dialog.
void nvgt_file_dialog_callback(void* user, const char* const * files, int filter) {
	nvgt_file_dialog_info* fdi = reinterpret_cast<nvgt_file_dialog_info*>(user);
	try { // an exception can't go back through SDL's C code
		if (!files) {
			fdi->failed = true;
			const char* error = SDL_GetError();
			fdi->error = error ? error : "";
		} else if (*files) fdi->data = *files;
	} catch (...) {}
	fdi->notify();
}
enum simple_file_dialog_type {DIALOG_TYPE_OPEN, DIALOG_TYPE_SAVE, DIALOG_TYPE_FOLDER};
std::string simple_file_dialog(const std::string& filters, const std::string& default_location, simple_file_dialog_type type) {
	#ifdef __ANDROID__
	if (gettid() == getpid()) {
		// On Android's UI thread (a permission callback NVGT could start no thread for runs there, see xplatform.cpp), where the picker's
		// answer comes (SDLActivity.onActivityResult()): the wait below never ended, and the app stopped responding for good. It fails as a
		// picker that can't start does.
		alert("Open file error", "A file dialog can't be shown and waited for on Android's UI thread.");
		return "";
	}
	#endif
	// We need to parse the filters provided by the user. Format is name:extension_wildcard1;extension_wildcard2|name:ext1;ext2|etc files:etc
	Poco::StringTokenizer filterstrings(filters, "|");
	std::vector<SDL_DialogFileFilter> filter_objects;
	std::vector<std::string> filter_parts; // Welcome to low level programming/c++ communicating with c/Sam being dumb/whatever where we need to keep several null terminated string fragments in memory until this function returns, kinda wish SDL3 just did this parsing for us honestly.
	filter_parts.reserve(filterstrings.count() * 2); // avoid reallocation as items are added
	for (size_t i = 0; i < filterstrings.count(); i++) {
		if (filterstrings[i].find(":") == std::string::npos) continue; // Invalid filter, should we error here or something?
		SDL_DialogFileFilter& f = filter_objects.emplace_back();
		f.name = filter_parts.emplace_back(filterstrings[i].substr(0, filterstrings[i].rfind(":"))).c_str();
		f.pattern = filter_parts.emplace_back(filterstrings[i].substr(filterstrings[i].rfind(":") + 1)).c_str();
	}
	SDL_DialogFileFilter& end = filter_objects.emplace_back(); // Not doing this results in bogus filters at the end of the list in the dialog, I can see why at sdl_dialog_utils.c:62 and might open an issue on sdl's repo about it because either this or filter count, not both?
	end.name = nullptr;
	end.pattern = nullptr;
	nvgt_file_dialog_info fdi;
	SDL_Window* parent_window = window_thread_sdl_window();
#ifdef _WIN32
	parent_window = nullptr; // Passing nullptr for the parent window on Windows prevents the OS from attaching the background thread's input queue to the main thread's, And it seems to fix the extreme lag in the open and save as dialogs As the wait(5); doesn't effect the dialogs. 
#endif
	if (type == DIALOG_TYPE_OPEN) SDL_ShowOpenFileDialog(nvgt_file_dialog_callback, &fdi, parent_window, filter_objects.data(), filter_objects.size() - 1, default_location.empty() ? nullptr : default_location.c_str(), false);
	else if (type == DIALOG_TYPE_SAVE) SDL_ShowSaveFileDialog(nvgt_file_dialog_callback, &fdi, parent_window, filter_objects.data(), filter_objects.size() - 1, default_location.empty() ? nullptr : default_location.c_str());
	else if (type == DIALOG_TYPE_FOLDER) SDL_ShowOpenFolderDialog(nvgt_file_dialog_callback, &fdi, parent_window, default_location.empty() ? nullptr : default_location.c_str(), false);
	// Events are pumped by the thread that may (see wait()): on another one SDL_PumpEvents() handled the window's events away from its thread, as the window's own did.
	while (!fdi.tryWait(5)) {
		if (!window_thread_free()) continue;
		{
			pump_lock lock; // see ClipboardGetText()
			SDL_PumpEvents();
		}
		system_tray_run_deferred_callbacks(); // tray menu callbacks of this pump, see there
	}
	if (fdi.failed) alert("Open file error", fdi.error); // see nvgt_file_dialog_callback()
	return fdi.data;
}
std::string simple_file_open_dialog(const std::string& filters, const std::string& default_location) {
	return simple_file_dialog(filters, default_location, DIALOG_TYPE_OPEN);
}
std::string simple_file_save_dialog(const std::string& filters, const std::string& default_location) {
	return simple_file_dialog(filters, default_location, DIALOG_TYPE_SAVE);
}
std::string simple_folder_select_dialog(const std::string& default_location) {
	return simple_file_dialog("", default_location, DIALOG_TYPE_FOLDER);
}
bool urlopen(const std::string& url) {
	return SDL_OpenURL(url.c_str());
}
void next_keyboard_layout() {
	#ifdef _WIN32
	ActivateKeyboardLayout((HKL)HKL_NEXT, 0);
	#endif
}
static game_window* window_here(); // see there
std::string input_box(const std::string& title, const std::string& text, const std::string& default_value) {
	#ifdef _WIN32
	std::wstring titleU, textU, defaultU;
	Poco::UnicodeConverter::convert(title, titleU);
	Poco::UnicodeConverter::convert(text, textU);
	Poco::UnicodeConverter::convert(default_value, defaultU);
	std::wstring r = InputBox(titleU, textU, defaultU);
	if (r == L"\xff") {
		g_LastError = -12;
		return "";
	}
	std::string resultA;
	Poco::UnicodeConverter::convert(r, resultA);
	if (game_window* w = window_here()) w->raise();
	return resultA;
	#elif defined(__APPLE__)
	std::string r = apple_input_box(title, text, default_value, false, false);
	if (game_window* w = window_here()) w->raise();
	if (r == "\xff") {
		g_LastError = -12;
		return "";
	}
	return r;
	#elif defined(__ANDROID__)
	return android_input_box(title, text, default_value);
	#else
	return "";
	#endif
}
bool info_box(const std::string& title, const std::string& text, const std::string& value) {
	#ifdef _WIN32
	std::wstring titleU, textU, valueU;
	Poco::UnicodeConverter::convert(title, titleU);
	Poco::UnicodeConverter::convert(text, textU);
	Poco::UnicodeConverter::convert(value, valueU);
	return InfoBox(titleU, textU, valueU);
	#elif defined(__APPLE__)
	apple_input_box(title, text, value, false, false);
	return true;
	#elif defined(__ANDROID__)
	return android_info_box(title, text, value);
	#else
	return false;
	#endif
}

// The script's input_box() and info_box() take a uint64 flags parameter (message_box_flags), which none of the platform dialogs
// can show yet (the Windows input box, NSAlert/UIAlertController and the Android dialog take no icon or button order); the C++
// takes it so that the function matches its script declaration, and ignores it.
std::string script_input_box(const std::string& title, const std::string& text, const std::string& default_value, asQWORD flags) {
	return input_box(title, text, default_value);
}
bool script_info_box(const std::string& title, const std::string& text, const std::string& value, asQWORD flags) {
	return info_box(title, text, value);
}

// Every window object with a window of its own, under its lock. SDL_Quit() (destroy_window(), the end of the program) destroys every window, and a window the script made itself (game_window(...)) kept the freed pointer: a window made once SDL was back could get that address, and the old object then worked on it and, when let go of, destroyed it (the script's new window, or show_window()'s). game_windows_quit() closes them first.
static std::recursive_mutex& game_windows_mutex() {
	static auto* m = new std::recursive_mutex; // never destroyed: a window object can go late in the program's end
	return *m;
}
static std::unordered_set<game_window*>& game_windows() {
	static auto* s = new std::unordered_set<game_window*>;
	return *s;
}
// How many window objects have a window open, kept with game_windows() under its lock and read without it: whether a thread with a window
// processes SDL's events (wait(), refresh_window()), where SDL runs what is handed to its main thread, see game_window_open().
static std::atomic<size_t> g_game_windows_open{0};
bool game_window_open() {
	return g_game_windows_open.load() > 0;
}
#ifdef __ANDROID__
void android_permission_hand_overs_windowless(); // xplatform.cpp
#endif
// As the last window closes, after the count went to none, with the window lock held (game_window::close()): what was handed to the main thread
// for a window's event processing, which may not come any more, goes elsewhere, see android_permission_hand_overs_windowless().
static void game_windows_none_open() {
	#ifdef __ANDROID__
	android_permission_hand_overs_windowless();
	#endif
}
// Window objects let go of last on a thread other than the one that made them, with their window still open, kept for that thread to destroy (see game_window::on_thread()): SDL destroys a window, renderer or texture only on its own thread (on Windows, DestroyWindow() fails on any other one and the window stays on screen). game_windows_collect() destroys them at that thread's next wait() or refresh_window(), game_windows_quit() at the latest.
static std::vector<game_window*>& game_windows_deferred() {
	static auto* v = new std::vector<game_window*>;
	return *v;
}
void game_window::release() {
	if (asAtomicDec(_refcount) > 0) return;
	if (!on_thread()) {
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		if (_window) {
			game_windows_deferred().push_back(this);
			return;
		}
	}
	delete this;
}
void game_windows_collect() {
	std::vector<game_window*> mine;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		std::vector<game_window*>& deferred = game_windows_deferred();
		for (size_t i = 0; i < deferred.size();) {
			if (deferred[i]->on_thread() || !deferred[i]->get_sdl_window()) {
				mine.push_back(deferred[i]);
				deferred.erase(deferred.begin() + i);
			} else i++;
		}
	}
	for (game_window* w : mine) delete w;
	graphics_collect();
}
void game_windows_quit() {
	std::vector<game_window*> gone;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex()); // close() lets go of no script object, so no script code runs under it
		std::vector<game_window*> open(game_windows().begin(), game_windows().end());
		for (game_window* w : open) w->close();
		game_windows().clear();
		g_game_windows_open.store(0);
		gone.swap(game_windows_deferred()); // closed now
	}
	for (game_window* w : gone) delete w;
	graphics_collect(); // every window's renderers and textures let go of their SDL objects with it
}
// destroy_window() (InputQuitVideo()) closes the windows of the calling thread only. A window another script thread made (game_window(...),
// when no other thread's window was open) is that thread's to destroy: closed here, SDL_DestroyWindow() ran off its thread (on Windows
// DestroyWindow() fails there, so the window stayed on screen with SDL's data for it freed, which that thread's next event pumping handed
// to SDL's window procedure). Such windows stay open, and so does SDL's video subsystem, which would destroy every window as it went:
// this returns false while one is open, and InputQuitVideo() then leaves the subsystem up (to the next destroy_window() with none left
// open, or the program's end). Window objects of this thread that another let go of go now, as game_windows_collect() lets them.
bool game_windows_quit_own() {
	std::vector<game_window*> gone;
	bool others_open = false;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex()); // close() lets go of no script object, so no script code runs under it
		std::vector<game_window*> open(game_windows().begin(), game_windows().end());
		for (game_window* w : open) {
			if (w->on_thread()) w->close();
			else others_open = true;
		}
		std::vector<game_window*>& deferred = game_windows_deferred();
		for (size_t i = 0; i < deferred.size();) {
			if (deferred[i]->on_thread() || !deferred[i]->get_sdl_window()) {
				gone.push_back(deferred[i]);
				deferred.erase(deferred.begin() + i);
			} else i++;
		}
	}
	for (game_window* w : gone) delete w;
	graphics_collect();
	return !others_open;
}
// g_window when the calling thread made it, else null, as when there is none (see game_window::on_thread()). g_window is set and cleared under game_windows_mutex(), only by the thread that made it; that thread can go on using what this returns.
static game_window* window_here() {
	std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
	return g_window && g_window->on_thread() ? g_window.get() : nullptr;
}
// g_window with a reference of its own, on whatever thread, for the read-only queries (see game_window::window_state). The reference is added under the lock g_window is cleared under.
Poco::AutoPtr<game_window> game_window_ref() {
	std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
	return g_window;
}
SDL_Window* window_thread_sdl_window() {
	game_window* w = window_here();
	return w ? w->get_sdl_window() : nullptr;
}
bool window_thread_free() {
	std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
	return !g_window || g_window->on_thread();
}
bool sdl_window_on_this_thread(SDL_Window* window) {
	if (!window) return false;
	std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
	for (game_window* w : game_windows()) {
		if (w->get_sdl_window() == window) return w->on_thread();
	}
	return false;
}
static text_font* default_window_font() { // Gives a window something to draw text with out of the box, or null when the platform has no font to offer in which case the script can still set one.
	std::string path = platform_get_font();
	if (path.empty()) return nullptr;
	text_font* font = new text_font(path, 20);
	if (font->is_valid()) return font;
	font->release();
	return nullptr;
}
game_window::game_window(const std::string& title, unsigned int w, unsigned int h, unsigned int flags) : _window(nullptr), _owns_window(true), _native_window(nullptr), _thread(thread_current_thread_id()), _refcount(1) {
	if (Poco::Environment::os() == POCO_OS_LINUX) flags |= SDL_WINDOW_FULLSCREEN;
	{
		video_lock lock; // SDL's list of windows, which destroy_window() empties on another thread, see ClipboardGetText()
		_window = SDL_CreateWindow(title.c_str(), (int)w, (int)h, flags);
	}
	if (!_window) {
		update_state(); // a closed window's answers for other threads, see window_state
		return;
	}
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		game_windows().insert(this);
		g_game_windows_open.store(game_windows().size());
	}
	// The renderer is created lazily on first graphics use (see ensure_renderer). Creating it here
	// would make refresh_window present an empty frame every tick, which on Android holds the
	// SDL ActivityMutex across a blocking eglSwapBuffers and can cause input-dispatch ANRs.
	_font = default_window_font();
	if (!SDL_HasScreenKeyboardSupport()) SDL_StartTextInput(_window);
	SDL_PropertiesID props = SDL_GetWindowProperties(_window);
	#ifdef NATIVE_WINDOW_SDL_PROP
	_native_window = (native_window_t)SDL_GetPointerProperty(props, NATIVE_WINDOW_SDL_PROP, nullptr);
	#endif
	#ifdef __APPLE__
	// Not one made hidden (WINDOW_FLAG_HIDDEN), which was shown, raised and given VoiceOver's focus here all the same, unlike on every other
	// platform and as the documentation says: show_window() does that once the script shows it.
	if (!(flags & SDL_WINDOW_HIDDEN)) {
		SDL_ShowWindow(_window);
		SDL_RaiseWindow(_window);
		voice_over_window_created(this);
	}
	#endif
	update_state();
}
game_window::game_window(SDL_Window* window) : _window(window), _owns_window(false), _native_window(nullptr), _thread(thread_current_thread_id()), _refcount(1) {
	if (!_window) {
		update_state(); // a closed window's answers for other threads, see window_state
		return;
	}
	// Renderer created lazily on first graphics use; see ensure_renderer().
	_font = default_window_font();
	SDL_PropertiesID props = SDL_GetWindowProperties(_window);
	#ifdef NATIVE_WINDOW_SDL_PROP
	_native_window = (native_window_t)SDL_GetPointerProperty(props, NATIVE_WINDOW_SDL_PROP, nullptr);
	#endif
	update_state();
}
void game_window::update_state() {
	if (_window && !on_thread()) return; // see window_state; a closed window reads as one anywhere, below
	// The same calls the queries make on the window's thread, so that the answers are the same; with no window, SDL's answers for a null one.
	window_state s;
	SDL_Window* w = _window;
	s.title = from_cstr(SDL_GetWindowTitle(w));
	s.id = SDL_GetWindowID(w);
	s.flags = SDL_GetWindowFlags(w);
	s.pixel_density = SDL_GetWindowPixelDensity(w);
	s.display_scale = SDL_GetWindowDisplayScale(w);
	s.pixel_format = (unsigned int)SDL_GetWindowPixelFormat(w);
	s.keyboard_grab = SDL_GetWindowKeyboardGrab(w);
	s.mouse_grab = SDL_GetWindowMouseGrab(w);
	s.mouse_relative_mode = SDL_GetWindowRelativeMouseMode(w);
	s.opacity = SDL_GetWindowOpacity(w);
	s.position_ok = SDL_GetWindowPosition(w, &s.x, &s.y);
	s.size_ok = SDL_GetWindowSize(w, &s.w, &s.h);
	s.pixels_ok = SDL_GetWindowSizeInPixels(w, &s.pixel_w, &s.pixel_h);
	s.min_ok = SDL_GetWindowMinimumSize(w, &s.min_w, &s.min_h);
	s.max_ok = SDL_GetWindowMaximumSize(w, &s.max_w, &s.max_h);
	s.aspect_ok = SDL_GetWindowAspectRatio(w, &s.min_aspect, &s.max_aspect);
	s.borders_ok = SDL_GetWindowBordersSize(w, &s.top, &s.left, &s.bottom, &s.right);
	s.has_surface = SDL_WindowHasSurface(w);
	s.surface_vsync_ok = SDL_GetWindowSurfaceVSync(w, &s.surface_vsync);
	s.progress_state = (unsigned int)SDL_GetWindowProgressState(w);
	s.progress_value = SDL_GetWindowProgressValue(w);
	s.focused = w && w == SDL_GetKeyboardFocus();
	s.text_input_active = SDL_TextInputActive(w);
	s.screen_keyboard_shown = SDL_ScreenKeyboardShown(w);
	s.native_window = _native_window;
	std::lock_guard<std::mutex> lock(_state_mutex);
	_state = std::move(s);
}
bool game_window::get_position(int& x, int& y) const {
	x = y = 0;
	if (on_thread()) return SDL_GetWindowPosition(_window, &x, &y);
	window_state s = state();
	x = s.x;
	y = s.y;
	return s.position_ok;
}
bool game_window::get_size(int& w, int& h) const {
	w = h = 0;
	if (on_thread()) return SDL_GetWindowSize(_window, &w, &h);
	window_state s = state();
	w = s.w;
	h = s.h;
	return s.size_ok;
}
bool game_window::get_size_in_pixels(int& w, int& h) const {
	w = h = 0;
	if (on_thread()) return SDL_GetWindowSizeInPixels(_window, &w, &h);
	window_state s = state();
	w = s.pixel_w;
	h = s.pixel_h;
	return s.pixels_ok;
}
bool game_window::get_minimum_size(int& w, int& h) const {
	if (on_thread()) return SDL_GetWindowMinimumSize(_window, &w, &h);
	window_state s = state();
	w = s.min_w;
	h = s.min_h;
	return s.min_ok;
}
bool game_window::get_maximum_size(int& w, int& h) const {
	if (on_thread()) return SDL_GetWindowMaximumSize(_window, &w, &h);
	window_state s = state();
	w = s.max_w;
	h = s.max_h;
	return s.max_ok;
}
bool game_window::get_aspect_ratio(float& min_aspect, float& max_aspect) const {
	if (on_thread()) return SDL_GetWindowAspectRatio(_window, &min_aspect, &max_aspect);
	window_state s = state();
	min_aspect = s.min_aspect;
	max_aspect = s.max_aspect;
	return s.aspect_ok;
}
bool game_window::get_borders_size(int& top, int& left, int& bottom, int& right) const {
	if (on_thread()) return SDL_GetWindowBordersSize(_window, &top, &left, &bottom, &right);
	window_state s = state();
	top = s.top;
	left = s.left;
	bottom = s.bottom;
	right = s.right;
	return s.borders_ok;
}
bool game_window::get_surface_vsync(int& vsync) const {
	if (on_thread()) return SDL_GetWindowSurfaceVSync(_window, &vsync);
	window_state s = state();
	vsync = s.surface_vsync;
	return s.surface_vsync_ok;
}
// The windows the calling thread made: the one an event is for (by its id), or all of them for 0. See game_window::update_state().
static void update_window_states(SDL_WindowID id) {
	std::vector<Poco::AutoPtr<game_window>> mine;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		for (game_window* w : game_windows()) {
			if (!w->on_thread() || (id && SDL_GetWindowID(w->get_sdl_window()) != id)) continue;
			w->duplicate();
			mine.emplace_back(w, false);
		}
	}
	for (auto& w : mine) w->update_state();
}
game_window::~game_window() {
	close();
}
void game_window::close() {
	video_lock vlock; // SDL's list of windows, see the constructor; taken before game_windows_mutex() wherever both are
	std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
	const bool was_open = game_windows().erase(this) != 0;
	g_game_windows_open.store(game_windows().size());
	if (was_open && game_windows().empty()) game_windows_none_open(); // game_windows_quit() closes each, the last one here
	_font = nullptr;
	_renderer = nullptr;
	if (_owns_window && _window) {
		graphics_renderer::window_closing(_window); // a renderer the script still holds lets go of what SDL frees with the window, see there
		SDL_DestroyWindow(_window);
	}
	_window = nullptr;
	_native_window = nullptr;
	update_state(); // a closed window's, on any thread
}
graphics_renderer* game_window::ensure_renderer() {
	// Create the SDL renderer the first time graphics are actually drawn. Until then get_renderer()
	// stays null so refresh_window's per-frame present() (via peek_renderer) is skipped entirely,
	// which is what keeps audio-only games off the Android eglSwapBuffers/ActivityMutex ANR path.
	if (!on_thread()) return nullptr; // see on_thread()
	if (!_renderer && _window) {
		_renderer = new graphics_renderer(this);
		update_state(); // a renderer can give the window a surface
	}
	return _renderer.get();
}
bool game_window::clear(unsigned int r, unsigned int g, unsigned int b) {
	if (!ensure_renderer()) return false;
	_renderer->set_draw_color(r, g, b, 255);
	return _renderer->clear();
}
void game_window::draw_text(const std::string& text, float x, float y, unsigned int r, unsigned int g, unsigned int b) {
	if (!ensure_renderer() || !_font || text.empty()) return;
	Poco::AutoPtr<graphic> surf(_font->render_text_blended(text, r, g, b));
	if (surf && surf->is_valid()) _renderer->render_graphic(surf.get(), x, y);
}
uint64_t game_window::measure_text(const std::string& text) const {
	if (!on_thread() || !_font) return 0;
	int w = 0, h = 0;
	_font->get_string_size(text, w, h);
	return ((uint64_t)w << 32) | (uint32_t)h;
}
void game_window::draw_text_wrapped(const std::string& text, float x, float y, int wrap_width, unsigned int r, unsigned int g, unsigned int b) {
	if (!ensure_renderer() || !_font || text.empty()) return;
	Poco::AutoPtr<graphic> surf(_font->render_text_blended_wrapped(text, wrap_width, r, g, b));
	if (surf && surf->is_valid()) _renderer->render_graphic(surf.get(), x, y);
}
uint64_t game_window::measure_text_wrapped(const std::string& text, int wrap_width) const {
	if (!on_thread() || !_font) return 0;
	int w = 0, h = 0;
	_font->get_string_size_wrapped(text, wrap_width, w, h);
	return ((uint64_t)w << 32) | (uint32_t)h;
}
void game_window::draw_rect(float x, float y, float w, float h, unsigned int r, unsigned int g, unsigned int b, bool filled) {
	if (!ensure_renderer()) return;
	_renderer->set_draw_color(r, g, b, 255);
	if (filled) _renderer->fill_rect(x, y, w, h);
	else _renderer->draw_rect(x, y, w, h);
}
void game_window::draw_line(float x1, float y1, float x2, float y2, unsigned int r, unsigned int g, unsigned int b) {
	if (!ensure_renderer()) return;
	_renderer->set_draw_color(r, g, b, 255);
	_renderer->draw_line(x1, y1, x2, y2);
}
void game_window::draw_circle(float cx, float cy, int radius, unsigned int r, unsigned int g, unsigned int b, bool filled) {
	if (!ensure_renderer()) return;
	_renderer->set_draw_color(r, g, b, 255);
	SDL_Renderer* rend = _renderer->get_renderer();
	if (!rend) return;
	bool drew = false;
	// The walk below takes a step per pixel of the radius, each with up to 8 draw calls queued: a radius of 2^31 - 1 never ended, and the queue
	// grew past the memory there was, and its arithmetic overflowed an int from 2^30. Nothing past 16384 pixels from the origin can be seen at
	// any usual scale, so a larger circle draws only the rows (and, for an outline, the columns) within that, each from a square root.
	const double limit = 16384;
	if (radius > limit) {
		const double rr = double(radius) * radius;
		for (double y = std::ceil(std::max(double(cy) - radius, -limit)); y <= std::min(double(cy) + radius, limit); y++) {
			double dy = y - cy, hw = std::sqrt(std::max(rr - dy * dy, 0.0));
			if (filled) drew |= SDL_RenderLine(rend, float(cx - hw), float(y), float(cx + hw), float(y));
			else {
				drew |= SDL_RenderPoint(rend, float(cx - hw), float(y));
				drew |= SDL_RenderPoint(rend, float(cx + hw), float(y));
			}
		}
		if (!filled) {
			for (double x = std::ceil(std::max(double(cx) - radius, -limit)); x <= std::min(double(cx) + radius, limit); x++) {
				double dx = x - cx, hh = std::sqrt(std::max(rr - dx * dx, 0.0));
				drew |= SDL_RenderPoint(rend, float(x), float(cy - hh));
				drew |= SDL_RenderPoint(rend, float(x), float(cy + hh));
			}
		}
		if (drew) _renderer->mark_dirty();
		return;
	}
	int offsetx = 0, offsety = radius, d = radius - 1, status = 0;
	while (offsety >= offsetx) {
		if (filled) {
			drew |= SDL_RenderLine(rend, cx - offsety, cy + offsetx, cx + offsety, cy + offsetx);
			drew |= SDL_RenderLine(rend, cx - offsetx, cy + offsety, cx + offsetx, cy + offsety);
			drew |= SDL_RenderLine(rend, cx - offsetx, cy - offsety, cx + offsetx, cy - offsety);
			drew |= SDL_RenderLine(rend, cx - offsety, cy - offsetx, cx + offsety, cy - offsetx);
		} else {
			drew |= SDL_RenderPoint(rend, cx + offsetx, cy + offsety);
			drew |= SDL_RenderPoint(rend, cx + offsety, cy + offsetx);
			drew |= SDL_RenderPoint(rend, cx - offsetx, cy + offsety);
			drew |= SDL_RenderPoint(rend, cx - offsety, cy + offsetx);
			drew |= SDL_RenderPoint(rend, cx + offsetx, cy - offsety);
			drew |= SDL_RenderPoint(rend, cx + offsety, cy - offsetx);
			drew |= SDL_RenderPoint(rend, cx - offsetx, cy - offsety);
			drew |= SDL_RenderPoint(rend, cx - offsety, cy - offsetx);
		}
		if (status >= 2 * offsetx) { status -= 2 * offsetx + 1; offsetx++; }
		else if (d < 2 * radius) { status += 2 * offsety - 1; offsety--; }
		else { status -= 2 * (offsetx - offsety + 1); offsety--; offsetx++; }
	}
	if (drew) _renderer->mark_dirty();
}
void game_window::draw_menu(CScriptArray* items, float x, float y) {
	if (!ensure_renderer() || !_font || !items) return;
	int w = 0, h = 0;
	_font->get_string_size("A", w, h);
	float line_height = (float)(h + 10);
	float current_y = y;
	for (unsigned int i = 0; i < items->GetSize(); i++) {
		std::string item = *(std::string*)items->At(i);
		bool selected = !item.empty() && item[0] == '*';
		if (selected) item = item.substr(1);
		_font->get_string_size(item, w, h);
		float text_x = x - (float)(w / 2);
		if (selected) {
			draw_rect(text_x - 10, current_y, (float)(w + 20), line_height, 50, 50, 50, true);
			draw_text(item, text_x, current_y + 5, 255, 255, 0);
		} else {
			draw_text(item, text_x, current_y + 5, 200, 200, 200);
		}
		current_y += line_height;
	}
}

Poco::AutoPtr<game_window> g_window; // set and cleared under game_windows_mutex(), see window_here()
static bool system_tray_on_this_thread(); // Whether a live system_tray was made by the calling thread: wait() keeps pumping events for its menu even with no window shown.
static void system_tray_collect(); // Trays let go of on other threads, destroyed by wait() on a main thread that doesn't pump events, see there.

static std::vector<SDL_Event> post_events; // holds events that should be processed after the next wait() call.
bool set_application_name(const std::string& name) {
	return SDL_SetHintWithPriority(SDL_HINT_APP_NAME, name.c_str(), SDL_HINT_OVERRIDE);
}
game_window* ShowNVGTWindow(const std::string& window_title, unsigned int flags) {
	game_window* shown;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		if (g_window && !g_window->on_thread()) return nullptr; // another thread's window, see game_window::on_thread()
		shown = g_window.get();
	}
	if (shown) {
		shown->set_title(window_title);
		if (shown->get_flags() & SDL_WINDOW_HIDDEN) {
			shown->show();
			shown->raise();
			#ifdef __APPLE__
			voice_over_window_created(shown); // as for a window made shown, see the game_window constructor
			#endif
		}
		shown->duplicate();
		return shown;
	}
	{
		video_lock lock; // see ClipboardGetText()
		InputInit();
	}
	TTF_Init();
	Poco::AutoPtr<game_window> made(new game_window(window_title, 640, 640, flags));
	if (!made->get_sdl_window()) {
		TTF_Quit();
		return nullptr;
	}
	bool set = false;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		if (!g_window) {
			g_window = made;
			set = true;
		}
	}
	if (!set) { // another thread showed its window meanwhile: this one goes with made
		TTF_Quit();
		return nullptr;
	}
	ApplyMouseRelativeMode(); // the mode the script asked for before there was a window
	#ifdef __APPLE__
	voice_over_game_window(made.get());
	#endif
	made->duplicate();
	return made.get();
}
static bool destroy_game_window(game_window* w) {
	video_lock lock; // see ClipboardGetText()
	#ifdef __APPLE__
	voice_over_game_window(nullptr);
	#endif
	// The window must be gone before InputQuitVideo() quits SDL's video subsystem (as before SDL_Quit at the program's end): SDL_VideoQuit destroys the event queue
	// (and its mutex) before it destroys any surviving windows, while Android's JNI input callbacks
	// keep posting events for as long as the window exists. Quitting SDL with a live window lets a
	// key press on the Java UI thread lock that just-destroyed mutex and deadlock against
	// Android_ActivityMutex (input-dispatch ANR). This order also keeps ~game_window from passing a
	// stale SDL_Window to SDL_DestroyWindow after SDL_VideoQuit. The SDL window is destroyed here even when the script still holds the
	// game_window show_window() returned: letting go of g_window alone left it alive through SDL_VideoQuit (the deadlock above), and the
	// held object destroyed it later, possibly after show_window() had made a new window at the same address, which it then destroyed.
	// The held object stays valid, with no window: its methods fail as SDL's do for a null window.
	w->close();
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		g_window = nullptr;
	}
	InputQuitVideo();
	TTF_Quit();
	return true;
}
bool DestroyNVGTWindow() {
	game_window* w = window_here();
	if (!w) return false; // none, or another thread's (see game_window::on_thread())
	return destroy_game_window(w);
}
// The program's end (nvgt.cpp's uninitialize()) destroys the window whichever thread made it, before SDL quits (see destroy_game_window()), after the script has ended. exit() is no sign of that: it sets g_shutting_down while script threads still run.
bool DestroyNVGTWindowAtExit() {
	game_window* w;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		w = g_window.get();
	}
	if (!w) return false;
	return destroy_game_window(w);
}
bool HideNVGTWindow() {
	game_window* w = window_here();
	if (!w) return false;
	w->hide();
	return true;
}
bool FocusNVGTWindow() {
	game_window* w = window_here();
	if (!w) return false;
	w->raise();
	return true;
}
// The read-only queries below answer on any thread, see game_window::window_state.
bool WindowIsFocused() {
#ifdef __ANDROID__
	return android_is_window_active();
#else
	Poco::AutoPtr<game_window> w = game_window_ref();
	return w && w->is_focused();
#endif
}
bool WindowIsHidden() {
	Poco::AutoPtr<game_window> w = game_window_ref();
	return w && (w->get_flags() & SDL_WINDOW_HIDDEN) != 0;
}
bool set_window_fullscreen(bool fullscreen) {
	game_window* w = window_here();
	return w && w->set_fullscreen(fullscreen);
}
int get_window_width() {
	Poco::AutoPtr<game_window> win = game_window_ref();
	if (!win) return 0;
	int w, h;
	win->get_size(w, h);
	return w;
}
int get_window_height() {
	Poco::AutoPtr<game_window> win = game_window_ref();
	if (!win) return 0;
	int w, h;
	win->get_size(w, h);
	return h;
}
std::string get_window_text() {
	Poco::AutoPtr<game_window> w = game_window_ref();
	return w ? w->get_title() : "";
}
// Returned as the script's uint64: as a void*, a 32-bit target returned 4 bytes and the script read the other 4 from whatever the
// function left in the register next to them.
asQWORD get_window_os_handle() {
	Poco::AutoPtr<game_window> w = game_window_ref();
	return w ? asQWORD(uintptr_t(reinterpret_cast<void*>(w->get_native_window()))) : 0;
}
// The reference is added under the lock g_window is cleared under: as a game_window@+ return, AngelScript added it after this returned, when the window thread could have let go of the object meanwhile. On another thread than the window's, the object's read-only queries answer from what the window's thread last saw and the rest act as on a closed window (see game_window::on_thread()).
game_window* get_window() {
	return game_window_ref().duplicate();
}
void handle_sdl_event(SDL_Event* evt) {
	// What the read-only queries answer on other threads follows the window's events, see game_window::window_state.
	if (evt->type >= SDL_EVENT_WINDOW_FIRST && evt->type <= SDL_EVENT_WINDOW_LAST) update_window_states(evt->window.windowID);
	else if ((evt->type >= SDL_EVENT_DISPLAY_FIRST && evt->type <= SDL_EVENT_DISPLAY_LAST) || evt->type == SDL_EVENT_SCREEN_KEYBOARD_SHOWN || evt->type == SDL_EVENT_SCREEN_KEYBOARD_HIDDEN) update_window_states(0);
	if (InputEvent(evt)) return;
	else if (evt->type == SDL_EVENT_WINDOW_FOCUS_LOST) lost_window_focus();
	else if (evt->type == SDL_EVENT_WINDOW_FOCUS_GAINED) regained_window_focus();
}
static bool system_tray_deferred_pending(); // see system_tray_deferred()
// SDL_PollEvent() pumps events as it begins a poll cycle (no sentinel event of its own in SDL's queue), queueing a sentinel behind what the
// pump queued, and answers false once it reaches the sentinel, which ends the cycle. The cycles this thread's refresh_window() loops have
// ended (each polls until SDL answers false): a loop's next poll begins a new cycle once a loop in an event's handling or in a tray menu
// callback (wait() in it) has ended the one it was in, see refresh_window().
static thread_local unsigned poll_cycles_ended = 0;
// The event SDL_PollEvent() gave refresh_window() as the tray menu callbacks of the event processing it made wait to run (see
// system_tray_deferred()), when a poll pumped events that refresh_window() didn't foresee (see there): kept here while they run, for the
// next refresh_window() of this thread to handle first. A callback that runs an event loop of its own (wait()) so handles it, and the events
// after it, as it did when it ran inside that processing, before SDL_PollEvent() gave the event; otherwise the refresh_window() that polled
// it takes it back and handles it after them, as before.
static thread_local bool polled_event_kept = false;
static thread_local SDL_Event polled_event;
// sdl_events_quits_here() as the event was kept. A callback that quits SDL's events (destroy_window() with no other subsystem using them)
// had the event, still in SDL's queue while the callback ran inside SDL's processing, emptied out with the rest (SDL_StopEventLoop()), so
// it was never handled; one kept here through such a quit goes the same way, unhandled.
static thread_local unsigned polled_event_quits = 0;
void refresh_window() {
	anticheat_check();
	// Only the thread that showed the window handles its events and draws to it, as wait() already has it. Called on another thread (a
	// script thread's loop, an async call), SDL_PumpEvents() and the renderer's present() ran away from the thread SDL's video and the
	// renderer belong to, and the events were handled into the input state (g_UserInput, the key arrays) and post_events at the same
	// time as the window thread's own wait() handled others there, which no lock guards.
	game_window* win;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		if (g_window && !g_window->on_thread()) return;
		win = g_window.get(); // the window stays, as only this thread clears g_window
	}
	game_windows_collect();
	#ifdef _WIN32
	process_keyhook_commands();
	#endif
	{
		pump_lock lock; // see ClipboardGetText()
		SDL_PumpEvents();
	}
	system_tray_run_deferred_callbacks(); // tray menu callbacks of this pump, see there
	update_joysticks(); // Update all active joystick instances
	// peek_renderer (non-creating): only present once graphics have actually been drawn, so audio-only
	// games never enter Android's eglSwapBuffers-under-ActivityMutex path. Using get_renderer() here
	// would lazily create the renderer and defeat the purpose. Desktop Linux is the exception: Wayland
	// shows a window only after its first buffer, so there even an audio-only game needs that one frame.
	if (win && !(win->get_flags() & SDL_WINDOW_HIDDEN)) {
		#if defined(__linux__) && !defined(__ANDROID__)
		graphics_renderer* renderer = win->get_renderer();
		#else
		graphics_renderer* renderer = win->peek_renderer();
		#endif
		if (renderer && renderer->is_valid()) {
			// Wayland needs one buffer before a new window appears. Let existing drawing be that first frame.
			if (!renderer->has_presented() && !renderer->has_pending_frame()) win->clear(0, 0, 0);
			if (renderer->has_pending_frame()) {
				#ifdef __APPLE__
				apple_wait_for_display_refresh(); // Keeps answering VoiceOver instead of blocking in present, see apple.mm.
				#endif
				renderer->present();
			}
		}
	} else if (win) {
		// A hidden window isn't presented, and SDL keeps every drawing command queued until its renderer presents or flushes: a script
		// drawing while its window was hidden (hide_window() with the game loop going on, a window made hidden) grew SDL's queue by
		// every frame's drawing for as long as it stayed hidden, until the program ran out of memory (an outlined circle of radius 3000
		// is about 17000 queued points). The commands are carried out each frame instead, on the window's back buffer, which shows
		// nothing; the frame is still presented once the window is shown.
		graphics_renderer* renderer = win->peek_renderer();
		if (renderer && renderer->is_valid() && renderer->has_pending_frame()) renderer->flush();
	}
	SDL_Event evt;
	std::unordered_set<int> keys_pressed_this_frame;
	// Whether the next poll begins a poll cycle, and so pumps events (see poll_cycles_ended), while this thread has a tray, whose menu callbacks
	// SDL calls in that pump: the loop's first poll does, as nothing on this thread leaves a cycle open, and so does one after a loop of an
	// event's handling or of a callback ended the cycle, or SDL's events quit. Should a poll pump that isn't foreseen so (a tray made meanwhile),
	// polled_event_kept takes over.
	bool cycle_start = system_tray_on_this_thread();
	for (;;) {
		bool polled;
		const unsigned cycles_ended = poll_cycles_ended, quits = sdl_events_quits_here();
		auto cycle_ended = [&]() { return poll_cycles_ended != cycles_ended || sdl_events_quits_here() != quits; }; // since this iteration began
		if (polled_event_kept) { // see there
			polled_event_kept = false;
			if (quits != polled_event_quits) { // gone with SDL's queue, see polled_event_quits
				cycle_start = system_tray_on_this_thread();
				continue;
			}
			evt = polled_event;
			polled = true;
		} else if (cycle_start) {
			// The poll that pumps events, in which SDL calls the tray menu callbacks that wait to run (see system_tray_deferred()): it only asks
			// whether there is an event, and leaves it in SDL's queue while they run before it is handled, as it was while they ran inside that
			// processing, so that what they do to the queue reaches it as it did (SDL empties the queue as its events quit, drops queued mouse
			// motion as relative mouse mode changes, and a window's older moves and resizes as a newer one comes). The next poll takes it.
			{
				pump_lock lock; // see ClipboardGetText()
				polled = SDL_PollEvent(nullptr);
			}
			if (!polled) poll_cycles_ended++;
			system_tray_run_deferred_callbacks(); // tray menu callbacks of this pump, see there
			if (!polled) break;
			cycle_start = cycle_ended() && system_tray_on_this_thread(); // a callback's loop, or quit, ended it: see cycle_start
			continue;
		} else {
			{
				pump_lock lock; // see ClipboardGetText(); SDL_PollEvent() pumps events when it begins a poll cycle
				polled = SDL_PollEvent(&evt);
			}
			if (system_tray_deferred_pending()) {
				// The tray menu callbacks of event processing SDL_PollEvent() made unforeseen (see cycle_start) run before its event is
				// handled, as they did; one that handles events itself (wait() in it) handles it first, see polled_event_kept.
				polled_event_kept = polled;
				if (polled) {
					polled_event = evt;
					polled_event_quits = sdl_events_quits_here();
				}
				system_tray_run_deferred_callbacks();
				cycle_start = cycle_ended() && system_tray_on_this_thread();
				if (polled && !polled_event_kept) continue; // handled by such a callback
				polled_event_kept = false;
				if (polled && sdl_events_quits_here() != polled_event_quits) continue; // gone with SDL's queue, see polled_event_quits
			}
		}
		if (!polled) {
			poll_cycles_ended++;
			break;
		}
		bool evt_handled = false;
		// If a key_down and then a key_up from the same key gets received in one frame, we need to move the key_up to the next frame to make sure that nvgt code can detect the keydown between calls to wait.
		if (evt.type == SDL_EVENT_KEY_DOWN) keys_pressed_this_frame.insert(evt.key.scancode);
		else if (evt.type == SDL_EVENT_KEY_UP && keys_pressed_this_frame.find(evt.key.scancode) != keys_pressed_this_frame.end()) {
			evt_handled = true;
			post_events.push_back(evt);
		}
		if (!evt_handled) handle_sdl_event(&evt);
		if (cycle_ended()) cycle_start = system_tray_on_this_thread(); // see there
	}
	if (post_events.size() > 0) {
		for (SDL_Event& e : post_events)
			SDL_PushEvent(&e);
		post_events.clear();
	}
}
bool thread_is_main(); // threading.cpp
bool script_thread_aborting(); // threading.cpp: what this script thread executes is being aborted, as the script is over
void wait(int ms) {
	anticheat_check();
	// exit() called on a script thread meanwhile ends the main thread's wait, after which its abort takes effect: the program went on until a wait(60000) was over.
	bool main = thread_is_main();
	asPWORD exits = script_exit_count();
	// The slices below are counted against when the wait ends: subtracting each slice's 25 ms let every sleep's overshoot (a Windows
	// sleep of 25 ms is often 31) add up, so wait(1000) lasted 1100 to 1300 ms.
	const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms > 0 ? ms : 0);
	auto slice = [&until]() { // what is left, rounded up to a whole millisecond: rounded down, wait(1) slept nothing
		long long left = std::chrono::duration_cast<std::chrono::microseconds>(until - std::chrono::steady_clock::now()).count();
		if (left <= 0) return 0;
		left = (left + 999) / 1000;
		return int(left > 25 ? 25 : left);
	};
	bool have_window, mine;
	{
		std::lock_guard<std::recursive_mutex> lock(game_windows_mutex());
		have_window = !g_window.isNull();
		mine = have_window && g_window->on_thread();
	}
	// With no window at all, a system_tray this thread made still needs its events pumped (its menu's). With another thread's window
	// open, pumping is that thread's, see pump_lock.
	if (!mine && (have_window || !system_tray_on_this_thread())) {
		game_windows_collect(); // window objects this thread made and another let go of, see there
		system_tray_collect();
		// Mode 2 collects every wait() cycle on the main thread, as the documentation has it, with or without a window: without one
		// wait() only slept, so a console script (or one before show_window()) waiting in a loop never had NVGT's steps run, and
		// cyclic garbage made before the loop stayed until AngelScript's own steps ran as more objects were made.
		if (!have_window && main) {
			if (ms >= 0) do { // a negative time does nothing, as before
				if (g_GCMode == 2)
					garbage_collect_action();
				Poco::Thread::sleep(slice());
				system_tray_collect(); // one let go of meanwhile
			} while (slice() > 0 && script_exit_count() == exits);
			return;
		}
		// In slices that see exit() on the main thread and the end of the script on a script thread, as the waits in threading.cpp do: the
		// whole time was slept, so a wait() on the main thread while a script thread's window was open went on for all of it after exit()
		// had been called, and one on a script thread kept running past the script's end, which script_threads_stop() waits for only a
		// quarter of a second, and the engine was then kept.
		for (int MS = slice(); MS > 0; MS = slice()) {
			Poco::Thread::sleep(MS);
			if (main ? script_exit_count() != exits : script_thread_aborting()) break;
		}
		return;
	}
	if (ms >= 0) do { // a negative time only refreshes the window, as before
		int MS = slice();
		if (g_GCMode == 2)
			garbage_collect_action();
		#ifdef __APPLE__
		apple_run_loop_sleep(MS); // Sleeps inside the run loop so VoiceOver is still answered, see apple.mm.
		#else
		Poco::Thread::sleep(MS);
		#endif
		{
			pump_lock lock; // see ClipboardGetText()
			SDL_PumpEvents();
		}
		system_tray_run_deferred_callbacks(); // tray menu callbacks of this pump, see there
	} while (slice() > 0 && (main ? script_exit_count() == exits : !script_thread_aborting())); // see above
	refresh_window();
}

// The following function contributed to NVGT by silak
uint64_t idle_ticks() {
	#ifdef _WIN32
	LASTINPUTINFO lii = { sizeof(LASTINPUTINFO) };
	GetLastInputInfo(&lii);
	DWORD currentTick = GetTickCount();
	return (currentTick - lii.dwTime);
	#elif __APPLE__
	io_iterator_t iter;
	io_registry_entry_t entry;
	CFMutableDictionaryRef matching = IOServiceMatching("IOHIDSystem");
	if (!matching) return -1;
	kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iter);
	if (kr != KERN_SUCCESS) return -1;
	entry = IOIteratorNext(iter);
	IOObjectRelease(iter);
	if (entry) {
		CFNumberRef obj = (CFNumberRef)IORegistryEntryCreateCFProperty(entry, CFSTR("HIDIdleTime"), kCFAllocatorDefault, 0);
		if (obj) {
			int64_t idleTimeNanoSeconds = 0;
			CFNumberGetValue(obj, kCFNumberSInt64Type, &idleTimeNanoSeconds);
			CFRelease(obj);
			IOObjectRelease(entry); // let go of on this path too: each call that read the idle time leaked the registry entry (a Mach port)
			return idleTimeNanoSeconds / 1000000;
		}
		IOObjectRelease(entry);
	}
	return -1;
	#else
	/* Probably switch this to use dlopen instead of direct linkage at least until we can verify that it safely does not compromise portability.
	Display* dpy = XOpenDisplay(NULL);
	if (!dpy) return -1;
	XScreenSaverInfo info;
	XScreenSaverQueryInfo(dpy, DefaultRootWindow(dpy), &info);
	uint64_t idleTime = info.idle;
	XCloseDisplay(dpy);
	return idleTime;
	*/
	return 0; // currently unsupported
	#endif
}

bool is_console_available() {
	#if defined (_WIN32)
	return Poco::Util::Application::instance().config().hasOption("application.gui") ? GetConsoleWindow() != nullptr : true;
	#else
	return Poco::Util::Application::instance().config().hasOption("application.gui")? isatty(fileno(stdin)) || isatty(fileno(stdout)) || isatty(fileno(stderr)) : true;
	#endif
}

bool sdl_set_hint(const std::string& hint, const std::string& value, int priority) {
	return SDL_SetHintWithPriority(hint.c_str(), value.c_str(), SDL_HintPriority(priority));
}
std::string sdl_get_hint(const std::string& hint) {
	return from_cstr(SDL_GetHint(hint.c_str()));
}

// A script thread other than the window's gets a closed window while another thread's window is open, as show_window() returns null
// there (see game_window::on_thread()): its window was made on that thread, whose events nobody handled, and the window thread's
// destroy_window() then destroyed it from the wrong thread with every other window (on Windows DestroyWindow() fails there, leaving a
// window whose SDL data was freed).
static game_window* game_window_factory(const std::string& title, unsigned int w, unsigned int h, unsigned int flags) {
	if (!window_thread_free()) return new game_window(nullptr);
	return new game_window(title, w, h, flags);
}

// The tray wrappers are garbage-collected types. The collector reads their references (enum_references) on a thread of its own with garbage_collect_mode 3 while the script's thread changes them, so the reference fields change and are read under this lock, which is never held while script code runs. It also guards the entry registry below.
static std::recursive_mutex& system_tray_gc_mutex() {
	alignas(std::recursive_mutex) static unsigned char storage[sizeof(std::recursive_mutex)]; // never destroyed: a wrapper can go late in the program's end; not on the heap, as made first there with no memory left the bad_alloc ended the program
	static std::recursive_mutex* m = new (storage) std::recursive_mutex;
	return *m;
}
static asITypeInfo* g_system_tray_type = nullptr, *g_system_tray_menu_type = nullptr, *g_system_tray_menu_item_type = nullptr;
static void system_tray_gc_notify(void* obj, asITypeInfo* type) {
	if (obj && type) type->GetEngine()->NotifyGarbageCollectorOfNewObject(obj, type);
}
// SDL calls an entry's callback with the entry; the item is looked up here rather than given to SDL as the callback's userdata. The collector frees the members of a cycle one step at a time, so an item could be freed while its tray, still on screen, kept calling into it on a click until the tray went too.
static std::unordered_map<SDL_TrayEntry*, system_tray_menu_item*>& system_tray_items() {
	static auto* items = new std::unordered_map<SDL_TrayEntry*, system_tray_menu_item*>;
	return *items;
}
// SDL's tray functions are for the thread that made the tray (the main thread); the collector, or a script thread letting go of the last handle, can free the wrapper on another one, which hands the tray to the main thread. Handed over with SDL_RunOnMainThread() alone, a tray whose hand-over was still queued when SDL's events quit (destroy_window() quits SDL's video and with it the events, unless joysticks keep them up) was dropped by SDL: it stayed on screen, its menu still answering clicks, and SDL counted it as a tray that keeps the program going when the last window closes, until SDL_Quit() freed every tray at the program's end. Such a tray is now listed here first, under system_tray_gc_mutex() in the same hold of it that takes the tray from its wrapper, and the main thread destroys whatever is listed: when the hand-over runs, as before, and in system_tray_quit(), before SDL's video goes, with the trays still on their wrappers.
static std::vector<SDL_Tray*>& system_tray_pending() {
	static auto* trays = new std::vector<SDL_Tray*>;
	return *trays;
}
static void system_tray_destroy_pending() {
	std::vector<SDL_Tray*> trays;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		trays.swap(system_tray_pending());
	}
	for (SDL_Tray* tray : trays) SDL_DestroyTray(tray);
}
static void SDLCALL system_tray_destroy_pending_on_main_thread(void* unused) { system_tray_destroy_pending(); }
static void SDLCALL system_tray_destroy_on_main_thread(void* tray) { SDL_DestroyTray(static_cast<SDL_Tray*>(tray)); }
// In the hold of system_tray_gc_mutex() that took the tray from its wrapper: lists it for the main thread, unless this is that thread. False also with no memory to list it, which hands it over alone, as before.
static bool system_tray_list_for_main_thread(SDL_Tray* tray) {
	if (!tray || SDL_IsMainThread()) return false;
	try {
		system_tray_pending().push_back(tray);
	} catch (...) {
		return false;
	}
	return true;
}
// After that hold. A listed tray goes when the main thread runs the hand-over (at its next event processing; at once where it is when SDL's events aren't up, as before); when SDL refuses the hand-over (its events are quitting) or has no memory for it, here at once, as before, unless the main thread has taken it meanwhile.
static void system_tray_destroy(SDL_Tray* tray, bool listed) {
	if (!tray) return;
	if (!listed) {
		if (SDL_IsMainThread() || !SDL_RunOnMainThread(system_tray_destroy_on_main_thread, tray, false)) SDL_DestroyTray(tray);
		return;
	}
	if (SDL_RunOnMainThread(system_tray_destroy_pending_on_main_thread, nullptr, false)) return;
	bool here = false;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		std::vector<SDL_Tray*>& pending = system_tray_pending();
		auto found = std::find(pending.begin(), pending.end(), tray);
		if (found != pending.end()) {
			pending.erase(found);
			here = true;
		}
	}
	if (here) SDL_DestroyTray(tray);
}

// SDL calls a tray menu item's callback as the thread that made the tray (the main thread) processes events, which, outside Android, it
// does with the video lock held (pump_lock, see ClipboardGetText()), so the script's callback ran with that lock held: a callback that
// waited for another script thread which then needed the lock (a clipboard call on Linux and macOS, show_window(), a window of its own,
// destroy_window()) waited for good, and so did that thread. Such a callback now runs right after that event processing, once the lock
// is let go of (system_tray_run_deferred_callbacks(), called after each place that processes events), in the order SDL called them and
// before the events of that processing are handled, as before; one SDL calls without the lock held (macOS's run loop in wait()) runs at
// once, as before. Each holds a reference to its item meanwhile. This thread's only.
static std::vector<system_tray_menu_item*>& system_tray_deferred() {
	static thread_local std::vector<system_tray_menu_item*> deferred;
	return deferred;
}
static bool system_tray_deferred_pending() {
	return !system_tray_deferred().empty();
}
void system_tray_run_deferred_callbacks() {
	if (system_tray_deferred().empty() || video_lock_held_here()) return; // never under the lock, see above: left to the next call
	// Taken out before any of them runs: one that processes events (wait() in it) runs the callbacks of that processing, as a callback
	// called inside SDL's event processing did, and those taken here run after it, in order, as SDL called them after it returned.
	std::vector<system_tray_menu_item*> due;
	due.swap(system_tray_deferred());
	for (system_tray_menu_item* item : due) {
		item->invoke_callback();
		item->release();
	}
}

// system_tray_menu_item implementation
static void SDLCALL tray_entry_sdl_callback(void* userdata, SDL_TrayEntry* entry) {
	system_tray_menu_item* item = nullptr;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		auto found = system_tray_items().find(entry);
		if (found != system_tray_items().end()) {
			asILockableSharedBool* dead = found->second->get_weakref_flag(); // see there
			if (dead) dead->Lock();
			if (!dead || !dead->Get()) {
				item = found->second;
				item->duplicate(); // no other lock is taken while the flag is held, see the collector's MarkWeakRefsOfGarbageDead
			}
			if (dead) dead->Unlock();
		}
	}
	if (!item) return;
	if (video_lock_held_here()) { // see system_tray_deferred()
		try {
			system_tray_deferred().push_back(item);
			return;
		} catch (...) {} // no memory to keep it for later: run now, as before
	}
	item->invoke_callback();
	item->release();
}
system_tray_menu_item::system_tray_menu_item(SDL_TrayEntry* entry, system_tray_menu_item_type type) : _entry(entry), _thread(thread_current_thread_id()), _callback(nullptr), _type(type), _refcount(1) {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	if (_entry) system_tray_items()[_entry] = this;
}
system_tray_menu_item::~system_tray_menu_item() {
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		auto found = _entry ? system_tray_items().find(_entry) : system_tray_items().end();
		if (found != system_tray_items().end() && found->second == this) system_tray_items().erase(found);
		if (_weak_flag) {
			_weak_flag->Set(true);
			_weak_flag->Release();
			_weak_flag = nullptr;
		}
	}
	if (_callback) { _callback->Release(); _callback = nullptr; }
}
void system_tray_menu_item::release() {
	_gc_flag.store(false, std::memory_order_relaxed);
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		if (_weak_flag) {
			// A weak reference (weakref<system_tray_menu_item>, which the flag allows) turns strong under the flag's lock alone: a reference that isn't the last goes under it, and the flag is marked dead before the last one goes. One turned strong in between (Set() takes the lock itself) keeps the item alive with weak references that no longer reach it.
			_weak_flag->Lock();
			if (_refcount > 1) {
				asAtomicDec(_refcount);
				_weak_flag->Unlock();
				return;
			}
			_weak_flag->Unlock();
			_weak_flag->Set(true);
		}
	}
	if (asAtomicDec(_refcount) < 1) delete this;
}
asILockableSharedBool* system_tray_menu_item::get_weakref_flag() {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	if (!_weak_flag) _weak_flag = asCreateLockableSharedBool();
	return _weak_flag;
}
void system_tray_menu_item::enum_references(asIScriptEngine* engine) {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	if (_callback) engine->GCEnumCallback(_callback);
	if (_submenu) engine->GCEnumCallback(_submenu.get());
}
void system_tray_menu_item::release_all_references(asIScriptEngine* engine) {
	// An item that is garbage is in a menu that is too, and so on up to a tray that is going: its submenu's entries go with that tray (see invalidate()).
	asIScriptFunction* callback;
	Poco::AutoPtr<system_tray_menu> submenu;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		callback = _callback;
		_callback = nullptr;
		submenu = _submenu;
		_submenu = nullptr;
	}
	if (submenu) submenu->invalidate();
	if (callback) callback->Release();
}
// SDL frees an entry's submenu with the entry, and a tray's menus and entries with the tray, and checks the pointers it's given for null only: the
// wrappers a script still held kept the freed pointers, and the next call on them read or wrote freed memory (inserting into a menu, setting a
// callback). The wrappers of everything that goes are emptied first, and SDL refuses a null entry or menu.
void system_tray_menu_item::invalidate() {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	auto found = _entry ? system_tray_items().find(_entry) : system_tray_items().end();
	if (found != system_tray_items().end() && found->second == this) system_tray_items().erase(found);
	_entry = nullptr;
	if (_submenu) _submenu->invalidate();
}
void system_tray_menu::invalidate() {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	for (auto& item : _items) item->invalidate();
	_menu = nullptr;
}
void system_tray_menu_item::set_callback(asIScriptFunction* func) {
	if (!on_thread()) return; // see the class
	if (func) func->AddRef();
	asIScriptFunction* previous;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		previous = _callback;
		_callback = func;
	}
	if (previous) previous->Release();
	if (!_entry) return;
	if (func) SDL_SetTrayEntryCallback(_entry, tray_entry_sdl_callback, nullptr); // see system_tray_items()
	else SDL_SetTrayEntryCallback(_entry, nullptr, nullptr);
}
void system_tray_menu_item::invoke_callback() {
	asIScriptFunction* callback;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		callback = _entry ? _callback : nullptr;
		if (callback) callback->AddRef(); // the collector, or set_callback() from the callback itself, may let go of it meanwhile
	}
	if (!callback) return;
	struct callback_hold {
		asIScriptFunction* f;
		~callback_hold() { f->Release(); }
	} hold{callback};
	asIScriptContext* ACtx = asGetActiveContext();
	if (script_callbacks_stopped(ACtx)) return; // exit() was called since the script called the function handling this tray event.
	bool new_context = ACtx == nullptr || ACtx->PushState() < 0;
	asIScriptContext* ctx = new_context ? g_ScriptEngine->RequestContext() : ACtx;
	if (!ctx) return;
	if (ctx->Prepare(callback) >= 0) {
		duplicate(); // give the script one reference for the item parameter
		ctx->SetArgObject(0, this);
		execute_nested(ctx);
		release(); // clean up the reference we provided for the parameter
	}
	if (new_context) g_ScriptEngine->ReturnContext(ctx);
	else pop_nested_state(ctx);
}
system_tray_menu* system_tray_menu_item::get_submenu() {
	if (_type != SYSTEM_TRAY_SUBMENU || !on_thread()) return nullptr;
	if (_submenu) return _submenu.get();
	if (!_entry) return nullptr;
	SDL_TrayMenu* menu = SDL_GetTraySubmenu(_entry);
	if (!menu) menu = SDL_CreateTraySubmenu(_entry);
	if (!menu) return nullptr;
	system_tray_menu* submenu = new system_tray_menu(menu);
	system_tray_gc_notify(submenu, g_system_tray_menu_type);
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	_submenu = submenu;
	return _submenu.get();
}

// system_tray_menu implementation
system_tray_menu::system_tray_menu(SDL_TrayMenu* menu) : _menu(menu), _thread(thread_current_thread_id()), _refcount(1) {}
system_tray_menu_item* system_tray_menu::make_entry(int pos, const char* label, SDL_TrayEntryFlags flags, system_tray_menu_item_type type) {
	if (!on_thread()) return nullptr; // see system_tray_menu_item
	SDL_TrayEntry* entry = SDL_InsertTrayEntryAt(_menu, pos, label, flags);
	if (!entry) return nullptr;
	system_tray_menu_item* item = new system_tray_menu_item(entry, type);
	system_tray_gc_notify(item, g_system_tray_menu_item_type);
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	_items.emplace_back(item);
	return item;
}
void system_tray_menu::enum_references(asIScriptEngine* engine) {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	for (auto& item : _items) engine->GCEnumCallback(item.get());
}
void system_tray_menu::release_all_references(asIScriptEngine* engine) {
	// A menu that is garbage is in a tray that is going (see system_tray_menu_item::release_all_references): an item the script still holds is invalid from now on, as it would be once that tray went.
	std::vector<Poco::AutoPtr<system_tray_menu_item>> items;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		items.swap(_items);
		for (auto& item : items) item->invalidate();
	}
}
system_tray_menu_item* system_tray_menu::insert_item(const std::string& label, asIScriptFunction* callback, bool disabled, int pos) {
	system_tray_menu_item* item = make_entry(pos, label.c_str(), SDL_TRAYENTRY_BUTTON | (disabled ? SDL_TRAYENTRY_DISABLED : 0), SYSTEM_TRAY_ITEM);
	if (item && callback) item->set_callback(callback);
	return item;
}
system_tray_menu_item* system_tray_menu::insert_checkbox(const std::string& label, bool checked, asIScriptFunction* callback, bool disabled, int pos) {
	SDL_TrayEntryFlags flags = SDL_TRAYENTRY_CHECKBOX | (disabled ? SDL_TRAYENTRY_DISABLED : 0) | (checked ? SDL_TRAYENTRY_CHECKED : 0);
	system_tray_menu_item* item = make_entry(pos, label.c_str(), flags, SYSTEM_TRAY_CHECKBOX);
	if (item && callback) item->set_callback(callback);
	return item;
}
system_tray_menu_item* system_tray_menu::insert_submenu(const std::string& label, bool disabled, int pos) {
	return make_entry(pos, label.c_str(), SDL_TRAYENTRY_SUBMENU | (disabled ? SDL_TRAYENTRY_DISABLED : 0), SYSTEM_TRAY_SUBMENU);
}
system_tray_menu_item* system_tray_menu::insert_separator(int pos) {
	return make_entry(pos, nullptr, 0, SYSTEM_TRAY_SEPARATOR);
}
system_tray_menu_item* system_tray_menu::find_item(SDL_TrayEntry* entry) {
	for (auto& item : _items) {
		if (item->get_sdl_entry() == entry) return item.get();
	}
	return nullptr;
}
void system_tray_menu::remove_entry(system_tray_menu_item* item) {
	if (!item || !on_thread()) return; // see system_tray_menu_item
	SDL_TrayEntry* entry = item->get_sdl_entry();
	item->invalidate(); // With its submenu, which SDL frees with the entry.
	SDL_RemoveTrayEntry(entry);
	Poco::AutoPtr<system_tray_menu_item> removed; // let go of outside the lock
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	for (auto it = _items.begin(); it != _items.end(); ++it) {
		if (it->get() == item) { removed = *it; _items.erase(it); break; }
	}
}
int system_tray_menu::get_entry_count() const {
	int count = 0;
	if (SDL_TrayMenu* menu = get_sdl_menu()) SDL_GetTrayEntries(menu, &count);
	return count;
}
CScriptArray* system_tray_menu::get_entries() {
	asITypeInfo* array_type = get_array_type("array<system_tray_menu_item@>");
	CScriptArray* arr = CScriptArray::Create(array_type);
	if (!arr) return nullptr;
	std::vector<Poco::AutoPtr<system_tray_menu_item>> items;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		items = _items;
	}
	for (auto& item : items) {
		system_tray_menu_item* ptr = item.get();
		arr->InsertLast(&ptr);
	}
	return arr;
}

// system_tray implementation
// Every tray wrapper that has an SDL tray, under system_tray_gc_mutex(). SDL_Quit() (destroy_window(), and the end of the program) frees every tray with its menus and entries, and the wrappers a script still held kept the freed pointers: the next call on an item (its label, checked state or callback, a click) or a menu (adding an entry) read or wrote freed memory, and a tray made once SDL was back could get a freed tray's address, which the old wrapper then took for its own and destroyed. system_tray_quit() empties the wrappers first, as their tray going does.
static std::unordered_set<system_tray*>& system_tray_live() {
	static auto* trays = new std::unordered_set<system_tray*>;
	return *trays;
}
static bool system_tray_on_this_thread() {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	for (system_tray* t : system_tray_live()) if (t->on_thread()) return true;
	return false;
}
system_tray::system_tray(const std::string& tooltip, graphic* icon) : _tray(nullptr), _thread(thread_current_thread_id()), _refcount(1) {
	if (window_thread_free()) { // SDL_PumpEvents only services trays once the video subsystem is initialized, which otherwise doesn't happen until show_window is called.
		video_lock lock; // see ClipboardGetText()
		InputInit();
	}
	_tray = SDL_CreateTray(icon ? icon->get_surface() : nullptr, tooltip.empty() ? nullptr : tooltip.c_str());
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	if (_tray) system_tray_live().insert(this);
}
SDL_Tray* system_tray::detach_sdl() { // system_tray_gc_mutex() held; lets go of nothing, so no script code runs under it
	if (_menu) _menu->invalidate();
	SDL_Tray* tray = _tray;
	_tray = nullptr;
	return tray;
}
void system_tray_quit() {
	const bool main = SDL_IsMainThread();
	std::vector<SDL_Tray*> trays;
	bool listed = false;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		trays.reserve(system_tray_live().size()); // Before any wrapper lets go of its tray: a bad_alloc part way left the trays already taken with nobody to destroy them.
		for (system_tray* t : system_tray_live()) {
			if (SDL_Tray* tray = t->detach_sdl()) trays.push_back(tray);
		}
		system_tray_live().clear();
		if (!main && !trays.empty()) {
			try {
				system_tray_pending().insert(system_tray_pending().end(), trays.begin(), trays.end());
				listed = true;
			} catch (...) {}
		}
	}
	for (SDL_Tray* tray : trays) system_tray_destroy(tray, listed);
	if (main) system_tray_destroy_pending(); // And the ones let go of on other threads, still waiting for the main thread: SDL drops their hand-overs should its events quit next.
}
// SDL_Quit() has destroyed every tray (SDL_CleanupTrays()): one still listed (its hand-over dropped with SDL's events) is gone, and its address could be a new tray's once SDL is back.
void system_tray_sdl_quit_done() {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	system_tray_pending().clear();
}
// A tray let go of on another thread (the collector's, a script thread letting go of the last handle) is listed for the main thread, which destroys
// it when it processes events, where the hand-over runs. Its wait() processes events only with a window of its own shown or a live tray of its
// own, and it has neither once that was its last tray: the hand-over never ran, and the tray stayed on screen, SDL counting it as a tray that
// keeps the program going when the last window closes, until SDL_Quit() at the program's end. So a wait() that doesn't process events destroys
// the listed trays when it runs on SDL's main thread, the thread the hand-over is for, as the hand-over would have.
static void system_tray_collect() {
	if (!SDL_IsMainThread()) return;
	bool listed;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		listed = !system_tray_pending().empty();
	}
	if (listed) system_tray_destroy_pending();
}
// After destroy_window() quit SDL's video, and with it its events unless joysticks keep them up: SDL dropped the hand-overs still queued for
// the main thread unrun, those of the trays system_tray_quit() listed when destroy_window() came on another thread (which holds the video lock
// the main thread pumps events with, so none could run before), and those of trays let go of on other threads meanwhile. They stayed on screen,
// with a menu, until SDL_Quit() at the program's end. With SDL's events gone, SDL runs a hand-over at once where it is asked, so the listed trays
// go here; with the events still up, their hand-overs are still queued for the main thread, which runs them as it processes events, and destroys
// the listed trays in a wait() that doesn't (see system_tray_collect()), as it does with no window shown.
void system_tray_video_quit_done() {
	if (SDL_WasInit(SDL_INIT_EVENTS)) return;
	system_tray_destroy_pending();
}
void system_tray::teardown() {
	Poco::AutoPtr<system_tray_menu> menu;
	SDL_Tray* tray;
	bool listed;
	{
		std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
		system_tray_live().erase(this);
		if (_menu) _menu->invalidate(); // See system_tray_menu_item::invalidate.
		menu = _menu;
		_menu = nullptr;
		tray = _tray;
		_tray = nullptr;
		listed = system_tray_list_for_main_thread(tray);
	}
	system_tray_destroy(tray, listed);
}
system_tray::~system_tray() { teardown(); }
void system_tray::enum_references(asIScriptEngine* engine) {
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	if (_menu) engine->GCEnumCallback(_menu.get());
}
void system_tray::release_all_references(asIScriptEngine* engine) { teardown(); } // a tray that is garbage goes now, menus first
system_tray_menu* system_tray::get_menu() {
	if (!on_thread()) return nullptr; // see system_tray_menu_item
	if (_menu) return _menu.get();
	if (!_tray) return nullptr;
	SDL_TrayMenu* menu = SDL_GetTrayMenu(_tray);
	if (!menu) menu = SDL_CreateTrayMenu(_tray);
	if (!menu) return nullptr;
	system_tray_menu* m = new system_tray_menu(menu);
	system_tray_gc_notify(m, g_system_tray_menu_type);
	std::lock_guard<std::recursive_mutex> lock(system_tray_gc_mutex());
	_menu = m;
	return _menu.get();
}
static system_tray* system_tray_factory(const std::string& tooltip, graphic* icon) {
	system_tray* t = new system_tray(tooltip, icon);
	system_tray_gc_notify(t, g_system_tray_type);
	return t;
}

// The script reads the native window as a uint64; a pointer is 4 bytes on 32-bit targets.
asQWORD game_window_get_native_window(const game_window& window) { return asQWORD(reinterpret_cast<uintptr_t>(window.get_native_window())); }
void RegisterUI(asIScriptEngine* engine) {
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UI);
	engine->RegisterEnum(_O("message_box_flags"));
	engine->RegisterEnumValue(_O("message_box_flags"), _O("MESSAGE_BOX_ERROR"), SDL_MESSAGEBOX_ERROR);
	engine->RegisterEnumValue(_O("message_box_flags"), _O("MESSAGE_BOX_WARNING"), SDL_MESSAGEBOX_WARNING);
	engine->RegisterEnumValue(_O("message_box_flags"), _O("MESSAGE_BOX_INFORMATION"), SDL_MESSAGEBOX_INFORMATION);
	engine->RegisterEnumValue(_O("message_box_flags"), _O("MESSAGE_BOX_BUTTONS_LEFT_TO_RIGHT"), SDL_MESSAGEBOX_BUTTONS_LEFT_TO_RIGHT);
	engine->RegisterEnumValue(_O("message_box_flags"), _O("MESSAGE_BOX_BUTTONS_RIGHT_TO_LEFT"), SDL_MESSAGEBOX_BUTTONS_RIGHT_TO_LEFT);
	engine->RegisterEnum("sdl_hint_priority");
	engine->RegisterEnumValue("sdl_hint_priority", "SDL_HINT_DEFAULT", SDL_HINT_DEFAULT);
	engine->RegisterEnumValue("sdl_hint_priority", "SDL_HINT_NORMAL", SDL_HINT_NORMAL);
	engine->RegisterEnumValue("sdl_hint_priority", "SDL_HINT_OVERRIDE", SDL_HINT_OVERRIDE);
	engine->RegisterEnum("window_flags");
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_FULLSCREEN", SDL_WINDOW_FULLSCREEN);
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_RESIZABLE", SDL_WINDOW_RESIZABLE);
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_MAXIMIZED", SDL_WINDOW_MAXIMIZED);
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_MINIMIZED", SDL_WINDOW_MINIMIZED);
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_HIDDEN", SDL_WINDOW_HIDDEN);
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_BORDERLESS", SDL_WINDOW_BORDERLESS);
	engine->RegisterEnumValue("window_flags", "WINDOW_FLAG_ALWAYS_ON_TOP", SDL_WINDOW_ALWAYS_ON_TOP);
	engine->RegisterGlobalFunction(_O("bool sdl_set_hint(const string&in hint, const string&in value, int priority = SDL_HINT_NORMAL)"), asFUNCTION(sdl_set_hint), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string sdl_get_hint(const string&in hint)"), asFUNCTION(sdl_get_hint), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("int message_box(const string& in title, const string& in message, string[]@+ buttons, uint flags = 0)"), asFUNCTION(message_box_script), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("int alert(const string &in title, const string &in text, bool can_cancel = false, uint flags = 0)"), asFUNCTION(alert), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("int question(const string& in title, const string& in text, bool can_cancel = false, uint flags = 0)"), asFUNCTION(question), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_OS);
	engine->RegisterGlobalFunction(_O("string clipboard_get_text()"), asFUNCTION(ClipboardGetText), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("bool clipboard_set_text(const string& in text)"), asFUNCTION(ClipboardSetText), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("bool clipboard_set_raw_text(const string& in text)"), asFUNCTION(ClipboardSetRawText), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string open_file_dialog(const string &in filters = \"\", const string&in default_location = \"\")"), asFUNCTION(simple_file_open_dialog), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string save_file_dialog(const string &in filters = \"\", const string&in default_location = \"\")"), asFUNCTION(simple_file_save_dialog), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string select_folder_dialog(const string&in default_location = \"\")"), asFUNCTION(simple_folder_select_dialog), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("bool urlopen(const string &in url)"), asFUNCTION(urlopen), asCALL_CDECL);
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_UI);
	engine->RegisterGlobalFunction(_O("string input_box(const string& in title, const string& in caption, const string& in default_value = '', uint64 flags = 0)"), asFUNCTION(script_input_box), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("bool info_box(const string& in title, const string& in caption, const string& in text, uint64 flags = 0)"), asFUNCTION(script_info_box), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("void next_keyboard_layout()"), asFUNCTION(next_keyboard_layout), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool set_application_name(const string& in name)", asFUNCTION(set_application_name), asCALL_CDECL);
	engine->RegisterEnum("window_flash_operation");
	engine->RegisterEnumValue("window_flash_operation", "FLASH_CANCEL", SDL_FLASH_CANCEL);
	engine->RegisterEnumValue("window_flash_operation", "FLASH_BRIEFLY", SDL_FLASH_BRIEFLY);
	engine->RegisterEnumValue("window_flash_operation", "FLASH_UNTIL_FOCUSED", SDL_FLASH_UNTIL_FOCUSED);
	engine->RegisterEnum("window_progress_state");
	engine->RegisterEnumValue("window_progress_state", "PROGRESS_STATE_INVALID", SDL_PROGRESS_STATE_INVALID);
	engine->RegisterEnumValue("window_progress_state", "PROGRESS_STATE_NONE", SDL_PROGRESS_STATE_NONE);
	engine->RegisterEnumValue("window_progress_state", "PROGRESS_STATE_INDETERMINATE", SDL_PROGRESS_STATE_INDETERMINATE);
	engine->RegisterEnumValue("window_progress_state", "PROGRESS_STATE_NORMAL", SDL_PROGRESS_STATE_NORMAL);
	engine->RegisterEnumValue("window_progress_state", "PROGRESS_STATE_PAUSED", SDL_PROGRESS_STATE_PAUSED);
	engine->RegisterEnumValue("window_progress_state", "PROGRESS_STATE_ERROR", SDL_PROGRESS_STATE_ERROR);
	// game_window
	engine->RegisterObjectType("game_window", 0, asOBJ_REF);
	engine->RegisterObjectBehaviour("game_window", asBEHAVE_ADDREF, "void f()", asMETHOD(game_window, duplicate), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("game_window", asBEHAVE_RELEASE, "void f()", asMETHOD(game_window, release), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("game_window", asBEHAVE_FACTORY, "game_window@ f(const string&in title, uint w, uint h, uint flags = 0)", asFUNCTION(game_window_factory), asCALL_CDECL);
	engine->RegisterObjectMethod("game_window", "bool show()", asMETHOD(game_window, show), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool hide()", asMETHOD(game_window, hide), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool raise()", asMETHOD(game_window, raise), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool maximize()", asMETHOD(game_window, maximize), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool minimize()", asMETHOD(game_window, minimize), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool restore()", asMETHOD(game_window, restore), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool sync()", asMETHOD(game_window, sync), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_fullscreen(bool fullscreen)", asMETHOD(game_window, set_fullscreen), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_title(const string&in title)", asMETHOD(game_window, set_title), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "string get_title() const property", asMETHOD(game_window, get_title), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint get_id() const property", asMETHOD(game_window, get_id), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint64 get_flags() const property", asMETHOD(game_window, get_flags), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "float get_pixel_density() const property", asMETHOD(game_window, get_pixel_density), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "float get_display_scale() const property", asMETHOD(game_window, get_display_scale), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint get_pixel_format() const property", asMETHOD(game_window, get_pixel_format), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_bordered(bool bordered)", asMETHOD(game_window, set_bordered), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_resizable(bool resizable)", asMETHOD(game_window, set_resizable), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_always_on_top(bool on_top)", asMETHOD(game_window, set_always_on_top), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_fill_document(bool fill)", asMETHOD(game_window, set_fill_document), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_modal(bool modal)", asMETHOD(game_window, set_modal), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_focusable(bool focusable)", asMETHOD(game_window, set_focusable), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_keyboard_grab(bool grabbed)", asMETHOD(game_window, set_keyboard_grab), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_keyboard_grab() const property", asMETHOD(game_window, get_keyboard_grab), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_mouse_grab(bool grabbed)", asMETHOD(game_window, set_mouse_grab), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_mouse_grab() const property", asMETHOD(game_window, get_mouse_grab), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_mouse_relative_mode(bool enabled)", asMETHOD(game_window, set_mouse_relative_mode), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_mouse_relative_mode() const property", asMETHOD(game_window, get_mouse_relative_mode), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_opacity(float opacity)", asMETHOD(game_window, set_opacity), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "float get_opacity() const property", asMETHOD(game_window, get_opacity), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool flash(uint operation)", asMETHOD(game_window, flash), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool show_system_menu(int x, int y)", asMETHOD(game_window, show_system_menu), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_icon(graphic@+ icon)", asMETHOD(game_window, set_icon), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_position(int&out x, int&out y) const", asMETHOD(game_window, get_position), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_position(int x, int y)", asMETHOD(game_window, set_position), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_size(int&out w, int&out h) const", asMETHOD(game_window, get_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_size(int w, int h)", asMETHOD(game_window, set_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_size_in_pixels(int&out w, int&out h) const", asMETHOD(game_window, get_size_in_pixels), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_minimum_size(int&out w, int&out h) const", asMETHOD(game_window, get_minimum_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_minimum_size(int w, int h)", asMETHOD(game_window, set_minimum_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_maximum_size(int&out w, int&out h) const", asMETHOD(game_window, get_maximum_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_maximum_size(int w, int h)", asMETHOD(game_window, set_maximum_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_aspect_ratio(float&out min_aspect, float&out max_aspect) const", asMETHOD(game_window, get_aspect_ratio), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_aspect_ratio(float min_aspect, float max_aspect)", asMETHOD(game_window, set_aspect_ratio), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_borders_size(int&out top, int&out left, int&out bottom, int&out right) const", asMETHOD(game_window, get_borders_size), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_has_surface() const property", asMETHOD(game_window, has_surface), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool update_surface()", asMETHOD(game_window, update_surface), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool destroy_surface()", asMETHOD(game_window, destroy_surface), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_surface_vsync(int vsync)", asMETHOD(game_window, set_surface_vsync), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool get_surface_vsync(int&out vsync) const", asMETHOD(game_window, get_surface_vsync), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_progress_state(uint state)", asMETHOD(game_window, set_progress_state), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint get_progress_state() const property", asMETHOD(game_window, get_progress_state), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool set_progress_value(float value)", asMETHOD(game_window, set_progress_value), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "float get_progress_value() const property", asMETHOD(game_window, get_progress_value), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void set_font(text_font@+ font) property", asMETHOD(game_window, set_font), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "graphics_renderer@+ get_renderer() property", asMETHOD(game_window, get_renderer), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "text_font@+ get_font() property", asMETHOD(game_window, get_font), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool clear(uint r, uint g, uint b)", asMETHOD(game_window, clear), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool present()", asMETHOD(game_window, present), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void draw_text(const string&in text, float x, float y, uint r, uint g, uint b)", asMETHOD(game_window, draw_text), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint64 measure_text(const string&in text) const", asMETHOD(game_window, measure_text), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void draw_text_wrapped(const string&in text, float x, float y, int wrap_width, uint r, uint g, uint b)", asMETHOD(game_window, draw_text_wrapped), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint64 measure_text_wrapped(const string&in text, int wrap_width) const", asMETHOD(game_window, measure_text_wrapped), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void draw_rect(float x, float y, float w, float h, uint r, uint g, uint b, bool filled = false)", asMETHOD(game_window, draw_rect), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void draw_circle(float cx, float cy, int radius, uint r, uint g, uint b, bool filled = false)", asMETHOD(game_window, draw_circle), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void draw_line(float x1, float y1, float x2, float y2, uint r, uint g, uint b)", asMETHOD(game_window, draw_line), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "bool render_graphic(graphic@+ gfx, float x, float y)", asMETHOD(game_window, render_graphic), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "void draw_menu(string[]@+ items, float x, float y)", asMETHOD(game_window, draw_menu), asCALL_THISCALL);
	engine->RegisterObjectMethod("game_window", "uint64 get_native_window() const property", asFUNCTION(game_window_get_native_window), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("game_window@ show_window(const string& in title, uint flags = 0)", asFUNCTION(ShowNVGTWindow), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool destroy_window()", asFUNCTION(DestroyNVGTWindow), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool hide_window()", asFUNCTION(HideNVGTWindow), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool focus_window()", asFUNCTION(FocusNVGTWindow), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool is_window_active()", asFUNCTION(WindowIsFocused), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool is_window_hidden()", asFUNCTION(WindowIsHidden), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool set_window_fullscreen(bool fullscreen)", asFUNCTION(set_window_fullscreen), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_window_width()", asFUNCTION(get_window_width), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_window_height()", asFUNCTION(get_window_height), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_window_text()", asFUNCTION(get_window_text), asCALL_CDECL);
	engine->RegisterGlobalFunction("game_window@ get_window() property", asFUNCTION(get_window), asCALL_CDECL);
	engine->RegisterGlobalFunction("uint64 get_window_os_handle()", asFUNCTION(get_window_os_handle), asCALL_CDECL);
	engine->RegisterGlobalFunction("void refresh_window()", asFUNCTION(refresh_window), asCALL_CDECL);
	engine->RegisterGlobalFunction("void wait(int ms)", asFUNCTIONPR(wait, (int), void), asCALL_CDECL);
	engine->RegisterGlobalFunction("uint64 idle_ticks()", asFUNCTION(idle_ticks), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool is_console_available()", asFUNCTION(is_console_available), asCALL_CDECL);
	// system_tray / system_tray_menu / system_tray_menu_item
	engine->RegisterEnum("system_tray_menu_item_type");
	engine->RegisterEnumValue("system_tray_menu_item_type", "SYSTEM_TRAY_ITEM", SYSTEM_TRAY_ITEM);
	engine->RegisterEnumValue("system_tray_menu_item_type", "SYSTEM_TRAY_CHECKBOX", SYSTEM_TRAY_CHECKBOX);
	engine->RegisterEnumValue("system_tray_menu_item_type", "SYSTEM_TRAY_SEPARATOR", SYSTEM_TRAY_SEPARATOR);
	engine->RegisterEnumValue("system_tray_menu_item_type", "SYSTEM_TRAY_SUBMENU", SYSTEM_TRAY_SUBMENU);
	// Register types first so cross-referencing method signatures and the funcdef work.
	int tray_item_type_id = engine->RegisterObjectType("system_tray_menu_item", 0, asOBJ_REF | asOBJ_GC); // See system_tray_gc_mutex().
	int tray_menu_type_id = engine->RegisterObjectType("system_tray_menu", 0, asOBJ_REF | asOBJ_GC);
	int tray_type_id = engine->RegisterObjectType("system_tray", 0, asOBJ_REF | asOBJ_GC);
	g_system_tray_menu_item_type = tray_item_type_id >= 0 ? engine->GetTypeInfoById(tray_item_type_id) : nullptr;
	g_system_tray_menu_type = tray_menu_type_id >= 0 ? engine->GetTypeInfoById(tray_menu_type_id) : nullptr;
	g_system_tray_type = tray_type_id >= 0 ? engine->GetTypeInfoById(tray_type_id) : nullptr;
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_GETREFCOUNT, "int f()", asMETHOD(system_tray_menu_item, get_ref_count), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_SETGCFLAG, "void f()", asMETHOD(system_tray_menu_item, set_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_GETGCFLAG, "bool f()", asMETHOD(system_tray_menu_item, get_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_GET_WEAKREF_FLAG, "int& f()", asMETHOD(system_tray_menu_item, get_weakref_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_ENUMREFS, "void f(int&in)", asMETHOD(system_tray_menu_item, enum_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_RELEASEREFS, "void f(int&in)", asMETHOD(system_tray_menu_item, release_all_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_GETREFCOUNT, "int f()", asMETHOD(system_tray_menu, get_ref_count), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_SETGCFLAG, "void f()", asMETHOD(system_tray_menu, set_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_GETGCFLAG, "bool f()", asMETHOD(system_tray_menu, get_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_ENUMREFS, "void f(int&in)", asMETHOD(system_tray_menu, enum_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_RELEASEREFS, "void f(int&in)", asMETHOD(system_tray_menu, release_all_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_GETREFCOUNT, "int f()", asMETHOD(system_tray, get_ref_count), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_SETGCFLAG, "void f()", asMETHOD(system_tray, set_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_GETGCFLAG, "bool f()", asMETHOD(system_tray, get_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_ENUMREFS, "void f(int&in)", asMETHOD(system_tray, enum_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_RELEASEREFS, "void f(int&in)", asMETHOD(system_tray, release_all_references), asCALL_THISCALL);
	engine->RegisterFuncdef("void system_tray_callback(system_tray_menu_item@ item)");
	// system_tray_menu_item
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_ADDREF, "void f()", asMETHOD(system_tray_menu_item, duplicate), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu_item", asBEHAVE_RELEASE, "void f()", asMETHOD(system_tray_menu_item, release), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "bool get_valid() const property", asMETHOD(system_tray_menu_item, is_valid), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "system_tray_menu_item_type get_type() const property", asMETHOD(system_tray_menu_item, get_type), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "void set_label(const string&in label) property", asMETHOD(system_tray_menu_item, set_label), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "string get_label() const property", asMETHOD(system_tray_menu_item, get_label), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "void set_checked(bool checked) property", asMETHOD(system_tray_menu_item, set_checked), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "bool get_checked() const property", asMETHOD(system_tray_menu_item, get_checked), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "void set_enabled(bool enabled) property", asMETHOD(system_tray_menu_item, set_enabled), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "bool get_enabled() const property", asMETHOD(system_tray_menu_item, get_enabled), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "void click()", asMETHOD(system_tray_menu_item, click), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "void set_callback(system_tray_callback@+ func)", asMETHOD(system_tray_menu_item, set_callback), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu_item", "system_tray_menu@+ get_submenu() property", asMETHOD(system_tray_menu_item, get_submenu), asCALL_THISCALL);
	// system_tray_menu
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_ADDREF, "void f()", asMETHOD(system_tray_menu, duplicate), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray_menu", asBEHAVE_RELEASE, "void f()", asMETHOD(system_tray_menu, release), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "system_tray_menu_item@+ insert_item(const string&in label, system_tray_callback@+ callback = null, bool disabled = false, int pos = -1)", asMETHOD(system_tray_menu, insert_item), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "system_tray_menu_item@+ insert_checkbox(const string&in label, bool checked = false, system_tray_callback@+ callback = null, bool disabled = false, int pos = -1)", asMETHOD(system_tray_menu, insert_checkbox), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "system_tray_menu_item@+ insert_submenu(const string&in label, bool disabled = false, int pos = -1)", asMETHOD(system_tray_menu, insert_submenu), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "system_tray_menu_item@+ insert_separator(int pos = -1)", asMETHOD(system_tray_menu, insert_separator), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "void remove_entry(system_tray_menu_item@+ item)", asMETHOD(system_tray_menu, remove_entry), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "int get_entry_count() const property", asMETHOD(system_tray_menu, get_entry_count), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray_menu", "array<system_tray_menu_item@>@ get_entries() const property", asMETHOD(system_tray_menu, get_entries), asCALL_THISCALL);
	// system_tray
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_ADDREF, "void f()", asMETHOD(system_tray, duplicate), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_RELEASE, "void f()", asMETHOD(system_tray, release), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("system_tray", asBEHAVE_FACTORY, "system_tray@ f(const string&in tooltip, graphic@+ icon = null)", asFUNCTION(system_tray_factory), asCALL_CDECL);
	engine->RegisterObjectMethod("system_tray", "bool get_valid() const property", asMETHOD(system_tray, is_valid), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray", "void set_icon(graphic@+ icon)", asMETHOD(system_tray, set_icon), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray", "void set_tooltip(const string&in tooltip)", asMETHOD(system_tray, set_tooltip), asCALL_THISCALL);
	engine->RegisterObjectMethod("system_tray", "system_tray_menu@+ get_menu() property", asMETHOD(system_tray, get_menu), asCALL_THISCALL);
}
