/* win.cpp - code that only gets built when compiling for windows, things like SAPI, keyhooks etc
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

#ifdef _WIN32 // Never include win.h outside of windows builds and this file can be lazy wildcarded into builds.
#define VC_EXTRALEAN

#define NOMINMAX
#include <windows.h>
#include <winuser.h>
#include <windows_process_watcher.h>
#include <thread>
#include <memory>
#include <atomic>
#include <mutex>
#include <chrono>
#include <cmath>
#include <fstream>
#include <ctime>
#include <iomanip>
#include <stdexcept>
#include <Poco/File.h>
#include <Poco/UnicodeConverter.h>
#include "win.h"

using namespace std;

std::string platform_get_font() {
	const char* root = getenv("SystemRoot");
	std::string dir = std::string(root ? root : "C:/Windows") + "/Fonts/";
	for (const char* name : {"arial.ttf", "segoeui.ttf", "tahoma.ttf", "verdana.ttf"}) if (Poco::File(dir + name).exists()) return dir + name;
	return "";
}
void register_native_tts() { tts_engine_register("sapi5", []() -> shared_ptr<tts_engine> { return make_shared<sapi5_engine>(); }); }

sapi5_engine::sapi5_engine() : tts_engine_impl("SAPI5"), inst(nullptr) {
	worker = std::thread(&sapi5_engine::work_loop, this);
	run([this] {
		sb_sapi *made = (sb_sapi *)malloc(sizeof(sb_sapi));
		if (!made) return;
		memset(made, 0, sizeof(sb_sapi));
		if (sb_sapi_initialise(made)) inst = made;
		else free(made);
	});
	if (!inst) {
		stop_worker();
		throw runtime_error("Failed to initialize SAPI5 engine");
	}
}
sapi5_engine::~sapi5_engine() {
	run([this] {
		sb_sapi_cleanup(inst);
		free(inst);
		inst = nullptr;
	});
	stop_worker();
	if (voices_key) RegCloseKey(voices_key); // Which ends its watch.
	if (voices_changed) CloseHandle(voices_changed);
}
// Asks to have the event set on the next change to the machine's voices, which are where SAPI lists them from. The user's own key holds only the default voice and rate, which are read as they are anyway, and watching it made every change of the default voice list the voices again, in SAPI's order, which puts the default voice first and so moved the numbers a script had for the others. A watch ends with its first change, so it is asked for again after each.
void sapi5_engine::watch_voices() {
	if (!voices_changed && !(voices_changed = CreateEventW(nullptr, TRUE, FALSE, nullptr))) return;
	if (!voices_key && RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Speech\\Voices", 0, KEY_NOTIFY, &voices_key) != ERROR_SUCCESS) {
		voices_key = nullptr;
		return;
	}
	RegNotifyChangeKeyValue(voices_key, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC, voices_changed, TRUE);
}
uint64_t sapi5_engine::voices_generation() {
	std::lock_guard<std::mutex> lock(voices_watch_mutex);
	if (!voices_changed) watch_voices();
	else if (WaitForSingleObject(voices_changed, 0) == WAIT_OBJECT_0) {
		ResetEvent(voices_changed);
		watch_voices();
		voices_changes++;
	}
	return voices_changes;
}
// Runs a call on the worker thread and waits for it.
void sapi5_engine::run(const std::function<void()> &call) {
	std::lock_guard<std::mutex> one(call_mutex);
	std::unique_lock<std::mutex> lock(work_mutex);
	work = &call;
	work_done = false;
	work_error = nullptr;
	work_cv.notify_all();
	work_cv.wait(lock, [this] { return work_done; });
	work = nullptr;
	if (work_error) std::rethrow_exception(std::exchange(work_error, nullptr)); // As it would have been thrown by the call made here.
}
void sapi5_engine::work_loop() {
	std::unique_lock<std::mutex> lock(work_mutex);
	while (true) {
		work_cv.wait(lock, [this] { return stopping || (work && !work_done); });
		if (work && !work_done) {
			const std::function<void()> *call = work;
			lock.unlock();
			std::exception_ptr error;
			try {
				(*call)();
			} catch (...) { error = std::current_exception(); } // Out of the thread it would end the program.
			lock.lock();
			work_error = error;
			work_done = true;
			work_cv.notify_all();
		} else return; // Stopping, with no call waiting.
	}
}
void sapi5_engine::stop_worker() {
	{
		std::lock_guard<std::mutex> lock(work_mutex);
		stopping = true;
	}
	work_cv.notify_all();
	worker.join();
}
bool sapi5_engine::is_available() { return true; }
tts_pcm_generation_state sapi5_engine::get_pcm_generation_state() { return PCM_PREFERRED; }
tts_audio_data* sapi5_engine::speak_to_pcm(const string &text) {
	if (text.empty()) return nullptr;
	tts_audio_data *result = nullptr;
	run([&] {
		void *temp = nullptr;
		int bufsize = 0;
		if (!sb_sapi_speak_to_memory(inst, const_cast<char*>(text.c_str()), &temp, &bufsize)) return;
		if (!temp) return;
		if (bufsize < 0) { // Past 2 GB of audio.
			free(temp);
			return;
		}
		try {
			result = new tts_audio_data(this, temp, bufsize, sb_sapi_get_sample_rate(inst), sb_sapi_get_channels(inst), sb_sapi_get_bit_depth(inst));
			if (sb_sapi_get_volume(inst) < 100) result->gain_db = NAN; // Each voice turns itself down on its own curve, which can't be told from the volume.
		} catch (...) {
			free(temp);
			throw;
		}
	});
	return result;
}
float sapi5_engine::get_rate() { float result = 0; run([&] { result = sb_sapi_get_rate(inst); }); return result; }
float sapi5_engine::get_pitch() { float result = 0; run([&] { result = sb_sapi_get_pitch(inst); }); return result; }
float sapi5_engine::get_volume() { float result = 0; run([&] { result = sb_sapi_get_volume(inst); }); return result; }
// SAPI takes whole steps, so the value is rounded to the nearest rather than cut toward zero.
void sapi5_engine::set_rate(float rate) { run([&] { sb_sapi_set_rate(inst, (int)lrintf(rate)); }); }
bool sapi5_engine::reset_rate() { bool result = false; run([&] { result = sb_sapi_reset_rate(inst); }); return result; }
void sapi5_engine::set_pitch(float pitch) { run([&] { sb_sapi_set_pitch(inst, (int)lrintf(pitch)); }); }
void sapi5_engine::set_volume(float volume) { run([&] { sb_sapi_set_volume(inst, (int)lrintf(volume)); }); }
bool sapi5_engine::get_rate_range(float& minimum, float& midpoint, float& maximum) { minimum = -10; midpoint = 0; maximum = 10; return true; }
bool sapi5_engine::get_pitch_range(float& minimum, float& midpoint, float& maximum) { minimum = -10; midpoint = 0; maximum = 10; return true; }
bool sapi5_engine::get_volume_range(float& minimum, float& midpoint, float& maximum) { minimum = 0; midpoint = 50; maximum = 100; return true; }
// The voices are listed again first, so the count follows voices installed or removed while the program runs; the names, languages and voices asked for by number afterwards come from this listing (see sbz_sapi_listed_voices()).
int sapi5_engine::get_voice_count() {
	int result = 0;
	run([&] {
		sb_sapi_refresh_voices(inst);
		result = inst->voice_count;
	});
	return result;
}
string sapi5_engine::get_voice_name(int index) {
	string result;
	run([&] {
		if (index < 0 || index >= inst->voice_count) return;
		char *name = sb_sapi_get_voice_name(inst, index);
		if (name) result = name;
	});
	return result;
}
string sapi5_engine::get_voice_language(int index) {
	string result;
	run([&] {
		if (index < 0 || index >= inst->voice_count) return;
		char *lang = sb_sapi_get_voice_language(inst, index);
		if (lang) result = lang;
	});
	return result;
}
bool sapi5_engine::set_voice(int voice) {
	bool result = false;
	run([&] { result = voice >= 0 && voice < inst->voice_count && sb_sapi_set_voice(inst, voice); });
	return result;
}
bool sapi5_engine::reset_voice() { bool result = false; run([&] { result = sb_sapi_reset_voice(inst); }); return result; }
int sapi5_engine::get_current_voice() { int result = -1; run([&] { result = sb_sapi_get_voice(inst); }); return result; }

// Thanks Quentin Cosendey (Universal Speech) for this jaws keyboard hook code as well as to male-srdiecko and silak for various improvements and fixes that have taken place since initial implementation.
bool altPressed = false;
bool capsPressed = false;
bool insertPressed = false;
static HHOOK g_keyhook_hHook = nullptr;
std::atomic<bool> g_keyhook_active{false};
static std::unique_ptr<ProcessWatcher> g_process_watcher = nullptr;
static std::thread g_process_watcher_thread;
static std::atomic<bool> g_process_watcher_running{false};
static std::atomic<bool> g_window_focused{false};
static std::atomic<bool> g_jhookldr_process_running{false};
static std::atomic<bool> g_keyhook_needs_uninstall{false};
static std::atomic<bool> g_keyhook_needs_install{false};
// Used to control/reset various keys, usually insert, when toggling keyhook.
void send_keyboard_input(WORD vk_code, bool key_up) {
	INPUT input = {};
	input.type = INPUT_KEYBOARD;
	input.ki.wVk = vk_code;
	input.ki.dwFlags = key_up ? KEYEVENTF_KEYUP : 0;
	input.ki.time = 0;
	input.ki.dwExtraInfo = 0;
	SendInput(1, &input, sizeof(INPUT));
}
LRESULT CALLBACK HookKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
	if (nCode != HC_ACTION)
		return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
	bool window_focused = g_window_focused.load();
	bool process_running = g_jhookldr_process_running.load();
	// Block keys only if both conditions are met:
	// 1. Our NVGT window is focused
	// 2. jhookldr.exe process is running
	if (!window_focused || !process_running)
		return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
	PKBDLLHOOKSTRUCT p = reinterpret_cast<PKBDLLHOOKSTRUCT>(lParam);
	UINT vkCode = p->vkCode;
	bool altDown = p->flags & LLKHF_ALTDOWN;
	bool keyDown = (p->flags & LLKHF_UP) == 0;
	altPressed = altDown;
	if (vkCode != VK_CAPITAL && vkCode != VK_INSERT && (capsPressed || insertPressed))
		return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
	switch (vkCode) {
		case VK_INSERT:
			insertPressed = keyDown;
			return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
		case VK_CAPITAL:
			capsPressed = keyDown;
			return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
		case VK_NUMLOCK:
		case VK_LCONTROL:
		case VK_RCONTROL:
		case VK_LSHIFT:
		case VK_RSHIFT:
			return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
		default:
			return 0; // Block other keys when window is focused
	}
	return CallNextHookEx(g_keyhook_hHook, nCode, wParam, lParam);
}
void process_watcher_thread_func(const std::string& process_name) {
	g_process_watcher = std::make_unique<ProcessWatcher>(process_name);
	int elapsed_time = 10; // Start with fast checking
	bool found_process = false;
	while (g_process_watcher_running.load()) {
		std::this_thread::sleep_for(std::chrono::milliseconds(elapsed_time));
		// Check if hook is still installed.
		if (!g_keyhook_active) break;
		// Process watcher runs independently but only sends commands when window is focused
		if (!g_window_focused.load()) continue;
		// Check if process died.
		if (found_process && !g_process_watcher->monitor()) {
			elapsed_time = 60; // Slow down checking when process is dead
			found_process = false;
			g_jhookldr_process_running.store(false);
			g_keyhook_needs_uninstall = true;
			continue;
		} else if (!found_process) {
			if (g_process_watcher->find()) {
				found_process = true;
				elapsed_time = 10; // Speed up checking when process is found
				g_jhookldr_process_running.store(true);
				g_keyhook_needs_install = true;
			} else g_jhookldr_process_running.store(false);
		} else g_jhookldr_process_running.store(true);
	}
}
bool start_process_watcher(const std::string& process_name) {
	if (g_process_watcher_running.load()) {
		return false; // Already running
	}
	g_process_watcher_running.store(true);
	g_process_watcher_thread = std::thread(process_watcher_thread_func, process_name);
	return true;
}
void stop_process_watcher() {
	if (g_process_watcher_running.load()) {
		g_process_watcher_running.store(false);
		if (g_process_watcher_thread.joinable())
			g_process_watcher_thread.join();
		g_process_watcher.reset();
		g_jhookldr_process_running.store(false);
	}
}
// Function to only reinstall keyhook without affecting process watcher
bool reinstall_keyhook_only() {
	// Remove existing hook
	if (g_keyhook_hHook) {
		UnhookWindowsHookEx(g_keyhook_hHook);
		g_keyhook_hHook = nullptr;
	}
	// Install new hook
	g_keyhook_hHook = SetWindowsHookEx(WH_KEYBOARD_LL, HookKeyboardProc, GetModuleHandle(NULL), NULL);
	g_keyhook_active = true;
	if (g_keyhook_hHook) {
		send_keyboard_input(VK_INSERT, true);
		return true;
	} else {
		g_keyhook_active = false;
		return false;
	}
}
bool install_keyhook() {
	if (g_keyhook_hHook)
		uninstall_keyhook();
	g_keyhook_hHook = SetWindowsHookEx(WH_KEYBOARD_LL, HookKeyboardProc, GetModuleHandle(NULL), NULL);
	g_keyhook_active = true;
	if (g_keyhook_hHook) {
		send_keyboard_input(VK_INSERT, true);
		// Automatically start process watcher for jhookldr.exe (only on first install)
		if (!g_process_watcher_running.load())
			start_process_watcher("jhookldr.exe");
		return true;
	}
	// As reinstall_keyhook_only() does: left active, a hook that failed to install was put in when the window next got the focus,
	// after the script had been told it wasn't installed.
	g_keyhook_active = false;
	return false;
}
void remove_keyhook() {
	if (!g_keyhook_hHook)
		return;
	UnhookWindowsHookEx(g_keyhook_hHook);
	g_keyhook_hHook = nullptr;
}
void uninstall_keyhook() {
	remove_keyhook();
	stop_process_watcher();
	g_keyhook_active = false;
}
// Function to process keyhook commands in main thread.
void process_keyhook_commands() {
	if (g_keyhook_needs_uninstall) {
		g_keyhook_needs_uninstall = false;
		// Process died - actually uninstall hook via WinAPI to prevent JAWS from replacing it
		if (g_keyhook_hHook) {
			UnhookWindowsHookEx(g_keyhook_hHook);
			g_keyhook_hHook = nullptr;
		}
	}
	if (g_keyhook_needs_install) {
		g_keyhook_needs_install = false;
		// Process found - if window is focused and hook not installed, install it
		if (!g_keyhook_hHook && g_window_focused.load()) {
			g_keyhook_hHook = SetWindowsHookEx(WH_KEYBOARD_LL, HookKeyboardProc, GetModuleHandle(NULL), NULL);
			if (g_keyhook_hHook)
				send_keyboard_input(VK_INSERT, true);
		}
	}
}
void lost_window_focus_platform() {
	g_window_focused.store(false);
	if (g_keyhook_hHook) {
		UnhookWindowsHookEx(g_keyhook_hHook);
		g_keyhook_hHook = nullptr;
	}
}
void regained_window_focus_platform() {
	g_window_focused.store(true);
	if (!g_keyhook_hHook && g_keyhook_active) {
		g_keyhook_hHook = SetWindowsHookEx(WH_KEYBOARD_LL, HookKeyboardProc, GetModuleHandle(NULL), NULL);
		if (g_keyhook_hHook)
			send_keyboard_input(VK_INSERT, true);
	}
}

unsigned long long system_running_milliseconds() {
	return GetTickCount64();
}

// Windows 8.0 and 7: the Windows Runtime and power notification API sets the stub uses (api-ms-win-core-winrt-l1-1-0.dll,
// api-ms-win-core-winrt-error-l1-1-1.dll, which first came with Windows 8.1, and api-ms-win-power-base-l1-1-0.dll, mostly
// through prism's C++/WinRT speech backend and SDL's power notifications) are delay-loaded (SConstruct), so that the loader no
// longer refuses the whole program on a system that lacks one. A call into one that is missing reaches this hook, which hands back
// a stand-in that fails the way the real function fails when the feature is unavailable, instead of the delay-load helper raising
// an exception the program would die of.
#include <delayimp.h>
#include <string.h>
static HRESULT WINAPI nvgt_dl_ro_initialize(int) { return E_NOTIMPL; }
static void WINAPI nvgt_dl_ro_uninitialize() {}
static HRESULT WINAPI nvgt_dl_ro_get_activation_factory(void*, const IID&, void** factory) { if (factory) *factory = nullptr; return E_NOTIMPL; }
static BOOL WINAPI nvgt_dl_ro_originate_language_exception(HRESULT, void*, void*) { return FALSE; }
static DWORD WINAPI nvgt_dl_power_register(DWORD, HANDLE, void** handle) { if (handle) *handle = nullptr; return ERROR_CALL_NOT_IMPLEMENTED; }
static DWORD WINAPI nvgt_dl_power_unregister(void*) { return ERROR_CALL_NOT_IMPLEMENTED; }
static bool nvgt_dl_ours(const char* dll) { return dll && (_strnicmp(dll, "api-ms-win-core-winrt-", 22) == 0 || _strnicmp(dll, "api-ms-win-power-base-", 22) == 0); }
static FARPROC WINAPI nvgt_delayload_failure(unsigned notify, PDelayLoadInfo info) {
	if (!info || !nvgt_dl_ours(info->szDll)) return nullptr;
	if (notify == dliFailLoadLib) return reinterpret_cast<FARPROC>(GetModuleHandleW(L"kernel32.dll")); // any loaded module: the name lookup then fails and comes back here as dliFailGetProc
	if (notify != dliFailGetProc || !info->dlp.fImportByName || !info->dlp.szProcName) return nullptr;
	const char* n = info->dlp.szProcName;
	if (!strcmp(n, "RoInitialize")) return reinterpret_cast<FARPROC>(nvgt_dl_ro_initialize);
	if (!strcmp(n, "RoUninitialize")) return reinterpret_cast<FARPROC>(nvgt_dl_ro_uninitialize);
	if (!strcmp(n, "RoGetActivationFactory")) return reinterpret_cast<FARPROC>(nvgt_dl_ro_get_activation_factory);
	if (!strcmp(n, "RoOriginateLanguageException")) return reinterpret_cast<FARPROC>(nvgt_dl_ro_originate_language_exception);
	if (!strcmp(n, "PowerRegisterSuspendResumeNotification")) return reinterpret_cast<FARPROC>(nvgt_dl_power_register);
	if (!strcmp(n, "PowerUnregisterSuspendResumeNotification")) return reinterpret_cast<FARPROC>(nvgt_dl_power_unregister);
	return nullptr;
}
ExternC const PfnDliHook __pfnDliFailureHook2 = nvgt_delayload_failure;

#endif
