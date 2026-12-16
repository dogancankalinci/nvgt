/* sound.cpp - sound system implementation code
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
#include <cassert>
#include <memory>
#include <string>
#include <thread>
#include <chrono>
#ifdef _MSC_VER
#include <intrin.h> // _InterlockedCompareExchange
#endif
#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <shared_mutex>
#include <climits>
#include <cmath>
#include <cstring>
#include <initializer_list>
#include <vector>
#include <Poco/Exception.h>
#include <Poco/File.h>
#include <Poco/FileStream.h>
#include <Poco/Format.h>
#include <Poco/MemoryStream.h>
#include <Poco/UnicodeConverter.h>
#include <angelscript.h>
#include <scriptarray.h>
#include <scripthandle.h>
#include "filesystem.h" // FileExists
#include "jolt.h" // vector3
#include "misc_functions.h" // script_memory_buffer
#include "nvgt.h" // g_ScriptEngine
#include "nvgt_angelscript.h" // get_array_type
#include "nvgt_plugin.h"      // pack_interface
#include "sound.h"
#include <opus/opus.h>
#include <opus/opusenc.h>
#include "sound_nodes.h"
#include "pack.h"
#include "datastreams.h"
#include <miniaudio_wdl_resampler.h>
#include <atomic>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <cstdint>
#include <miniaudio_libvorbis.h>
#include <miniaudio_libopus.h>
#include <iostream>
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif
#if TARGET_OS_IPHONE
#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>
#endif
#ifdef __linux__
#include <SDL3/SDL_loadso.h>
static void quiet_alsa_handler(const char *file, int line, const char *function, int err, const char *fmt, ...) {}
#endif
using namespace std;

class sound_impl;
void wait(int ms);
// Globals, currently NVGT does not support instanciating multiple miniaudio contexts and NVGT provides a global sound engine.
static ma_context g_sound_context;
audio_engine *g_audio_engine = nullptr;
// g_audio_engine itself is read and swapped under this, held only for that and for taking a reference, never while an engine is made or destroyed, so that an audio thread can wait for it (see acquire_default_engine()). It's also written under g_soundsystem_init_mutex, which keeps the setup to one thread.
static std::mutex g_audio_engine_mutex;
static bool on_an_audio_thread();
static audio_engine* default_engine_pointer() {
	std::lock_guard<std::mutex> lock(g_audio_engine_mutex);
	return g_audio_engine;
}
audio_engine* current_default_engine_pointer() { return default_engine_pointer(); }
static void set_default_engine_pointer(audio_engine* engine) {
	std::lock_guard<std::mutex> lock(g_audio_engine_mutex);
	g_audio_engine = engine;
}
// The lowest sample rate taken for an engine, a decoder's or an encoder's output or a script's PCM. MiniAudio's resource manager decodes in pages of 1000 * (rate / 1000) frames, none below it, and rates of a few hertz made a source decode thousands of frames for each it gave, or a second of PCM take gigabytes, while rates between it and 8000, the lowest MiniAudio names, are found in old recordings and in sounds scripts make, and worked.
static constexpr ma_uint32 min_sample_rate = 1000;
mixer* g_audio_mixer = nullptr; // sound_default_mixer, under g_audio_mixer_mutex.
static std::mutex g_audio_mixer_mutex;
// sound_default_mixer with a reference of the caller's own, as sound_default_engine is handed out: read without one while another thread's assignment let go of the old mixer's last reference, a new sound was put on a mixer being destroyed.
static mixer* acquire_default_mixer() {
	std::lock_guard<std::mutex> lock(g_audio_mixer_mutex);
	if (g_audio_mixer) g_audio_mixer->duplicate();
	return g_audio_mixer;
}
mixer* get_sound_default_mixer() { return acquire_default_mixer(); } // The reference goes to the script.
void set_sound_default_mixer(mixer* mix) { // Takes the script's reference.
	// Not a sound, which a script can give as a mixer through a cast: it takes no input, so that every sound_play() was refused and every sound made played straight to the engine with that refusal left behind. Refused, the default kept.
	bool takes_input;
	{
		std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // As close() lets a sound's node go under it.
		takes_input = !mix || (mix->get_ma_node() && ma_node_get_input_bus_count(mix->get_ma_node()) > 0);
	}
	if (!takes_input) {
		mix->release();
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return;
	}
	mixer* old;
	{
		std::lock_guard<std::mutex> lock(g_audio_mixer_mutex);
		old = g_audio_mixer;
		g_audio_mixer = mix;
	}
	if (old) old->release(); // After the lock: it can be the last reference.
}
static std::atomic_flag g_soundsystem_initialized; // The context, the sound service and the device lists are set up, see init_sound_context().
static std::atomic_flag g_soundsystem_ready; // The engine exists. Set last so that no other thread can be told "initialized" while g_audio_engine is still null.
static std::recursive_mutex g_soundsystem_init_mutex; // Recursive because setting up re-enters init_sound() and init_sound_context() on this same thread.
static std::atomic_flag g_soundsystem_shut_down; // uninit_sound() ran: script threads still running are refused rather than given the default engine it let go.
// Sources being freed off the script's thread, by resource manager (see sound_impl::reap()), so that an engine, before its resource manager goes, and uninit_sound() can wait for them.
static std::mutex g_reaps_mutex;
static std::condition_variable g_reaps_done;
static std::unordered_map<ma_resource_manager*, int> g_reaps; // Under g_reaps_mutex.
static int g_network_reaps = 0; // Of those, closing a URL's stream, which can wait out a stalled read, a minute with Poco's timeout. Under g_reaps_mutex.
static std::unordered_map<ma_resource_manager*, int> g_network_reaps_of; // Those by resource manager. Under g_reaps_mutex.
static std::unordered_set<ma_resource_manager*> g_orphaned_managers; // Resource managers of engines destroyed while only URL reaps of theirs were left, which the last of those uninitializes and frees (see leave_to_network_reaps()). Under g_reaps_mutex.
// At most this many of a resource manager's at once; close() waits for another itself, so that sounds loaded and let go of faster than they decode don't pile up decodes nobody plays, each holding its whole decoded file and the job threads.
static constexpr int max_reaps = 2;
// Takes a place among those of a resource manager, if there is one, or past them for a caller that mustn't wait, as an audio thread: none once uninit_sound() shut the sound system down, the process's exit following.
static bool reserve_reap(ma_resource_manager* manager, bool past_max = false, bool network = false) {
	std::lock_guard<std::mutex> lock(g_reaps_mutex);
	if (g_soundsystem_shut_down.test()) return false;
	auto it = g_reaps.find(manager);
	if (!past_max && it != g_reaps.end() && it->second >= max_reaps) return false;
	try { // The entries made first, so that running out of memory gives no place, waited for by the caller, rather than a throw out of close() before it took the sound off the graph, or a place counted and never given back.
		g_reaps[manager];
		if (network) g_network_reaps_of[manager];
	} catch (...) {
		auto made = g_reaps.find(manager); // Not left at 0, which an engine's destruction took for a reap still to end and waited for without end.
		if (made != g_reaps.end() && made->second == 0) g_reaps.erase(made);
		return false;
	}
	g_reaps[manager]++;
	if (network) { // With its place, under the one lock: counted after it, the exit's wait could see a reap that wasn't yet counted as a URL's, and wait for it past its bound, as nothing woke it once it was.
		g_network_reaps++;
		g_network_reaps_of[manager]++;
	}
	return true;
}
// Gives it back, notified under the lock, so that nothing of a thread freeing a source runs once a waiter goes on, as to the process's exit.
static void end_reap(ma_resource_manager* manager, bool network = false) {
	std::unique_lock<std::mutex> lock(g_reaps_mutex);
	ma_resource_manager* orphan = nullptr;
	if (g_reaps[manager] == 1 && g_orphaned_managers.erase(manager) && !g_soundsystem_shut_down.test()) { // The last reap of an engine already destroyed, which left its resource manager to it; still counted, so that no waiter goes on meanwhile. Once the process exits, it is left to the exit.
		orphan = manager;
		lock.unlock();
		ma_resource_manager_uninit(orphan);
		lock.lock();
	}
	if (network) {
		g_network_reaps--;
		if (--g_network_reaps_of[manager] == 0) g_network_reaps_of.erase(manager);
	}
	if (--g_reaps[manager] == 0) g_reaps.erase(manager);
	delete orphan; // Freed only once it is counted no more: freed before, a manager made meanwhile at its address was taken for it, and left to reaps it never had.
	g_reaps_done.notify_all();
}
// For a resource manager whose engine is being destroyed: waits for its reaps but those closing a URL's stream, and if any of those are left, leaves the manager to the last of them to uninitialize and free, returning true. Waited for, a stalled read held the script destroying its own engine, or letting go of it, for up to a minute.
static bool leave_to_network_reaps(ma_resource_manager* manager) {
	std::unique_lock<std::mutex> lock(g_reaps_mutex);
	g_reaps_done.wait(lock, [manager]() {
		auto reaps = g_reaps.find(manager);
		if (reaps == g_reaps.end()) return true;
		auto network = g_network_reaps_of.find(manager);
		return network != g_network_reaps_of.end() && network->second == reaps->second;
	});
	if (!g_reaps.count(manager)) return false;
	try {
		g_orphaned_managers.insert(manager);
	} catch (...) { // Out of memory leaving it, from an engine's destructor, where a throw ended the program: its URLs' reaps waited for too, as they were before it could be left.
		g_reaps_done.wait(lock, [manager]() { return !g_reaps.count(manager); });
		return false;
	}
	return true;
}
// As the process exits: all of them, but not for long for those closing a URL's stream, which a stalled read kept from exiting for up to a minute, and which do nothing but wake when it times out.
static void wait_for_reaps_at_exit() {
	std::unique_lock<std::mutex> lock(g_reaps_mutex);
	g_reaps_done.wait(lock, []() {
		int reaps = 0;
		for (const auto& manager : g_reaps) reaps += manager.second;
		return reaps == g_network_reaps;
	});
	if (!g_reaps.empty()) g_reaps_done.wait_for(lock, std::chrono::seconds(3), []() { return g_reaps.empty(); });
}
// Engines and microphones being destroyed on threads of their own, let go of on an audio thread (see audio_engine_impl::release()), which sound_stop_script_callbacks() waits for, so that none releases a script function or closes a device once the script's module, or SDL, went.
static std::mutex g_detached_deletes_mutex;
static std::condition_variable g_detached_deletes_done;
static int g_detached_deletes = 0; // Under g_detached_deletes_mutex.
template<class T> static void delete_detached(T* object) {
	{
		std::lock_guard<std::mutex> lock(g_detached_deletes_mutex);
		g_detached_deletes++;
	}
	try {
		std::thread([object]() {
			delete object;
			std::lock_guard<std::mutex> lock(g_detached_deletes_mutex); // Notified under the lock, so that nothing of this thread runs once the waiter goes on.
			if (--g_detached_deletes == 0) g_detached_deletes_done.notify_all();
		}).detach();
	} catch (...) { // Left to the process's exit, as it can't be destroyed here.
		std::lock_guard<std::mutex> lock(g_detached_deletes_mutex);
		if (--g_detached_deletes == 0) g_detached_deletes_done.notify_all();
	}
}
static bool g_soundsystem_starting = false; // Under g_soundsystem_init_mutex: this thread is setting up, so a call re-entering from there is answered at once.
static std::atomic<bool> g_script_callbacks_stopped{false}; // See sound_stop_script_callbacks().
static std::atomic<int> g_script_callbacks_running{0}; // Processing callbacks calling the script right now.
thread_local ma_result g_soundsystem_last_error = MA_SUCCESS;
// Whether a time in milliseconds can be counted in frames at a rate, refusing with MA_INVALID_ARGS one whose frame count would overflow 64 bits and wrap, in NVGT's conversions and MiniAudio's alike, to a short time.
static bool frames_fit(unsigned long long& milliseconds, ma_uint32 sample_rate) {
	if (sample_rate && milliseconds > UINT64_MAX / sample_rate) milliseconds = UINT64_MAX / sample_rate; // The farthest a time in milliseconds reaches in frames: a time beyond it, as -1 for "never", is as far as any, rather than refused (fc6b1ffc), and no longer wraps to a near time as MiniAudio's product did.
	return true;
}
// Whether every value is a finite number, refusing with MA_INVALID_ARGS otherwise: a NaN or infinite volume, gain, distance or the like on one sound made every sample its engine mixed NaN, and a filter after it kept them NaN for good.
static bool finite_values(std::initializer_list<float> values) {
	for (float value : values) {
		if (!std::isfinite(value)) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
	}
	return true;
}
// Whether a cone's angles can be taken: an infinite inner angle is no cone, as any of 2 pi or more is, and infinite outer angles leave the outer gain, as they always did; only NaN and an inner angle of minus infinity, which made the gain NaN, are refused (f453eb18 and 28b60f73 refused every infinity).
static bool cone_angles(float inner_radians, float outer_radians) {
	if (!std::isnan(inner_radians) && !std::isnan(outer_radians) && inner_radians != -INFINITY) return true;
	g_soundsystem_last_error = MA_INVALID_ARGS;
	return false;
}
// Frames in milliseconds, exactly, and the most 64 bits hold for more: MiniAudio's frames * 1000 overflowed past 2^64 / 1000 frames, and the double this took there was off by hundreds of milliseconds, and converted out of its range near 2^64.
static unsigned long long milliseconds_of_frames(ma_uint64 frames, ma_uint32 sample_rate) {
	if (!sample_rate) return 0;
	const ma_uint64 seconds = frames / sample_rate, rest = frames % sample_rate * 1000 / sample_rate; // The rest below 1000.
	if (seconds > (~(ma_uint64)0 - rest) / 1000) return ~(ma_uint64)0;
	return seconds * 1000 + rest;
}
// Milliseconds in frames, rounded up, within 64 bits once frames_fit() said so. milliseconds_of_frames() rounds down, so that a position or time read and set back stays where it was: both rounding down, each round walked a millisecond back at any rate that isn't a multiple of 1000. It stays within a length, itself rounded down in milliseconds.
static ma_uint64 frames_of_milliseconds(ma_uint64 milliseconds, ma_uint32 sample_rate) { return milliseconds / 1000 * sample_rate + (milliseconds % 1000 * sample_rate + 999) / 1000; }
// Two counts of frames added, the most 64 bits hold for more: a bogus granule position gives a file up to 2^63 frames, which wrapped a chain's length and offsets.
static ma_uint64 saturated_sum(ma_uint64 a, ma_uint64 b) { return a > ~(ma_uint64)0 - b? ~(ma_uint64)0 : a + b; }
// Whether a count fits the 32 bits functions taking one count in, refusing with MA_TOO_BIG one that doesn't: cut to 32 bits, only what was left of it was taken, reported as all of it.
static bool count_fits(unsigned long long count) {
	if (count <= UINT_MAX) return true;
	g_soundsystem_last_error = MA_TOO_BIG;
	return false;
}
// Linear volumes a sound, mixer, engine or fade can be set to: finite, not negative, and no louder than max_volume_gain. MA_INVALID_ARGS otherwise. A negative one inverted the sound on an engine without PERCENTAGE_ATTRIBUTES, as engines refuse one.
static bool playable_volumes(std::initializer_list<float> linear_volumes) {
	if (!finite_values(linear_volumes)) return false;
	for (float volume : linear_volumes) {
		if (volume < 0 || volume > max_volume_gain) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
	}
	return true;
}
static thread_local bool t_script_read = false; // A script's own read or skip of a source is under way, which is told a decoder's read error rather than given its end (see held_decoder_read()).
struct script_read {
	bool was = t_script_read;
	script_read() { t_script_read = true; }
	~script_read() { t_script_read = was; }
};
// A fade's volumes as playable_volumes() takes them, a start below 0 being MiniAudio's "from the volume it is at" (see fade_volumes_to_linear()).
static bool playable_fade(float start_volume, float end_volume) { return finite_values({start_volume, end_volume}) && (start_volume < 0 || playable_volumes({start_volume})) && playable_volumes({end_volume}); }
static unordered_map<ma_data_source*, audio_data_source*> g_data_sources_map; // Only allow one audio_data_source wrapper per ma_data_source, should never be populated enough to be a performance hit.
static std::mutex g_data_sources_map_mutex; // Every decoder open/close inserts into or erases from this map, from whichever script thread does it; an unlocked unordered_map rehashing under a concurrent erase corrupts the heap.
static std::unique_ptr<sound_service> g_sound_service;
// These slots are what you use to refer to protocols (which are data sources like archives) and filters (which are transformations like encryption) after they've been plugged into the sound service.
static size_t g_encryption_filter_slot = 0;
static size_t g_pack_protocol_slot = 0;
static size_t g_memory_protocol_slot = 0;
static size_t g_netstream_protocol_slot = 0;
static std::vector<ma_decoding_backend_vtable *> g_decoders;
bool add_decoder(ma_decoding_backend_vtable *vtable) {
	if (std::find(g_decoders.begin(), g_decoders.end(), vtable) != g_decoders.end()) return true; // Once: a sound system setup run again after one that failed added the default decoders twice.
	try {
		g_decoders.push_back(vtable);
		return true;
	} catch (std::exception &) {
		return false;
	}
}
#ifdef MA_SUPPORT_AAUDIO
// MiniAudio's AAudio error callback reads the device's tear-down flag and then queues a reroute job. A callback that read the flag just before drain_aaudio_reroutes() raised it, and was then held up past the drain until the device was gone, still queued a job for freed memory. So the callback MiniAudio registers runs inside one that holds g_aaudio_error_mutex, which the drain also holds while it raises the flag: a callback either sees the flag or has queued its job before the drain starts waiting.
typedef void (*aaudio_error_callback)(void* stream, void* user_data, int32_t error);
static std::mutex g_aaudio_error_mutex;
static std::atomic<aaudio_error_callback> g_ma_aaudio_error_callback{nullptr};
static ma_proc g_aaudio_builder_set_error_callback = nullptr;
static void aaudio_error_callback_locked(void* stream, void* user_data, int32_t error) {
	std::lock_guard<std::mutex> lock(g_aaudio_error_mutex);
	g_ma_aaudio_error_callback.load()(stream, user_data, error);
}
static void set_aaudio_error_callback_locked(void* builder, aaudio_error_callback callback, void* user_data) {
	g_ma_aaudio_error_callback = callback;
	((void (*)(void*, aaudio_error_callback, void*))g_aaudio_builder_set_error_callback)(builder, aaudio_error_callback_locked, user_data);
}
static void lock_aaudio_error_callbacks(ma_context* context) {
	if (context->backend != ma_backend_aaudio || !context->aaudio.AAudioStreamBuilder_setErrorCallback || context->aaudio.AAudioStreamBuilder_setErrorCallback == (ma_proc)set_aaudio_error_callback_locked) return;
	g_aaudio_builder_set_error_callback = context->aaudio.AAudioStreamBuilder_setErrorCallback;
	context->aaudio.AAudioStreamBuilder_setErrorCallback = (ma_proc)set_aaudio_error_callback_locked;
}
// AAudio's error callback hands a disconnected or rerouted stream to the context's job thread as a reroute job that holds a raw pointer to the device, and ma_device_uninit only waits for a reroute that is already running, not for one still sitting in the queue. Such a job then runs after the device is gone: it locks the destroyed reroute mutex and reopens streams through freed memory. So before a device is uninitialized, raise its tear-down flag (the error callback then queues nothing new and a queued reroute returns at once), and wait until the job thread has worked through what is already queued. The thread runs its jobs one at a time in order, so once a job posted now has run, every reroute queued before it has finished. The second pass covers a context whose error callback could not be wrapped, where a callback that read the flag just before it was raised can post its job just after the first marker.
static ma_result aaudio_job_queue_marker(ma_job* job) {
	ma_event_signal((ma_event*)job->data.custom.data0);
	return MA_SUCCESS;
}
static void drain_aaudio_reroutes(ma_device* device) {
	if (!device || !device->pContext || device->pContext->backend != ma_backend_aaudio || ma_device_get_state(device) == ma_device_state_uninitialized) return;
	{
		std::lock_guard<std::mutex> lock(g_aaudio_error_mutex);
		__atomic_store_n(&device->aaudio.isTearingDown.value, MA_TRUE, __ATOMIC_SEQ_CST);
	}
	for (int pass = 0; pass < 2; pass++) {
		ma_event done;
		if (ma_event_init(&done) != MA_SUCCESS) return;
		ma_job job = ma_job_init(MA_JOB_TYPE_CUSTOM);
		job.data.custom.proc = aaudio_job_queue_marker;
		job.data.custom.data0 = (ma_uintptr)&done;
		if (ma_device_job_thread_post(&device->pContext->aaudio.jobThread, &job) == MA_SUCCESS) ma_event_wait(&done);
		ma_event_uninit(&done);
	}
}
// AAudio's framework callbacks run on binder threads and can still be under way when a stream is closed: a device update that finds the stream disconnected goes on using it after calling the error callback, whose reroute job closes it on the job thread, and the audio service can be setting its volume meanwhile. Android 11 and 12 then crash inside libaaudio on the freed stream. Oboe, Google's AAudio library, stops a stream and sleeps for one burst, 10 to 100 ms, before closing it for this reason. MiniAudio closes every stream, its reroutes included, through the context's pointer, so the context gets one that does the same.
static ma_proc g_aaudio_stream_close = nullptr, g_aaudio_stream_request_stop = nullptr, g_aaudio_stream_get_sample_rate = nullptr, g_aaudio_stream_get_frames_per_burst = nullptr;
static int32_t close_aaudio_stream_after_callbacks(void* stream) {
	typedef int32_t (*aaudio_stream_function)(void*);
	((aaudio_stream_function)g_aaudio_stream_request_stop)(stream);
	long long rate = ((aaudio_stream_function)g_aaudio_stream_get_sample_rate)(stream), burst = ((aaudio_stream_function)g_aaudio_stream_get_frames_per_burst)(stream);
	std::this_thread::sleep_for(std::chrono::milliseconds(std::clamp(rate > 0 && burst > 0? 1 + burst * 1000 / rate : 0LL, 10LL, 100LL)));
	return ((aaudio_stream_function)g_aaudio_stream_close)(stream);
}
static void delay_aaudio_stream_closes(ma_context* context) {
	if (context->backend != ma_backend_aaudio || context->aaudio.AAudioStream_close == (ma_proc)close_aaudio_stream_after_callbacks) return;
	if (!context->aaudio.AAudioStream_close || !context->aaudio.AAudioStream_requestStop || !context->aaudio.AAudioStream_getSampleRate || !context->aaudio.AAudioStream_getFramesPerBurst) return;
	g_aaudio_stream_close = context->aaudio.AAudioStream_close;
	g_aaudio_stream_request_stop = context->aaudio.AAudioStream_requestStop;
	g_aaudio_stream_get_sample_rate = context->aaudio.AAudioStream_getSampleRate;
	g_aaudio_stream_get_frames_per_burst = context->aaudio.AAudioStream_getFramesPerBurst;
	context->aaudio.AAudioStream_close = (ma_proc)close_aaudio_stream_after_callbacks;
}
#endif
static void uninit_device(ma_device* device) {
	#ifdef MA_SUPPORT_AAUDIO
	drain_aaudio_reroutes(device);
	#endif
	ma_device_uninit(device);
}
// Marks the setup under way for as long as it runs, also when it throws.
struct soundsystem_starting {
	soundsystem_starting() { g_soundsystem_starting = true; }
	~soundsystem_starting() { g_soundsystem_starting = false; }
};
// The context, the sound service and the device lists, which every engine needs, while init_sound() also builds the default engine. An engine of the script's own, such as one without a device, so doesn't depend on the default engine being buildable. False when the context can't start.
bool init_sound_context() {
	if (g_soundsystem_initialized.test()) return true;
	std::lock_guard<std::recursive_mutex> lock(g_soundsystem_init_mutex);
	if (g_soundsystem_initialized.test() || g_soundsystem_starting) return true; // set up by another thread while we waited for the lock, or a re-entrant call from the setup below on this one
	soundsystem_starting starting;
	#ifdef __linux__
	// Attempt to silence ALSA's verbose error output on headless servers; libasound may not be present so load it dynamically and ignore failure.
	typedef int (*snd_lib_error_set_handler_t)(void (*)(const char*, int, const char*, int, const char*, ...));
	if (SDL_SharedObject* alsa = SDL_LoadObject("libasound.so.2")) {
		if (auto set_handler = (snd_lib_error_set_handler_t)SDL_LoadFunction(alsa, "snd_lib_error_set_handler")) set_handler(quiet_alsa_handler);
	}
	#endif
	ma_context_config cfg = ma_context_config_init();
	cfg.coreaudio.sessionCategory = ma_ios_session_category_play_and_record;
	// Bluetooth output through A2DP, and not allow_bluetooth's hands-free profile as well: with both, iOS routes a device that has both to hands-free, its call-quality mono, for everything played, recording or not. A microphone then records from the device's own.
	cfg.coreaudio.sessionCategoryOptions =
		ma_ios_session_category_option_default_to_speaker |
		ma_ios_session_category_option_allow_bluetooth_a2dp |
		ma_ios_session_category_option_allow_air_play |
		ma_ios_session_category_option_mix_with_others;
	if ((g_soundsystem_last_error = ma_context_init(nullptr, 0, &cfg, &g_sound_context)) != MA_SUCCESS)
		return false;
	#ifdef MA_SUPPORT_AAUDIO
	delay_aaudio_stream_closes(&g_sound_context);
	lock_aaudio_error_callbacks(&g_sound_context);
	#endif
	try {
		g_sound_service = sound_service::make();
	} catch (const std::exception&) { // Out of memory: it throws rather than returning null, which left the context made, and the next call made it again over the one there.
		g_sound_service = nullptr;
		g_soundsystem_last_error = MA_OUT_OF_MEMORY;
	}
	if (g_sound_service == nullptr) {
		ma_context_uninit(&g_sound_context);
		return false;
	}
	// A throw from here on, as on running out of memory, takes down what was made, as the failures above do: left, the next call made the context again over the one there.
	try {
		// Each registration's failure counts too, which each reports rather than throws: ignored, its slot stayed 0, so that a decryption key dereferenced filter 0's empty entry, packs were read from the disk and memory loads failed.
		bool registered =
			// Register encryption support:
			g_sound_service->register_filter(encryption_filter::get_instance(), g_encryption_filter_slot) &&
			// And access to packs, et al:
			g_sound_service->register_protocol(pack_protocol::get_instance(), g_pack_protocol_slot) &&
			g_sound_service->register_protocol(memory_protocol::get_instance(), g_memory_protocol_slot) &&
			g_sound_service->register_protocol(netstream_protocol::get_instance(), g_netstream_protocol_slot) &&
			// Install default decoders into miniaudio.
			add_decoder(ma_decoding_backend_libvorbis) &&
			add_decoder(ma_decoding_backend_libopus);
		if (!registered) throw std::bad_alloc(); // As below.
		refresh_audio_devices();
	} catch (...) {
		g_sound_service.reset();
		ma_context_uninit(&g_sound_context);
		g_soundsystem_last_error = MA_OUT_OF_MEMORY;
		return false;
	}
	g_soundsystem_initialized.test_and_set(); // only now may other threads use what is set up here
	return true;
}
bool init_sound() {
	if (g_soundsystem_ready.test()) return true;
	// Everything below runs under the lock: a second thread must wait for the engine to exist rather than be told the system is ready while it is still being built. Not an audio thread, as a processing callback of a script's own engine, which waited there while another thread made the default engine, opening and starting its device: it's told MA_BUSY instead.
	std::unique_lock<std::recursive_mutex> lock(g_soundsystem_init_mutex, std::defer_lock);
	if (!on_an_audio_thread()) lock.lock();
	else if (!lock.try_lock()) {
		g_soundsystem_last_error = MA_BUSY;
		return false;
	}
	if (g_soundsystem_ready.test()) return true; // another thread finished initializing while we waited for the lock
	if (g_soundsystem_shut_down.test()) throw_refusal(MA_INVALID_OPERATION, "the sound system has shut down");
	if (g_soundsystem_starting) return true; // re-entrant call from the setup, on this very thread; the engine is not assigned yet but everything it needs already is
	if (!init_sound_context()) return false;
	// An engine that can't be built, as on a machine without an output device, throws here, and again on each later call, which tries anew, rather than letting later calls report the system ready with g_audio_engine null.
	{
		soundsystem_starting starting;
		set_default_engine_pointer(new_audio_engine(audio_engine::PERCENTAGE_ATTRIBUTES | audio_engine::NO_CLIP));
	}
	g_soundsystem_ready.test_and_set(); // only now may other threads use the default engine
	return true;
}
void uninit_sound() {
	if (!g_soundsystem_initialized.test())
		return;
	stop_plugin_engine_sweeper(); // First, as it lets go of engines.
	// Before the garbage collection, which can let go of a script's own engine for the last time, as a finished sound played from it does: once shut down, that engine is left to the process's exit (see audio_engine_impl::release()) rather than destroyed after SDL took down what its device needs.
	g_soundsystem_shut_down.test_and_set();
	garbage_collect_inline_sounds();
	wait_for_reaps_at_exit(); // Sources a closed sound left still decoding are freed before the process's exit, as closing them did; none are handed over once shut down.
	std::lock_guard<std::recursive_mutex> lock(g_soundsystem_init_mutex);
	g_soundsystem_ready.clear(); // So that init_sound() refuses later calls instead of reporting a ready system whose engine is gone.
	if (audio_engine* engine = default_engine_pointer()) {
		set_default_engine_pointer(nullptr);
		engine->release();
	}
}

// audio device enumeration, we'll just maintain a global list of available devices, vectors of ma_device_info structures for the c++ side and CScriptArrays of device names on the Angelscript side. It is important that the data in these arrays is index aligned.
// Devices come and go while a program runs, so the lists are taken anew whenever a script reads one, and when a device in use isn't in them. Each taking makes new arrays, so an array a script holds never changes under it. g_devices_mutex covers the lists and the arrays' pointers.
static std::mutex g_devices_mutex;
static vector<ma_device_info> g_sound_input_devices, g_sound_output_devices;
static CScriptArray *g_sound_script_input_devices = nullptr, *g_sound_script_output_devices = nullptr;
struct audio_device_lists {
	vector<ma_device_info> inputs, outputs;
	CScriptArray *input_names = nullptr, *output_names = nullptr;
	bool failed = false; // Out of memory listing them.
};
ma_bool32 ma_device_enum_callback(ma_context * /*ctx*/, ma_device_type type, const ma_device_info *info, void *user) {
	audio_device_lists *lists = (audio_device_lists*)user;
	// Nothing thrown back through MiniAudio, which holds its enumeration lock while it calls this, so that a throw, as on running out of memory, left it locked and every later device list waited for good: the enumeration is stopped instead, its lists not taken.
	try {
		string devname = info->name;
		if (type == ma_device_type_playback) {
			lists->outputs.push_back(*info);
			lists->output_names->InsertLast(&devname);
		} else if (type == ma_device_type_capture) {
			lists->inputs.push_back(*info);
			lists->input_names->InsertLast(&devname);
		}
	} catch (...) {
		lists->failed = true;
		return MA_FALSE;
	}
	return MA_TRUE;
}
bool refresh_audio_devices() {
	if (!init_sound_context())
		return false;
	audio_device_lists lists;
	lists.input_names = CScriptArray::Create(get_array_type("array<string>"));
	lists.output_names = CScriptArray::Create(get_array_type("array<string>"));
	if (!lists.input_names || !lists.output_names) { // No memory for them: the enumeration added to a null array, and a null one kept was handed out.
		if (lists.input_names) lists.input_names->Release();
		if (lists.output_names) lists.output_names->Release();
		g_soundsystem_last_error = MA_OUT_OF_MEMORY;
		return false;
	}
	ma_result result = ma_context_enumerate_devices(&g_sound_context, ma_device_enum_callback, &lists);
	if (result == MA_SUCCESS && lists.failed) result = MA_OUT_OF_MEMORY;
	// A name the array couldn't grow for, which it doesn't throw for, left the names out of step with the devices, so that a name's index opened another device.
	if (result == MA_SUCCESS && (lists.input_names->GetSize() != lists.inputs.size() || lists.output_names->GetSize() != lists.outputs.size())) result = MA_OUT_OF_MEMORY;
	if (result == MA_SUCCESS) { // Otherwise the lists taken before stay.
		std::lock_guard<std::mutex> lock(g_devices_mutex);
		g_sound_input_devices.swap(lists.inputs);
		g_sound_output_devices.swap(lists.outputs);
		std::swap(g_sound_script_input_devices, lists.input_names);
		std::swap(g_sound_script_output_devices, lists.output_names);
	}
	// The arrays not kept, after the lock: those taken before, which scripts may still hold, or these new ones.
	if (lists.input_names) lists.input_names->Release();
	if (lists.output_names) lists.output_names->Release();
	g_soundsystem_last_error = result;
	return result == MA_SUCCESS;
}
// Copies the id of the device at index in its list, for opening it; false for an index the list doesn't have.
static bool audio_device_id(ma_device_type type, int index, ma_device_id &id) {
	std::lock_guard<std::mutex> lock(g_devices_mutex);
	const vector<ma_device_info> &list = type == ma_device_type_capture? g_sound_input_devices : g_sound_output_devices;
	if (index < 0 || index >= int(list.size())) return false;
	id = list[index].id;
	return true;
}
// The id of the system's default output device, looked up in a list of its own: the lists scripts read are left as they were, as their indexes are of the lists as last read (taken anew, an index read before could name another device). False where the devices can't be listed or none is marked the default.
static bool default_output_device_id(ma_device_id &id) {
	if (!init_sound_context()) return false;
	struct found_default { ma_device_id id; bool found = false; } found;
	ma_result result = ma_context_enumerate_devices(&g_sound_context, [](ma_context*, ma_device_type type, const ma_device_info* info, void* user) -> ma_bool32 {
		found_default* f = (found_default*)user;
		if (type != ma_device_type_playback || !info->isDefault) return MA_TRUE;
		f->id = info->id;
		f->found = true;
		return MA_FALSE;
	}, &found);
	if (result != MA_SUCCESS || !found.found) return false;
	id = found.id;
	return true;
}
// The index of an open device in its list, or -1. A device that isn't there, as one plugged in after the lists were taken, has them taken anew once; one still missing then isn't looked for anew until another device goes missing.
static bool on_an_audio_thread();
static int audio_device_index(ma_device_type type, const ma_device_id &id) {
	static ma_device_id unlisted[2];
	static bool has_unlisted[2] = {false, false};
	const int t = type == ma_device_type_capture? 1 : 0;
	for (int attempt = 0;; attempt++) {
		{
			std::lock_guard<std::mutex> lock(g_devices_mutex);
			const vector<ma_device_info> &list = t? g_sound_input_devices : g_sound_output_devices;
			for (std::size_t i = 0; i < list.size(); i++) {
				if (ma_device_id_equal(&list[i].id, &id)) return int(i);
			}
			if (attempt > 0) {
				unlisted[t] = id;
				has_unlisted[t] = true;
				return -1;
			}
			if (has_unlisted[t] && ma_device_id_equal(&unlisted[t], &id)) return -1;
		}
		// Not from an audio thread, as a processing callback reading the device: listing the devices there held up the audio for milliseconds, and making the script's arrays for the list can wait for the script's build lock, which a thread destroying the engine can hold while it waits for that callback. Only the list as last taken is looked in then.
		if (on_an_audio_thread() || !refresh_audio_devices()) return -1;
	}
}
// Better to return an empty array instead of null for now. A single one, as the script adds its own reference to what these return, so a new array each time was never let go.
// Made again by a later call when there was no memory for it: kept null for good, every read that fell back on it dereferenced null.
static CScriptArray *empty_device_list() {
	static std::atomic<CScriptArray*> empty{nullptr};
	CScriptArray* made = empty.load(std::memory_order_acquire);
	if (made) return made;
	if (!(made = CScriptArray::Create(get_array_type("array<string>")))) return nullptr;
	CScriptArray* there = nullptr;
	if (!empty.compare_exchange_strong(there, made, std::memory_order_acq_rel)) { // Another thread's, made meanwhile.
		made->Release();
		return there;
	}
	return made;
}
// The empty list with a reference of the caller's own, or null with MA_OUT_OF_MEMORY.
static CScriptArray *acquire_empty_device_list() {
	CScriptArray* empty = empty_device_list();
	if (!empty) {
		g_soundsystem_last_error = MA_OUT_OF_MEMORY;
		return nullptr;
	}
	empty->AddRef();
	return empty;
}
// The types the sound system's script calls make, kept once looked up: get_array_type() can wait for the build lock when a type isn't in its cache, which on an audio thread, as in a processing callback, held up the audio, and could wait for a thread destroying the engine while that waited for the callback (see data_callback()). Looked up on a script thread when a processing callback is set, so that its calls find them.
static std::atomic<asITypeInfo*> g_float_array_type{nullptr}, g_float_buffer_type{nullptr};
static asITypeInfo* kept_type(std::atomic<asITypeInfo*>& kept, const char* decl) {
	asITypeInfo* type = kept.load(std::memory_order_acquire);
	if (!type && (type = get_array_type(decl))) kept.store(type, std::memory_order_release);
	return type;
}
static asITypeInfo* float_array_type() { return kept_type(g_float_array_type, "array<float>"); }
// The error for an array the add-on couldn't make, which it says with a script exception rather than throwing: one too large, below the limit the reads refuse with throw_refusal(), or no memory for it.
static ma_result array_refusal(asIScriptContext* ctx) {
	const char* why = ctx->GetExceptionString();
	return why && strcmp(why, "Out of memory") == 0? MA_OUT_OF_MEMORY : MA_INVALID_ARGS;
}
// Each with a reference of the caller's own, taken under the lock, as a list taken anew on another thread lets go of the one before.
// On an audio thread, as in a processing callback, the lists as last taken, without listing the devices there, which held up the audio for milliseconds.
// The empty list where none was taken yet, as when listing failed or on an audio thread before a script thread listed; checked under the lock as well, as a listing on another thread swaps the pointer, which was read unlocked.
CScriptArray *get_sound_input_devices() {
	if (!on_an_audio_thread()) refresh_audio_devices();
	{
		std::lock_guard<std::mutex> lock(g_devices_mutex);
		if (g_sound_script_input_devices) {
			g_sound_script_input_devices->AddRef();
			return g_sound_script_input_devices;
		}
	}
	return acquire_empty_device_list(); // Outside the lock, which the empty list doesn't need.
}
CScriptArray *get_sound_output_devices() {
	if (!on_an_audio_thread()) refresh_audio_devices();
	{
		std::lock_guard<std::mutex> lock(g_devices_mutex);
		if (g_sound_script_output_devices) {
			g_sound_script_output_devices->AddRef();
			return g_sound_script_output_devices;
		}
	}
	return acquire_empty_device_list();
}

vector3 ma_vec3_to_vector3(const ma_vec3f &v) { return vector3(v.x, v.y, v.z); }
ma_format ma_format_from_angelscript_type(int type_id) {
	if (type_id == asTYPEID_FLOAT)
		return ma_format_f32;
	else if (type_id == asTYPEID_INT32)
		return ma_format_s32;
	else if (type_id == asTYPEID_INT16)
		return ma_format_s16;
	else if (type_id == asTYPEID_UINT8)
		return ma_format_u8;
	else
		return ma_format_unknown;
}

// A cone's three values, set together and read together. The audio thread reads them for every block without a lock and never sees part of one setting with part of another: kept as three separate atomics, as they were, a block could take a new inner angle with the old outer angle and gain, a one-block jump in the gain. Two slots: a writer, under its own lock, fills the one not published and then publishes it with a new count; the reader reads the published slot and checks the count is unchanged, trying a few times at most, so it never waits on a writer the scheduler has paused (a sequence count, as there was, made it spin until that writer ran again). Only two settings landing within one read could mix values, and then only for that block.
struct cone_snapshot {
	struct slot { std::atomic<float> inner, outer, outer_gain; };
	slot slots[2];
	std::atomic<unsigned int> published{0}; // The count of settings times two, plus the slot published.
	std::mutex writer;
	cone_snapshot() {
		for (slot& s : slots) { s.inner = 6.283185f; s.outer = 6.283185f; s.outer_gain = 0; } // MiniAudio's defaults: no cone.
	}
	void set(float i, float o, float g) {
		std::lock_guard<std::mutex> lock(writer);
		const unsigned int p = published.load(std::memory_order_relaxed), next = (p & 1) ^ 1;
		slots[next].inner.store(i, std::memory_order_relaxed);
		slots[next].outer.store(o, std::memory_order_relaxed);
		slots[next].outer_gain.store(g, std::memory_order_relaxed);
		published.store((((p >> 1) + 1) << 1) | next, std::memory_order_release);
	}
	void get(float& i, float& o, float& g) const {
		for (int tries = 0; ; tries++) {
			const unsigned int p = published.load(std::memory_order_acquire);
			const slot& s = slots[p & 1];
			i = s.inner.load(std::memory_order_relaxed);
			o = s.outer.load(std::memory_order_relaxed);
			g = s.outer_gain.load(std::memory_order_relaxed);
			std::atomic_thread_fence(std::memory_order_acquire);
			if (published.load(std::memory_order_relaxed) == p || tries == 3) return;
		}
	}
};
// The following function based on ma_sound_get_direction_to_listener.
// A sound's position relative to its listener, as MiniAudio's ma_spatializer_get_relative_position_and_direction() works it out, but in double: in float the listener's transform overflowed for positions about 1e19 or more apart, giving an infinite position with no direction to pan by, and a NaN one for positions near the float's limit. False without an engine.
// With facing, the sound's direction in the same frame, as MiniAudio's function gives it: turned by the same axes, so that a cone compares it with the position in one frame, which MiniAudio's own axes and these differ from when the listener looks along the world's up.
static bool sound_relative_position(const ma_sound* sound, double relative[3], double* facing = nullptr) {
	const ma_spatializer* spatializer = &sound->engineNode.spatializer;
	ma_vec3f position = ma_spatializer_get_position(spatializer);
	ma_engine* engine = ma_sound_get_engine(sound);
	if (!engine) return false;
	if (ma_spatializer_get_positioning(spatializer) == ma_positioning_relative) {
		relative[0] = position.x;
		relative[1] = position.y;
		relative[2] = position.z;
		if (facing) {
			ma_vec3f direction = ma_spatializer_get_direction(spatializer);
			facing[0] = direction.x;
			facing[1] = direction.y;
			facing[2] = direction.z;
		}
		return true;
	}
	const ma_spatializer_listener* listener = &engine->listeners[ma_sound_get_listener_index(sound)];
	ma_vec3f listener_position = ma_spatializer_listener_get_position(listener), forward = ma_spatializer_listener_get_direction(listener), up = listener->config.worldUp;
	auto normalize = [](double v[3]) {
		double length = sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
		if (length > 0) for (int i = 0; i < 3; i++) v[i] /= length;
	};
	double axis_z[3] = {forward.x, forward.y, forward.z};
	normalize(axis_z);
	if (axis_z[0] == 0 && axis_z[1] == 0 && axis_z[2] == 0) axis_z[2] = -1; // A direction of no length, as MiniAudio's listener starts, -z, rather than no forward axis at all.
	double axis_x[3] = {axis_z[1] * up.z - axis_z[2] * up.y, axis_z[2] * up.x - axis_z[0] * up.z, axis_z[0] * up.y - axis_z[1] * up.x};
	normalize(axis_x);
	if (axis_x[0] == 0 && axis_x[1] == 0 && axis_x[2] == 0) { // Looking along the world's up, or a world up of no length: across forward from x, or from y when forward lies along x, where MiniAudio's fallback of x itself left a sound's offset along two axes uncounted.
		double across[3] = {0, 0, 0};
		across[std::fabs(axis_z[0]) < 0.9? 0 : 1] = 1;
		axis_x[0] = axis_z[1] * across[2] - axis_z[2] * across[1];
		axis_x[1] = axis_z[2] * across[0] - axis_z[0] * across[2];
		axis_x[2] = axis_z[0] * across[1] - axis_z[1] * across[0];
		normalize(axis_x);
	}
	double axis_y[3] = {axis_x[1] * axis_z[2] - axis_x[2] * axis_z[1], axis_x[2] * axis_z[0] - axis_x[0] * axis_z[2], axis_x[0] * axis_z[1] - axis_x[1] * axis_z[0]};
	if (listener->config.handedness == ma_handedness_left) for (double& component : axis_x) component = -component;
	double offset[3] = {(double)position.x - listener_position.x, (double)position.y - listener_position.y, (double)position.z - listener_position.z};
	relative[0] = axis_x[0] * offset[0] + axis_x[1] * offset[1] + axis_x[2] * offset[2];
	relative[1] = axis_y[0] * offset[0] + axis_y[1] * offset[1] + axis_y[2] * offset[2];
	relative[2] = -(axis_z[0] * offset[0] + axis_z[1] * offset[1] + axis_z[2] * offset[2]);
	if (facing) {
		ma_vec3f direction = ma_spatializer_get_direction(spatializer);
		const double d[3] = {direction.x, direction.y, direction.z};
		facing[0] = axis_x[0] * d[0] + axis_x[1] * d[1] + axis_x[2] * d[2];
		facing[1] = axis_y[0] * d[0] + axis_y[1] * d[1] + axis_y[2] * d[2];
		facing[2] = -(axis_z[0] * d[0] + axis_z[1] * d[1] + axis_z[2] * d[2]);
	}
	return true;
}
MA_API float ma_sound_get_distance_to_listener(const ma_sound *pSound) {
	double relative[3];
	if (pSound == NULL || !sound_relative_position(pSound, relative))
		return 0;
	return (float)sqrt(relative[0] * relative[0] + relative[1] * relative[1] + relative[2] * relative[2]); // Infinite only past the float's range.
}

template <class A, class B>
static B *op_cast(A *from) {
	B *casted = dynamic_cast<B *>(from);
	if (!casted)
		return nullptr;
	casted->duplicate();
	return casted;
}

// BGT seems to have used db for it's pan, we need to emulate that if the user chooses to enable backward compatibility options.
float pan_linear_to_db(float linear) {
	linear = clamp(linear, -1.0f, 1.0f);
	float db = ma_volume_linear_to_db(linear > 0 ? 1.0f - linear : linear + 1.0f);
	return linear > 0 ? db * -1.0f : db;
}
float pan_db_to_linear(float db) {
	db = clamp(db, -100.0f, 100.0f);
	float l = ma_volume_db_to_linear(fabs(db) * -1.0f);
	return db > 0 ? 1.0f - l : -1.0f + l;
}
// Callbacks for MiniAudio to write raw PCM to wav in memory. A write the stream didn't take is reported as such.
ma_result wav_write_proc(ma_encoder *pEncoder, const void *pBufferIn, size_t bytesToWrite, size_t *pBytesWritten) {
	std::ostream *stream = static_cast<std::ostream *>(pEncoder->pUserData);
	stream->write((const char *)pBufferIn, bytesToWrite);
	if (!stream->good()) {
		*pBytesWritten = 0;
		return MA_ERROR;
	}
	*pBytesWritten = bytesToWrite;
	return MA_SUCCESS;
}
ma_result wav_seek_proc(ma_encoder *pEncoder, ma_int64 offset, ma_seek_origin origin) {
	std::ostream *stream = static_cast<std::ostream *>(pEncoder->pUserData);
	// dr_wav updates the sizes in the header after every write and then seeks back to the end, so every origin must be supported or each write lands on top of the last.
	stream->seekp(offset, origin == ma_seek_origin_end ? std::ios::end : origin == ma_seek_origin_current ? std::ios::cur : std::ios::beg);
	if (!stream->good())
		return MA_ERROR;
	return MA_SUCCESS;
}

// The following code manages inlined, one-shot sounds. While miniaudio does provide support for this, it is subpar when considering what NVGT users wish for, namely it cannot return the ma_sound that was created.
unordered_set<sound*> g_inlined_sounds;
mutex g_inlined_sounds_mutex;
static bool sound_due_to_play(sound* s); // After sound_impl.
// A pack's read-only copy, for a load or the default pack, given back with release() as pack_interface is counted, rather than deleted: a plugin's make_immutable() may hand over a reference to a pack that is read-only already, which deleting freed under its other holders.
static std::shared_ptr<const pack_interface> immutable_pack(const pack_interface* pack) {
	const pack_interface* copy;
	try {
		copy = pack->make_immutable();
	} catch (...) { // As a pack open for writing throws, so that the script reading the error after catching doesn't see an earlier call's.
		g_soundsystem_last_error = MA_INVALID_ARGS;
		throw;
	}
	if (!copy) throw_refusal(MA_INVALID_ARGS, "the pack gave no read-only copy"); // Refused, as a pack open for writing is: a null copy loaded from sound_default_pack's, or from disk for a decoder, and as the default pack failed every load.
	return std::shared_ptr<const pack_interface>(copy, [](const pack_interface* p) { p->release(); });
}
void garbage_collect_inline_sounds() {
	vector<sound*> finished;
	{
		unique_lock<mutex> lock(g_inlined_sounds_mutex); // For the whole walk, as sounds that start playing on other threads are added meanwhile.
		try { // Room for all of them before any is taken out: a push_back running out of memory threw with sounds already taken out, never released.
			finished.reserve(g_inlined_sounds.size());
		} catch (...) {
			return; // Collected by a later call.
		}
		for (auto it = g_inlined_sounds.begin(); it != g_inlined_sounds.end();) {
			if (sound_due_to_play(*it)) ++it;
			else {
				finished.push_back(*it);
				it = g_inlined_sounds.erase(it);
			}
		}
	}
	for (sound *s : finished) s->release(); // Not under the lock, which closing a sound could need.
	let_go_of_plugin_lent_engines(default_engine_pointer()); // Those due, as often as sounds are made and loaded.
}

// Sound shapes let mixer/sound::set_position_3d position the sound as though it was more than one tile wide in each direction.
std::unordered_map<int, sound_shape_setup_callback*> g_sound_shape_setup_callbacks;
void register_sound_shape_type(int type_id, sound_shape_setup_callback* setup) { if (type_id > 0) g_sound_shape_setup_callbacks[type_id] = setup; }
// A shaped sound or mixer is placed from where its listener is, so each move of a listener places those of its engine again, on the thread that moved it. Taken before a mixer's spatialization_params_mutex.
class mixer_impl;
static std::mutex g_shaped_mixers_mutex;
static std::unordered_set<mixer_impl*> g_shaped_mixers;
static void place_shaped_mixers(audio_engine* engine);
sound_shape* sound_shape_builtin_standard_setup(mixer* snd, CScriptHandle* shape_ref) {
	// This assumes that the shape object has already been created by the scripter and is contained within the CScriptHandle we've received.
	sound_shape* shape = (sound_shape*)(shape_ref->GetRef());
	shape->duplicate();
	return shape;
}
class sound_aabb_shape : public sound_shape {
public:
	std::atomic<float> left_range, right_range, backward_range, forward_range, lower_range, upper_range; // Set by the script, read by whichever thread moves a listener.
	sound_aabb_shape(float left_range, float right_range, float backward_range, float forward_range, float lower_range, float upper_range) : sound_shape(), left_range(left_range), right_range(right_range), backward_range(backward_range), forward_range(forward_range), lower_range(lower_range), upper_range(upper_range) {}
	bool contains(const vector3& listener_position, vector3& sound_position) override {
		// The box between the two corners the ranges make, whichever way round: ranges whose sum is negative on an axis crossed its corners over, which std::clamp() below is undefined for, and the sound played from the box's far edge.
		// A NaN range counts as 0, the box ending at the position that way, and reads back as set: taken as it was, the corner on that axis was NaN, which the minimum and maximum below pass over, collapsing the box onto its other corner, and the sound played from the far edge. An infinite one is a box without an end that way (see place_in_shape_locked()).
		auto range = [](const std::atomic<float>& r) { const float value = r.load(); return std::isnan(value)? 0.0f : value; };
		vector3 low_corner = sound_position - vector3(range(left_range), range(backward_range), range(lower_range)), high_corner = sound_position + vector3(range(right_range), range(forward_range), range(upper_range));
		vector3 low = vector3::sMin(low_corner, high_corner), high = vector3::sMax(low_corner, high_corner);
		if (listener_position.GetX() >= low.GetX() && listener_position.GetX() <= high.GetX() && listener_position.GetY() >= low.GetY() && listener_position.GetY() <= high.GetY() && listener_position.GetZ() >= low.GetZ() && listener_position.GetZ() <= high.GetZ()) return true;
		sound_position.SetX(clamp(listener_position.GetX(), low.GetX(), high.GetX()));
		sound_position.SetY(clamp(listener_position.GetY(), low.GetY(), high.GetY()));
		sound_position.SetZ(clamp(listener_position.GetZ(), low.GetZ(), high.GetZ()));
		return false;
	}
};
sound_aabb_shape* create_sound_aabb_shape(float left_range, float right_range, float backward_range, float forward_range, float lower_range, float upper_range) { return new sound_aabb_shape(left_range, right_range, backward_range, forward_range, lower_range, upper_range); }

// An engine's endpoint, which lives exactly as long as its engine: its references are the engine's, so a script holding the endpoint keeps the engine, while the engine, which deletes it, isn't kept alive by it. A reference of its own on the engine made the two hold each other, and no engine was ever destroyed.
class audio_engine_impl;
class audio_engine_endpoint final : public audio_node_impl {
public:
	audio_engine_endpoint(ma_node_base *endpoint, audio_engine *e) : audio_node_impl(endpoint, e) { engine->release(); } // Gives back the reference the node took; the engine's own keeps it alive.
	~audio_engine_endpoint() { engine = nullptr; } // So the node doesn't give it back a second time.
	void duplicate() override { engine->duplicate(); }
	void release() override { engine->release(); }
	// Nothing reads an endpoint's output but a loop back into the endpoint, which MiniAudio read without end through a passthrough node such as a chain or an encoder: such a loop is refused by the attach every node makes (see reaches_node() in audio_node_impl::attach_output_bus()). Any other attachment is taken as it always was, where 078e68bd refused them all; it carries nothing, as an engine is mixed into another through its own node.
	bool attach_output_bus(unsigned int output_bus, audio_node *destination, unsigned int destination_input_bus) override {
		return audio_node_impl::attach_output_bus(output_bus, destination, destination_input_bus);
	}
	// Its time is the engine's: set as the engine's, which also has the sounds forget the blocks they saw under way, as setting the node's alone didn't, so that a stop could be taken as come, or a fade placed, by a block the time was set back from.
	bool set_time(unsigned long long local_time) override { return engine->set_time_in_frames(local_time); }
};
// Miniaudio objects must be allocated on the heap as nvgt's API introduces the concept of an uninitialized sound, which a stack based system would make more difficult to implement.
// What MiniAudio's resource managers and engines couldn't allocate, counted on whatever thread did, a sound's own node and processing cache going through its engine's: MiniAudio reports a full job queue as MA_OUT_OF_MEMORY too, which needs no allocation, so a load refused with it while no allocation failed is the queue's backlog, which load_source() waits out and tries again. Refused while one did, as for a decoded buffer too large for memory, it was tried ten times over, each time opening and decoding the file again.
static std::atomic<unsigned int> g_resource_allocations_failed{0};
static void* resource_malloc(size_t size, void*) {
	void* p = ma_malloc(size, nullptr);
	if (!p && size) g_resource_allocations_failed.fetch_add(1);
	return p;
}
static void* resource_realloc(void* p, size_t size, void*) {
	void* q = ma_realloc(p, size, nullptr);
	if (!q && size) g_resource_allocations_failed.fetch_add(1);
	return q;
}
static void resource_free(void* p, void*) { ma_free(p, nullptr); }
class audio_engine_impl final : public audio_node_impl, public virtual audio_engine {
	std::unique_ptr<ma_engine> engine;
	std::unique_ptr<ma_resource_manager> resource_manager;
	std::unique_ptr<ma_device> device;
	bool device_follows_default = true; // Whether the device was opened as the system's default rather than by its id, as the constructor and assigning -1 do.
	// The default device as it was when set_device(-1) last opened it, if known. Assigning -1 again leaves the device alone only while the default is still that device, where reopening would change nothing but leave a gap; otherwise it is opened anew, as it always was, so that on a backend whose default-opened stream stays where it is when the system's default changes, playback moves to the new default (6670164f left it alone whenever it followed the default).
	ma_device_id default_when_opened;
	bool default_when_opened_known = false;
	std::atomic<bool> started{false}; // Whether the engine is meant to run: started by the constructor or start(), until stop(). set_device() starts the new device only then.
	// set_device(), start() and stop() of the engine, one at a time: two threads changing its device at once, as by assigning sound_output_device, uninitialised and opened its one ma_device under each other, and both waited for good.
	mutable std::mutex device_mutex;
	std::atomic<asIScriptFunction*> script_data_callback;
	audio_engine_endpoint *engine_endpoint; // Upon engine creation we'll call ma_engine_get_endpoint once so as to avoid creating more than one of our wrapper objects when our engine->get_endpoint() function is called.
	std::mutex callback_mutex; // Lets the device's thread take a reference of its own to script_data_callback before set_processing_callback() can let it go.
	asITypeInfo *script_data_buffer_type = nullptr; // memory_buffer<float>, the type of the callback's buffer, looked up by set_processing_callback() on the script's thread and read under callback_mutex.
	inline static thread_local audio_engine_impl *processing = nullptr; // The engine whose device this thread is running the data callback of, see release().
	struct processing_scope {
		processing_scope(audio_engine_impl *engine) { audio_engine_impl::processing = engine; }
		~processing_scope() { audio_engine_impl::processing = nullptr; }
	};
	// A reference for the data callback, unless the last one is already gone and the engine is being destroyed on another thread, which waits for the callback to return; a plain duplicate() would bring it back for a second destruction.
	bool duplicate_if_alive() {
		for (int count = refcount; count > 0;) {
			#ifdef _MSC_VER
			int seen = _InterlockedCompareExchange(reinterpret_cast<volatile long*>(&refcount), count + 1, count);
			#else
			int seen = __sync_val_compare_and_swap(&refcount, count, count + 1);
			#endif
			if (seen == count) return true;
			count = seen;
		}
		return false;
	}
	// Mixing needs no reference: destroying the engine stops the device first, which waits for this call to return. Calling the script does, as the engine is its argument, which takes a reference and gives it back.
	static void data_callback(ma_device *pDevice, void *pOutput, const void *pInput, ma_uint32 frameCount) {
		audio_engine_impl* engine = reinterpret_cast<audio_engine_impl*>(pDevice->pUserData);
		processing_scope scope(engine); // Outlasts every reference let go below.
		const bool endpoint_runs = engine->endpoint_runs_for(frameCount);
		ma_uint64 frames_read = 0;
		if (engine->read(pOutput, frameCount, &frames_read)) engine->move_time_past_silence(endpoint_runs, frameCount, frames_read); // Not after a read that failed, as read() doesn't.
		// The script is given the device's whole block, which MiniAudio silenced before the engine mixed into it: the engine reports only the frames its graph gave, none while nothing is attached to it, so that a script making its audio itself got no block to fill, and part of one when a node ended within it.
		if (!engine->script_data_callback) return;
		// Counted before looking at the flag and before taking the engine's reference, and given back after letting that go, which can destroy the engine on a thread of its own, counted then (see delete_detached()): so sound_stop_script_callbacks() either sees this call, waiting for it and for such a deletion, or this call sees the flag and takes no reference. Given back before letting the reference go, a deletion it started could come after the waiter saw no call running.
		g_script_callbacks_running++;
		if (g_script_callbacks_stopped || !engine->duplicate_if_alive()) {
			g_script_callbacks_running--;
			return;
		}
		asIScriptFunction *callback = nullptr;
		asITypeInfo *buffer_type = nullptr;
		{
			std::lock_guard<std::mutex> lock(engine->callback_mutex);
			callback = engine->script_data_callback;
			if (callback) callback->AddRef();
			buffer_type = engine->script_data_buffer_type;
		}
		if (callback) {
			asIScriptContext* ctx = g_ScriptEngine->RequestContext();
			if (ctx && ctx->Prepare(callback) >= 0) { // Todo: Maybe find a way to log error state here?
				// The type set_processing_callback() looked up: GetTypeInfoByDecl here, on the device's thread for every buffer, searched the engine's template instances while a script thread's build could be adding to them. get_array_type() isn't used here, as it can wait for the build lock, which a thread destroying this engine may hold while it waits for this callback to return.
				script_memory_buffer buf(buffer_type, pOutput, pDevice->playback.channels * frameCount); // Todo: Support all data formats.
				if (ctx->SetArgObject(0, static_cast<audio_engine*>(engine)) >= 0 && ctx->SetArgObject(1, &buf) >= 0 && ctx->SetArgQWord(2, frameCount) >= 0)
					ctx->Execute(); // Really not sure what to do about exceptions and errors taking place in the audio thread yet as we don't have a fully established logging facility set up.
			}
			if (ctx) g_ScriptEngine->ReturnContext(ctx);
			callback->Release();
		}
		engine->release(); // Can be the last reference, see release().
		g_script_callbacks_running--;
	}

public:
	std::shared_ptr<std::atomic<ma_uint64>> time_sets = std::make_shared<std::atomic<ma_uint64>>(0); // Times the script set this engine's time, which voids the blocks its sounds and groups recorded (see held_sound::block_set); shared with them, as they can outlive it.
	static bool on_audio_thread() { return processing; } // This thread runs a device's data callback, as a processing callback does.
	// The engine whose device's audio thread mixes this one: itself, or, for an engine without a device, the engine it is mixed into, followed through engines mixed into one another; null for one mixed into nothing, which only a script's read() mixes.
	audio_engine_impl* mixing_device_engine() {
		std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Which output_connections change under.
		audio_engine_impl* e = this;
		for (int depth = 0; e && depth < 64; depth++) {
			if (!(e->get_flags() & audio_engine::NO_DEVICE)) return e;
			audio_node* next = e->output_connections.empty()? nullptr : e->output_connections[0];
			e = next? dynamic_cast<audio_engine_impl*>(next->get_engine()) : nullptr;
		}
		return nullptr;
	}
	// Whether this thread, an audio thread, mixes this engine, which then plays nothing while the thread waits for it: such a wait never ended.
	bool mixed_on_this_thread() { return processing && mixing_device_engine() == processing; }
	// Which engine's audio thread each engine's audio thread waits for in play_wait(): a device's thread runs one callback at a time, so one wait each. Two callbacks waiting for each other's engines, which waited for good, are refused rather than started.
	inline static std::mutex audio_waits_mutex;
	inline static std::unordered_map<audio_engine_impl*, audio_engine_impl*> audio_waits;
	// Registers this audio thread's wait for target's audio thread, unless it would close a loop of waits: not on its own engine's, which plays nothing while it waits, nor on one that waits, through others, for this one. False if refused. Nothing on other threads, which no audio thread waits for.
	static bool begin_audio_wait(audio_engine_impl* target) {
		if (!processing || !target) return true; // One mixed into nothing is waited for as always: a script's read() mixes it.
		std::lock_guard<std::mutex> lock(audio_waits_mutex);
		for (audio_engine_impl* e = target; e; ) {
			if (e == processing) return false;
			auto it = audio_waits.find(e);
			e = it == audio_waits.end()? nullptr : it->second;
		}
		audio_waits[processing] = target;
		return true;
	}
	static void end_audio_wait() {
		if (!processing) return;
		std::lock_guard<std::mutex> lock(audio_waits_mutex);
		audio_waits.erase(processing);
	}
	static constexpr ma_uint32 no_device_sample_rate = 48000; // That of an engine without a device that was given none.
	bool meant_to_run() const { return started; } // Started, by the constructor or start(), and not stopped since.
	engine_flags flags;
	audio_engine_impl(int flags, int sample_rate, int channels) : audio_node_impl(nullptr, this), engine(nullptr), resource_manager(nullptr), script_data_callback(nullptr), engine_endpoint(nullptr), flags(static_cast<engine_flags>(flags)) {
		if (channels > MA_MAX_CHANNELS) throw_refusal(MA_INVALID_ARGS, Poco::format("exceeded maximum channel count of %d", MA_MAX_CHANNELS));
		if (sample_rate < 0) sample_rate = 0; // As 0, the device's own rate or the default without a device, rather than a rate of over four billion, which a negative one became in MiniAudio's unsigned fields.
		if (sample_rate > ma_standard_sample_rate_max) throw_refusal(MA_INVALID_ARGS, Poco::format("exceeded maximum sample rate of %d", int(ma_standard_sample_rate_max))); // At a higher one, the highest MiniAudio has a name for, a device's every period needed many times the frames it plays resampled, more than the audio thread could keep up with.
		if (sample_rate && sample_rate < int(min_sample_rate)) throw_refusal(MA_INVALID_ARGS, Poco::format("below minimum sample rate of %d", int(min_sample_rate))); // Below it, the resource manager's pages held no frames, and every sound loaded or streamed on the engine played silence while its load succeeded.
		if (!init_sound_context()) throw runtime_error(Poco::format("failed to initialize sound context %d", int(g_soundsystem_last_error)));
		if (!(flags & NO_DEVICE) && processing) throw_refusal(MA_INVALID_OPERATION, "an engine with a device can't be made on an audio thread"); // As in a processing callback: opening and starting its device held that audio up, as starting or changing a device there is refused for.
		engine = std::make_unique<ma_engine>();
		resource_manager = std::make_unique<ma_resource_manager>(); // Before the device starts: made after it, running out of memory freed the device without stopping it, its thread calling back into the engine freed.
		// We need a self-managed device because at least on Windows, we can't meet low-latency requirements without specific configurations.
		if ((flags & NO_DEVICE) == 0) {
			device = std::make_unique<ma_device>();
			ma_device_config cfg = ma_device_config_init(ma_device_type_playback);
			cfg.playback.channels = channels > 0? channels : 2;
			cfg.playback.format = ma_format_f32;
			cfg.sampleRate = sample_rate;
			cfg.noClip = (flags & engine_flags::NO_CLIP)? MA_TRUE : MA_FALSE;
			cfg.periodSizeInFrames = SOUNDSYSTEM_FRAMESIZE;

			// Hook up high quality resampling, because we want the app to accommodate the device's sample rate, not the other way around.
			cfg.resampling.algorithm = ma_resample_algorithm_custom;
			cfg.resampling.pBackendVTable = &wdl_resampler_backend_vtable;
			cfg.wasapi.noAutoConvertSRC = true;

			cfg.dataCallback = data_callback;
			cfg.pUserData = this;
			g_soundsystem_last_error = ma_device_init(&g_sound_context, &cfg, &*device);
			if (g_soundsystem_last_error != MA_SUCCESS) {
				engine.reset();
				device.reset();
				throw runtime_error(Poco::format("failed to initialize sound engine device %d", int(g_soundsystem_last_error)));
			}
		}

		// We need a self managed resource manager because we need to plug decoders in and configure the job thread count.
		{
			ma_resource_manager_config cfg = ma_resource_manager_config_init();
			// Attach the resource manager to the sound service so that it can receive audio from custom sources.
			cfg.pVFS = g_sound_service->get_vfs();
			cfg.allocationCallbacks = {nullptr, resource_malloc, resource_realloc, resource_free}; // Counted (see g_resource_allocations_failed).
			// This is the sample rate that sounds will be resampled to if necessary during loading. We set this equal to whatever sample rate the device got. This is maximally efficient as long as the user doesn't switch devices to one that runs at a different rate. When they do, a single resampler kicks in.
			cfg.decodedSampleRate = sample_rate? sample_rate : device? device->playback.internalSampleRate : no_device_sample_rate; // An engine without a device runs at its own: as 0, sounds kept their files' rates, and MiniAudio's unfiltered linear resampler converted them as they played, aliasing a 96 kHz file's 30 kHz into the audible band at its full level.
			// Set the resampler used during decoding to a high quality one. At the time of writing this, this is relying on support that I added to MiniAudio myself and has not yet been merged upstream.
			cfg.resampling.algorithm = ma_resample_algorithm_custom;
			cfg.resampling.pBackendVTable = &wdl_resampler_backend_vtable;
			if (!g_decoders.empty()) {
				cfg.ppCustomDecodingBackendVTables = &g_decoders[0];
				cfg.customDecodingBackendCount = g_decoders.size();
			}
			// MiniAudio takes at most MA_RESOURCE_MANAGER_MAX_JOB_THREAD_COUNT job threads and won't start with more, and hardware_concurrency() reports 0 when it can't tell, which would leave asynchronous loads no thread to finish them.
			cfg.jobThreadCount = std::clamp(std::thread::hardware_concurrency(), 1u, (unsigned int)MA_RESOURCE_MANAGER_MAX_JOB_THREAD_COUNT);
			if ((g_soundsystem_last_error = ma_resource_manager_init(&cfg, &*resource_manager)) != MA_SUCCESS) {
				if (device) uninit_device(&*device); // None for an engine without a device.
				device.reset();
				engine.reset();
				resource_manager.reset();
				throw runtime_error(Poco::format("failed to initialize sound engine resource manager %d", int(g_soundsystem_last_error)));
			}
		}
		ma_engine_config cfg = ma_engine_config_init();
		cfg.monoExpansionMode = ma_mono_expansion_mode_stereo_only; // A mono sound that isn't spatialized plays from the front pair, as on a stereo engine, rather than from every channel, its LFE included, at full level each.
		cfg.pContext = &g_sound_context;
		cfg.pResourceManager = &*resource_manager;
		cfg.allocationCallbacks = {nullptr, resource_malloc, resource_realloc, resource_free}; // Counted, as the resource manager's (see g_resource_allocations_failed): a load whose sound couldn't be allocated read as the job queue's backlog, tried ten times, its file decoded again each time.
		cfg.noAutoStart = (flags & NO_AUTO_START) ? MA_TRUE : MA_FALSE;
		cfg.periodSizeInFrames = SOUNDSYSTEM_FRAMESIZE; // We can make this not be a magic constant if anyone has some reason for wanting to change it.
		if ((flags & NO_DEVICE) == 0) cfg.pDevice = &*device;
		else {
			cfg.noDevice = MA_TRUE;
			cfg.channels = channels > 0? channels : 2;
			cfg.sampleRate = sample_rate? sample_rate : no_device_sample_rate;
		}
		if ((g_soundsystem_last_error = ma_engine_init(&cfg, &*engine)) != MA_SUCCESS) {
			engine.reset();
			if (resource_manager) { ma_resource_manager_uninit(&*resource_manager); resource_manager.reset(); }
			if (device) { uninit_device(&*device); device.reset(); }
			throw runtime_error(Poco::format("failed to initialize sound engine %d", int(g_soundsystem_last_error)));
		}
		node = (ma_node_base*)&*engine;
		started = (flags & NO_AUTO_START) == 0;
		// Set some default properties for spatialization.
		set_listener_direction(0, 0, 1, 0); // Y forward
		set_listener_world_up(0, 0, 0, 1);  // Z up
		try {
			engine_endpoint = new audio_engine_endpoint(reinterpret_cast<ma_node_base *>(ma_engine_get_endpoint(&*engine)), this);
		} catch (...) { // As on running out of memory, which runs no destructor: the engine, its resource manager and its device are uninitialised as the destructor does, rather than freed running, the device's thread calling back into them.
			last_error_kept kept;
			if (device) {
				ma_device_stop(&*device);
				uninit_device(&*device);
			}
			{
				std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
				ma_engine_uninit(&*engine);
			}
			ma_resource_manager_uninit(&*resource_manager);
			throw;
		}
	}
	~audio_engine_impl() {
		if (device) {
			ma_device_stop(&*device);
			uninit_device(&*device);
		}
		if (script_data_callback) {
			script_data_callback.load()->Release();
			script_data_callback = nullptr;
		}
		delete engine_endpoint;
		if (engine) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // The engine's node can be attached in another engine's graph, which uninitializing detaches it from.
			ma_engine_uninit(&*engine);
			engine = nullptr;
		}
		if (resource_manager) {
			if (leave_to_network_reaps(&*resource_manager)) (void)resource_manager.release(); // Its sources a closed sound left decoding are freed through it: waited for, but a URL's stream, which then frees it.
			else ma_resource_manager_uninit(&*resource_manager);
		}
	}
	// The last reference can go on the engine's own device thread, as the data callback holds one while it calls the script. Destroying the engine stops its device, which from that thread would wait for itself forever, so the engine is destroyed on a thread of its own then, or kept if none can be started.
	void release() override {
		if (asAtomicDec(refcount) >= 1) return;
		if (g_soundsystem_shut_down.test()) return; // Once the sound system shut down, engines are left to the process's exit, as they always were: destroying one closes its device, which by then can come after SDL took down what the backend needs, COM on Windows.
		if (!processing) {
			delete this;
			return;
		}
		// Not on another engine's device thread either, whose audio would be held up while this engine's device stops and closes and its closed sounds' decoding is waited out, a hundred milliseconds or more.
		delete_detached(this);
	}
	ma_engine *get_ma_engine() const override { return engine.get(); }
	audio_node *get_endpoint() const override { return engine_endpoint; }
	int get_flags() const override { return flags; }
	int get_device() const override {
		if (!engine || flags & NO_DEVICE)
			return -1;
		// Not while set_device() on another thread uninitialises and opens the device again, which zeroes it, so that asking MiniAudio about it then could reach a null context. Not taken on the device's own callback, which set_device() waits for, and during which the device isn't being opened; only tried on another engine's, which mustn't wait for a set_device() that waits for this engine's callback, as two callbacks reading each other's engines while both engines changed device did, for good: -1 then, as while a device is being opened.
		std::unique_lock<std::mutex> lock(device_mutex, std::defer_lock);
		if (processing && processing != this && !lock.try_lock()) {
			g_soundsystem_last_error = MA_BUSY;
			return -1;
		}
		if (!processing) lock.lock();
		ma_device *dev = ma_engine_get_device(&*engine);
		ma_device_info info;
		// A device that set_device couldn't open again is left uninitialized, and asking miniaudio about it would reach its backend.
		if (!dev || ma_device_get_state(dev) == ma_device_state_uninitialized || ma_device_get_info(dev, ma_device_type_playback, &info) != MA_SUCCESS)
			return -1;
		return audio_device_index(ma_device_type_playback, info.id);
	}
	bool set_device(int device) override {
		if (processing || !engine || flags & NO_DEVICE) { // Closing the device from its own thread would wait for that thread, see release(); from another engine's, it could wait for a callback waiting for this one, see stop().
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		ma_device_id requested_id; // Copied: the list can be taken anew while the device opens.
		if (device < -1 || device > -1 && !audio_device_id(ma_device_type_playback, device, requested_id)) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		ma_device_id current_default;
		const bool current_default_known = device == -1 && default_output_device_id(current_default); // Before the lock, as the list is taken for a device in use under it.
		std::lock_guard<std::mutex> lock(device_mutex);
		ma_device *old_dev = ma_engine_get_device(&*engine);
		bool old_open = old_dev && ma_device_get_state(old_dev) != ma_device_state_uninitialized;
		if (!old_dev) return false;
		// Nothing to change: the default asked for while following it and still the device it was opened as (see default_when_opened), or a device asked for that is open as that device, and running if the engine is. A device open as the default follows the system's default, even while it is the device asked for by its index, so that one is opened anew as the device itself; and one the backend stopped, as after a reroute that failed, is opened anew too, which asking for it again is a script's way to recover.
		if (old_open && (!started || ma_device_is_started(old_dev)) && (device == -1? device_follows_default && current_default_known && default_when_opened_known && ma_device_id_equal(&default_when_opened, &current_default) : !device_follows_default && ma_device_id_equal(&old_dev->playback.id, &requested_id))) return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS;
		ma_engine_stop(&*engine);
		// As the constructor opens the device, with the engine's own format, which stays the same whichever device it is on and is still known after a device couldn't be opened.
		ma_device_config cfg = ma_device_config_init(ma_device_type_playback);
		if (device > -1) cfg.playback.pDeviceID = &requested_id;
		cfg.playback.channels = ma_engine_get_channels(&*engine);
		cfg.playback.format = ma_format_f32;
		cfg.sampleRate = ma_engine_get_sample_rate(&*engine);
		cfg.noClip = (flags & engine_flags::NO_CLIP)? MA_TRUE : MA_FALSE;
		cfg.periodSizeInFrames = SOUNDSYSTEM_FRAMESIZE;
		cfg.resampling.algorithm = ma_resample_algorithm_custom;
		cfg.resampling.pBackendVTable = &wdl_resampler_backend_vtable;
		cfg.wasapi.noAutoConvertSRC = true;
		cfg.dataCallback = data_callback;
		cfg.pUserData = this;
		ma_device_id previous_id = old_dev->playback.id;
		bool previous_default = device_follows_default;
		ma_device_stop(old_dev);
		uninit_device(old_dev);
		if ((g_soundsystem_last_error = ma_device_init(&g_sound_context, &cfg, old_dev)) == MA_SUCCESS) {
			if (!started || (g_soundsystem_last_error = ma_engine_start(&*engine)) == MA_SUCCESS) { // An engine that was never started, or that the script stopped, stays stopped on the new device.
				device_follows_default = device == -1;
				default_when_opened_known = current_default_known;
				if (current_default_known) default_when_opened = current_default;
				return true;
			}
			uninit_device(old_dev); // Opened but couldn't start, as a busy device or an AAudio one can: taken as one that couldn't be opened, rather than left in use silent while it read back as the device asked for.
		}
		// The device asked for couldn't be opened: the one in use before is opened again, so that assigning it changes nothing, or failing that the system's default, so as not to leave the engine without a device. The error reported stays that of the device asked for.
		ma_result error = g_soundsystem_last_error;
		// Opened and, for an engine meant to run, started; one that opens but won't start is let go of as one that won't open, rather than left in use silent.
		auto reopen = [&](const ma_device_id* id) {
			cfg.playback.pDeviceID = id;
			if (ma_device_init(&g_sound_context, &cfg, old_dev) != MA_SUCCESS) return false;
			if (!started || ma_engine_start(&*engine) == MA_SUCCESS) return true;
			uninit_device(old_dev);
			return false;
		};
		default_when_opened_known = false; // Whichever device opens below, the next -1 opens the default anew, as it always did.
		bool reopened = old_open && reopen(previous_default? nullptr : &previous_id);
		if (!reopened && !(old_open && previous_default)) {
			reopened = reopen(nullptr);
			if (reopened) device_follows_default = true;
		}
		g_soundsystem_last_error = error;
		return false;
	}
	bool read(void *buffer, unsigned long long frame_count, unsigned long long *frames_read) override { return engine ? (g_soundsystem_last_error = ma_engine_read_pcm_frames(&*engine, buffer, frame_count, frames_read)) == MA_SUCCESS : false; }
	// A script's reads, one at a time, as MiniAudio's engine can't be read from two threads at once; script_reading tells attach_output_bus() not to mix the engine into another meanwhile, whose audio thread would read it too.
	std::mutex script_read_mutex;
	bool script_reading = false; // Under the graph lock.
	struct script_read_turn {
		audio_engine_impl* e;
		~script_read_turn() {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
			e->script_reading = false;
		}
	};
	friend bool engine_read_by_script(const audio_engine* e);
	CScriptArray *read_script(unsigned long long frame_count) override {
		if (!engine)
			return nullptr;
		// An engine with a device is read only while that device doesn't run: its device reads it on its own thread, and MiniAudio's engine can't be read from two at once. One made not to start, or that the script stopped, is read as an engine without one is, as it always could be; its device lock is held for the read, so start(), stop() and set_device() can't start the device meanwhile. From a device's callback it is only tried, as get_device() does, since waiting there could be for a set_device() that waits for that callback.
		std::unique_lock<std::mutex> device_lock(device_mutex, std::defer_lock);
		if ((flags & NO_DEVICE) == 0) {
			if (processing ? !device_lock.try_lock() : (device_lock.lock(), false)) {
				g_soundsystem_last_error = MA_INVALID_OPERATION;
				return CScriptArray::Create(float_array_type());
			}
			ma_device* dev = ma_engine_get_device(&*engine);
			if (started || (dev && ma_device_is_started(dev))) {
				g_soundsystem_last_error = MA_INVALID_OPERATION;
				return CScriptArray::Create(float_array_type());
			}
		}
		std::lock_guard<std::mutex> reading(script_read_mutex);
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Which an attach checks script_reading under.
			if (output_attached()) { // Mixed into another engine, whose audio thread reads it there.
				g_soundsystem_last_error = MA_INVALID_OPERATION;
				return CScriptArray::Create(float_array_type());
			}
			script_reading = true;
		}
		script_read_turn turn{this};
		unsigned int channels = ma_engine_get_channels(&*engine);
		if (frame_count > 0xFFFFFFFF / channels) throw_refusal(MA_INVALID_ARGS, "too many frames requested");
		CScriptArray *result = CScriptArray::Create(float_array_type(), frame_count * channels);
		asIScriptContext* ctx = asGetActiveContext();
		if (!result || (ctx && ctx->GetState() == asEXECUTION_EXCEPTION)) { // Null with no context to raise on too, which the read went on to write through.
			g_soundsystem_last_error = ctx ? array_refusal(ctx) : MA_OUT_OF_MEMORY;
			if (result) result->Release(); // None, with no memory for the array itself.
			return nullptr;
		}
		const bool endpoint_runs = endpoint_runs_for(frame_count);
		unsigned long long frames_read;
		if (!read(result->GetBuffer(), frame_count, &frames_read)) {
			result->Resize(0);
			return result;
		}
		if (move_time_past_silence(endpoint_runs, frame_count, frames_read)) frames_read = frame_count; // It reads the silence MiniAudio wrote for the frames asked.
		result->Resize(frames_read * ma_engine_get_channels(&*engine));
		return result;
	}
	// Whether the engine's endpoint runs for the whole of a read of frame_count frames, so that a short one comes of nothing being attached: one the script stopped, or scheduled to start or stop within the read (set_state_time()), reads short too, and holds the engine's time, for what was scheduled on it.
	bool endpoint_runs_for(ma_uint64 frame_count) const {
		ma_node* endpoint = ma_engine_get_endpoint(&*engine);
		const ma_uint64 now = ma_engine_get_time_in_pcm_frames(&*engine), endpoint_stop = ma_node_get_state_time(endpoint, ma_node_state_stopped);
		return ma_node_get_state(endpoint) == ma_node_state_started && ma_node_get_state_time(endpoint, ma_node_state_started) <= now && endpoint_stop > now && endpoint_stop - now >= frame_count;
	}
	// With nothing attached to it, MiniAudio's engine reads no frames and its time stands still: a script reading a no-device engine for a time or a number of frames, as before attaching anything, read nothing for good, and a device's engine making its audio in a processing callback kept one time throughout. Its time moves on by the frames asked, as with anything attached, when its endpoint ran for them. True when it did.
	bool move_time_past_silence(bool endpoint_runs, ma_uint64 frames_asked, ma_uint64 frames_read) {
		if (!endpoint_runs || frames_read >= frames_asked) return false;
		reinterpret_cast<std::atomic<ma_uint64>*>(&engine->nodeGraph.endpoint.localTime)->fetch_add(frames_asked - frames_read); // At once, as MiniAudio moves it on: reading and setting it lost a time the script set between the two, on a device's thread every block.
		return true;
	}
	void set_processing_callback(asIScriptFunction* cb) override {
		asIScriptFunction *old;
		asITypeInfo *buffer_type = nullptr;
		if (cb && on_audio_thread()) { // As from a processing callback: not looked up there, which can wait for the build lock (see data_callback()), but the one kept when a callback was set on a script thread, as the one now running was.
			buffer_type = g_float_buffer_type.load(std::memory_order_acquire);
			if (!buffer_type) {
				g_soundsystem_last_error = MA_INVALID_OPERATION;
				cb->Release(); // The script handed its reference over: refused, it was kept for good, and with it a delegate's object, an engine it held included.
				return;
			}
		} else if (cb) {
			buffer_type = kept_type(g_float_buffer_type, "memory_buffer<float>"); // See data_callback().
			float_array_type(); // And the others the callback's calls make, see kept_type().
			empty_device_list();
			// The device's thread runs the callback beside the script from now on: handle safety is turned on here, on the script's thread
			// before the device's can run it, as for the script's own threads (script_threads_begin() in threading.cpp). Left to AngelScript,
			// which turns it on as the device's thread starts executing, an instruction the script's thread was in the middle of then still
			// read a handle the callback could replace and free.
			asSetScriptHandleSafety(true);
		}
		{
			std::lock_guard<std::mutex> lock(callback_mutex);
			old = script_data_callback.exchange(cb);
			if (buffer_type) script_data_buffer_type = buffer_type;
		}
		if (old) old->Release(); // The device's thread holds a reference of its own to one it is calling.
	}
	asIScriptFunction* get_processing_callback() const override { return script_data_callback; }
	// With a reference for the script, taken before set_processing_callback() on another thread can let it go.
	asIScriptFunction* acquire_processing_callback() {
		std::lock_guard<std::mutex> lock(callback_mutex);
		asIScriptFunction* callback = script_data_callback;
		if (callback) callback->AddRef();
		return callback;
	}
	unsigned long long get_time() const override { return engine ? (flags & DURATIONS_IN_FRAMES ? get_time_in_frames() : get_time_in_milliseconds()) : 0; }
	bool set_time(unsigned long long time) override { return engine ? (flags & DURATIONS_IN_FRAMES) ? set_time_in_frames(time) : set_time_in_milliseconds(time) : false; }
	unsigned long long get_time_in_frames() const override { return engine ? ma_engine_get_time_in_pcm_frames(&*engine) : 0; }
	bool set_time_in_frames(unsigned long long time) override {
		if (!engine || (g_soundsystem_last_error = ma_engine_set_time_in_pcm_frames(&*engine, time)) != MA_SUCCESS) return false;
		time_sets->fetch_add(1); // A block a sound of this engine recorded is no longer the one under way (see held_sound::block_set).
		return true;
	}
	unsigned long long get_time_in_milliseconds() const override { return engine ? milliseconds_of_frames(ma_engine_get_time_in_pcm_frames(&*engine), ma_engine_get_sample_rate(&*engine)) : 0; } // MiniAudio multiplies the frames by 1000 in 64 bits, which overflowed past 2^64 / 1000 frames.
	bool set_time_in_milliseconds(unsigned long long time) override {
		if (!engine || !frames_fit(time, ma_engine_get_sample_rate(&*engine)) || (g_soundsystem_last_error = ma_engine_set_time_in_pcm_frames(&*engine, frames_of_milliseconds(time, ma_engine_get_sample_rate(&*engine)))) != MA_SUCCESS) return false;
		time_sets->fetch_add(1);
		return true;
	}
	int get_channels() const override { return engine ? ma_engine_get_channels(&*engine) : 0; }
	int get_sample_rate() const override { return engine ? ma_engine_get_sample_rate(&*engine) : 0; }
	// The engine's node is read only by an engine it is mixed into: on one that isn't, its state changed nothing while it read back as set, the engine playing on. Refused there, but for what a node that plays has, which an engine stopped while mixed in, or given a time to start or stop then, is set back to: started, starting at 0 and stopping never. start() and stop() are what start and stop it.
	bool set_state(ma_node_state state) override {
		if (state != ma_node_state_started && state != ma_node_state_stopped) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As MiniAudio refuses it on one mixed in.
		if (!output_attached() && state != ma_node_state_started) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		return audio_node_impl::set_state(state);
	}
	bool set_output_bus_volume(unsigned int bus, float volume) override {
		if (!output_attached()) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // As set_state(): it changed nothing while it read back as set.
		return audio_node_impl::set_output_bus_volume(bus, volume);
	}
	bool set_state_time(ma_node_state state, unsigned long long time) override {
		if (state != ma_node_state_started && state != ma_node_state_stopped) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As above.
		if (!output_attached() && time != (state == ma_node_state_started? 0 : ~0ULL)) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		return audio_node_impl::set_state_time(state, time);
	}
	bool start() override {
		if (!engine) return false;
		if (processing == this) return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // Its device runs, this being its callback; waiting for device_mutex here could be for set_device() on another thread, which waits for this callback to return.
		if (processing) { // Another engine's callback: starting a device waits for its thread to start, holding that engine's audio up meanwhile, as stop() and set_device() are refused there for.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		std::unique_lock<std::mutex> lock(device_mutex);
		ma_device* device = ma_engine_get_device(&*engine);
		if (device && ma_device_get_state(device) == ma_device_state_uninitialized) { // As stop(): with no device open, the start is kept for the next one, which opened stopped.
			started = true;
			return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS;
		}
		if ((g_soundsystem_last_error = ma_engine_start(&*engine)) != MA_SUCCESS) return false;
		started = true;
		return true;
	}
	bool stop() override {
		// Stopping a device waits for its callback: from its own thread that would wait for that thread, see release(), and from another engine's callback it waited for good when that device's callback stopped this engine in turn.
		if (processing) {
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		if (!engine) return false;
		std::lock_guard<std::mutex> lock(device_mutex);
		ma_device* device = ma_engine_get_device(&*engine);
		if (device && ma_device_get_state(device) == ma_device_state_uninitialized) { // Left without one by a set_device() that couldn't open any: nothing runs to stop, and the stop is kept for the next device opened, which started the device the script had stopped.
			started = false;
			return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS;
		}
		if ((g_soundsystem_last_error = ma_engine_stop(&*engine)) != MA_SUCCESS) return false;
		started = false;
		return true;
	}
	bool set_volume(float volume) override {
		if (!engine || !playable_volumes({volume})) return false;
		return (g_soundsystem_last_error = ma_engine_set_volume(&*engine, volume)) == MA_SUCCESS;
	}
	float get_volume() const override { return engine ? ma_engine_get_volume(&*engine) : 0; }
	bool set_gain(float db) override {
		if (!engine) return false;
		if (std::isnan(db) || db == INFINITY) { // Refused as finite_values() refuses them.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		const bool gain_is_silence = db == -INFINITY;
		if (db < -100) db = -100; // As it reads back (see get_gain()), as sounds' volumes are taken: lower, a loop fading the gain down to below it never ended.
		if (gain_is_silence) return (g_soundsystem_last_error = ma_engine_set_volume(&*engine, 0)) == MA_SUCCESS; // A gain of exactly 0, as MiniAudio made minus infinity decibels: -100 dB is still heard.
		return playable_volumes({ma_volume_db_to_linear(db)})? (g_soundsystem_last_error = ma_engine_set_gain_db(&*engine, db)) == MA_SUCCESS : false;
	}
	float get_gain() const override { return engine ? std::max(-100.0f, ma_engine_get_gain_db(&*engine)) : 0; } // No lower than -100 dB, as volumes read (see readable_db()): a silent engine read -inf, which nothing could be set from.
	unsigned int get_listener_count() const override { return engine ? ma_engine_get_listener_count(&*engine) : 0; }
	int find_closest_listener(float x, float y, float z) const override { return engine ? ma_engine_find_closest_listener(&*engine, x, y, z) : -1; }
	int find_closest_listener_vector(const vector3 &position) const override { return engine ? ma_engine_find_closest_listener(&*engine, position.GetX(), position.GetY(), position.GetZ()) : -1; }
	// A listener the engine has, refusing with MA_INVALID_ARGS otherwise: MiniAudio ignores one it doesn't have, so that setting it changed nothing and said nothing.
	// What a getter gives for a listener the engine doesn't have, which the setters refuse: MiniAudio's fallbacks, a direction along -z and an up along y, read as a real listener facing other axes than NVGT's.
	static vector3 missing_listener_vector() { const float n = std::numeric_limits<float>::quiet_NaN(); return vector3(n, n, n); }
	bool has_listener(unsigned int index) const {
		if (!engine) return false;
		if (index < ma_engine_get_listener_count(&*engine)) return true;
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	// Shaped sounds are placed anew only after a move that was made, rather than taking their locks for one refused.
	void set_listener_position(unsigned int index, float x, float y, float z) override {
		if (!has_listener(index) || !finite_values({x, y, z})) return;
		ma_engine_listener_set_position(&*engine, index, x, y, z);
		place_shaped_mixers(this);
	}
	void set_listener_position_vector(unsigned int index, const vector3 &position) override {
		if (!has_listener(index) || !finite_values({position.GetX(), position.GetY(), position.GetZ()})) return;
		ma_engine_listener_set_position(&*engine, index, position.GetX(), position.GetY(), position.GetZ());
		place_shaped_mixers(this);
	}
	vector3 get_listener_position(unsigned int index) const override { return has_listener(index) ? ma_vec3_to_vector3(ma_engine_listener_get_position(&*engine, index)) : missing_listener_vector(); }
	// A direction or world up of no length, which left the listener without a forward or up axis: every sound's place relative to it lost two of its axes, so that sounds anywhere along them were heard at the listener. MA_INVALID_ARGS, as for values that aren't finite.
	static bool has_length(float x, float y, float z) {
		const float squared = x * x + y * y + z * z;
		if (squared > 0 && std::isfinite(squared)) return true; // In float, as MiniAudio's normalize takes a vector whose squared length underflows to 0, or overflows, giving 1 over an infinite length, as one of no length.
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	void set_listener_direction(unsigned int index, float x, float y, float z) override {
		if (has_listener(index) && finite_values({x, y, z}) && has_length(x, y, z))
			ma_engine_listener_set_direction(&*engine, index, x, y, z);
	}
	void set_listener_direction_vector(unsigned int index, const vector3 &direction) override {
		if (has_listener(index) && finite_values({direction.GetX(), direction.GetY(), direction.GetZ()}) && has_length(direction.GetX(), direction.GetY(), direction.GetZ()))
			ma_engine_listener_set_direction(&*engine, index, direction.GetX(), direction.GetY(), direction.GetZ());
	}
	vector3 get_listener_direction(unsigned int index) const override { return has_listener(index) ? ma_vec3_to_vector3(ma_engine_listener_get_direction(&*engine, index)) : missing_listener_vector(); }
	void set_listener_velocity(unsigned int index, float x, float y, float z) override {
		if (has_listener(index) && finite_values({x, y, z}))
			ma_engine_listener_set_velocity(&*engine, index, x, y, z);
	}
	void set_listener_velocity_vector(unsigned int index, const vector3 &velocity) override {
		if (has_listener(index) && finite_values({velocity.GetX(), velocity.GetY(), velocity.GetZ()}))
			ma_engine_listener_set_velocity(&*engine, index, velocity.GetX(), velocity.GetY(), velocity.GetZ());
	}
	vector3 get_listener_velocity(unsigned int index) const override { return has_listener(index) ? ma_vec3_to_vector3(ma_engine_listener_get_velocity(&*engine, index)) : missing_listener_vector(); }
	// A listener's cone, which NVGT's attenuators apply (see mixer_impl::get_cone_volume()), MiniAudio's own left at its default, which applies nothing.
	cone_snapshot listener_cones[MA_ENGINE_MAX_LISTENERS];
	void set_listener_cone(unsigned int index, float inner_radians, float outer_radians, float outer_gain) override {
		if (has_listener(index) && cone_angles(inner_radians, outer_radians) && playable_volumes({outer_gain})) { // As a sound's cone's gain (6568163b).
			listener_cones[index].set(inner_radians, outer_radians, outer_gain);
		}
	}
	void get_listener_cone(unsigned int index, float *inner_radians, float *outer_radians, float *outer_gain) const override {
		const bool listening = has_listener(index); // MiniAudio gave 0 for a listener it doesn't have, a cone of no width; every out value is written, NaN for one it doesn't have, as the other getters give.
		const float missing = std::numeric_limits<float>::quiet_NaN();
		float inner = missing, outer = missing, gain = missing;
		if (listening) listener_cones[index].get(inner, outer, gain);
		if (inner_radians) *inner_radians = inner;
		if (outer_radians) *outer_radians = outer;
		if (outer_gain) *outer_gain = gain;
	}
	void set_listener_world_up(unsigned int index, float x, float y, float z) override {
		if (has_listener(index) && finite_values({x, y, z}) && has_length(x, y, z))
			ma_engine_listener_set_world_up(&*engine, index, x, y, z);
	}
	void set_listener_world_up_vector(unsigned int index, const vector3 &world_up) override {
		if (has_listener(index) && finite_values({world_up.GetX(), world_up.GetY(), world_up.GetZ()}) && has_length(world_up.GetX(), world_up.GetY(), world_up.GetZ()))
			ma_engine_listener_set_world_up(&*engine, index, world_up.GetX(), world_up.GetY(), world_up.GetZ());
	}
	vector3 get_listener_world_up(unsigned int index) const override { return has_listener(index) ? ma_vec3_to_vector3(ma_engine_listener_get_world_up(&*engine, index)) : missing_listener_vector(); }
	void set_listener_enabled(unsigned int index, bool enabled) override {
		if (!has_listener(index)) return;
		ma_engine_listener_set_enabled(&*engine, index, enabled);
		place_shaped_mixers(this); // Sounds that follow the closest enabled listener can follow another now.
	}
	bool get_listener_enabled(unsigned int index) const override { return has_listener(index) && ma_engine_listener_is_enabled(&*engine, index); }
	sound* play(const string& path, const vector3& position, float volume, float pan, float pitch, mixer* mix, const pack_interface* pack_file, bool autoplay) override {
		garbage_collect_inline_sounds();
		if (mix && mix->get_engine() != this) { // Another engine's mixer, which set_mixer() refuses: the sound played on the default mixer instead, returned as if placed as asked. Refused before anything loads.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return nullptr;
		}
		sound* snd = new_sound();
		if (!snd) return nullptr;
		try { // A load can throw, as for a pack open for writing: the sound is let go of, rather than left holding its engine, and the default mixer, for good.
			if (mix && !snd->set_mixer(mix) || !snd->load(path, pack_file)) { // Into the mixer first: loaded on sound_default_mixer, a load that didn't fit there was refused where the mixer given had room.
				snd->release();
				return nullptr;
			}
			g_soundsystem_last_error = MA_SUCCESS; // For the setters, void, which set it only to refuse.
			if (position.GetX() != FLT_MAX || position.GetY() != FLT_MAX || position.GetZ() != FLT_MAX) {
				snd->set_position_3d_vector(position);
				if (g_soundsystem_last_error == MA_TOO_BIG) { // The graph too deep for the sound's panner and attenuator: refused as a load that doesn't fit is, rather than played centred at full volume however far it was meant to be.
					last_error_kept kept;
					snd->release();
					return nullptr;
				}
			}
			// As for the position, FLT_MAX leaves the sound's own default, which is right whether or not the engine takes these as percentages and decibels.
			if (volume != FLT_MAX) snd->set_volume(volume);
			if (pan != FLT_MAX) snd->set_pan(pan);
			if (pitch != FLT_MAX) snd->set_pitch(pitch);
			const ma_result refused = g_soundsystem_last_error; // An argument a setter refused, kept should the sound then play: play() set success over it, so that the refusal read as nothing.
			if (autoplay && snd->play() && refused != MA_SUCCESS) g_soundsystem_last_error = refused;
		} catch (...) {
			snd->release();
			throw;
		}
		snd->set_autoclose();
		return snd;
	}
	mixer *new_mixer() override { return ::new_mixer(this); }
	sound *new_sound() override {
		sound *s = ::new_sound(this);
		if (s && this == default_engine_pointer()) { // The default engine's sounds go on sound_default_mixer, as those of sound() do; play() moves them to a mixer it is given.
			if (mixer* mix = acquire_default_mixer()) {
				if (mix->get_engine() == this) s->set_mixer(mix); // Not one of another engine, whose refusal left an error behind a sound made fine.
				mix->release();
			}
		}
		return s;
	}
};
class audio_data_source_impl;
audio_data_source* audio_data_source_get(ma_data_source* ptr, audio_engine* engine);
// The next source for one linked to itself, which MiniAudio is given as its next callback rather than as a link to itself: the source again, unless its last pass read no frames, when the chain ends. MiniAudio moves on through a link and seeks the next source to its start without checking that a pass read anything, so a source linked to itself that gave no frames, empty or emptied by its range, held whatever read it in a loop for good: a device's audio thread, with every sound of that engine, and a sound's close() waiting on it.
static bool decoder_finished(ma_data_source* source); // See held_decoder_seek().
static ma_data_source* next_of_self_linked(ma_data_source* source) {
	ma_uint64 cursor = 0;
	if (decoder_finished(source)) return nullptr; // Read to its end, it can't seek back to its start.
	return ma_data_source_get_cursor_in_pcm_frames(source, &cursor) == MA_SUCCESS && !cursor? nullptr : source;
}
// The source after source in its chain: itself for one linked to itself.
static ma_data_source* next_in_chain(ma_data_source* source) { return ma_data_source_get_next_callback(source) == next_of_self_linked? source : ma_data_source_get_next(source); }
static ma_result seek_or_keep_place(ma_data_source* source, ma_uint64 frame); // See held_file.
static ma_result seek_whole_or_keep_place(ma_data_source* source, ma_uint64 frame); // As seek_or_keep_place(), to a frame of the whole source.
class audio_data_source_impl : public audio_node_impl, public virtual audio_data_source {
	unique_ptr<ma_data_source_node> src;
	audio_data_source* src_cur;
	audio_data_source* src_next;
protected:
	std::atomic<int> users{0}; // Sounds playing this source, sources chaining to it and heads on it (see hold_current()), which read its MiniAudio data source directly, so close() and open() mustn't free it under them.
	std::atomic<bool> sound_owned{false}; // The source of a sound, wrapped for sound.datasource, which that sound plays at any time and frees when it closes.
	audio_data_source* held_current = nullptr; // Under held_mutex, see hold_current().
	std::mutex held_mutex;
	// Whether this source's own node is in the graph, whose audio thread then reads the source.
	bool node_attached() const {
		if (!node) return false;
		std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // As attachments change under it.
		for (audio_node *n : output_connections) if (n) return true;
		return false;
	}
	// A sound playing this source, a chain including it, a head on it or the graph through its node reads it on the audio thread or through that chain, and MiniAudio's data sources can't be read, sought or relinked from two places at once; a sound's own source can be played at any time. Calls that do so are refused then. read() takes the node off the graph instead, so it leaves that out.
	bool in_use(bool count_node = true) const {
		if (!users && !sound_owned && !(count_node && node_attached())) return false;
		g_soundsystem_last_error = MA_INVALID_OPERATION;
		return true;
	}
	// Lets go of a reference this object held to a source it used, after handing the source to any head now on it.
	static void let_go(audio_data_source* source) {
		remove_user(source);
		if (hand_over_to_heads(source)) source->release(); // Kept for good otherwise, rather than freed under a head still reading it.
	}
	// A head reading through a chain moves its MiniAudio current source along the chain, which no link holds once it is let go of. Any head now on the source being let go of takes a reference to it, so it reads on to that source's end rather than reading freed memory, and the source can't be closed meanwhile.
	// Whether it could: room for every head is made before any is taken, as a push_back running out of memory threw with a head's reference taken and the source's references not let go of, out of a destructor too.
	static bool hand_over_to_heads(audio_data_source* source) {
		ma_data_source *target = source->get_ma_data_source();
		if (!target) return true;
		std::vector<audio_data_source_impl*> heads;
		{
			std::lock_guard<std::mutex> lock(g_data_sources_map_mutex);
			try {
				heads.reserve(g_data_sources_map.size());
			} catch (...) {
				return false;
			}
			for (auto &entry : g_data_sources_map) {
				if (entry.second == source || ma_data_source_get_current(entry.first) != target) continue;
				auto head = dynamic_cast<audio_data_source_impl*>(entry.second);
				if (head && head->duplicate_if_alive()) heads.push_back(head);
			}
		}
		for (audio_data_source_impl *head : heads) {
			head->hold_current(source);
			head->release();
		}
		return true;
	}
	void hold_current(audio_data_source* source) {
		audio_data_source *previous;
		{
			std::lock_guard<std::mutex> lock(held_mutex);
			if (held_current == source) return;
			source->duplicate();
			add_user(source);
			previous = held_current;
			held_current = source;
		}
		if (previous) let_go(previous); // Not under held_mutex: letting go can free that source, whose own links are then handed over.
	}
	// One script thread may be reading from or closing this object while another opens it (a shared decoder handle, or a wrapper destroyed by its owner mid-read). The members below are unique_ptrs that get reset on close, so those paths must not interleave. Recursive because open() re-enters close(), and set_ma_data_source() re-enters reset().
	// A call refused on a source that's gone, as after its sound closed, or that is read elsewhere (see in_use()), with MA_INVALID_OPERATION: it said nothing.
	static bool refused_now() { return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; }
	mutable std::recursive_mutex source_mutex;
	// source_mutex for a script's call, which on an audio thread, as from a processing callback, is only tried for: a script thread holds it through a decoder's open, its file, pack or network reads included, and through the first count of a length, which held that audio up meanwhile. MA_BUSY when it can't be had then, as for an encoder's calls (see audio_encoder_impl::lock_writes()).
	std::unique_lock<std::recursive_mutex> lock_source() const {
		if (!on_an_audio_thread()) return std::unique_lock<std::recursive_mutex>(source_mutex);
		std::unique_lock<std::recursive_mutex> lock(source_mutex, std::try_to_lock);
		if (!lock.owns_lock()) g_soundsystem_last_error = MA_BUSY;
		return lock;
	}
	// This source's lock and another's, as lock_source() takes one, for a call that reads or links the other: taken together, so that two threads linking two sources to each other at once can't each wait for the other's.
	struct source_pair_lock {
		std::unique_lock<std::recursive_mutex> mine, theirs;
		explicit operator bool() const { return mine.owns_lock() && (!theirs.mutex() || theirs.owns_lock()); }
	};
	source_pair_lock lock_sources_with(audio_data_source* other) const {
		auto impl = dynamic_cast<audio_data_source_impl*>(other);
		if (!impl || impl == this) return {lock_source(), {}};
		std::unique_lock<std::recursive_mutex> mine(source_mutex, std::defer_lock), theirs(impl->source_mutex, std::defer_lock);
		if (!on_an_audio_thread()) std::lock(mine, theirs);
		else if (std::try_lock(mine, theirs) != -1) g_soundsystem_last_error = MA_BUSY;
		return {std::move(mine), std::move(theirs)};
	}
	bool set_ma_data_source(ma_data_source* new_src) {
		std::lock_guard<std::recursive_mutex> guard(source_mutex);
		reset();
		if (!new_src) return true;
		src = make_unique<ma_data_source_node>();
		ma_format format;
		ma_uint32 channels = 0;
		ma_data_source_get_data_format(new_src, &format, &channels, nullptr, nullptr, 0);
		ma_data_source_node_config cfg = ma_data_source_node_config_init(new_src);
		if (format != ma_format_f32 || channels > MA_MAX_CHANNELS) { // More channels than a node's bus counts, which MiniAudio keeps in 8 bits, as a stream_pcm() queue can have: no node either, rather than one that read back 300 channels as 44.
			// Node doesn't provide samples in floatingpoint, we can still get and set info on it but can't read it or turn it into a node without a bit of extra work that is yet to be done.
			src->pDataSource = new_src; // Note that all other members of src are null/uninitialized, that's fine so long as continuing awareness of the possibility is maintained.
		} else if ((g_soundsystem_last_error = ma_data_source_node_init((ma_node_graph*)get_engine()->get_ma_engine(), &cfg, nullptr, &*src)) != MA_SUCCESS) {
			reset();
			return false;
		}
		if (format == ma_format_f32) node = (ma_node_base*)&*src;
		try {
			std::lock_guard<std::mutex> lock(g_data_sources_map_mutex);
			g_data_sources_map[new_src] = this;
		} catch (...) { // Out of memory: the node made above uninitialised, as a failed init leaves none, rather than its heap leaked by a constructor that throws, which runs no destructor.
			reset();
			throw;
		}
		return true;
	}
	void reset() {
		std::lock_guard<std::recursive_mutex> guard(source_mutex);
		if (src) {
			{
				std::lock_guard<std::mutex> lock(g_data_sources_map_mutex);
				auto it = g_data_sources_map.find(src->pDataSource);
				if (it != g_data_sources_map.end() && it->second == this) g_data_sources_map.erase(it);
			}
			std::vector<audio_node*> attached;
			{
				std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
				if (node) {
					ma_data_source_node_uninit(&*src, nullptr);
					drop_rate_bridges();
				}
				attached.swap(output_connections); // Under the graph lock, as attachments are changed and followed under it (see audio_node_impl::reaches_node()); what they held is let go of after it, as it can be the last reference.
				node = nullptr; // Under the lock attaching reads it under, before src.reset() frees it, as sound_impl::close() clears its node.
			}
			// Uninitializing the node took it off the graph, so what it was attached to is no longer held either; a node made for a source opened later starts unattached.
			for (audio_node* n : attached) if (n) n->release();
			src.reset();
		}
		if (src_cur) let_go(src_cur);
		if (src_next) let_go(src_next);
		src_cur = src_next = nullptr;
		audio_data_source *held;
		{
			std::lock_guard<std::mutex> lock(held_mutex);
			held = held_current;
			held_current = nullptr;
		}
		if (held) let_go(held);
	}
public:
	audio_data_source_impl(audio_engine* e, ma_data_source* initial_src = nullptr) : audio_node_impl(nullptr, e), src_cur(nullptr), src_next(nullptr), src(nullptr) { if (initial_src) set_ma_data_source(initial_src); }
	~audio_data_source_impl() {
		last_error_kept kept;
		try {
			reset();
		} catch (...) {} // Out of memory handing its sources over: left, rather than the program ended from a destructor.
	}
	static void add_user(audio_data_source* ds) {
		if (auto impl = dynamic_cast<audio_data_source_impl*>(ds)) impl->users++;
	}
	// A source's lock (see lock_source()), for a sound that checks and takes it in one step, which another thread's close() or open() could otherwise come between. An object that isn't NVGT's own has none, and nothing to own.
	static std::unique_lock<std::recursive_mutex> lock_source_of(audio_data_source* ds) {
		auto impl = dynamic_cast<audio_data_source_impl*>(ds);
		return impl? impl->lock_source() : std::unique_lock<std::recursive_mutex>();
	}
	static bool is_ours(audio_data_source* ds) { return dynamic_cast<audio_data_source_impl*>(ds) != nullptr; }
	static void remove_user(audio_data_source* ds) {
		if (auto impl = dynamic_cast<audio_data_source_impl*>(ds)) impl->users--;
	}
	// Lets go of the MiniAudio data source wrapped, for a wrapper of a sound's own source when the sound frees it; the wrapper stays, empty.
	void forget_source() { set_ma_data_source(nullptr); }
protected:
	// MiniAudio's length of the source: its range's when the range has an end, else the whole source's, the range's start included; 0 when unknown.
	unsigned long long ma_length() const {
		ma_uint64 length;
		return (g_soundsystem_last_error = ma_data_source_get_length_in_pcm_frames(get_ma_data_source(), &length)) == MA_SUCCESS? length : 0;
	}
	// The part of a source whole frames long, 0 when unknown, within its range. MiniAudio counts a range without an end as the whole source, its start included, and one ending past the source's end as reaching past it, so the length, and the seeks and chains it bounds, went past what plays.
	unsigned long long within_range(unsigned long long whole) const {
		ma_uint64 begin = 0, end = 0;
		ma_data_source_get_range_in_pcm_frames(get_ma_data_source(), &begin, &end);
		if (!whole) return end != ~(ma_uint64)0 && end > begin? end - begin : 0; // Unknown: the range's own, as MiniAudio counts it.
		if (end > whole) end = whole;
		return end > begin? end - begin : 0;
	}
public:
	void mark_sound_owned() { sound_owned = true; }
	// A reference, unless the last one is already gone and this wrapper is being destroyed on another thread, before its destructor took it out of g_data_sources_map; a plain duplicate() would bring it back for a second destruction.
	bool duplicate_if_alive() {
		for (int count = refcount; count > 0;) {
			#ifdef _MSC_VER
			int seen = _InterlockedCompareExchange(reinterpret_cast<volatile long*>(&refcount), count + 1, count);
			#else
			int seen = __sync_val_compare_and_swap(&refcount, count, count + 1);
			#endif
			if (seen == count) return true;
			count = seen;
		}
		return false;
	}
	static bool is_sound_owned(audio_data_source* ds) {
		auto impl = dynamic_cast<audio_data_source_impl*>(ds);
		return impl && impl->sound_owned;
	}
	// Whether another sound, chain link, head or the graph already reads the source, so a second reader would read it alongside.
	static bool is_used(audio_data_source* ds) {
		auto impl = dynamic_cast<audio_data_source_impl*>(ds);
		return impl && (impl->users > 0 || impl->node_attached());
	}
	unsigned int output_sample_rate() const override { return get_sample_rate(); } // The source's frames as they are, which a graph of another rate takes through a group that resamples them (see audio_node_impl::attach_output_bus()).
	// The graph's audio thread reads the source once its node is attached, so not while a sound, chain or head reads it, nor a sound's own source.
	bool attach_output_bus(unsigned int output_bus, audio_node *destination, unsigned int destination_input_bus) override {
		auto guard = lock_source(); // As the calls that check in_use() take it: a sound's open() on another thread, or a seek or read, came between the check and the attach, the audio thread then reading the source with them.
		if (!guard || in_use(false)) return false;
		prepare_length();
		return audio_node_impl::attach_output_bus(output_bus, destination, destination_input_bus);
	}
	ma_data_source* get_ma_data_source() const override { return src? src->pDataSource : nullptr; }
	unsigned int get_advised_read_frame_count() const override { return SOUNDSYSTEM_FRAMESIZE; }
	// Frames a reader was asked to drop, which this thread, reading the source itself, drops first; see audio_ring_buffer_impl.
	virtual void drop_pending_frames() {}
	// Works out, while nothing else reads the source yet, what a later read of its length needs; see audio_decoder_impl. Called as a sound, a chain or the graph starts reading it.
	virtual void prepare_length() {}
	static void prepare_length_of(audio_data_source* ds) {
		if (auto impl = dynamic_cast<audio_data_source_impl*>(ds)) impl->prepare_length();
	}
	// How many of frame_count frames the script's own read or skip takes: all of them, except from a ring buffer, which has only what is queued.
	virtual unsigned long long frames_to_take(unsigned long long frame_count) { return frame_count; }
	// Under source_mutex: takes the source's own node off the graph, so that this thread is the only reader, and drops what it is to drop. False when the source can't be read here now.
	bool ready_to_read() {
		if (!src || in_use(false)) return refused_now(); // Nothing to read, or read elsewhere, which said nothing.
		if (node && !detach_all_output_buses()) return false; // A source in another format was never made a node.
		drop_pending_frames();
		return true;
	}
	// Reads frame_count frames of frame_size bytes into buffer, adding to frames_read. MiniAudio ends a read of a looping source after it met the source's end twice with nothing read between, as a source shorter than half the read does, though the source would go on: a looping decoder of 1000 frames gave 2000 of 4096, then 1000 a read. So a looping source is read again for the rest while each read gives frames.
	void read_whole(void* buffer, ma_uint64 frame_count, ma_uint32 frame_size, ma_uint64& frames_read) {
		script_read told;
		bool looping = ma_data_source_is_looping(src->pDataSource);
		do {
			ma_uint64 got = 0;
			g_soundsystem_last_error = ma_data_source_read_pcm_frames(src->pDataSource, (char*)buffer + frames_read * frame_size, frame_count - frames_read, &got);
			frames_read += got;
			if (!got) break;
		} while (looping && g_soundsystem_last_error == MA_SUCCESS && frames_read < frame_count);
	}
	// Reads 32-bit float samples into buffer, as read_script() makes them.
	unsigned long long read(void* buffer, unsigned long long frame_count) override {
		auto guard = lock_source();
		if (!guard || !frame_count || !ready_to_read()) return 0; // None asked, none read: the advised count, which read_script() takes for 0 itself, filled a plugin's buffer of any size with 512 frames.
		if (!(frame_count = frames_to_take(frame_count))) return 0;
		ma_format format = ma_format_f32;
		ma_uint32 channels = 0;
		ma_data_source_get_data_format(src->pDataSource, &format, &channels, nullptr, nullptr, 0);
		// The frames read are returned even with an error, which g_soundsystem_last_error keeps: MiniAudio reports one with the frames it read before it, as when a chain's next source refuses to be sought to its start.
		ma_uint64 frames_read = 0;
		if (format == ma_format_f32) {
			read_whole(buffer, frame_count, ma_get_bytes_per_frame(format, channels), frames_read);
			return frames_read;
		}
		// Another format, such as a 16-bit file the resource manager keeps as it is, is read as it is and converted, a bounded chunk at a time: the whole count's buffer, for a plugin's count unbounded, overflowed its size or threw out of here.
		const ma_uint32 frame_size = ma_get_bytes_per_frame(format, channels);
		const unsigned long long chunk = 4096;
		std::vector<char> raw;
		try {
			raw.resize((size_t)(frame_count < chunk? frame_count : chunk) * frame_size);
		} catch (const std::bad_alloc&) {
			g_soundsystem_last_error = MA_OUT_OF_MEMORY;
			return 0;
		}
		unsigned long long total = 0;
		while (total < frame_count) {
			const unsigned long long want = frame_count - total < chunk? frame_count - total : chunk;
			ma_uint64 got = 0;
			read_whole(raw.data(), want, frame_size, got);
			ma_pcm_convert((float*)buffer + total * channels, ma_format_f32, raw.data(), format, got * channels, ma_dither_mode_none);
			total += got;
			if (got < want) break;
		}
		return total;
	}
	CScriptArray* read_script(unsigned long long frame_count) override {
		auto guard = lock_source();
		if (!guard) return CScriptArray::Create(float_array_type());
		unsigned int channels = get_channels(); // Asked once, before the read: asking reads the source's format, which sets the error the read or a refusal to read set.
		if (!frame_count && ready_to_read()) frame_count = get_advised_read_frame_count(); // Counted once what was to be dropped is gone, which an advised count leaves out.
		if (channels && frame_count > 0xFFFFFFFF / channels) throw_refusal(MA_INVALID_ARGS, "too many frames requested");
		CScriptArray* array = CScriptArray::Create(float_array_type(), frame_count * channels);
		asIScriptContext* ctx = asGetActiveContext();
		if (!array || (ctx && ctx->GetState() == asEXECUTION_EXCEPTION)) {
			g_soundsystem_last_error = ctx ? array_refusal(ctx) : MA_OUT_OF_MEMORY;
			if (array) array->Release(); // As above.
			return nullptr;
		}
		if (!frame_count) return array;
		unsigned long long frames_read = read(array->GetBuffer(), frame_count);
		array->Resize(frames_read * channels);
		return array;
	}
	// Skips by reading into a scratch buffer: MiniAudio's seek by a frame count reads too, but once it reaches the source's end it reports no frames skipped, though the source moved there.
	unsigned long long skip_by_reading(unsigned long long frame_count) {
		ma_format format = ma_format_unknown;
		ma_uint32 channels = 0;
		if ((g_soundsystem_last_error = ma_data_source_get_data_format(src->pDataSource, &format, &channels, nullptr, nullptr, 0)) != MA_SUCCESS) return 0;
		ma_uint32 frame_size = ma_get_bytes_per_frame(format, channels);
		if (!frame_size) return 0;
		const ma_uint64 chunk_frames = 4096;
		std::vector<char> scratch(chunk_frames * frame_size);
		unsigned long long skipped = 0;
		script_read told;
		bool looping = ma_data_source_is_looping(src->pDataSource);
		while (skipped < frame_count) {
			ma_uint64 chunk = std::min<unsigned long long>(frame_count - skipped, chunk_frames), got = 0;
			g_soundsystem_last_error = ma_data_source_read_pcm_frames(src->pDataSource, scratch.data(), chunk, &got);
			skipped += got;
			if (g_soundsystem_last_error != MA_SUCCESS || got < chunk && !(looping && got)) break; // At the end, MA_AT_END tells it; a looping source cut short is read on, as by read_whole().
		}
		return skipped;
	}
	unsigned long long skip_frames(unsigned long long frame_count) override {
		auto guard = lock_source();
		if (!guard) return 0;
		if (!src || in_use()) return refused_now(), 0;
		drop_pending_frames(); // As read() does: the script is the only reader here.
		return skip_by_reading(frames_to_take(frame_count));
	}
	float skip_milliseconds(float ms) override {
		auto guard = lock_source();
		if (!guard) return 0;
		if (!src || in_use()) return refused_now(), 0;
		ma_uint32 sample_rate = 0;
		if ((g_soundsystem_last_error = ma_data_source_get_data_format(src->pDataSource, nullptr, nullptr, &sample_rate, nullptr, 0)) != MA_SUCCESS || !sample_rate) return 0;
		if (!(ms > 0)) { // Nothing to skip, or NaN, whose frame count no integer holds: refused as seek_milliseconds() refuses it, rather than skipping nothing with success. Infinity skips as far as any huge time does, capped below, as it skipped the whole source before 80dbb4d5.
			if (!(ms <= 0)) g_soundsystem_last_error = MA_INVALID_ARGS;
			return 0;
		}
		drop_pending_frames();
		double frames = std::isinf(ms)? 9e18 : (double)ms / 1000 * sample_rate;
		return skip_by_reading(frames_to_take(frames < 9e18? (unsigned long long)frames : 9000000000000000000ULL)) * 1000.0f / sample_rate;
	}
	bool seek_frames(unsigned long long frame_index) override {
		auto guard = lock_source();
		if (!guard) return false;
		if (!src || in_use()) return refused_now();
		unsigned long long length = get_length_frames(); // 0 when unknown, as for a ring buffer or a stream that can't seek.
		ma_uint64 range_begin = 0;
		ma_data_source_get_range_in_pcm_frames(src->pDataSource, &range_begin, nullptr);
		if (length && frame_index > length) // To the end, as sound.seek() and as WAV and FLAC decoders always took it, rather than refused; the cursor now reads where it is rather than the target.
			frame_index = length;
		if (frame_index > ~(ma_uint64)0 - range_begin) { // Of unknown length: it wrapped when MiniAudio adds the range's start, landing before the range and reported as made.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		return (g_soundsystem_last_error = seek_or_keep_place(src->pDataSource, frame_index)) == MA_SUCCESS;
	}
	bool seek_milliseconds(float ms) override {
		auto guard = lock_source();
		if (!guard) return false;
		if (!src || in_use()) return refused_now();
		if (!(ms >= 0)) { // Negative or not a number: MiniAudio turns it into a frame index near 2^64, or one no integer holds. Infinity is past any frame count, as a huge time is (below).
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		ma_uint32 sample_rate = 0;
		if ((g_soundsystem_last_error = ma_data_source_get_data_format(src->pDataSource, nullptr, nullptr, &sample_rate, nullptr, 0)) != MA_SUCCESS || !sample_rate) return false;
		double frames = std::isinf(ms)? 9e18 : (double)ms / 1000 * sample_rate + 0.5; // To the nearest frame, in double so that a huge time can't overflow: cut down, as MiniAudio's seek to a second counts it, a cursor read in milliseconds and sought back walked backward.
		const unsigned long long length = get_length_frames();
		if (frames >= 9e18) { // Past any frame count: to the end, as a smaller time past it goes, for a source whose length is known; refused only where it isn't, as no frame can be sought then.
			if (length) return seek_frames(length);
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		unsigned long long frame = (unsigned long long)frames;
		if (length && frame > length && get_length_milliseconds() >= ms) frame = length; // The length as get_length_milliseconds() gives it, whose float can round up past it, which was refused.
		return seek_frames(frame);
	}
	unsigned long long get_cursor_frames() const override {
		ma_uint64 cursor;
		auto guard = lock_source();
		if (!guard) return 0;
		if (!src) return 0;
		return (g_soundsystem_last_error = ma_data_source_get_cursor_in_pcm_frames(src->pDataSource, &cursor)) == MA_SUCCESS? cursor : 0;
	}
	float get_cursor_milliseconds() const override {
		float cursor;
		auto guard = lock_source();
		if (!guard) return 0;
		if (!src) return 0;
		return (g_soundsystem_last_error = ma_data_source_get_cursor_in_seconds(src->pDataSource, &cursor)) == MA_SUCCESS? cursor * 1000 : 0;
	}
	unsigned long long get_length_frames() const override {
		std::lock_guard<std::recursive_mutex> guard(source_mutex); // Waited for on an audio thread too, as a decoder's length is (see audio_decoder_impl::get_length_frames()).
		if (!src) return 0;
		ma_length(); // For its error, a source with no length at all reading none.
		if (g_soundsystem_last_error != MA_SUCCESS) return 0;
		return within_range(audio_data_source_impl::whole_length_frames()); // Unknown whole, as a ring buffer's: the range's own, as MiniAudio counts it, rather than the range's length taken for the whole and cut by its start again.
	}
	// The whole source's length, whatever its range, 0 when unknown or empty. A chain counts a source's length within its range only when the whole is known (see chain_source()).
	virtual unsigned long long whole_length_frames() const {
		std::lock_guard<std::recursive_mutex> guard(source_mutex); // As get_length_frames().
		if (!src) return 0;
		ma_data_source_base* base = (ma_data_source_base*)src->pDataSource;
		ma_uint64 whole = 0;
		return base->vtable->onGetLength && base->vtable->onGetLength(src->pDataSource, &whole) == MA_SUCCESS? whole : 0;
	}
	float get_length_milliseconds() const override {
		std::lock_guard<std::recursive_mutex> guard(source_mutex); // As get_length_frames().
		ma_uint32 sample_rate = 0;
		if (!src || (g_soundsystem_last_error = ma_data_source_get_data_format(src->pDataSource, nullptr, nullptr, &sample_rate, nullptr, 0)) != MA_SUCCESS || !sample_rate) return 0;
		return get_length_frames() * 1000.0f / sample_rate; // As counted within the range.
	}
	// A ring buffer or microphone, a queue, never reaches an end and has no place to range or loop over: looping, a range and a loop point were taken and read back with no effect, and a range made its length, and a sound's that opened it, read as the range's. Refused, as a sound fed by a queue refuses looping; their defaults stay settable.
	bool queue_refuses(bool setting) const {
		if (!setting || !is_live_queue()) return false;
		g_soundsystem_last_error = MA_INVALID_OPERATION;
		return true;
	}
	bool set_looping(bool looping) override {
		auto guard = lock_source();
		if (!guard) return false;
		if (queue_refuses(looping)) return false;
		return src && !in_use()? (g_soundsystem_last_error = ma_data_source_set_looping(src->pDataSource, looping)) == MA_SUCCESS : refused_now();
	}
	bool get_looping() const override {
		auto guard = lock_source();
		if (!guard) return false;
		return src? ma_data_source_is_looping(src->pDataSource) : false;
	}
	bool set_range(unsigned long long start_frame, unsigned long long end_frame) override {
		auto guard = lock_source();
		if (!guard) return false;
		if (queue_refuses(start_frame != 0 || end_frame != ~0ull)) return false;
		if (!src || in_use()) return refused_now();
		if (end_frame < start_frame) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As MiniAudio refuses it, before the seek below moves the source.
		ma_uint64 begin = 0, cursor = 0;
		ma_data_source_get_range_in_pcm_frames(src->pDataSource, &begin, nullptr);
		if (start_frame > begin) {
			const unsigned long long ranged = get_length_frames(); // Worked out too, for a decoder's whole length.
			const unsigned long long whole = whole_length_frames();
			// A start past a known end, as seek_frames() refuses one: MiniAudio's seek there failed and a held file took it as made (see held_file_seek()), so that the cursor and a sound's position read past the length, and the range read nothing even once its start was moved back, MiniAudio's later changes moving the cursor only by the range's end.
			if (whole && start_frame > whole) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
			// MiniAudio ignores its seek into the new range failing: a start past the end of a source of unknown length reported as set, reading on outside it. So it's made first, for a source that says a seek is past its end. For one that can seek, whatever range it had, seeking the whole source: a range with an end has a length of its own, which tells nothing of where the source ends. One that can't seek is tried only without such a range, as before: tried past it, the try read the stream on to its end, and refused, the old range was kept with the cursor past its length; MiniAudio's own seek reads it on there, as decided for every seek of a stream that can't seek.
			if (!whole && ma_data_source_get_cursor_in_pcm_frames(src->pDataSource, &cursor) == MA_SUCCESS && begin + cursor < start_frame) {
				const ma_result tried = can_seek_source()? seek_whole_or_keep_place(src->pDataSource, start_frame) : !ranged? seek_or_keep_place(src->pDataSource, start_frame - begin) : MA_SUCCESS;
				if (tried == MA_INVALID_ARGS) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
			}
		}
		// MiniAudio's new range drops the loop point, which is counted from the range's start, so that a loop set before a range, or before a range changed, was lost with no error. Kept where it still lies within the new range, at the same frames of the source; dropped otherwise, as MiniAudio drops it.
		ma_uint64 loop_begin = 0, loop_end = ~(ma_uint64)0;
		ma_data_source_get_loop_point_in_pcm_frames(src->pDataSource, &loop_begin, &loop_end);
		if ((g_soundsystem_last_error = ma_data_source_set_range_in_pcm_frames(src->pDataSource, start_frame, end_frame)) != MA_SUCCESS) return false;
		if (loop_begin || loop_end != ~(ma_uint64)0) {
			const ma_uint64 from = begin + loop_begin, to = loop_end == ~(ma_uint64)0? ~(ma_uint64)0 : begin + loop_end;
			if (from >= start_frame && from < end_frame && (to == ~(ma_uint64)0 || to <= end_frame)) ma_data_source_set_loop_point_in_pcm_frames(src->pDataSource, from - start_frame, to == ~(ma_uint64)0? ~(ma_uint64)0 : to - start_frame);
		}
		return true;
	}
	// Without a source, 0 for both, as AngelScript leaves &out values unset.
	void get_range(unsigned long long* start_frame, unsigned long long* end_frame) const override {
		*start_frame = *end_frame = 0;
		auto guard = lock_source();
		if (guard && src) ma_data_source_get_range_in_pcm_frames(src->pDataSource, start_frame, end_frame);
	}
	bool set_loop_point(unsigned long long start_frame, unsigned long long end_frame) override {
		auto guard = lock_source();
		if (!guard) return false;
		if (queue_refuses(start_frame != 0 || end_frame != ~0ull)) return false;
		if (!src || in_use()) return refused_now();
		// A start at or past the range's known end, which MiniAudio checks only the end against: each loop back landed past the end (see set_range()), so that a looping sound played once and stopped, its position reading past its length. One of unknown length is taken, as decided.
		if (start_frame) {
			const unsigned long long length = get_length_frames();
			if (length && start_frame >= length) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		}
		return (g_soundsystem_last_error = ma_data_source_set_loop_point_in_pcm_frames(src->pDataSource, start_frame, end_frame)) == MA_SUCCESS;
	}
	void get_loop_point(unsigned long long* start_frame, unsigned long long* end_frame) const override {
		*start_frame = *end_frame = 0;
		auto guard = lock_source();
		if (guard && src) ma_data_source_get_loop_point_in_pcm_frames(src->pDataSource, start_frame, end_frame);
	}
	// A queue that something else fills as it is read, as a ring buffer or microphone, rather than a source with a start.
	virtual bool is_live_queue() const { return false; }
	virtual bool can_seek_source() const { return false; } // A decoder on a file or datastream that can seek.
	static bool seekable_source(audio_data_source* ds) { auto impl = dynamic_cast<audio_data_source_impl*>(ds); return impl && impl->can_seek_source(); }
	static bool live_queue(audio_data_source* ds) { auto impl = dynamic_cast<audio_data_source_impl*>(ds); return impl && impl->is_live_queue(); }
	// A source chained to this one is read into buffers sized for this one's format and channel count, by the audio thread and by read(), and is played at this one's sample rate, so it must match in all three.
	// Nor a live queue: moving on to the next source seeks it to its start, which a queue has none of, and a queue pads every read with silence, which a script reading the chain would get as frames read.
	bool can_chain(audio_data_source* other) const {
		if (auto impl = dynamic_cast<audio_data_source_impl*>(other); impl && impl->is_live_queue()) return false;
		ma_data_source *theirs = other->get_ma_data_source();
		ma_format format, their_format;
		ma_uint32 channels, their_channels;
		if (!theirs || ma_data_source_get_data_format(src->pDataSource, &format, &channels, nullptr, nullptr, 0) != MA_SUCCESS || ma_data_source_get_data_format(theirs, &their_format, &their_channels, nullptr, nullptr, 0) != MA_SUCCESS) return false;
		return format == their_format && channels == their_channels; // Another sample rate is chained, as MiniAudio chains it, playing at the rate the sound plays the chain at: only another format or channel count overran the buffers sized for the head.
	}
	bool set_current(audio_data_source* new_current) override {
		auto guard = lock_sources_with(new_current); // Theirs too: what is checked of it below, and taken, can't be changed by its close() or open() on another thread meanwhile.
		if (!guard) return false;
		if (!src || in_use()) return refused_now();
		bool self = new_current == static_cast<audio_data_source*>(this); // Back to this head, as a chain is rewound in MiniAudio. Nothing needs holding for that, and a reference to itself would keep this alive and in use for good.
		if (new_current && !self && new_current != src_cur && new_current != src_next && new_current != held_current && (!can_chain(new_current) || is_sound_owned(new_current) || is_used(new_current))) { // A sound frees its own source when it closes, whatever else reads it, and one already read elsewhere would be read from two places.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		if (new_current && !self) prepare_length_of(new_current);
		if ((g_soundsystem_last_error = ma_data_source_set_current(src->pDataSource, new_current? new_current->get_ma_data_source() : nullptr)) != MA_SUCCESS) return false;
		if (src_cur) let_go(src_cur);
		audio_data_source *held; // This head is on new_current now, off a source it was holding.
		{
			std::lock_guard<std::mutex> lock(held_mutex);
			held = held_current;
			held_current = nullptr;
		}
		if (held) let_go(held);
		src_cur = self? nullptr : new_current;
		if (src_cur) {
			src_cur->duplicate();
			add_user(src_cur);
		}
		return true;
	}
	// The source MiniAudio is on, which reading moves along the chain past one set_current() gave.
	audio_data_source* get_current() const override {
		auto guard = lock_source();
		if (!guard) return nullptr;
		return src? audio_data_source_get(ma_data_source_get_current(src->pDataSource), get_engine()) : nullptr;
	}
	bool set_next(audio_data_source* new_next) override {
		auto guard = lock_sources_with(new_next); // As in set_current().
		if (!guard) return false;
		if (!src || in_use()) return refused_now();
		bool self = new_next == static_cast<audio_data_source*>(this); // Looping this source on itself; as for set_current(), without a reference to itself.
		if (queue_refuses(self)) return false; // Looping it on itself, as set_looping(true) is refused for a queue (see queue_refuses()): taken and read back, it was never followed.
		if (new_next && !self && new_next != src_next && new_next != src_cur && new_next != held_current && (!can_chain(new_next) || is_sound_owned(new_next) || is_used(new_next))) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		if (new_next && !self) prepare_length_of(new_next);
		if ((g_soundsystem_last_error = ma_data_source_set_next(src->pDataSource, new_next && !self? new_next->get_ma_data_source() : nullptr)) != MA_SUCCESS) return false;
		ma_data_source_set_next_callback(src->pDataSource, self? next_of_self_linked : nullptr); // Linked to itself through the callback, which ends an empty loop.
		if (src_next) let_go(src_next);
		src_next = self? nullptr : new_next;
		if (src_next) {
			src_next->duplicate();
			add_user(src_next);
		}
		return true;
	}
	audio_data_source* get_next() const override {
		auto guard = lock_source();
		if (!guard) return nullptr;
		if (src_next) {
			src_next->duplicate();
			return src_next;
		}
		if (src && ma_data_source_get_next_callback(src->pDataSource) == next_of_self_linked) { // Linked to itself (see set_next()).
			audio_data_source_impl* self = const_cast<audio_data_source_impl*>(this);
			self->duplicate();
			return self;
		}
		return src? audio_data_source_get(ma_data_source_get_next(src->pDataSource), get_engine()) : nullptr;
	}
	bool get_data_format(ma_format *format, unsigned int *channels, unsigned int *sample_rate) const override {
		if (format) *format = ma_format_unknown; // As MiniAudio sets them when it fails, for a source there isn't.
		if (channels) *channels = 0;
		if (sample_rate) *sample_rate = 0;
		auto guard = lock_source();
		if (!guard) return false;
		return src? (g_soundsystem_last_error = ma_data_source_get_data_format(src->pDataSource, format, channels, sample_rate, nullptr, 0)) == MA_SUCCESS : false;
	}
	unsigned int get_channels() const override {
		unsigned int channels;
		return get_data_format(nullptr, &channels, nullptr)? channels : 0;
	}
	unsigned int get_sample_rate() const override {
		unsigned int sample_rate;
		return get_data_format(nullptr, nullptr, &sample_rate)? sample_rate : 0;
	}
	bool get_active() const override {
		std::lock_guard<std::recursive_mutex> guard(source_mutex); // Waited for on an audio thread too: it says nothing of a source being read.
		return src != nullptr;
	}
};
audio_data_source* audio_data_source_get(ma_data_source* ptr, audio_engine* engine) {
	if (!ptr) return nullptr; // Without an engine, the node takes the default one, see audio_node_impl.
	{
		// The reference is taken while still holding the lock, so a concurrent reset() cannot erase and free the wrapper between our lookup and our duplicate().
		std::lock_guard<std::mutex> lock(g_data_sources_map_mutex);
		auto it = g_data_sources_map.find(ptr);
		if (it != g_data_sources_map.end()) {
			auto impl = dynamic_cast<audio_data_source_impl*>(it->second);
			if (impl && !impl->duplicate_if_alive()) return nullptr; // Being destroyed, along with what it wraps for a decoder, so not wrapped anew either.
			if (!impl) it->second->duplicate();
			return it->second;
		}
	}
	return new audio_data_source_impl(engine, ptr);
}
// A ring buffer that the audio thread reads as a data source, as a stream_pcm() sound's and a microphone's are. A ring buffer has one writer and one reader, so dropping what is queued, as starting such a sound or microphone again does, is left to the reader: discard() has the next read skip what is queued now. Resetting the ring buffer from the script's thread moved its positions under the audio thread's read, which then played old frames again.
// Zeroes the samples that aren't finite, NaN or infinite, as a damaged or crafted float WAV or a script's PCM can hold: kept, one such sample left every filter, delay and reverb it reached giving NaN for good, their state holding it, so that every sound mixed through them after it played NaN too. By the bits, as a build that takes floats to be finite could drop a test of the value.
// Nor those past 120 dB above full scale, which no audio holds but a float's damaged exponent gives: near the largest float, a filter's state overflowed to infinity on them, and a reverb rang on at them for minutes.
static bool non_finite(const float* sample) {
	ma_uint32 bits;
	memcpy(&bits, sample, sizeof(bits));
	return (bits & 0x7FFFFFFFu) > 0x49742400u; // The bits of 1000000, which order as the magnitudes they are.
}
static void zero_non_finite(float* samples, size_t count) {
	for (size_t i = 0; i < count; i++) if (non_finite(samples + i)) samples[i] = 0;
}
struct pcm_queue {
	ma_data_source_base base; // First: MiniAudio passes this struct as the data source.
	ma_pcm_rb rb;
	// Frames written into the ring buffer and read out of it since it began, and the frame up to which the reader drops what it reads: a discard is a position rather than a count of what is queued, which, taken while the reader was copying frames out, as MiniAudio's ring buffer copies before it commits the read, still held those, so that the next read dropped as many frames written after the discard.
	std::atomic<ma_uint64> written{0}, taken{0}, discard_to{0};
	bool initialized = false; // So that one dropped on a throw, as on running out of memory, frees its ring buffer, while one uninitialised already isn't again.
	ma_result init(ma_format format, ma_uint32 channels, ma_uint32 frames) {
		ma_result result = ma_pcm_rb_init(format, channels, frames, nullptr, nullptr, &rb);
		if (result != MA_SUCCESS) return result;
		ma_data_source_config config = ma_data_source_config_init();
		config.vtable = &vtable;
		if ((result = ma_data_source_init(&config, &base)) != MA_SUCCESS) ma_pcm_rb_uninit(&rb);
		else initialized = true;
		return result;
	}
	void uninit() {
		if (!initialized) return;
		initialized = false;
		ma_data_source_uninit(&base);
		ma_pcm_rb_uninit(&rb);
	}
	~pcm_queue() { uninit(); }
	// By the writer, or with it held off: what was written so far goes.
	void discard() { discard_to.store(written.load()); }
	// By the writer, once frames are committed.
	void wrote(ma_uint32 frames) { written += frames; }
	// With neither the writer nor the reader at it, once the ring buffer was reset: nothing queued, nothing to drop.
	void emptied() { taken.store(written.load()); }
	ma_uint64 pending_discard() {
		ma_uint64 to = discard_to.load(), done = taken.load();
		return to > done? to - done : 0;
	}
	// What a read can still get: what is queued, less what the next read drops.
	ma_uint32 readable() {
		ma_uint32 available = ma_pcm_rb_available_read(&rb);
		ma_uint64 skipping = pending_discard();
		return available > skipping? available - (ma_uint32)skipping : 0;
	}
	// By the reader only.
	void drop_pending() {
		if (ma_uint64 n = pending_discard()) {
			ma_uint32 available = ma_pcm_rb_available_read(&rb), dropped = n < available? (ma_uint32)n : available;
			ma_pcm_rb_seek_read(&rb, dropped);
			taken += dropped;
		}
	}
	// As MiniAudio's ring buffer reads as a data source, padding with silence what isn't queued, as a reader in the graph needs so that a sound doesn't end at a buffer empty for a moment, but counting the frames it took.
	static ma_result on_read(ma_data_source* ds, void* frames_out, ma_uint64 frame_count, ma_uint64* frames_read) {
		pcm_queue* queue = (pcm_queue*)ds;
		queue->drop_pending();
		ma_format format = queue->rb.format;
		ma_uint32 channels = queue->rb.channels;
		ma_uint64 total = 0;
		while (total < frame_count) {
			ma_uint32 frames = (ma_uint32)std::min<ma_uint64>(frame_count - total, 0xFFFFFFFF);
			void* mapped = nullptr;
			if (ma_pcm_rb_acquire_read(&queue->rb, &frames, &mapped) != MA_SUCCESS || !frames) break;
			if (frames_out) ma_copy_pcm_frames(ma_offset_pcm_frames_ptr(frames_out, total, format, channels), mapped, frames, format, channels);
			if (ma_pcm_rb_commit_read(&queue->rb, frames) != MA_SUCCESS) break;
			queue->taken += frames;
			total += frames;
		}
		if (frames_out && total < frame_count) ma_silence_pcm_frames(ma_offset_pcm_frames_ptr(frames_out, total, format, channels), frame_count - total, format, channels);
		if (frames_out && total && format == ma_format_f32) zero_non_finite((float*)frames_out, (size_t)total * channels); // What a script or a capture device queued (see zero_non_finite()).
		if (frames_read) *frames_read = frame_count;
		return MA_SUCCESS;
	}
	static ma_result on_get_data_format(ma_data_source* ds, ma_format* format, ma_uint32* channels, ma_uint32* sample_rate, ma_channel* channel_map, size_t channel_map_cap) {
		return ma_data_source_get_data_format(&((pcm_queue*)ds)->rb, format, channels, sample_rate, channel_map, channel_map_cap);
	}
	static inline ma_data_source_vtable vtable = {on_read, nullptr, on_get_data_format, nullptr, nullptr, nullptr, 0};
};
class audio_ring_buffer_impl : public audio_data_source_impl, public virtual audio_ring_buffer {
	unique_ptr<pcm_queue> queue;
	ma_pcm_rb *rb = nullptr; // The queue's.
	std::mutex writer_mutex; // MiniAudio's ring buffer has one writer: script threads' writes take turns, and a reset, which moves the write position, waits for the write under way.
protected:
	void discard_queued() { if (queue) queue->discard(); }
	void drop_pending_frames() override { if (queue) queue->drop_pending(); }
	bool is_live_queue() const override { return true; }
	// The script's reads and skips take only what is queued: the ring buffer's data source pads a read with silence, which the graph's reader needs so that a sound doesn't end at a buffer empty for a moment, but which a script's read(n) returned as n frames read, as if they had been written.
	// Only while the queue is its own current source: a ring buffer or microphone is a chain head as any source is, and set to read another source as its current one, as MiniAudio chains them, a read was capped at what the queue held while its frames came from that source (refusing such a head, as e798690c did, refused chaining that worked).
	unsigned long long frames_to_take(unsigned long long frame_count) override {
		if (!queue) return 0;
		ma_data_source* current = ma_data_source_get_current(get_ma_data_source());
		if (current && current != get_ma_data_source()) return frame_count;
		return std::min<unsigned long long>(frame_count, queue->readable());
	}
public:
	audio_ring_buffer_impl(unsigned int channels, unsigned int size, audio_engine * e) : audio_data_source_impl(e, nullptr), queue(make_unique<pcm_queue>()) {
		if (channels > MA_MAX_CHANNELS) { // A node's channel count is kept in 8 bits, as for an engine.
			g_soundsystem_last_error = MA_INVALID_ARGS; // Said, as the filters' constructors say it, rather than an earlier call's error left to read after catching.
			throw runtime_error(Poco::format("exceeded maximum channel count of %d", MA_MAX_CHANNELS));
		}
		if ((g_soundsystem_last_error = queue->init(ma_format_f32, channels, size)) != MA_SUCCESS) throw std::runtime_error("failed to initialize ring buffer");
		rb = &queue->rb;
		ma_pcm_rb_set_sample_rate(rb, get_engine()->get_sample_rate()); // Frames are written at the engine's rate, as the microphone records them; MiniAudio leaves it 0.
		bool sourced = false;
		try {
			sourced = set_ma_data_source((ma_data_source*)&queue->base);
		} catch (...) { // Off the node before the queue it reads goes, which the destructor doesn't run for.
			audio_data_source_impl::reset();
			throw;
		}
		if (!sourced) throw std::runtime_error("failed to initialize ring buffer node"); // Made without its node, it was refused every read; refused now, as a ring buffer that can't be made, its queue freed.
	}
	~audio_ring_buffer_impl() {
		audio_data_source_impl::reset(); // Qualified: audio_ring_buffer_impl::reset() below overrides a different (ring-buffer-clearing) virtual and would otherwise hide this one.
		if (rb) queue->uninit();
	}
	void reset() override {
		auto guard = lock_source(); // Nor under a script's read, which a reset moves the read position under, and before it is told whether the buffer is read elsewhere, which a sound's open() or an attach under this lock could make it meanwhile.
		if (!guard) return;
		reset_ring(is_used(this));
	}
protected:
	// reset(), told whether the ring buffer is read elsewhere, which takes the graph lock to find out: the microphone finds out before it takes its capture lock, which the capture thread only tries for, so that one isn't held while the graph lock is waited for.
	void reset_ring(bool used) {
		if (!rb) return;
		// While the graph, a sound or a chain reads it on the audio thread, what is queued is dropped by that reader (see pcm_queue): resetting the ring buffer under it had it play old frames again. Either way get_available_read() reads 0 at once and what is written after this is kept.
		std::lock_guard<std::mutex> writing(writer_mutex);
		if (used) {
			queue->discard();
			return;
		}
		ma_pcm_rb_reset(&*rb);
		queue->emptied(); // What was queued is gone already; skipping it later would drop frames written after this.
	}
public:
	unsigned int get_advised_read_frame_count() const override { // What is queued, while the queue is its own current source; reading another source, as a chain's head set to read on (see frames_to_take()), a block, as any source is advised.
		ma_data_source* current = ma_data_source_get_current(const_cast<ma_data_source*>(static_cast<const ma_data_source*>(get_ma_data_source())));
		if (current && current != get_ma_data_source()) return SOUNDSYSTEM_FRAMESIZE;
		return get_available_read();
	}
	unsigned int write(const float* frames_in, unsigned int frame_count) override {
		if (!rb) return 0;
		// ma_pcm_rb_acquire_write only returns the CONTIGUOUS free region up to the end of the
		// backing buffer; near the wrap point that region is smaller than the total free space.
		// The old single-shot code silently dropped whatever didn't fit in that first region,
		// which for the microphone meant a chunk of samples lost at every ring wrap (measured
		// 2.6-6% of all captured audio depending on device timing, audible as periodic clicks
		// and a production rate below realtime in voice chat). Loop until everything is written
		// or the ring is genuinely full - same pattern stream_pcm below already uses.
		std::lock_guard<std::mutex> writing(writer_mutex);
		unsigned int total = 0;
		while (total < frame_count) {
			ma_uint32 chunk = frame_count - total;
			void* pWriteBuffer;
			if (ma_pcm_rb_acquire_write(&*rb, &chunk, &pWriteBuffer) != MA_SUCCESS) break;
			if (!chunk) break; // ring genuinely full
			ma_copy_pcm_frames(pWriteBuffer, frames_in + (size_t)total * rb->channels, chunk, rb->format, rb->channels);
			ma_pcm_rb_commit_write(&*rb, chunk);
			queue->wrote(chunk);
			total += chunk;
		}
		g_soundsystem_last_error = total == frame_count? MA_SUCCESS : MA_BUSY; // All of it queued, as a call that succeeded reads, or not all of it, the ring full, as stream_pcm() reports.
		return total;
	}
	unsigned int write_script_array(CScriptArray *frames) override {
		if (!frames) g_soundsystem_last_error = MA_INVALID_ARGS; // Nothing to write, which said nothing.
		if (!frames || !get_channels()) return 0;
		return write((float*)frames->GetBuffer(), frames->GetSize() / get_channels());
	}
	unsigned int write_script_memory_buffer(script_memory_buffer* frames) override {
		if (!frames) g_soundsystem_last_error = MA_INVALID_ARGS;
		if (!frames || !get_channels() || !count_fits(frames->size / get_channels())) return 0;
		return write((float*)frames->ptr, frames->size / get_channels());
	}
	unsigned int get_available_read() const override { return rb? queue->readable() : 0; }
	unsigned int get_available_write() const override { return rb? ma_pcm_rb_available_write(&*rb) : 0; }
	unsigned int get_channels() const override { return rb? ma_pcm_rb_get_channels(&*rb) : 0; }
	unsigned int get_sample_rate() const override { return rb? ma_pcm_rb_get_sample_rate(&*rb) : 0; }
};
audio_ring_buffer* audio_ring_buffer::create(unsigned int channels, unsigned int size, audio_engine* e) { return new audio_ring_buffer_impl(channels, size, e); }
// MiniAudio's decoder reads a file of another rate through a resampler, NVGT's WDL one, with faults its data source functions are wrapped for in NVGT's decoders and streams (see hold_decoder()). The resampler gives what it holds at the input's end only on a second call without input, and MiniAudio's read makes one such call, returning no frames and its end if that gives none: a read starting where only those frames were left got none, ending a sound, a chain's link or a pass of a loop, or a script's reading, tens of frames early; such a read is made once more. Raising the channel count while resampling up, MiniAudio's converter resamples in chunks of its stack buffer, asking the resampler for the input each chunk needs, a count WDL's doesn't add up over chunks, and the decoder drops the input the converter didn't take, so that a read of more than a chunk lost frames of the file; reads are made in parts no larger than a chunk. A seek resets the resampler, and with it the counts its flush at the input's end is capped by (see wdl_resampler_set_counts()), so that they counted from the seek's frame and allowed a frame or two more than the decoder's length; the first read after a reset sets them to where the decoder is, on the thread that reads it, a stream's job thread too.
static ma_data_source_vtable g_held_decoder_vtable;
static ma_result (*g_ma_decoder_read)(ma_data_source*, void*, ma_uint64, ma_uint64*) = nullptr;
static ma_result (*g_ma_decoder_seek)(ma_data_source*, ma_uint64) = nullptr;
static ma_result (*g_ma_decoder_get_data_format)(ma_data_source*, ma_format*, ma_uint32*, ma_uint32*, ma_channel*, size_t) = nullptr;
// MiniAudio gives its converter's input map for a decoder's output, while the frames it gives are in the default map it converted them to. A sound mixing a stream or decoder with more channels than its engine took Vorbis-ordered frames' map for frames already reordered, playing 5.1's right front in both speakers, and its centre on the right alone.
static ma_result held_decoder_get_data_format(ma_data_source* source, ma_format* format, ma_uint32* channels, ma_uint32* sample_rate, ma_channel* channel_map, size_t channel_map_capacity) {
	ma_result result = g_ma_decoder_get_data_format(source, format, channels, sample_rate, nullptr, 0);
	if (channel_map) ma_channel_map_init_standard(ma_standard_channel_map_default, channel_map, channel_map_capacity, ((ma_decoder*)source)->outputChannels);
	return result;
}
static constexpr ma_uint64 converter_chunk_bytes = 4096; // MiniAudio's MA_DATA_CONVERTER_STACK_BUFFER_SIZE, which its header doesn't give.
// MiniAudio skips a decoder's seek, the converter's reset with it, when the file's cursor is already where the frame maps to, which a resampler reading ahead leaves it at for one frame some tens of frames on, so that the read went on from where it was; a stream, which seeks its decoder with MiniAudio's own function on its job thread, then played on from earlier in its file and stopped short of its end. That cursor is read for nothing else, so a decoder's file is given functions of its own, which for a source that can seek give a cursor no frame maps to, and the decoder always seeks; the file's own cursor is kept for counting the resampling (see file_cursor()). Not for a source that can't seek, as a URL, which refuses every seek, even to where it is, which MiniAudio's skip made nothing of; a decoder of one, read to its end, can't seek back to its start or its loop's, which MiniAudio took for no end, so that a sound looping it or a chain played silence for good; it ends there instead (see held_decoder_seek()).
// A file whose header gives more frames than it holds, as a truncated FLAC or MP3, ended its decoder early, so that a looping stream wrapped its position at that length and its file before it, and refused a seek past what it holds though within that length, after which the decoder read on from where it was while a stream's position read the frame sought. Such a file now gives silence from its end, or from the frame of a seek it refused until it makes one, to the decoder's length, as a sound loaded whole plays the part of such a file that isn't there.
struct held_file {
	ma_data_source_vtable vtable; // First, as the file's base points to it, which leads back here.
	const ma_data_source_vtable* original;
	bool can_seek;
	std::atomic<ma_uint64> length{0}; // The decoder's, once known without reading it whole; 0 before.
	std::atomic<int> refused{MA_SUCCESS}; // The error of the last seek a file that can seek refused, until it makes one.
	std::atomic<bool> ended{false}; // The decoder's last read of its file gave nothing at its end.
	std::atomic<bool> finished{false}; // The decoder can't read on, nor its file seek back (see held_decoder_seek()), until a seek its file makes.
};
static thread_local bool t_script_seek = false; // A script's call is seeking, which is told when a file can't seek back rather than finishing its decoder (see held_decoder_seek()).
struct script_seek {
	bool was = t_script_seek;
	script_seek() { t_script_seek = true; }
	~script_seek() { t_script_seek = was; }
};
static ma_result held_file_seek(ma_data_source* backend, ma_uint64 frame);
static ma_result cursor_no_frame_maps_to(ma_data_source* source, ma_uint64* cursor) {
	*cursor = ~(ma_uint64)0;
	return MA_SUCCESS;
}
// In singleheader.cpp, where MiniAudio's decoders can be reached.
ma_result nvgt_file_seek(const ma_data_source_vtable* vtable, ma_data_source* file, ma_uint64 frame, ma_bool32 can_seek);
ma_uint64 nvgt_file_delay(const ma_data_source_vtable* vtable, ma_data_source* file);
bool nvgt_file_length_counted(const ma_data_source_vtable* vtable, ma_data_source* file);
ma_uint64 nvgt_file_most_frames_per_byte(const ma_data_source_vtable* vtable);
static bool pcm_fits_in_wav(unsigned int size, ma_format format, int channels);
static int pcm_frame_size(ma_format format, int channels);
extern "C" ma_bool32 nvgt_channel_weights(const ma_channel* map_in, ma_uint32 channels_in, const ma_channel* map_out, ma_uint32 channels_out, float** weights);
// NVGT's weights for a channel converter between two maps, the defaults unless given (see nvgt_channel_weights()), kept for as long as the converter's config that apply() points at them.
struct channel_weights {
	ma_channel map_in[MA_MAX_CHANNELS], map_out[MA_MAX_CHANNELS];
	std::vector<float> weights;
	std::vector<float*> rows;
	ma_uint32 channels_in, channels_out;
	channel_weights(ma_uint32 in, ma_uint32 out, const ma_channel* given_in = nullptr, const ma_channel* given_out = nullptr) : channels_in(std::min<ma_uint32>(in, MA_MAX_CHANNELS)), channels_out(std::min<ma_uint32>(out, MA_MAX_CHANNELS)) {
		if (given_in && !ma_channel_map_is_blank(given_in, channels_in)) ma_channel_map_copy(map_in, given_in, channels_in);
		else ma_channel_map_init_standard(ma_standard_channel_map_default, map_in, MA_MAX_CHANNELS, channels_in);
		if (given_out && !ma_channel_map_is_blank(given_out, channels_out)) ma_channel_map_copy(map_out, given_out, channels_out);
		else ma_channel_map_init_standard(ma_standard_channel_map_default, map_out, MA_MAX_CHANNELS, channels_out);
	}
	// Sets a converter's config to use them, unless from one channel to one or between the same, where MiniAudio's own path is the same.
	template <typename mode_t, typename map_t> void apply(mode_t& mode, float**& config_weights, map_t& config_in, map_t& config_out) {
		if (channels_in == channels_out && ma_channel_map_is_equal(map_in, map_out, channels_in)) return;
		weights.assign((size_t)channels_in * channels_out, 0.0f);
		rows.resize(channels_in);
		for (ma_uint32 i = 0; i < channels_in; i++) rows[i] = &weights[(size_t)i * channels_out];
		if (!nvgt_channel_weights(map_in, channels_in, map_out, channels_out, rows.data())) return;
		// Named otherwise than mono, which MiniAudio expands or averages itself before it looks at custom weights.
		if (map_in[0] == MA_CHANNEL_MONO) map_in[0] = MA_CHANNEL_FRONT_CENTER;
		if (map_out[0] == MA_CHANNEL_MONO) map_out[0] = MA_CHANNEL_FRONT_CENTER;
		mode = ma_channel_mix_mode_custom_weights;
		config_weights = rows.data();
		config_in = map_in;
		config_out = map_out;
	}
};
static held_file* file_held(ma_data_source* backend) {
	const ma_data_source_vtable* vtable = backend? ((ma_data_source_base*)backend)->vtable : nullptr;
	return vtable && vtable->onSeek == held_file_seek? const_cast<held_file*>(reinterpret_cast<const held_file*>(vtable)) : nullptr;
}
// Whether a decoder's file claims more frames than its bytes can hold in its format (see nvgt_file_most_frames_per_byte()), 16384 a byte where the sparsest, silence in FLAC or Opus, makes about 3000: a damaged or crafted count in a header. Asked of the file's own count, as a decoder's at another rate can wrap to a small one. A file whose size can't be told, as a stream's, isn't known to.
// Nor one whose count is made by reading it through to its end, an MP3's without one in a header, as each frame counted has its bytes: asked for, it was read through once more on the calling thread, a URL's to the network stream's end, which a radio never reaches, after which a stream past what its start keeps couldn't seek back to play.
static bool file_length_impossible(ma_decoder* decoder) {
	if (!decoder->pBackend) return false;
	const held_file* held = file_held(decoder->pBackend);
	const ma_data_source_vtable* vtable = held? held->original : static_cast<ma_data_source_base*>(decoder->pBackend)->vtable; // Its own, not the copy a held file is read through.
	if (nvgt_file_length_counted(vtable, decoder->pBackend)) return false;
	ma_file_info info{};
	if (!decoder->data.vfs.pVFS || ma_vfs_info(decoder->data.vfs.pVFS, decoder->data.vfs.file, &info) != MA_SUCCESS || !info.sizeInBytes) return false; // Before the length is asked.
	ma_uint64 frames = 0;
	return ma_data_source_get_length_in_pcm_frames(decoder->pBackend, &frames) == MA_SUCCESS && frames / nvgt_file_most_frames_per_byte(vtable) > info.sizeInBytes;
}
static ma_result held_file_seek(ma_data_source* backend, ma_uint64 frame) {
	held_file* file = file_held(backend);
	ma_result result = nvgt_file_seek(file->original, backend, frame, file->can_seek);
	if (result == MA_SUCCESS || !file->can_seek || !file->length.load()) {
		file->refused.store(MA_SUCCESS);
		return result;
	}
	file->refused.store(result);
	return MA_SUCCESS; // So that MiniAudio places the decoder's read point at the frame sought, from which held_decoder_read() gives silence.
}
// A decoder's file's own cursor, in the frames it gives.
static bool file_cursor(ma_data_source* backend, ma_uint64* cursor) {
	held_file* file = file_held(backend);
	const ma_data_source_vtable* vtable = file? file->original : ((ma_data_source_base*)backend)->vtable;
	if (!vtable->onGetCursor || vtable->onGetCursor(backend, cursor) != MA_SUCCESS) return false;
	*cursor -= std::min(*cursor, nvgt_file_delay(vtable, backend));
	return true;
}
// Sets the counts of a decoder's WDL resampler to where the decoder is, its file's cursor and its read point.
static void count_resampling_from_here(ma_decoder* decoder) {
	ma_uint64 cursor = 0;
	if (decoder->converter.hasResampler && decoder->converter.resampler.pBackendVTable == &wdl_resampler_backend_vtable && file_cursor(decoder->pBackend, &cursor)) wdl_resampler_set_counts(decoder->converter.resampler.pBackend, cursor, decoder->readPointerInPCMFrames);
}
// Whether a decoder can't read on from where it is: read to its end, or to its range's or, looping, its loop's.
static bool at_its_end(ma_decoder* decoder, held_file* file) {
	if (file->ended.load()) return true;
	ma_data_source_base* base = &decoder->ds;
	ma_uint64 end = base->rangeEndInFrames;
	if (ma_data_source_is_looping(decoder) && base->loopEndInFrames != ~(ma_uint64)0) end = std::min(end, base->rangeBegInFrames + base->loopEndInFrames);
	return end != ~(ma_uint64)0 && decoder->readPointerInPCMFrames >= end;
}
static ma_result held_decoder_read(ma_data_source* source, void* frames_out, ma_uint64 frame_count, ma_uint64* frames_read) {
	ma_decoder* decoder = (ma_decoder*)source;
	held_file* file = file_held(decoder->pBackend);
	if (file && file->finished.load()) {
		if (at_its_end(decoder, file)) {
			if (frames_read) *frames_read = 0;
			return MA_AT_END;
		}
		file->finished.store(false); // Its loop or range changed since, as by a script that turned its looping off, so that it reads on.
	}
	// Not past its range's end, or its loop's while looping (see at_its_end()). MiniAudio cuts a read to the frames left before that end, which wraps once the read point is already past it, as after a loop point set behind it, looping turned on there or a seek past the loop: the read ran on past the range to the file's end, frames outside the range played, the position read past the length, and a loop came back to its start only after the rest of the file. At or past that end nothing is given, so that MiniAudio's loop goes back to its start and a source that isn't looping ends.
	{
		const ma_data_source_base* base = &decoder->ds;
		ma_uint64 end = base->rangeEndInFrames;
		if (ma_data_source_is_looping(decoder) && base->loopEndInFrames != ~(ma_uint64)0) end = std::min(end, base->rangeBegInFrames + base->loopEndInFrames);
		if (end != ~(ma_uint64)0) {
			if (decoder->readPointerInPCMFrames >= end) {
				if (frames_read) *frames_read = 0;
				return MA_AT_END;
			}
			frame_count = std::min(frame_count, end - decoder->readPointerInPCMFrames);
		}
	}
	// A header's length below the data ends a decoder there, as it does a load and a stream, rather than its position running on past its length.
	const ma_uint64 known_length = file? file->length.load() : 0;
	if (known_length) {
		if (decoder->readPointerInPCMFrames >= known_length) {
			file->ended.store(true);
			if (frames_read) *frames_read = 0;
			return MA_AT_END;
		}
		frame_count = std::min(frame_count, known_length - decoder->readPointerInPCMFrames);
	}
	const ma_uint32 frame_size = ma_get_bytes_per_frame(decoder->outputFormat, decoder->outputChannels);
	ma_uint64 total = 0;
	ma_result result = MA_AT_END;
	if (!file || file->refused.load() == MA_SUCCESS) {
		if (decoder->converter.hasResampler && decoder->converter.resampler.pBackendVTable == &wdl_resampler_backend_vtable && wdl_resampler_take_reset(decoder->converter.resampler.pBackend)) count_resampling_from_here(decoder);
		const ma_uint64 part = std::max<ma_uint64>(1, converter_chunk_bytes / (sizeof(float) * std::max(decoder->outputChannels, decoder->converter.channelsIn)));
		result = MA_SUCCESS;
		bool again = false; // The read just made gave nothing at the end, and is being made once more.
		while (total < frame_count) {
			ma_uint64 got = 0;
			result = g_ma_decoder_read(source, frames_out? (ma_uint8*)frames_out + total * frame_size : nullptr, std::min(part, frame_count - total), &got);
			total += got;
			if (result != MA_SUCCESS && result != MA_AT_END) break; // Given with the frames got, as MiniAudio's read gives it.
			if (got) again = false;
			else if (result == MA_AT_END && !again) again = true;
			else break;
		}
	}
	// A read error, as of a stream closed under the decoder or of more damage than the decoder reads past, ended a script's read but nothing else: MiniAudio ends a sound, a chain or a loop only at MA_AT_END, so they played silence for good, a sound reading as playing and play_wait() never returning. They're given the file's end there instead, with silence up to its length as for a file cut short; a script's own read is told the error.
	if (result != MA_SUCCESS && result != MA_AT_END && result != MA_BUSY && !total && !t_script_read) result = MA_AT_END;
	if (file && result == MA_AT_END && total < frame_count && !t_script_read) { // Not for a script's own read or skip, which end at the file's real end as they always did (a85626df padded them too); sounds, streams and chains need the padding, for a looping stream's position. The file's end, or a seek it refused, short of the decoder's length; a file that can't seek is given its length only once worked out without consuming it (see get_length_frames()).
		const ma_uint64 length = file->length.load(), at = decoder->readPointerInPCMFrames;
		const ma_uint64 count = length > at? std::min(frame_count - total, length - at) : 0;
		if (frames_out && count) ma_silence_pcm_frames((ma_uint8*)frames_out + total * frame_size, count, decoder->outputFormat, decoder->outputChannels);
		decoder->readPointerInPCMFrames += count;
		total += count;
	}
	if (file) file->ended.store(!total && result == MA_AT_END);
	if (frames_out && total && decoder->outputFormat == ma_format_f32) zero_non_finite((float*)frames_out, (size_t)total * decoder->outputChannels); // What a float file holds, for a decoder read or played as a node (see zero_non_finite()).
	if (frames_read) *frames_read = total;
	return result != MA_SUCCESS && result != MA_AT_END? result : total? MA_SUCCESS : result;
}
// A decoder's file is sought here rather than by MiniAudio's seek, which resets the converter even when the file refuses the seek, dropping the input the resampler held, so that a script's decoder whose seek failed didn't read on from where it was. A file that can't seek isn't sought to where its cursor already is, as MiniAudio skips such a seek (see held_file), the converter then reset and the read point placed when the decoder isn't there.
// One a file that can't seek refuses, of a decoder that can't read on, as to its loop's start, to a chain's link's start or to that of a source linked to itself, finishes the decoder: it gives nothing until a seek its file makes, and the seek reports success, so that MiniAudio's loop, which ends once a pass gives nothing twice, ends there, as a chain does, rather than taking the error for no end, playing silence for good, and so that no end is given from a seek, which MiniAudio asserts against once frames were read. A finished decoder not looping, sought again without having given anything, as in a ring of links that all finished, gives the error, which ends MiniAudio's move through them. A script's call is told the error (see script_seek).
static ma_uint64 read_file_on(ma_data_source* backend, ma_uint64 frames);
// Puts a file back at a frame after a seek that failed having moved it, as dr_mp3's, which reads a truncated file to its end before failing: the decoder reads on from where it was, as a refused seek leaves any other.
static void put_file_back(ma_data_source* backend, ma_uint64 before) {
	ma_uint64 cursor = 0;
	if (before == ~(ma_uint64)0) return; // A place a decoder lost before the seek (see ma_libopus_put_back()): none to go back to, which read the whole file to reach.
	if (!file_cursor(backend, &cursor) || cursor == before) return;
	if (ma_data_source_seek_to_pcm_frame(backend, 0) == MA_SUCCESS) read_file_on(backend, before);
}
static ma_uint64 read_file_on(ma_data_source* backend, ma_uint64 frames) {
	ma_uint64 done = 0;
	while (done < frames) {
		ma_uint64 got = 0;
		const ma_result result = ma_data_source_read_pcm_frames(backend, nullptr, frames - done, &got);
		done += got;
		if (result != MA_SUCCESS || !got) break;
	}
	return done;
}
// Reads a file of unknown length on from the frame its seek stopped at to the one sought, should a decoder report a seek made short of it, the decoder's read point saying otherwise. Should the file end first, it's put back where it was, at before, and the seek refused, as one past a length is. MiniAudio's FLAC decoder, which an earlier MiniAudio clamped to a total of 0 for a file that doesn't give it, now fails a seek past such a file's end instead: see held_decoder_seek().
static ma_result read_on_to_frame(ma_data_source* backend, ma_uint64 cursor, ma_uint64 frame, ma_uint64 before) {
	ma_uint64 length = 0;
	if (ma_data_source_get_length_in_pcm_frames(backend, &length) != MA_SUCCESS || length) return MA_SUCCESS;
	if (read_file_on(backend, frame - cursor) == frame - cursor) return MA_SUCCESS;
	put_file_back(backend, before);
	return MA_INVALID_ARGS;
}
// Puts a decoder's file back after a seek it refused, or, from a place it had lost before the seek (see ma_libopus_put_back()), with none to go back to, takes where the file now is as the decoder's: left, a script's decoder read from the file's new place while its position, length clamp and end counted from the old.
static void put_decoder_file_back(ma_decoder* decoder, ma_uint32 file_rate, ma_uint64 before) {
	if (before != ~(ma_uint64)0) {
		put_file_back(decoder->pBackend, before);
		return;
	}
	ma_uint64 now = 0;
	if (!file_cursor(decoder->pBackend, &now) || now == ~(ma_uint64)0) return;
	ma_data_converter_reset(&decoder->converter);
	decoder->readPointerInPCMFrames = file_rate == decoder->outputSampleRate? now : wdl_frames_after_resampling(decoder->outputSampleRate, file_rate, now);
}
static ma_result held_decoder_seek(ma_data_source* source, ma_uint64 frame) {
	ma_decoder* decoder = (ma_decoder*)source;
	// A frame whose product with the file's rate is past 64 bits, which MiniAudio's and the resampler's counts of it in the file wrapped, the seek reported as made to an earlier frame: refused, as past a length, possible only for a decoder that doesn't know its length.
	ma_uint32 backend_rate = 0;
	if (ma_data_source_get_data_format(decoder->pBackend, nullptr, nullptr, &backend_rate, nullptr, 0) == MA_SUCCESS && backend_rate && backend_rate != decoder->outputSampleRate && frame > ~(ma_uint64)0 / backend_rate) return MA_INVALID_ARGS;
	held_file* file = file_held(decoder->pBackend);
	ma_result result;
	if (!file) { // A file without a seek of its own, which MiniAudio's seek handles.
		result = g_ma_decoder_seek(source, frame);
		if (result == MA_SUCCESS && decoder->readPointerInPCMFrames != frame) {
			ma_data_converter_reset(&decoder->converter);
			decoder->readPointerInPCMFrames = frame;
		}
		return result;
	}
	ma_uint32 file_rate = 0;
	if ((result = ma_data_source_get_data_format(decoder->pBackend, nullptr, nullptr, &file_rate, nullptr, 0)) != MA_SUCCESS) return result;
	const ma_uint64 file_frame = file_rate == decoder->outputSampleRate? frame : wdl_frames_after_resampling(file_rate, decoder->outputSampleRate, frame);
	ma_uint64 cursor = 0, before = 0;
	const bool there = !file->can_seek && file_cursor(decoder->pBackend, &cursor) && cursor == file_frame;
	const ma_uint64 cursor_before = cursor;
	if (file->can_seek) file_cursor(decoder->pBackend, &before);
	result = there? MA_SUCCESS : ma_data_source_seek_to_pcm_frame(decoder->pBackend, file_frame);
	// MiniAudio's count of the frame in the file, and the resampler's, add 1 at a rate that divides the file's, which took a decoder's own length past the file's, refused by the formats that don't clamp it: Vorbis, Opus and MP3.
	if (!there && file_rate != decoder->outputSampleRate && (result != MA_SUCCESS || file->refused.load() != MA_SUCCESS)) {
		ma_uint64 file_length = 0;
		if (ma_data_source_get_length_in_pcm_frames(decoder->pBackend, &file_length) == MA_SUCCESS && file_length && file_frame > file_length) result = ma_data_source_seek_to_pcm_frame(decoder->pBackend, file_length);
	}
	if (result == MA_SUCCESS && t_script_seek && file->refused.load() != MA_SUCCESS) {
		const ma_result refused = (ma_result)file->refused.exchange(MA_SUCCESS);
		put_decoder_file_back(decoder, file_rate, before);
		return refused;
	} // Refused by a file that can seek, which a script is told, the decoder reading on from where it was rather than giving silence from the frame (see held_file_seek()).
	if (result == MA_SUCCESS && file->can_seek && file_cursor(decoder->pBackend, &cursor) && cursor < file_frame && (result = read_on_to_frame(decoder->pBackend, cursor, file_frame, before)) != MA_SUCCESS) {
		if (t_script_seek) return result;
		file->finished.store(true); // A loop point past the end of a file that doesn't give its length, which the script can't tell: ended, as a decoder that can't seek back is.
		return MA_SUCCESS;
	}
	if (result == MA_SUCCESS) {
		if (!there || decoder->readPointerInPCMFrames != frame) {
			ma_data_converter_reset(&decoder->converter);
			decoder->readPointerInPCMFrames = frame;
		}
		file->finished.store(false);
		file->ended.store(false);
		return result;
	}
	// Refused by a file that can seek but whose length isn't known, the only one whose refusal held_file_seek() passes on, as a FLAC without its total, whose seek past its end MiniAudio's FLAC decoder fails rather than clamping: past its end, as a script is told of one past a known length, and MiniAudio's own seek, to a loop point or a range's start there, ends the decoder, as at a loop point past the end above. Put back and failed, a looping sound played silence for good, MiniAudio's loop giving up on a failed seek without ending, and decoded the whole file again in every block, to put it back and fail once more, which held the audio thread up.
	if (file->can_seek && !file->length.load()) {
		if (t_script_seek) {
			put_decoder_file_back(decoder, file_rate, before);
			return result == MA_ERROR? MA_INVALID_ARGS : result;
		}
		file->finished.store(true);
		return MA_SUCCESS;
	}
	if (file->can_seek) put_decoder_file_back(decoder, file_rate, before);
	else if (file_cursor(decoder->pBackend, &cursor) && cursor > cursor_before) { // Refused having read the file on, its end come first, as Opus's short seek forward: nothing is left to read from where it was, so the decoder tells where its file is, rather than a place it no longer reads from.
		ma_data_converter_reset(&decoder->converter);
		decoder->readPointerInPCMFrames = file_rate == decoder->outputSampleRate? cursor : wdl_frames_after_resampling(decoder->outputSampleRate, file_rate, cursor);
	}
	if (file->can_seek || t_script_seek || !at_its_end(decoder, file)) return result;
	if (file->finished.load() && !ma_data_source_is_looping(source)) return result;
	file->finished.store(true);
	return MA_SUCCESS;
}
static bool decoder_finished(ma_data_source* source) {
	if (!source || ((ma_data_source_base*)source)->vtable != &g_held_decoder_vtable) return false;
	held_file* file = file_held(((ma_decoder*)source)->pBackend);
	return file && file->finished.load();
}
// Seeks a source to its start for a chain about to play it again, telling whether it can be: not a decoder whose file can't seek back once read.
static ma_result start_again(ma_data_source* source) {
	if (((ma_data_source_base*)source)->vtable == &g_held_decoder_vtable) {
		ma_decoder* decoder = (ma_decoder*)source;
		held_file* file = file_held(decoder->pBackend);
		if (file && !file->can_seek && (decoder->readPointerInPCMFrames || file->finished.load())) {
			script_seek told;
			return ma_data_source_seek_to_pcm_frame(source, 0);
		}
	}
	return MA_SUCCESS;
}
// A seek a script makes of a source, which it is told failed when a decoder's file refused it, the decoder then reading on from where it was rather than giving silence from the frame sought, as after a sound's seek, which can't tell (see held_decoder_seek()).
static ma_result seek_or_keep_place(ma_data_source* source, ma_uint64 frame) {
	script_seek told;
	return ma_data_source_seek_to_pcm_frame(source, frame);
}
// To a frame of the whole source, whatever its range: MiniAudio's seek, within the range, refuses a frame past a range with an end on its own, with an error that doesn't tell whether the source reaches it.
static ma_result seek_whole_or_keep_place(ma_data_source* source, ma_uint64 frame) {
	script_seek told;
	ma_data_source_base* base = (ma_data_source_base*)source;
	return base->vtable->onSeek? base->vtable->onSeek(source, frame) : MA_NOT_IMPLEMENTED;
}
// Gives a decoder made the functions above, and its file its own (see held_file), with the decoder's length when known, before anything reads or seeks it. What it makes is freed by let_go_of_decoder() or uninit_resource_source().
static void hold_decoder(ma_decoder* decoder, bool can_seek, ma_uint64 length = 0) {
	static std::once_flag made;
	std::call_once(made, [decoder]() {
		g_held_decoder_vtable = *decoder->ds.vtable;
		g_ma_decoder_read = g_held_decoder_vtable.onRead;
		g_ma_decoder_seek = g_held_decoder_vtable.onSeek;
		g_ma_decoder_get_data_format = g_held_decoder_vtable.onGetDataFormat;
		g_held_decoder_vtable.onRead = held_decoder_read;
		g_held_decoder_vtable.onSeek = held_decoder_seek;
		g_held_decoder_vtable.onGetDataFormat = held_decoder_get_data_format;
	});
	decoder->ds.vtable = &g_held_decoder_vtable;
	if (!decoder->pBackend || !((ma_data_source_base*)decoder->pBackend)->vtable->onSeek) return;
	ma_data_source_base* base = (ma_data_source_base*)decoder->pBackend;
	held_file* file = new held_file();
	file->original = base->vtable;
	file->vtable = *base->vtable;
	file->vtable.onSeek = held_file_seek;
	file->can_seek = can_seek;
	if (can_seek) file->vtable.onGetCursor = cursor_no_frame_maps_to;
	file->length.store(length);
	base->vtable = &file->vtable;
}
// The decoder's length once worked out (see held_file).
static void set_held_length(ma_decoder* decoder, ma_uint64 length) {
	held_file* file = file_held(decoder->pBackend);
	if (file) file->length.store(length);
}
// Uninitialises a decoder hold_decoder() was given, and then frees what it made, which the uninit still reads.
static ma_result let_go_of_decoder(ma_decoder* decoder) {
	held_file* file = file_held(decoder->pBackend);
	ma_result result = ma_decoder_uninit(decoder);
	if (result == MA_SUCCESS) delete file;
	return result;
}
// Uninitialises a resource manager source, and for a stream frees what hold_decoder() made for its decoder once that is uninitialised.
static void uninit_resource_source(ma_resource_manager_data_source* source) {
	held_file* file = (source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM) && source->backend.stream.isDecoderInitialized? file_held(source->backend.stream.decoder.pBackend) : nullptr;
	ma_resource_manager_data_source_uninit(source);
	delete file;
}
class audio_decoder_impl : public audio_data_source_impl, public virtual audio_decoder {
	unique_ptr<ma_decoder> decoder;
	// The decoder's own length in frames once worked out, -1 before. Some formats count it by reading the whole file, as an MP3 without a header giving it does, from the start and back, which a read of the length while a sound or the graph read the decoder did at the same time, corrupting what was played or hanging the audio thread. So it is worked out only while nothing else reads the decoder, as a reader starts (prepare_length()) or when the script asks before then, and kept.
	mutable std::atomic<long long> length_frames{-1}; // -2 once known to be unknowable without consuming a stream that can't seek.
	// Whether the stream decoded can seek, which a file can. Counting the length of one that can't, as a live stream, by reading it to its end consumed it, as it couldn't seek back; so its length is asked for only within what the stream_cursor kept, which a format that knows it from a header answers, and is otherwise unknown.
	bool seekable = true;
	bool can_seek_source() const override { return decoder && seekable; } // See sound_impl::rewinds_without_length().
	datastream* datastream_ref; // If the user opens a datastream, we must maintain a reference to it encase the user drops their handle.
	// Rewind window so a datastream that can't seek (a live socket) can still be probed and decoded; answers rewinds from memory instead of the stream until the window outgrows CAP or a real seek moves the stream.
	struct stream_cursor {
		static const size_t CAP = 256 * 1024;
		static const size_t OPEN_CAP = 16 * 1024 * 1024; // While the decoder opens, whose probing has to come back from wherever a format's header sends it: past 256 KB, an AIFF's chunks and a long ID3 tag couldn't be opened at all.
		bool opening = true;
		datastream* ds = nullptr;
		std::string window;      // every byte served so far, until CAP
		size_t pos = 0;          // logical read position, which is where the decoder believes it is
		bool window_full = false;   // hit CAP, so it no longer holds everything read
		bool window_moved = false;  // a real seek happened, so it no longer starts at byte 0
		std::streamoff base = 0;    // where the stream was when the decoder opened it, which the decoder's positions count from
		bool mirrors_stream() const { return !window_full && !window_moved; }
		// While the decoder's length is asked for on a stream that can't seek: only what the window holds is read or sought in, and anything past it is refused and noted, so a format that counts its length by reading to the end leaves the stream as it was rather than consuming it.
		bool length_query = false;
		bool length_query_refused = false;
	};
	unique_ptr<stream_cursor> cursor;
	static ma_result on_read_datastream(ma_decoder *pDecoder, void *pDst, size_t sizeInBytes, size_t *pBytesRead) {
		if (pBytesRead) *pBytesRead = 0;
		stream_cursor* sc = static_cast<stream_cursor*>(pDecoder->pUserData);
		if (!sc || !sc->ds) return MA_ERROR;
		auto held_open = sc->ds->hold_open(); // On the audio thread too, while the script can close the datastream.
		istream* stream = sc->ds->get_istr();
		if (!stream) return MA_ERROR;
		char* out = static_cast<char*>(pDst);
		size_t total = 0;
		// Anything still inside the window is replayed from memory rather than pulled again.
		if (sc->mirrors_stream() && sc->pos < sc->window.size()) {
			size_t n = std::min(sc->window.size() - sc->pos, sizeInBytes);
			memcpy(out, sc->window.data() + sc->pos, n);
			sc->pos += n;
			out += n;
			total += n;
			sizeInBytes -= n;
		}
		if (sizeInBytes > 0 && sc->length_query) {
			sc->length_query_refused = true;
			if (pBytesRead) *pBytesRead = total;
			return total ? MA_SUCCESS : MA_AT_END;
		}
		if (sizeInBytes > 0) {
			if (!stream->good()) {
				if (pBytesRead) *pBytesRead = total;
				return total ? MA_SUCCESS : MA_AT_END;
			}
			stream->read(out, sizeInBytes);
			size_t got = static_cast<size_t>(stream->gcount());
			// Keeps every byte read so far so the window's end tracks the stream's real position; once full it can never answer a seek again, so it's freed immediately rather than held for the rest of the decoder's life.
			if (sc->mirrors_stream() && got) {
				const size_t cap = sc->opening? stream_cursor::OPEN_CAP : stream_cursor::CAP;
				if (sc->window.size() < cap) {
					try {
						sc->window.append(out, std::min(cap - sc->window.size(), got));
					} catch (...) { // Out of memory, on whichever thread reads the decoder, the audio thread's included, where a throw ended the program: the window given up, as when it fills.
						sc->window_full = true;
						std::string().swap(sc->window);
					}
				}
				if (sc->window.size() >= cap) {
					sc->window_full = true;
					std::string().swap(sc->window);
				}
			}
			sc->pos += got;
			total += got;
		}
		if (pBytesRead) *pBytesRead = total;
		return total ? MA_SUCCESS : MA_AT_END;
	}
	static ma_result on_seek_datastream(ma_decoder *pDecoder, ma_int64 offset, ma_seek_origin origin) {
		stream_cursor* sc = static_cast<stream_cursor*>(pDecoder->pUserData);
		if (!sc || !sc->ds) return MA_ERROR;
		auto held_open = sc->ds->hold_open(); // As in on_read_datastream(), which this calls under it.
		istream* stream = sc->ds->get_istr();
		if (!stream) return MA_ERROR;
		// Where this wants to land, when that can be worked out; a seek from the end is left for the stream to accept or refuse, since a live stream's length is unknown.
		ma_int64 target = -1;
		if (origin == ma_seek_origin_start) target = offset;
		else if (origin == ma_seek_origin_current) target = static_cast<ma_int64>(sc->pos) + offset;
		if (origin != ma_seek_origin_end && target < 0) return MA_INVALID_ARGS; // Before the start, which the stream would otherwise be sought by from where it really is, the window's end, landing inside the data.
		if (origin == ma_seek_origin_current && offset >= 0x7FFFFFFF && !seek_step_in_stream(*stream, sc->mirrors_stream()? target - static_cast<ma_int64>(sc->window.size()) : offset)) return MA_BAD_SEEK;
		// Only answer from the window while it still mirrors the stream, otherwise a rewind to 0 after a real seek would wrongly report success without moving the stream.
		if (sc->mirrors_stream() && target >= 0 && static_cast<size_t>(target) <= sc->window.size()) {
			sc->pos = static_cast<size_t>(target); // inside the window, so no real seek is needed
			return MA_SUCCESS;
		}
		if (sc->length_query) {
			sc->length_query_refused = true;
			return MA_NOT_IMPLEMENTED;
		}
		// Past the window while it mirrors the stream: the stream sits at the window's end, which the decoder can be behind after a rewind, as after probing formats, so a seek from the current position would be counted from the wrong place. The stream is sought from its start instead, or, when it can't seek, read forward up to the target, which the window keeps while it can.
		if (sc->mirrors_stream() && target >= 0) {
			stream->clear();
			stream->seekg(sc->base + target, stream->beg);
			if (stream->fail()) {
				stream->clear();
				sc->pos = sc->window.size();
				char skipped[4096];
				for (size_t left = static_cast<size_t>(target) - sc->pos; left;) {
					size_t got = 0;
					on_read_datastream(pDecoder, skipped, std::min(left, sizeof(skipped)), &got);
					if (!got) return MA_AT_END;
					left -= got;
				}
				return MA_SUCCESS;
			}
			sc->pos = static_cast<size_t>(target);
			std::string().swap(sc->window);
			sc->window_moved = true;
			return MA_SUCCESS;
		}
		std::ios_base::seekdir dir;
		switch (origin) {
			case ma_seek_origin_start:
				dir = stream->beg;
				offset += sc->base;
				break;
			case ma_seek_origin_current:
				dir = stream->cur;
				break;
			case ma_seek_origin_end:
				dir = stream->end;
				break;
			default: // Should never get here.
				return MA_ERROR;
		}
		stream->clear();
		stream->seekg(offset, dir);
		if (stream->fail()) {
			stream->clear(); // genuinely unseekable and outside what was kept; say so instead of claiming a seek that didn't happen
			if (target < 0 || static_cast<size_t>(target) <= sc->pos) return MA_NOT_IMPLEMENTED;
			// Forward, which reading can always do: a WAV's seek, and its skip over a chunk, were refused where FLAC and MP3 read on.
			char skipped[4096];
			for (size_t left = static_cast<size_t>(target) - sc->pos; left;) {
				size_t got = 0;
				on_read_datastream(pDecoder, skipped, std::min(left, sizeof(skipped)), &got);
				if (!got) return MA_AT_END;
				left -= got;
			}
			return MA_SUCCESS;
		}
		// The stream really moved, so the window no longer describes where the decoder is; from here the stream answers for itself. It can never mirror again, so free it rather than just clearing it.
		std::streamoff at = stream->tellg();
		sc->pos = at > sc->base? static_cast<size_t>(at - sc->base) : 0;
		std::string().swap(sc->window);
		sc->window_moved = true;
		return MA_SUCCESS;
	}
	// Which the Vorbis and Opus backends ask for while they open (dep/miniaudio_libvorbis.c).
	static ma_result on_tell_datastream(ma_decoder *pDecoder, ma_int64 *pCursor) {
		// The logical position, not the stream's, since the two differ while the window is being replayed.
		stream_cursor* sc = static_cast<stream_cursor*>(pDecoder->pUserData);
		if (!sc || !sc->ds) return MA_ERROR;
		*pCursor = static_cast<ma_int64>(sc->pos);
		return MA_SUCCESS;
	}
	// A decoder opened to another channel count than its file's mixes by NVGT's weights, as a sound does on its engine: MiniAudio's decoder takes only its own modes, so its converter is made again, before anything was read through it.
	static ma_result remix_decoder(ma_decoder* d) {
		ma_format format_in = ma_format_unknown;
		ma_uint32 channels_in = 0, rate_in = 0;
		ma_channel map_in[MA_MAX_CHANNELS];
		ma_result result = ma_data_source_get_data_format(d->pBackend, &format_in, &channels_in, &rate_in, map_in, MA_MAX_CHANNELS);
		if (result != MA_SUCCESS || channels_in == d->outputChannels || !channels_in) return result;
		ma_data_converter_config cfg = ma_data_converter_config_init(format_in, d->outputFormat, channels_in, d->outputChannels, rate_in, d->outputSampleRate);
		cfg.resampling.algorithm = ma_resample_algorithm_custom;
		cfg.resampling.pBackendVTable = &wdl_resampler_backend_vtable;
		cfg.allowDynamicSampleRate = MA_FALSE; // As the decoder makes it.
		channel_weights weights(channels_in, d->outputChannels, map_in);
		weights.apply(cfg.channelMixMode, cfg.ppChannelWeights, cfg.pChannelMapIn, cfg.pChannelMapOut);
		if (cfg.channelMixMode != ma_channel_mix_mode_custom_weights) return MA_SUCCESS;
		ma_data_converter_uninit(&d->converter, &d->allocationCallbacks);
		result = ma_data_converter_init(&cfg, &d->allocationCallbacks, &d->converter);
		if (result != MA_SUCCESS) memset(&d->converter, 0, sizeof(d->converter)); // Nothing for the decoder's uninit to free; the open fails.
		return result;
	}
	ma_decoder_config decoder_config_init(unsigned int sample_rate, unsigned int channels) {
		init_sound_context();
		ma_decoder_config cfg = ma_decoder_config_init(ma_format_f32, channels, sample_rate);
		cfg.resampling.algorithm = ma_resample_algorithm_custom;
		cfg.resampling.pBackendVTable = &wdl_resampler_backend_vtable;
		if (!g_decoders.empty()) {
			cfg.ppCustomBackendVTables = &g_decoders[0];
			cfg.customBackendCount = g_decoders.size();
		}
		if (!decoder) decoder = make_unique<ma_decoder>();
		return cfg;
	}
public:
	audio_decoder_impl(audio_engine* e) : audio_data_source_impl(e, nullptr), decoder(nullptr), datastream_ref(nullptr) {}
	~audio_decoder_impl() {
		last_error_kept kept;
		close();
	}
	// A sample rate below min_sample_rate or above the highest MiniAudio names, 0 aside, which keeps the file's: at a few hertz the decoder resampled down to it, so a source read at the engine's rate decoded many thousands of frames for each it gave, slower than the audio played, and above the highest it resampled up to it, as slowly, as many frames for each. And a channel count past MA_MAX_CHANNELS, which MiniAudio refused only once the decoder open had been closed.
	static bool output_format_in_range(unsigned int sample_rate, unsigned int channels) {
		if ((!sample_rate || (sample_rate >= min_sample_rate && sample_rate <= ma_standard_sample_rate_max)) && channels <= MA_MAX_CHANNELS) return true;
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	virtual bool open(const std::string& filename, const pack_interface* pack_file, unsigned int sample_rate, unsigned int channels) override {
		if (!output_format_in_range(sample_rate, channels)) return false;
		// The pack's copy made first, which throws for a pack open for writing: the decoder open before stays open, as for other refusals, rather than closed by a call that then threw.
		std::shared_ptr<const pack_interface> pack = pack_file && pack_file->get_is_active()? immutable_pack(pack_file) : nullptr;
		auto guard = lock_source();
		if (!guard) return false;
		std::string triplet = g_sound_service->prepare_triplet(filename, pack? g_pack_protocol_slot : sound_service::fs_protocol_slot, pack, 0, nullptr); // Without a pack, from disk, as sound.load() reads, rather than from the default protocol, which can be a pack.
		if (triplet.empty()) { // A name the sound service can't make one of, such as one that isn't valid UTF-8, refused as load() refuses it rather than failing to open as MA_ERROR, and before the decoder open is closed, as other refusals are.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		if (decoder && !close()) {
			g_sound_service->cleanup_triplet(triplet);
			return false;
		}
		seekable = true;
		// A throw from here, as on running out of memory, undoes what was made, the triplet's entry, which holds the pack, cleaned up too; a node that can't be made refuses the open rather than leaving the decoder open with nothing to read it through.
		bool initialized = false;
		try {
			ma_decoder_config cfg = decoder_config_init(sample_rate, channels);
			if ((g_soundsystem_last_error = ma_decoder_init_vfs(g_sound_service->get_vfs(), triplet.c_str(), &cfg, &*decoder)) == MA_SUCCESS) {
				initialized = true;
				if ((g_soundsystem_last_error = remix_decoder(&*decoder)) != MA_SUCCESS) {
					let_go_of_decoder(&*decoder); // With what hold_decoder() made for it, once it ran.
					initialized = false;
				}
			}
			if (g_soundsystem_last_error != MA_SUCCESS) decoder.reset();
			else {
				hold_decoder(&*decoder, true);
				if (!set_ma_data_source((ma_data_source*)&*decoder)) {
					let_go_of_decoder(&*decoder); // With what hold_decoder() made for it, once it ran.
					initialized = false;
					decoder.reset();
				}
			}
		} catch (...) {
			last_error_kept kept;
			audio_data_source_impl::reset();
			if (initialized) let_go_of_decoder(&*decoder); // With what hold_decoder() made for it, once it ran.
			decoder.reset();
			g_sound_service->cleanup_triplet(triplet);
			throw;
		}
		g_sound_service->cleanup_triplet(triplet);
		return g_soundsystem_last_error == MA_SUCCESS;
	}
	virtual bool open_stream(datastream* ds, unsigned int sample_rate = 0, unsigned int channels = 0) override {
		auto guard = lock_source();
		if (!guard) {
			if (ds) ds->release();
			return false;
		}
		if (!ds || !ds->get_istr()) g_soundsystem_last_error = MA_INVALID_ARGS; // Nothing to read, which said nothing.
		if (!ds || !ds->get_istr() || !output_format_in_range(sample_rate, channels) || decoder && !close()) {
			if (ds) ds->release();
			return false;
		}
		// The script's stream is this decoder's from here, let go of on a throw too, as on running out of memory, with what was made for it: kept, it was never freed.
		bool initialized = false;
		try {
			ma_decoder_config cfg = decoder_config_init(sample_rate, channels);
			cursor = make_unique<stream_cursor>();
			cursor->ds = ds;
			std::istream* in = ds->get_istr();
			in->clear(); // A stream an earlier call left failed, as a seek it refused, would report no position.
			std::streampos at = in->tellg(); // A stream partly read already, as after the script read a header from it, is decoded from where it is.
			if (at >= 0) cursor->base = at;
			in->clear();
			seekable = false;
			if (at >= 0) { // Tried by seeking to its end and back, before anything else reads it.
				in->seekg(0, std::ios_base::end);
				seekable = !in->fail();
				in->clear();
				in->seekg(at); // Back whether or not that worked, should a stream have moved before failing the seek.
				if (in->fail()) seekable = false;
				in->clear();
			}
			if ((g_soundsystem_last_error = ma_decoder_init(on_read_datastream, on_seek_datastream, on_tell_datastream, &*cursor, &cfg, &*decoder)) == MA_SUCCESS) { // The tell callback needs NVGT's miniaudio patch until miniaudio 0.12, see vcpkg/ports/miniaudio.
				initialized = true;
				if ((g_soundsystem_last_error = remix_decoder(&*decoder)) != MA_SUCCESS) {
					let_go_of_decoder(&*decoder); // With what hold_decoder() made for it, once it ran.
					initialized = false;
				}
			}
			if (g_soundsystem_last_error != MA_SUCCESS) {
				decoder.reset();
				cursor.reset();
				ds->release();
			} else {
				cursor->opening = false;
				datastream_ref = ds;
				hold_decoder(&*decoder, seekable);
				if (!set_ma_data_source((ma_data_source*)&*decoder)) { // A node that can't be made: refused, rather than left open with nothing to read it through, the stream kept until close().
					let_go_of_decoder(&*decoder); // With what hold_decoder() made for it, once it ran.
					initialized = false;
					decoder.reset();
					cursor.reset();
					datastream_ref = nullptr;
					ds->release();
				}
			}
		} catch (...) {
			last_error_kept kept;
			audio_data_source_impl::reset();
			if (initialized) let_go_of_decoder(&*decoder); // With what hold_decoder() made for it, once it ran.
			decoder.reset();
			cursor.reset();
			if (datastream_ref == ds) datastream_ref = nullptr;
			ds->release();
			throw;
		}
		return g_soundsystem_last_error == MA_SUCCESS;
	}
	virtual bool close() override {
		auto guard = lock_source();
		if (!guard) return false;
		if (users) { // A sound plays it, or another source chains to it, both reading its decoder directly. open() closes first, so it refuses too.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		reset();
		length_frames = -1;
		if (!decoder) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // Nothing open to close, which said nothing.
		if (datastream_ref) {
			datastream_ref->release();
			datastream_ref = nullptr;
		}
		if ((g_soundsystem_last_error = let_go_of_decoder(&*decoder)) != MA_SUCCESS) return false;
		decoder.reset();
		cursor.reset(); // After uninit, since the callbacks read through it.
		return true;
	}
	virtual unsigned int get_sample_rate() const override {
		std::lock_guard<std::recursive_mutex> guard(source_mutex); // As get_length_frames(), as close() frees the decoder.
		return decoder? decoder->outputSampleRate : 0;
	}
	virtual unsigned int get_channels() const override {
		std::lock_guard<std::recursive_mutex> guard(source_mutex);
		return decoder? decoder->outputChannels : 0;
	}
	void prepare_length() override { get_length_frames(); }
	unsigned long long get_length_frames() const override {
		std::lock_guard<std::recursive_mutex> guard(source_mutex); // Waited for on an audio thread too, unlike the script's other calls (see lock_source()): stop(), seek() and sound.open() take a length of 0 for none, so that one not given while the lock was held made stop() not rewind and seeks be refused.
		ma_data_source* source = get_ma_data_source();
		if (!decoder || !source) return 0;
		long long known = length_frames; // The whole decoder's, whatever its range.
		if (known >= 0) return within_range(known);
		if (known == -2 || users || node_attached()) return within_range(0); // Read elsewhere, and not worked out before: unknown rather than counted under that reader, but for a range with an end.
		if (cursor && !seekable) {
			cursor->length_query = true;
			cursor->length_query_refused = false;
		}
		// The whole decoder's, worked out as when it has no range: MiniAudio counts a range with an end without asking the decoder, so a range set before the length was first asked for was taken whole, ending past the decoder's end, as it was once asked for no more.
		ma_data_source_base* base = (ma_data_source_base*)source;
		ma_uint64 whole = 0;
		g_soundsystem_last_error = base->vtable->onGetLength? base->vtable->onGetLength(source, &whole) : MA_NOT_IMPLEMENTED;
		unsigned long long length = g_soundsystem_last_error == MA_SUCCESS? whole : 0;
		bool refused = cursor && cursor->length_query_refused;
		if (cursor) cursor->length_query = false;
		if (refused) {
			length_frames = -2;
			return within_range(0); // As every later ask, which the -2 above answers: the first read 0 for a range with an end.
		}
		if (g_soundsystem_last_error == MA_SUCCESS) {
			if (file_length_impossible(&*decoder)) length = 0; // As for a stream, unknown, ending where the file does.
			length_frames = length;
			set_held_length(&*decoder, length);
		}
		return within_range(length);
	}
	unsigned long long whole_length_frames() const override { // As worked out, without asking the decoder again.
		long long known = length_frames;
		return known > 0? known : 0;
	}
	float get_length_milliseconds() const override {
		unsigned int sample_rate = get_sample_rate();
		return sample_rate? get_length_frames() * 1000.0f / sample_rate : 0;
	}
};
audio_decoder* audio_decoder::create(audio_engine* e) { return new audio_decoder_impl(e); }
// The result for a file that couldn't be opened, from the system's error, errno or Windows' own: one result for every failure said nothing of why, where MiniAudio's file open had told.
ma_result system_error_result(int code) {
	switch (code) {
#ifdef _WIN32
		case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_BAD_NETPATH: case ERROR_BAD_NET_NAME: case ERROR_INVALID_DRIVE: return MA_DOES_NOT_EXIST; // A share that isn't there too.
		case ERROR_ACCESS_DENIED: case ERROR_NETWORK_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION: case ERROR_FILE_READ_ONLY: case ERROR_WRITE_PROTECT: return MA_ACCESS_DENIED; // A file another program holds open too, as the C runtime's open gave.
		case ERROR_CANT_RESOLVE_FILENAME: return MA_TOO_MANY_LINKS; // Links that lead round in a loop, as POSIX's ELOOP.
		case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS: return MA_ALREADY_EXISTS;
		case ERROR_INVALID_NAME: case ERROR_BAD_PATHNAME: case ERROR_DIRECTORY: return MA_INVALID_ARGS;
		case ERROR_FILENAME_EXCED_RANGE: return MA_PATH_TOO_LONG;
		case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL: return MA_NO_SPACE;
		case ERROR_TOO_MANY_OPEN_FILES: return MA_TOO_MANY_OPEN_FILES;
		case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: return MA_OUT_OF_MEMORY;
		case ERROR_NOT_READY: return MA_UNAVAILABLE;
#else
		case ENOENT: return MA_DOES_NOT_EXIST;
		case EACCES: case EPERM: case EROFS: return MA_ACCESS_DENIED;
		case EEXIST: return MA_ALREADY_EXISTS;
		case ENOTDIR: return MA_NOT_DIRECTORY;
		case EISDIR: return MA_IS_DIRECTORY;
		case EINVAL: return MA_INVALID_ARGS;
		case ENAMETOOLONG: return MA_PATH_TOO_LONG;
		case ENFILE: case EMFILE: return MA_TOO_MANY_OPEN_FILES;
		case ENOSPC: return MA_NO_SPACE;
#ifdef EDQUOT
		case EDQUOT: return MA_NO_SPACE;
#endif
		case EBUSY: return MA_BUSY;
#ifdef ETXTBSY
		case ETXTBSY: return MA_BUSY;
#endif
#ifdef ELOOP
		case ELOOP: return MA_TOO_MANY_LINKS;
#endif
		case EIO: return MA_IO_ERROR;
		case ENOMEM: return MA_OUT_OF_MEMORY;
		case EFBIG: return MA_TOO_BIG;
#endif
		default: return MA_ERROR;
	}
}
// The same from Poco's exception for a file an encoder couldn't open, which carries the system's error.
static ma_result file_open_result(const Poco::Exception& e) { return system_error_result(e.code()); }
// Opens a file an encoder writes, through Poco, which takes the UTF-8 name on every platform and, unlike MiniAudio's and libopusenc's own file output, lets the encoder see every write fail; SOUNDSYSTEM_LAST_ERROR says why it couldn't.
static std::unique_ptr<std::ostream> open_encoder_file(const string& filename) {
	std::unique_ptr<std::ostream> file;
	quiet_file_errors quiet;
	try {
		file = std::make_unique<Poco::FileOutputStream>(filename, std::ios::out | std::ios::trunc | std::ios::binary);
	} catch (const Poco::Exception& e) {
		g_soundsystem_last_error = file_open_result(e);
		if (g_soundsystem_last_error != MA_IS_DIRECTORY) { // Told on every platform, as POSIX's open tells it: Windows gives a directory's name access denied, and with a separator after it, path not found.
			try {
				if (Poco::File(filename).isDirectory()) g_soundsystem_last_error = MA_IS_DIRECTORY;
			} catch (const std::exception&) {}
		}
		return nullptr;
	} catch (const std::bad_alloc&) {
		g_soundsystem_last_error = MA_OUT_OF_MEMORY;
		return nullptr;
	} catch (const std::exception&) {
		g_soundsystem_last_error = MA_ERROR;
		return nullptr;
	}
	if (!file->good()) {
		g_soundsystem_last_error = MA_ERROR;
		return nullptr;
	}
	return file;
}
// Whether a file of this name is on disk, where the encoders write it, as Poco opens it: FileExists() also finds, on Android, a file packaged in the APK, which an encoder doesn't replace, so that an open without ENCODER_OVERWRITE was refused for it.
static bool file_on_disk(const string& filename) {
	quiet_file_errors quiet;
	try {
		Poco::File file(filename);
		return file.exists() && !file.isDirectory();
	} catch (const std::exception&) {
		return false;
	}
}
class audio_encoder_impl : public effect_node_impl, public virtual audio_encoder {
	unique_ptr<ma_data_converter> dc;
	// The format write_impl() takes, converted to from float once any change of channels or rate is done, in float: MiniAudio's converter mixes channels in its output format when that is s16, and its mixing down to one channel there divides a signed sum by an unsigned count, so every negative sample of 3, 5, 6 or 7 channels came out as a wrong, large value.
	ma_format output_format = ma_format_f32;
	unsigned int sample_rate, channels;
	unsigned long long frames_written;
	unsigned long long frames_converted = 0; // Frames the converter gave the encoder, at the encoder's rate.
	// The resampler keeps the last frames written until it is told no more come, which it takes to be calls without input. It is drained up to the length the frames written make at the encoder's rate.
	void drain_converter() {
		unsigned long long expected = frames_written * dc->sampleRateOut / dc->sampleRateIn;
		// The write's scratch where it is large enough, and otherwise room made here: running out of memory for it loses the converter's tail, rather than throwing out of close() and the destructors that call it, which ended the program.
		const size_t needed = 1024 * ma_get_bytes_per_frame(dc->formatOut, dc->channelsOut);
		vector<char> own;
		if (dc_buffer.size() < needed) {
			try {
				own.resize(needed);
			} catch (...) {
				return;
			}
		}
		vector<char>& buffer = dc_buffer.size() >= needed? dc_buffer : own;
		for (int idle = 0; idle < 3 && frames_converted < expected;) {
			ma_uint64 frame_count_in = 0, frame_count_out = std::min<unsigned long long>(1024, expected - frames_converted);
			if (ma_data_converter_process_pcm_frames(&*dc, nullptr, &frame_count_in, buffer.data(), &frame_count_out) != MA_SUCCESS) break;
			if (!frame_count_out) {
				idle++;
				continue;
			}
			idle = 0;
			frames_converted += frame_count_out;
			if (write_converted(buffer.data(), frame_count_out) < frame_count_out) close_result = MA_IO_ERROR; // What was left not written out, which close() reports.
		}
	}
protected:
	mutex write_mtx; // Taken by everything that uses the encoder, which the audio thread writes to through process() when the encoder is in the graph.
	datastream* output_stream; // Child classes need not manage the stream's refcount.
	datastream* pull_stream; // Convenience feature which queues newly encoded data to be pulled by the user in a threadsafe manner.
	bool streamable_pulling; // If true read can be called any time in pull mode, otherwise only once after stream is closed.
	virtual bool open_impl(const string& filename, datastream* ds, unsigned int sample_rate, unsigned int channels, unsigned int flags) { return false; } // Override in subclasses to initialize encoder state, one of either ds or filename will be set.
	virtual unsigned int write_impl(const void* buffer, unsigned int size) { return 0; } // Override in subclasses, send given buffer to encoder.
	// Frames in float, at the encoder's channels and rate, given to write_impl() in its format.
	vector<char> converted, dc_buffer; // Scratch for write_converted() and write_locked(), under write_mtx.
	vector<float> finite; // Scratch for write_locked(), under write_mtx.
	unsigned int write_converted(const void* frames, unsigned int frame_count) {
		if (output_format == ma_format_f32) return write_impl(frames, frame_count);
		try {
			converted.resize((size_t)frame_count * ma_get_bytes_per_frame(output_format, channels)); // Kept, so that an encoder in the graph doesn't allocate on the audio thread every block.
		} catch (...) { // Out of memory, as on the audio thread, where a throw ended the program: the block lost, as a write that failed.
			g_soundsystem_last_error = MA_OUT_OF_MEMORY;
			return 0;
		}
		const float* in = static_cast<const float*>(frames); // Finite (see write_locked()).
		const size_t samples = (size_t)frame_count * channels;
		if (output_format == ma_format_u8) { // To the nearest step: MiniAudio's conversion cuts down, half a step low, which wrote silence as 0x7F.
			ma_uint8* out = reinterpret_cast<ma_uint8*>(converted.data());
			for (size_t sample = 0; sample < samples; sample++) out[sample] = (ma_uint8)((std::clamp(in[sample], -1.0f, 1.0f) + 1) * 127.5f + 0.5f);
		} else ma_pcm_convert(converted.data(), output_format, in, ma_format_f32, (ma_uint64)samples, ma_dither_mode_none);
		return write_impl(converted.data(), frame_count);
	}
	virtual bool close_impl() { return true; } // override in subclasses, free any encoder state.
	ma_result close_result = MA_SUCCESS; // Set by a close_impl() whose encoder couldn't write out what it had left, which close() then reports, having closed all the same.
	bool postsetup(unsigned int target_sample_rate, unsigned int target_channels, ma_format target_format = ma_format_f32) {
		// Encoder subclasses should usually return from open overrides by calling this funcction.
		if (get_active()) return false;
		sample_rate = target_sample_rate;
		channels = target_channels;
		output_format = target_format;
		if (!dc && (sample_rate != get_engine()->get_sample_rate() || channels != get_engine()->get_channels())) {
			const ma_uint32 engine_channels = get_engine()->get_channels();
			ma_data_converter_config cfg = ma_data_converter_config_init(ma_format_f32, ma_format_f32, engine_channels, target_channels, get_engine()->get_sample_rate(), target_sample_rate);
			cfg.resampling.algorithm = ma_resample_algorithm_custom;
			cfg.resampling.pBackendVTable = &wdl_resampler_backend_vtable;
			// A throw making the converter or its weights, as on running out of memory, closes the encoder as a converter that fails to start does: left open, its writes went unconverted, reading the frames at its channels from input at the engine's, past their end.
			try {
				dc = make_unique<ma_data_converter>();
				channel_weights weights(cfg.channelsIn, cfg.channelsOut); // Mixed by their places, as a sound into its engine.
				weights.apply(cfg.channelMixMode, cfg.ppChannelWeights, cfg.pChannelMapIn, cfg.pChannelMapOut);
				g_soundsystem_last_error = ma_data_converter_init(&cfg, nullptr, &*dc);
			} catch (...) {
				last_error_kept kept;
				dc.reset();
				close_impl();
				close_result = MA_SUCCESS;
				sample_rate = channels = 0;
				throw;
			}
			if (g_soundsystem_last_error != MA_SUCCESS) {
				// Not close(), which takes write_mtx; the open call that got here holds it.
				dc.reset();
				close_impl();
				close_result = MA_SUCCESS; // Not the next session's: only close() reports it.
				sample_rate = channels = 0;
				return false;
			}
		}
		return true;
	}
	ma_format get_output_format() const { return output_format; }
public:
	audio_encoder_impl(audio_engine* e, bool streamable_pulling = true) : effect_node_impl(e, 0, 0, 1, 1, MA_NODE_FLAG_PASSTHROUGH), output_stream(nullptr), pull_stream(nullptr), streamable_pulling(streamable_pulling), sample_rate(0), channels(0), frames_written(0) {}
	~audio_encoder_impl() {
		last_error_kept kept; // As the subclasses' destructors keep it: this close() reports success, which letting go of an encoder then read as.
		destroy_node(); // Off the graph before anything process() uses goes; the subclasses' destructors do so first.
		close();
		if (pull_stream) pull_stream->release();
	}
	unsigned int get_default_open_flags() const override { return ENCODER_OVERWRITE; }
	// The most channels the encoder's format takes.
	virtual unsigned int max_output_channels() const { return MA_MAX_CHANNELS; }
	// Refused as an engine refuses them, before an open encoder is closed: past the highest sample rate MiniAudio names, encoding a block in the graph took longer than the block lasts, below min_sample_rate the resampler reserved memory for the engine's rate over this one times its output, hundreds of megabytes at 1 Hz, and dr_wav keeps a channel count in 16 bits, cutting a higher one while the open succeeded. No channels, or more than the format takes, the encoders refused themselves only once the encoder open had been closed.
	// Whether the open flags, defaults filled in, give the encoder what it needs, as a PCM format for WAV.
	virtual bool flags_in_range(unsigned int flags) const { return true; }
	// Flags among which an open makes one choice, as a WAV encoder's PCM formats.
	virtual unsigned int open_flag_choices() const { return 0; }
	// The flags an open goes by: AUDIO_ENCODER_DEFAULTS replaced by the defaults, less a choice the flags given make themselves, which the default format overrode before.
	unsigned int open_flags(unsigned int flags) const {
		if (!(flags & ENCODER_DEFAULTS)) return flags;
		flags &= ~ENCODER_DEFAULTS;
		unsigned int defaults = get_default_open_flags();
		if (flags & open_flag_choices()) defaults &= ~open_flag_choices();
		return flags | defaults;
	}
	bool output_in_range(unsigned int sample_rate, unsigned int channels, unsigned int flags) const {
		if (sample_rate >= min_sample_rate && sample_rate <= ma_standard_sample_rate_max && channels >= 1 && channels <= max_output_channels() && flags_in_range(flags)) return true;
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	bool open_file(const string& filename, unsigned int sample_rate, unsigned int channels, unsigned int flags) override {
		flags = open_flags(flags);
		if (!output_in_range(sample_rate, channels, flags)) return false;
		if (filename.empty() || !is_valid_utf8(filename, false)) { // No output to open, which a WAV encoder threw for after closing the one open, or a name a load refuses, which Poco opened as another, a character in place of each byte that isn't UTF-8.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		if (!(flags & ENCODER_OVERWRITE) && file_on_disk(filename)) { // The encoders would replace it. Refused before the encoder open is closed, as the other arguments are.
			g_soundsystem_last_error = MA_ALREADY_EXISTS;
			return false;
		}
		if (get_active()) close();
		unique_lock<mutex> lock = lock_writes();
		if (!lock || get_active()) return (g_soundsystem_last_error = MA_BUSY) == MA_SUCCESS; // The close above couldn't wait on an audio thread either.
		if (!open_impl(filename, nullptr, sample_rate, channels, flags)) return false; // The encoders create the file anew, replacing one there, once their arguments check out; deleting it first lost it to an open that then failed.
		drop_pulled();
		return true;
	}
	bool open_stream(datastream* ds, unsigned int sample_rate, unsigned int channels, unsigned int flags) override {
		if (!ds) {
			g_soundsystem_last_error = MA_INVALID_ARGS; // As for a stream that can't be written to.
			return false;
		}
		flags = open_flags(flags);
		bool writable = ds->can_write();
		if (!writable) g_soundsystem_last_error = MA_INVALID_ARGS; // Nothing to write to, which a WAV encoder threw for after closing the one open.
		if (!writable || !output_in_range(sample_rate, channels, flags)) {
			ds->release();
			return false;
		}
		try {
			if (get_active()) close();
		} catch (...) { // Out of memory closing the one open: the script's reference to the stream, given to this function, isn't kept either.
			ds->release();
			throw;
		}
		unique_lock<mutex> lock = lock_writes();
		if (!lock || get_active()) {
			g_soundsystem_last_error = MA_BUSY;
			ds->release();
			return false;
		}
		bool opened;
		try {
			opened = open_impl("", ds, sample_rate, channels, flags);
		} catch (...) { // The script's reference to the stream, given to this function, isn't kept then either.
			ds->release();
			throw;
		}
		if (!opened) {
			ds->release();
			return false;
		}
		output_stream = ds;
		if (ds != pull_stream) drop_pulled();
		return true;
	}
	// What an earlier pull session left for read(), which a session writing elsewhere replaces: read() gave it after that session, and an Opus encoder's even while it was open. Under write_mtx.
	void drop_pulled() {
		if (!pull_stream) return;
		pull_stream->release();
		pull_stream = nullptr;
	}
	bool open_pull(unsigned int sample_rate, unsigned int channels, unsigned int flags) override {
		if (!output_in_range(sample_rate, channels, open_flags(flags))) return false;
		if (get_active()) close();
		if (get_active()) return false; // Still open, as on an audio thread while a script thread holds the encoder's lock (MA_BUSY): the session stays, writing to its stream, which letting go of the pulled stream below freed under it, and a later close() let go of again. Told by whether it closed, not by close()'s result, which is false for a session closed whose last output failed.
		// What an earlier pull session left for read() is let go of only once this one is open, and kept when the open is refused.
		datastream* earlier = pull_stream;
		{
			std::unique_ptr<stringstream> buffer(new stringstream()); // Freed should making the datastream over it throw, as on running out of memory, which left it allocated for good.
			pull_stream = new datastream(buffer.get());
			buffer.release(); // The datastream's now.
		}
		bool opened;
		try {
			opened = open_stream(pull_stream, sample_rate, channels, flags);
		} catch (...) { // open_stream() released the stream then too.
			pull_stream = earlier;
			throw;
		}
		if (!opened) {
			pull_stream = earlier;
			return false;
		}
		if (earlier) earlier->release();
		return true;
	}
	bool close() override {
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (dc && get_active()) drain_converter();
		if (!close_impl()) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // Nothing open, which said nothing, as a decoder's close() now says (1d7d055b).
		if (dc) {
			ma_data_converter_uninit(&*dc, nullptr);
			dc.reset();
		}
		if (output_stream && output_stream != pull_stream) output_stream->release();
		output_stream = nullptr;
		frames_written = frames_converted = sample_rate = channels = 0;
		// Closed, rather than reading as an earlier call's refusal, unless writing out what was left failed (see close_result).
		g_soundsystem_last_error = close_result;
		close_result = MA_SUCCESS;
		return g_soundsystem_last_error == MA_SUCCESS;
	}
	bool get_active() const override { return sample_rate && channels; }
	unsigned long long get_frames_written() const override {
		unique_lock<mutex> lock = const_cast<audio_encoder_impl*>(this)->lock_writes(); // Which process() counts them under on the audio thread.
		return lock? frames_written : 0;
	}
	// Takes frames in the engine's format, as process() is given them when the encoder is a node, and returns how many of those it wrote, which is what frames_written counts.
	unsigned int write(const float* frames_in, unsigned int frame_count) override {
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return 0;
		unsigned int taken = write_locked(frames_in, frame_count);
		if (frames_in && get_active() && taken == frame_count) g_soundsystem_last_error = MA_SUCCESS; // All of it written, an empty write too, as a call that succeeded reads.
		return taken;
	}
	// write(), with write_mtx held.
	unsigned int write_locked(const float* frames_in, unsigned int frame_count) {
		if (!frames_in) g_soundsystem_last_error = MA_INVALID_ARGS;
		else if (!get_active()) g_soundsystem_last_error = MA_INVALID_OPERATION; // Nothing open to write to, which said nothing.
		if (!frames_in || !frame_count || !get_active()) return 0;
		// NaN and infinite samples, as a script's write or a plugin's node can give, are written as silence, as the sound system's sources give them (see zero_non_finite()): before the converter, whose resampler spread one over the frames around it on every channel, an infinity becoming NaN in its filter, and for every format; after it, a float WAV and Opus wrote them, and NaN converted to an integer format is undefined, a full-scale click as a rule.
		const size_t samples_in = (size_t)frame_count * (dc? dc->channelsIn : channels);
		for (size_t i = 0; i < samples_in; i++) {
			if (!non_finite(frames_in + i)) continue;
			try {
				finite.assign(frames_in, frames_in + samples_in);
			} catch (...) { // As in write_converted().
				if (close_result == MA_SUCCESS) close_result = MA_OUT_OF_MEMORY;
				g_soundsystem_last_error = MA_OUT_OF_MEMORY;
				return 0;
			}
			zero_non_finite(finite.data(), samples_in);
			frames_in = finite.data();
			break;
		}
		if (!dc) {
			unsigned int frames = write_converted(frames_in, frame_count);
			if (frames < frame_count && close_result == MA_SUCCESS) close_result = g_soundsystem_last_error != MA_SUCCESS? g_soundsystem_last_error : MA_IO_ERROR; // Frames lost, which close() reports: in the graph, the audio thread's error says it to no one.
			frames_written += frames;
			return frames;
		}
		unsigned int dc_bufsize = 1024; // frames
		try {
			dc_buffer.resize(dc_bufsize * ma_get_bytes_per_frame(dc->formatOut, dc->channelsOut));
		} catch (...) { // As in write_converted().
			if (close_result == MA_SUCCESS) close_result = MA_OUT_OF_MEMORY;
			g_soundsystem_last_error = MA_OUT_OF_MEMORY;
			return 0;
		}
		ma_uint64 total_processed = 0;
		while (total_processed < frame_count) {
			ma_uint64 frame_count_in = frame_count - total_processed, frame_count_out = dc_bufsize;
			if (ma_data_converter_process_pcm_frames(&*dc, ma_offset_pcm_frames_ptr_f32((float*)frames_in, total_processed, dc->channelsIn), &frame_count_in, &dc_buffer[0], &frame_count_out) != MA_SUCCESS) break;
			if (!frame_count_in && !frame_count_out) break;
			if (frame_count_out && write_converted(dc_buffer.data(), frame_count_out) < frame_count_out) { // The encoder failed; these frames didn't make it.
				if (close_result == MA_SUCCESS) close_result = g_soundsystem_last_error != MA_SUCCESS? g_soundsystem_last_error : MA_IO_ERROR; // As above.
				break;
			}
			frames_converted += frame_count_out;
			total_processed += frame_count_in;
			frames_written += frame_count_in;
		}
		return total_processed;
	}
	// The engine's channel count makes a frame of the script's samples, as write() takes them.
	unsigned int write_script_array(CScriptArray *frames) override {
		unsigned int engine_channels = get_engine()->get_channels();
		if (!frames) g_soundsystem_last_error = MA_INVALID_ARGS; // As a ring buffer's write() says.
		if (!frames || !engine_channels) return 0;
		return write((float*)frames->GetBuffer(), frames->GetSize() / engine_channels);
	}
	unsigned int write_script_memory_buffer(script_memory_buffer* frames) override {
		unsigned int engine_channels = get_engine()->get_channels();
		if (!frames) g_soundsystem_last_error = MA_INVALID_ARGS;
		if (!frames || !engine_channels || !count_fits(frames->size / engine_channels)) return 0;
		return write((float*)frames->ptr, frames->size / engine_channels);
	}
	// write_mtx for the script's calls, which from an audio thread, as a processing callback recording the engine's output makes them, is only tried for, as process() does: they waited there for a script thread's open, close, write or drain, which can write a file. MA_BUSY when it can't be had then.
	unique_lock<mutex> lock_writes() {
		if (!audio_engine_impl::on_audio_thread()) return unique_lock<mutex>(write_mtx);
		unique_lock<mutex> lock(write_mtx, try_to_lock);
		if (!lock.owns_lock()) g_soundsystem_last_error = MA_BUSY;
		return lock;
	}
	// On the audio thread, which mustn't wait while a script thread opens, closes or writes to the encoder under write_mtx; that block isn't encoded then, and the audio goes on through this node either way.
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		unique_lock<mutex> lock(write_mtx, try_to_lock);
		if (lock.owns_lock()) write_locked(*frames_in, *frame_count_in);
	}
	string read() override {
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return "";
		if (!pull_stream) return (g_soundsystem_last_error = MA_INVALID_OPERATION), ""; // No pull session, which said nothing.
		if (!streamable_pulling && get_active()) return (g_soundsystem_last_error = MA_INVALID_OPERATION), ""; // A WAV's output comes once it closes, its header written then.
		stringstream* pull_stringstream = dynamic_cast<stringstream*>(pull_stream->stream());
		if (!pull_stringstream) return "";
		string data = pull_stringstream->str();
		if (get_active()) pull_stringstream->str("");
		else {
			pull_stream->release();
			pull_stream = nullptr;
		}
		g_soundsystem_last_error = MA_SUCCESS; // Read, rather than reading as an earlier call's refusal.
		return data;
	}
	string get_format() const override { return ""; }
	unsigned int get_sample_rate() const override { return sample_rate; }
	unsigned int get_channels() const override { return channels; }
};
class audio_wav_encoder_impl : public audio_encoder_impl, public virtual audio_wav_encoder {
	unique_ptr<ma_encoder> encoder;
	// Where a stream's output goes. The stream is looked up on every call, as closing the datastream deletes it while the encoder still holds the datastream, and offsets count from where the stream was when the encoder opened, as it can already hold data.
	struct stream_output {
		// The stream written to, or null for a datastream the script closed, which is kept from closing while held is.
		std::ostream *stream(std::unique_lock<std::recursive_mutex> &held) {
			if (file) return file.get();
			if (!ds) return nullptr;
			held = ds->hold_open(); // On the audio thread too, while the script can close the datastream.
			return ds->get_ostr();
		}
		// Whether the stream took it; close() reports one that didn't, as a datastream closed by the script.
		bool write(const void *data, size_t size) {
			std::unique_lock<std::recursive_mutex> held_open;
			std::ostream *to = stream(held_open);
			if (to) to->write((const char *)data, size);
			if (!to || !to->good()) {
				failed = true;
				return false;
			}
			end += size;
			return true;
		}
		datastream *ds = nullptr;
		std::streamoff base = 0;
		std::unique_ptr<std::ostream> file; // A file the encoder writes to, opened by NVGT rather than by MiniAudio, whose file writes, the sizes and padding closing writes included, went unchecked: see open_impl().
		std::string header; // What the encoder writes while it opens, held until then: see open_impl().
		bool holding_header = false;
		bool appending = false; // A datastream opened for appending, whose writes all go to its end wherever it is sought to (see datastream::appending): it takes a seek, and the sizes closing wrote over the header's went after the audio instead, where a reader played them, while the header kept sizes unknown and close() reported success. Taken as a stream that can't seek, whose WAV keeps sizes unknown (see mark_sizes_unknown()).
		bool header_lost = false; // Out of memory holding the header (see open_impl()).
		bool failed = false; // A write the stream refused, which close() reports: a seek it refuses is expected of a stream that can't seek (see mark_sizes_unknown()), not a failure.
		std::streamoff end = 0; // How far it was written, from base.
		std::streamoff header_size = 0, data_size_at = 0; // The header's size and where it gives the data chunk's, from base; 0 for a header that isn't a WAV's.
		const void *body = nullptr; // What write_impl() has MiniAudio write, of body_size bytes, while it does.
		size_t body_size = 0;
	} output;
	// A WAV's header gives the RIFF and data chunk sizes, which the encoder writes as nothing at first and over that when it closes, by seeking back to them. A stream that can't seek, such as an encrypting, encoding or compressing one, kept the first ones, so that its WAV read as holding no audio. They are written as 0xFFFFFFFF instead, a length unknown, as a WAV streamed out is written, which readers take as running to the file's end; closing writes the real ones over them where it can.
	static std::streamoff mark_sizes_unknown(std::string& header) {
		if (header.size() < 12 || header.compare(0, 4, "RIFF") || header.compare(8, 4, "WAVE")) return 0;
		header.replace(4, 4, 4, '\xff');
		for (size_t at = 12; at + 8 <= header.size();) {
			if (!header.compare(at, 4, "data")) {
				header.replace(at + 4, 4, 4, '\xff');
				return at + 4;
			}
			ma_uint32 size = ma_uint32(ma_uint8(header[at + 4])) | ma_uint32(ma_uint8(header[at + 5])) << 8 | ma_uint32(ma_uint8(header[at + 6])) << 16 | ma_uint32(ma_uint8(header[at + 7])) << 24;
			if (size > header.size()) return 0;
			at += 8 + size + (size & 1);
		}
		return 0;
	}
	// MiniAudio's WAV writer also writes the padding and the sizes in the header, after every write from 0.11.26 on and when it closed before: those go nowhere, as close_impl() writes them, once. After each write they cost a seek there and back, and took an output that can't seek its next write after the padding, within the audio.
	static ma_result stream_write(ma_encoder *pEncoder, const void *pBufferIn, size_t bytesToWrite, size_t *pBytesWritten) {
		stream_output *out = static_cast<stream_output *>(pEncoder->pUserData);
		*pBytesWritten = 0;
		if (out->holding_header) {
			try {
				out->header.append(static_cast<const char*>(pBufferIn), bytesToWrite);
			} catch (...) { // Not thrown through MiniAudio's encoder, which left its WAV writer allocated and never freed.
				out->header_lost = true;
				return MA_OUT_OF_MEMORY;
			}
			*pBytesWritten = bytesToWrite;
			return MA_SUCCESS;
		}
		const uintptr_t from = (uintptr_t)pBufferIn - (uintptr_t)out->body;
		if (out->body && from < out->body_size && bytesToWrite <= out->body_size - from && !out->write(pBufferIn, bytesToWrite)) return MA_ERROR;
		*pBytesWritten = bytesToWrite;
		return MA_SUCCESS;
	}
	// seekp(), unlike write() and flush(), lets an exception the stream's buffer throws through on libstdc++ and libc++: Poco's file streams, a script's file datastream's too, write out what they hold before they seek, and throw for a write that fails, as on a full disk. It left the encoder's uninit half done, and a destructor that closes the encoder, by terminating. Taken as the stream failing, which it did.
	static bool seek_output(std::ostream* stream, std::streamoff to) {
		try {
			stream->seekp(to);
			return true;
		} catch (...) {
			try {
				stream->setstate(std::ios::badbit);
			} catch (...) {}
			return false;
		}
	}
	static ma_result stream_seek(ma_encoder *pEncoder, ma_int64 offset, ma_seek_origin origin) { return MA_NOT_IMPLEMENTED; } // Only for the sizes, see stream_write().
	// What closing writes: the byte that pads an odd number of data bytes, as RIFF chunks are, and the sizes into the header, where the stream can seek back to it, which is put back at the end, as what the script writes to a datastream next overwrote the audio from there. close() reports a write or a seek the stream refuses, other than one to where it can't seek.
	bool finish_output() {
		std::unique_lock<std::recursive_mutex> held_open;
		std::ostream *stream = output.stream(held_open);
		if (!stream) return false; // The datastream, closed by the script: the sizes and the padding are lost, which close() reported as written.
		const std::streamoff data = output.end - output.header_size;
		bool written = !(data & 1) || output.write("", 1);
		if (output.appending || !output.data_size_at) return written;
		const std::ios_base::iostate was = stream->rdstate();
		bool moved = false;
		auto write_size = [&](std::streamoff at, std::streamoff size) {
			if (!seek_output(stream, output.base + at)) return false;
			if (!stream->good()) {
				stream->clear(was); // A stream that can't seek is left as good as it was, for what the script writes to it after the encoder.
				return true;
			}
			moved = true;
			const ma_uint32 value = size > 0xffffffff? 0xffffffff : (ma_uint32)size;
			const char bytes[4] = {(char)value, (char)(value >> 8), (char)(value >> 16), (char)(value >> 24)};
			stream->write(bytes, sizeof(bytes));
			return stream->good();
		};
		if (!write_size(4, output.header_size - 8 + data + (data & 1)) || !write_size(output.data_size_at, data)) written = false;
		if (moved && !output.file) {
			const std::ios_base::iostate before = stream->rdstate();
			if (!seek_output(stream, output.base + output.end)) written = false;
			else if (!stream->good()) stream->clear(before);
		}
		return written;
	}
protected:
	bool open_impl(const string& filename, datastream* ds, unsigned int sample_rate, unsigned int channels, unsigned int flags) override {
		ma_format target_format;
		if (flags & WAV_S16) target_format = ma_format_s16;
		else if (flags & WAV_S24) target_format = ma_format_s24;
		else if (flags & WAV_U8) target_format = ma_format_u8;
		else if (flags & WAV_S32) target_format = ma_format_s32;
		else if (flags & WAV_F32) target_format = ma_format_f32;
		else { // flags_in_range() refuses this before the opens close anything.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		encoder = make_unique<ma_encoder>();
		ma_encoder_config cfg = ma_encoder_config_init(ma_encoding_format_wav, target_format, channels, sample_rate);
		output = stream_output();
		if (!(ds && ds->can_write()) && !filename.empty()) {
			// A file, opened by NVGT and written through the same callbacks as a datastream rather than by MiniAudio's file output, which reported none of its writes, the sizes and padding written at close included, so that a full disk read as a WAV written in full. Poco opens the UTF-8 name as given on every platform, as MiniAudio needed its wide open for on Windows.
			if (!(output.file = open_encoder_file(filename))) {
				encoder.reset();
				output = stream_output();
				return false;
			}
		}
		if (output.file || ds && ds->can_write()) {
			if (!output.file) {
				output.ds = ds;
				output.appending = ds->appending;
				std::streampos start;
				try {
					start = ds->get_ostr()->tellp(); // As seekp() can, see seek_output(): the stream couldn't write out what the script wrote to it.
				} catch (...) {
					g_soundsystem_last_error = MA_IO_ERROR;
					encoder.reset();
					output = stream_output();
					return false;
				}
				output.base = start == std::streampos(-1)? 0 : std::streamoff(start);
			}
			output.header.clear();
			output.holding_header = true;
			g_soundsystem_last_error = ma_encoder_init(stream_write, stream_seek, &output, &cfg, &*encoder);
			// MiniAudio's WAV writer doesn't check its writes: opened with its header cut short, it wrote a WAV no reader could read. Closed while the header is still held, so that what closing writes goes nowhere.
			if (g_soundsystem_last_error == MA_SUCCESS && output.header_lost) {
				ma_encoder_uninit(&*encoder);
				g_soundsystem_last_error = MA_OUT_OF_MEMORY;
			}
			output.holding_header = false;
			if (g_soundsystem_last_error == MA_SUCCESS) {
				output.data_size_at = mark_sizes_unknown(output.header);
				output.header_size = output.header.size();
				if (!output.write(output.header.data(), output.header.size())) {
					ma_encoder_uninit(&*encoder);
					g_soundsystem_last_error = MA_ERROR;
				}
			}
			output.header = std::string();
		}
		else { // The opens refuse this before closing anything.
			encoder.reset();
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		if (g_soundsystem_last_error != MA_SUCCESS) {
			encoder.reset();
			output = stream_output(); // The file too, closed: one that couldn't be encoded into is left empty, as MiniAudio's open left it.
			return false;
		}
		return postsetup(sample_rate, channels, target_format);
	}
	unsigned int write_impl(const void* buffer, unsigned int size) override {
		ma_uint64 frames_written;
		if (!encoder) return 0;
		output.body = buffer;
		output.body_size = (size_t)size * ma_get_bytes_per_frame(encoder->config.format, encoder->config.channels);
		g_soundsystem_last_error = ma_encoder_write_pcm_frames(&*encoder, buffer, size, &frames_written);
		output.body = nullptr;
		if (g_soundsystem_last_error != MA_SUCCESS) return 0;
		if (frames_written < size) g_soundsystem_last_error = MA_IO_ERROR; // MiniAudio gives success for a write its output took less of, as a stream that failed.
		return frames_written;
	}
	bool close_impl() override {
		if (!encoder) return false;
		ma_encoder_uninit(&*encoder);
		encoder.reset();
		if (!finish_output()) output.failed = true;
		if (output.file) { // Written out and closed here, which can fail too, as on a full disk.
			output.file->flush();
			if (!output.file->good()) output.failed = true;
			output.file.reset();
		}
		if (output.failed) close_result = MA_IO_ERROR; // A write the output refused, as of the sizes or the padding closing writes, which MiniAudio doesn't report.
		output = stream_output();
		return true;
	}
public:
	audio_wav_encoder_impl(audio_engine* e) : audio_encoder_impl(e, false), encoder(nullptr) {}
	~audio_wav_encoder_impl() {
		last_error_kept kept;
		destroy_node(); // An encoder in the graph has its process() called by the audio thread until then.
		close();
	}
	unsigned int get_default_open_flags() const override { return audio_encoder_impl::get_default_open_flags() | WAV_S16; }
	unsigned int open_flag_choices() const override { return WAV_S16 | WAV_S24 | WAV_U8 | WAV_S32 | WAV_F32; }
	bool flags_in_range(unsigned int flags) const override { // One format: given several, the first of S16, S24, U8, S32 and F32 was written, with success, which the script couldn't tell from the one it meant.
		const unsigned int chosen = flags & open_flag_choices();
		return chosen && !(chosen & (chosen - 1));
	}
	string get_format() const override { return "wav"; }
	ma_format get_wav_format() const override { return !get_active()? ma_format_unknown : get_output_format(); } // Unknown while not open, rather than float, which a closed encoder wrote no more than any other format.
};
audio_wav_encoder* audio_wav_encoder::create(audio_engine* e) { return new audio_wav_encoder_impl(e); }
static bool on_an_audio_thread() { return audio_engine_impl::on_audio_thread(); }
bool on_sound_audio_thread() { return on_an_audio_thread(); }
class audio_opus_encoder_impl : public audio_encoder_impl, public virtual audio_opus_encoder {
	OggOpusEnc* encoder;
	OggOpusComments* comments;
	int bitrate, complexity, signal_type, application, packet_loss_percent;
	bool vbr, cvbr, dtx;
	static int write_callback(void* user_data, const unsigned char* ptr, opus_int32 len) {
		datastream* ds = static_cast<datastream*>(user_data);
		if (!ds) return 1;
		auto held_open = ds->hold_open(); // On the audio thread too, while the script can close the datastream.
		ostream* ostr = ds->get_ostr(); // Looked up each time, as closing the datastream deletes it while the encoder still holds the datastream.
		if (!ostr) return 1;
		ostr->write((const char*)ptr, len);
		return ostr->good()? 0 : 1;
	}
	static int close_callback(void* user_data) { return 0; }
	std::unique_ptr<std::ostream> file; // A file the encoder writes to, opened by NVGT as the WAV encoder's is (see open_encoder_file()).
	static int file_write_callback(void* user_data, const unsigned char* ptr, opus_int32 len) {
		std::ostream* out = static_cast<audio_opus_encoder_impl*>(user_data)->file.get();
		if (!out) return 1;
		out->write((const char*)ptr, len);
		return out->good()? 0 : 1;
	}
protected:
	unsigned int max_output_channels() const override { return 2; } // Mapping family 0, which open_impl() asks libopusenc for, takes mono and stereo only.
	bool open_impl(const string& filename, datastream* ds, unsigned int sample_rate, unsigned int channels, unsigned int flags) override {
		int error = OPE_BAD_ARG; // As when there is no output to open.
		comments = ope_comments_create();
		if (!comments) {
			g_soundsystem_last_error = MA_OUT_OF_MEMORY;
			return false;
		}
		if (ds && ds->can_write()) {
			OpusEncCallbacks callbacks = {write_callback, close_callback};
			encoder = ope_encoder_create_callbacks(&callbacks, ds, comments, sample_rate, channels, 0, &error);
		} else if (!filename.empty()) {
			// The file opened by NVGT, which tells why it couldn't be, where libopusenc's own open read "Unknown error" for every failure, and sees its writes fail, the last ones at close too. Opened once the encoder is made, as libopusenc's open did, so that arguments it refuses leave a file there untouched.
			OpusEncCallbacks callbacks = {file_write_callback, close_callback};
			encoder = ope_encoder_create_callbacks(&callbacks, this, comments, sample_rate, channels, 0, &error);
			if (encoder && !(file = open_encoder_file(filename))) {
				ope_encoder_destroy(encoder);
				encoder = nullptr;
				ope_comments_destroy(comments);
				comments = nullptr;
				return false;
			}
		}
		if (!encoder) {
			// close_impl() only runs its cleanup for an open encoder, so the comments made above would never be freed.
			ope_comments_destroy(comments);
			comments = nullptr;
			g_soundsystem_last_error = error == OPE_ALLOC_FAIL? MA_OUT_OF_MEMORY : error == OPE_BAD_ARG || error == OPE_UNIMPLEMENTED? MA_INVALID_ARGS : MA_ERROR; // Rather than leave SOUNDSYSTEM_LAST_ERROR reading success.
			return false;
		}
		ope_encoder_ctl(encoder, OPUS_SET_BITRATE(bitrate));
		ope_encoder_ctl(encoder, OPUS_SET_COMPLEXITY(complexity));
		ope_encoder_ctl(encoder, OPUS_SET_SIGNAL(signal_type));
		ope_encoder_ctl(encoder, OPUS_SET_APPLICATION(application));
		ope_encoder_ctl(encoder, OPUS_SET_PACKET_LOSS_PERC(packet_loss_percent));
		ope_encoder_ctl(encoder, OPUS_SET_VBR(vbr ? 1 : 0));
		ope_encoder_ctl(encoder, OPUS_SET_VBR_CONSTRAINT(cvbr ? 1 : 0));
		ope_encoder_ctl(encoder, OPUS_SET_DTX(dtx ? 1 : 0));
		g_soundsystem_last_error = MA_SUCCESS; // Opened, rather than reading as an earlier call's refusal, which the WAV encoder's open sets over.
		return postsetup(sample_rate, channels, ma_format_f32);
	}
	unsigned int write_impl(const void* buffer, unsigned int frame_count) override {
		if (!encoder) return 0;
		int result = ope_encoder_write_float(encoder, (const float*)buffer, frame_count);
		if (result != OPE_OK) g_soundsystem_last_error = result == OPE_WRITE_FAIL? MA_IO_ERROR : MA_ERROR; // Said nothing of why.
		return (result == OPE_OK) ? frame_count : 0;
	}
	bool close_impl() override {
		if (!encoder) return false;
		const int drained = ope_encoder_drain(encoder); // What's left written out, which a failing output loses: told, as close() reports it, rather than claimed done.
		ope_encoder_destroy(encoder);
		encoder = nullptr;
		bool file_failed = false;
		if (file) { // Written out and closed here, which can fail too, as for the WAV encoder.
			file->flush();
			file_failed = !file->good();
			file.reset();
		}
		if (comments) {
			ope_comments_destroy(comments);
			comments = nullptr;
		}
		if (drained != OPE_OK) close_result = drained == OPE_WRITE_FAIL? MA_IO_ERROR : MA_ERROR;
		else if (file_failed && close_result == MA_SUCCESS) close_result = MA_IO_ERROR;
		return true;
	}
public:
	audio_opus_encoder_impl(audio_engine* e) : audio_encoder_impl(e), encoder(nullptr), comments(nullptr), bitrate(128000), complexity(10), signal_type(OPUS_AUTO), application(OPUS_APPLICATION_AUDIO), packet_loss_percent(0), vbr(true), cvbr(false), dtx(false) {}
	~audio_opus_encoder_impl() {
		last_error_kept kept;
		destroy_node();
		close();
	}
	string get_format() const override { return "opus"; }
	int get_bitrate() const override { return bitrate; }
	bool set_bitrate(int new_bitrate) override {
		if (new_bitrate < 6000 || new_bitrate > 510000) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Out of range, which the setters, void to the script, said nothing of.
		unique_lock<mutex> lock = lock_writes(); // As the audio thread writes to the encoder under it; the value is kept only once the encoder took it, or for the next encoder opened.
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_BITRATE(new_bitrate)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		bitrate = new_bitrate;
		g_soundsystem_last_error = MA_SUCCESS; // As the error is these setters' only result, void to the script.
		return true;
	}
	int get_complexity() const override { return complexity; }
	bool set_complexity(int new_complexity) override {
		if (new_complexity < 0 || new_complexity > 10) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_COMPLEXITY(new_complexity)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		complexity = new_complexity;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	int get_signal_type() const override { return signal_type; }
	bool set_signal_type(int new_signal_type) override {
		if (new_signal_type != OPUS_AUTO && new_signal_type != OPUS_SIGNAL_VOICE && new_signal_type != OPUS_SIGNAL_MUSIC) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_SIGNAL(new_signal_type)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		signal_type = new_signal_type;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	int get_application() const override { return application; }
	bool set_application(int new_application) override {
		if (new_application != OPUS_APPLICATION_VOIP && new_application != OPUS_APPLICATION_AUDIO && new_application != OPUS_APPLICATION_RESTRICTED_LOWDELAY) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_APPLICATION(new_application)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		application = new_application;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	int get_packet_loss_percent() const override { return packet_loss_percent; }
	bool set_packet_loss_percent(int percent) override {
		if (percent < 0 || percent > 100) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_PACKET_LOSS_PERC(percent)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		packet_loss_percent = percent;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	bool get_vbr() const override { return vbr; }
	bool set_vbr(bool enabled) override {
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_VBR(enabled ? 1 : 0)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		vbr = enabled;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	bool get_cvbr() const override { return cvbr; }
	bool set_cvbr(bool enabled) override {
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_VBR_CONSTRAINT(enabled ? 1 : 0)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		cvbr = enabled;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	bool get_dtx() const override { return dtx; }
	bool set_dtx(bool enabled) override {
		unique_lock<mutex> lock = lock_writes();
		if (!lock) return false;
		if (encoder && ope_encoder_ctl(encoder, OPUS_SET_DTX(enabled ? 1 : 0)) != OPE_OK) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Refused by libopusenc.
		dtx = enabled;
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
};
audio_opus_encoder* audio_opus_encoder::create(audio_engine* e) { return new audio_opus_encoder_impl(e); }
// The highest rate, as a ratio, which a sound or mixer plays at, and a higher pitch is held at. There even a sound's lowest audible component, at 20 Hz, plays at 20 kHz, the top of hearing, so a higher rate can't be heard to rise any more, and past half the engine's sample rate its components fold back down instead, sounding lower. MiniAudio's work grows with the rate, and with no limit a pitch of a million kept the audio thread from returning at all.
static constexpr float max_pitch_ratio = 1000;
// The lowest rate MiniAudio's resampler takes, and a lower pitch is held at: it refuses one whose ratio times 1000 is below 1 and keeps the rate it had, which could be far faster than hold_rate() then allows.
static constexpr float min_pitch_ratio = 1.0f / 1000;
// A MiniAudio sound or group as sounds and mixers make them, whose rate MiniAudio is given held by hold_rate().
// Runs what it was given only if the scope it guards is left by a throw, as on running out of memory, unless disarmed: an exception path's undo that normal returns, which undo things themselves, don't run.
template <class F> struct on_unwind {
	F undo;
	bool armed = true;
	int uncaught;
	explicit on_unwind(F f) : undo(std::move(f)), uncaught(std::uncaught_exceptions()) {}
	~on_unwind() { if (armed && std::uncaught_exceptions() > uncaught) undo(); }
	on_unwind(const on_unwind&) = delete;
	on_unwind& operator=(const on_unwind&) = delete;
};
struct held_sound : ma_sound {
	std::atomic<float> pitch{1}; // The pitch the script set, which MiniAudio is given only held.
	std::atomic<float> requested_pitch{1}; // The pitch as the script set it, before it was held, which get_pitch() reads back while the held one is still the one it made, as it read back what was set before 97c93dea held it.
	float given = 1; // The pitch MiniAudio was last given; only the thread reading the engine uses it.
	std::atomic<float> rate{1}; // The rate MiniAudio last applied, by which a group multiplies those of the nodes it reads (see downstream_rate()).
	ma_resource_manager_data_stream* stream = nullptr; // The resource manager's stream the sound plays, if it plays one, set before the sound is attached (see held_sound_process()).
	float rate_pitch = 1, rate_doppler = 1; // The pitch and doppler ratio hold_rate() last set the resampler for, as MiniAudio made it; only the thread reading the engine uses them.
	// Giving what the resampler still owed at the source's end (see give_end()): none yet, under way or given, and whether it took the silent frame fed it; only the thread reading the engine uses these.
	enum class end_flush : unsigned char { none, giving, given };
	end_flush end_state = end_flush::none;
	bool end_silence_taken = false;
	ma_uint32 cache_cap = 0; // The capacity MiniAudio gave the sound's cache, which held_sound_process() lowers for each call (see bound_read()).
	ma_uint64 restart_cursor = ~(ma_uint64)0; // The source's cursor when held_sound_process() last played the sound on from its loop's start at its end.
	// play() came at the sound's end before MiniAudio stopped it, which held_sound_process() starts it again from (see sound_impl::restart_if_ending()): restart_asked, then restart_taking while the audio thread starts it, which stop() and pause() wait out, so that the sound isn't started after they stopped it.
	static constexpr int restart_none = 0, restart_asked = 1, restart_taking = 2;
	std::atomic<int> restart{restart_none};
	std::atomic<bool> flushing{false}; // give_end() runs MiniAudio's processing at the sound's end with its end flag off, which another thread is to take for the end still (see at_end_seen()).
	std::atomic<ma_uint32> processed{0}; // Calls of held_sound_process(), by which play() tells whether the audio thread still processes the sound (see sound_impl::still_ending()).
	std::atomic<ma_uint64> block_at{~(ma_uint64)0}; // The engine's time when held_sound_process() or held_group_process() last ran, the start of that block; ~0 before it ran (see sound_impl::schedule_stop_and_fade()).
	std::atomic<ma_uint64> block_done{~(ma_uint64)0}; // block_at once that processing returned for that block.
	std::atomic<ma_uint64> block_set{0}; // *time_sets when block_at was recorded: a block recorded before the script set the engine's time says nothing of the block under way, which a time set back by less than a block would otherwise take it for.
	std::shared_ptr<std::atomic<ma_uint64>> time_sets; // The engine's count of times its time was set (see audio_engine_impl::time_sets), kept from when the sound or group was made.
	std::atomic<ma_uint64> seek_target{~(ma_uint64)0}; // The frame a seek asked for, ~0 for none, made by held_sound_process() in place of MiniAudio's seekTarget.
	// A fade scheduled ahead, by set_timed_fade() or a stop with a fade, kept here rather than given to MiniAudio, which takes a fade's settings into the sound's only fader at its next block and plays the sound unfaded until the fade begins, so that a sound at a fade of its own jumped to full volume and back: held_sound_process() gives it in the first block starting at or past fade_at, ~0 for none. Under fade_locked, which the audio thread only tries.
	std::atomic<bool> fade_locked{false}, fade_pending{false};
	ma_uint64 fade_at = ~(ma_uint64)0, fade_length = 0;
	float fade_beg = -1, fade_end = 0; // A negative beginning is the volume the fader is at when the fade begins, as for MiniAudio.
	// Given to MiniAudio in the block under way, with this length, but kept until MiniAudio took it (see take_back_fade()).
	std::atomic<bool> fade_given{false};
	std::atomic<bool> given_stale{false}; // That fade was replaced by one scheduled since, before MiniAudio took it: take_back_fade() removes it, not to be given again.
	ma_uint64 given_length = 0;
	// A fade set to begin at once, by set_fade() or as a stop's fade is undone, which give_fades() writes into MiniAudio's settings at the start of the next block, as the script's thread wrote it before: MiniAudio reads the settings and then marks them taken, on the audio thread, so that a fade written by another thread in between was lost, or taken half old and half new. Under fade_locked.
	std::atomic<bool> now_pending{false};
	float now_beg = 0, now_end = 1;
	ma_uint64 now_length = 0;
	float now_given_volume = -1; // The volume the fade set at once last given puts the sound at, while MiniAudio hasn't taken it, which a fade scheduled ahead replacing it begins from; -1 for none.
	// Sequentially consistent, as the audio thread's tries are, so that a script thread finding after its unlock that the block it holds the lock in started reads that block's time (see sound_impl::schedule_stop_and_fade()).
	void lock_fade() { while (fade_locked.exchange(true)) std::this_thread::yield(); }
	void unlock_fade() { fade_locked.store(false); }
};
struct held_sound_delete {
	void operator()(ma_sound* s) const { delete static_cast<held_sound*>(s); }
};
using held_sound_ptr = unique_ptr<ma_sound, held_sound_delete>;
static held_sound* held(ma_sound* s) { return static_cast<held_sound*>(s); }
static void (*g_ma_sound_process)(ma_node*, const float**, ma_uint32*, float**, ma_uint32*) = nullptr;
static void (*g_ma_group_process)(ma_node*, const float**, ma_uint32*, float**, ma_uint32*) = nullptr;
static ma_node_vtable g_held_sound_vtable, g_held_group_vtable;
// How many times faster than its own rate a node is read: the product of the rates of the groups the engine reads it through. Only output buses being read at that moment are followed, as MiniAudio's detach waits for such a read to end, so the node reading one can't be detached or freed meanwhile; of a splitter's buses, that is the one whose read reached this node. An engine's endpoint is read by its graph rather than through a bus, and that graph is a node another engine reads through a bus, so the walk goes on from it into the engine an engine plays into.
static float downstream_rate(ma_node_base* node) {
	float rate = 1;
	for (int depth = 0; node && depth < 1000; depth++) {
		ma_node_base* next = nullptr;
		for (ma_uint32 i = 0; i < ma_node_get_output_bus_count(node) && !next; i++) {
			ma_node_output_bus* bus = &node->pOutputBuses[i];
			if (*(volatile ma_uint32*)&bus->refCount > 0) next = (ma_node_base*)*(ma_node* volatile*)&bus->pInputNode;
		}
		if (!next && node->pNodeGraph && node == &node->pNodeGraph->endpoint) next = &node->pNodeGraph->base;
		if (next && next->vtable == &g_held_group_vtable) rate *= held((ma_sound*)next)->rate.load(std::memory_order_relaxed);
		node = next;
	}
	return rate;
}
// The rate a pitch's resampler is given a ratio over, which a ratio up to max_pitch_ratio, as hold_rate() keeps it, keeps within 32 bits: a fine enough step even for a source far below the engine's rate, as one at 1000 Hz on a 48 kHz engine, whose ratio is 1/48.
static constexpr ma_uint32 pitch_rate_scale = 4000000;
// Sets the rate of a sound's or group's linear resampler. Moving its timing to the new rate, MiniAudio multiplies the fraction of the input frame it is at, under the old output rate, by the new one in 32 bits, which a fine rate overflows, sending the read to an arbitrary point between two frames: it is moved here in 64 bits instead, the fraction cleared for MiniAudio's move. Rounded to the nearest step of the new rate, which for an exact rate, reduced, as 1 over 1 for a source at the engine's rate, can be a whole frame: cut down, as MiniAudio's is, each return to such a rate moved the read back, so that a pitch changed to and from 1 every block lagged.
static void set_pitch_rate(ma_resampler* resampler, ma_uint32 rate_in, ma_uint32 rate_out) {
	ma_linear_resampler& linear = resampler->state.linear;
	ma_uint64 fraction = linear.inTimeFrac, old_out = linear.config.sampleRateOut;
	linear.inTimeFrac = 0;
	if (ma_resampler_set_rate(resampler, rate_in, rate_out) != MA_SUCCESS || !old_out) {
		linear.inTimeFrac = (ma_uint32)fraction;
		return;
	}
	ma_uint64 moved = (fraction * linear.config.sampleRateOut * 2 + old_out) / (old_out * 2);
	linear.inTimeInt += (ma_uint32)(moved / linear.config.sampleRateOut);
	linear.inTimeFrac = (ma_uint32)(moved % linear.config.sampleRateOut);
}
// MiniAudio works a sound's or group's rate out at the start of each block, from its source's sample rate over the engine's, its pitch and the doppler ratio its spatializer worked out in the block before, (c - f*vl) / (c - f*vs) along the line from the listener, with c the speed of sound, f the doppler factor and vl and vs the listener's and the sound's velocities each held at c / f. That ratio has no bound, and is infinite for a sound coming at c / f or faster, or NaN if the listener also goes away that fast; while spatialization is off none is worked out, and MiniAudio kept applying the last one for good. The rate then went far past max_pitch_ratio, or wasn't a number, and the audio thread took seconds per block or didn't return. A sound is moreover read as many times faster as the mixers it plays through, which with each at max_pitch_ratio went past it too. Just before MiniAudio works the rate out, an infinite ratio is held at max_pitch_ratio, a NaN one or one while spatialization is off is set to 1, and the pitch MiniAudio is given is held so that neither the rate nor the rate times those of the groups the node is read through goes past max_pitch_ratio. A group's rate rising takes effect on the nodes it reads from their next read, a block's first read of them having come before the group's own processing. On the thread reading the engine.
static void hold_rate(ma_node* node) {
	held_sound* s = held((ma_sound*)node);
	float pitch = ma_sound_get_pitch(s);
	if (pitch != s->given && pitch > 0) s->pitch.store(std::clamp(pitch, min_pitch_ratio, max_pitch_ratio), std::memory_order_relaxed); // Given through MiniAudio by code that has the ma_sound, as a plugin may.
	float& doppler = s->engineNode.spatializer.dopplerPitch;
	if (!ma_sound_is_spatialization_enabled(s) || doppler != doppler) doppler = 1;
	else if (doppler > max_pitch_ratio) doppler = max_pitch_ratio;
	float base = (float)s->engineNode.sampleRate / ma_engine_get_sample_rate(s->engineNode.pEngine), limit = max_pitch_ratio / std::max(downstream_rate((ma_node_base*)node), 1.0f);
	pitch = s->pitch.load(std::memory_order_relaxed);
	if (base * pitch * doppler > limit) pitch = limit / (base * doppler);
	if (pitch > 0) ma_sound_set_pitch(s, s->given = pitch);
	float rate = base * s->given * doppler; // As MiniAudio works it out.
	if (rate * 1000 < 1) { // Below min_pitch_ratio, as with a doppler ratio near 0 for a listener going away at the speed of sound, the doppler ratio is raised to where the rate is just at it.
		doppler = min_pitch_ratio / (base * s->given) * 1.0001f;
		rate = base * s->given * doppler;
	}
	s->rate.store(rate, std::memory_order_relaxed);
	// MiniAudio sets the resampler from these at the start of the block, on a change, to a ratio it keeps to a thousandth, cut down: a sound played up to a thousandth slow and flat, and a doppler ratio, changed each block, was always rounded down. Set here instead, which MiniAudio, finding them unchanged, keeps: exactly at a pitch and doppler ratio of 1, as the sound started, and otherwise over pitch_rate_scale, rounded. Only for MiniAudio's linear resampler, the engine's for pitch, whose timing set_pitch_rate() moves; another is left to MiniAudio.
	// Compared with those it was last set for here rather than with MiniAudio's, which C++ code setting the pitch through MiniAudio between this and MiniAudio's processing has MiniAudio change to its own.
	ma_engine_node& node_state = s->engineNode;
	float given = ma_sound_get_pitch(s); // As MiniAudio reads it.
	if ((given != s->rate_pitch || doppler != s->rate_doppler || node_state.oldPitch != s->rate_pitch || node_state.oldDopplerPitch != s->rate_doppler) && node_state.resampler.pBackend == &node_state.resampler.state.linear) {
		node_state.oldPitch = s->rate_pitch = given;
		node_state.oldDopplerPitch = s->rate_doppler = doppler;
		ma_uint32 engine_rate = ma_engine_get_sample_rate(node_state.pEngine);
		if (given == 1 && doppler == 1) set_pitch_rate(&node_state.resampler, node_state.sampleRate, engine_rate);
		else set_pitch_rate(&node_state.resampler, (ma_uint32)std::clamp<double>(std::round((double)node_state.sampleRate / engine_rate * given * doppler * pitch_rate_scale), 1, 0xFFFFFFFF), pitch_rate_scale);
	}
}
// MiniAudio reads a sound's source a whole cache at a time, past what its resampler takes, and a looping source wraps within such a read: looping turned off then, the sound played the next pass it had read, to its end, and below a rate of 1 many passes of a short loop. So each call is held to what the resampler takes: the output asked lowered to what one cache can feed, and the cache's load to what that output needs beyond the frames cached, an output of one frame needing more taken in as loads of equal size. The source is then read no further than the sound plays it, and a change of looping acts where the sound is. Returns the load, lowering count.
static ma_uint32 bound_read(ma_sound* s, ma_uint32& count) {
	held_sound* h = held(s);
	if (!h->cache_cap) h->cache_cap = s->processingCacheCap;
	const ma_uint64 cap = h->cache_cap, cached = s->processingCacheFramesRemaining;
	if (!cap || !count) return (ma_uint32)cap;
	ma_resampler* resampler = &s->engineNode.resampler;
	auto needed = [resampler, cached](ma_uint64 out) -> ma_uint64 {
		ma_uint64 in = 0;
		if (ma_resampler_get_required_input_frame_count(resampler, out, &in) != MA_SUCCESS) return ~(ma_uint64)0;
		return in > cached? in - cached : 0;
	};
	ma_uint64 need = needed(count);
	if (need == ~(ma_uint64)0) return (ma_uint32)cap; // Not known: as MiniAudio reads.
	if (need > cap) {
		ma_uint64 fits = 0, past = count; // The most output one cache feeds, found between them.
		while (past - fits > 1) {
			ma_uint64 middle = fits + (past - fits) / 2;
			if (needed(middle) <= cap) fits = middle;
			else past = middle;
		}
		count = fits? (ma_uint32)fits : 1;
		need = needed(count);
	}
	if (!need) return 1; // Fed from the frames cached.
	if (need <= cap) return (ma_uint32)need;
	ma_uint64 loads = (need + cap - 1) / cap;
	return (ma_uint32)((need + loads - 1) / loads);
}
// MiniAudio reads every sound through its linear resampler, at a rate of 1 too, which gives a frame out only once the frame after it comes in, so what it owed at the source's end, which no frame follows, was never played: the last frame, and below a rate of 1 the frames on the way to it, so that a sound of one frame was silent and every sound lost its end, below a rate of 1 cut off at full level. Once the source's end is read, this feeds the resampler one silent frame after it and gives what it owes, as much as the block has room for, over as many blocks as that takes, before MiniAudio stops the sound in its processing after, calling its end callback then, as without this. Owed is as much as it gives out with no frame in but that silent one, and once it took that, with none, counted by MiniAudio's own count of the frames in it needs, so that the source isn't read past its end and the sound's end isn't drawn out with silence. Returns the frames given.
static ma_uint32 give_end(ma_node* node, const float** frames_in, ma_uint32* frame_count_in, float* out, ma_uint32 room) {
	ma_sound* s = (ma_sound*)node;
	held_sound* h = held(s);
	h->end_state = held_sound::end_flush::given;
	hold_rate(node); // As before each later call in a block, so that MiniAudio doesn't set the resampler itself, from the doppler ratio its spatializer worked out unheld.
	ma_resampler* resampler = &s->engineNode.resampler;
	ma_uint32 source_channels = 0;
	if (!s->pProcessingCache || !s->processingCacheCap || reinterpret_cast<std::atomic<ma_bool32>*>(&s->engineNode.isPitchDisabled)->load() || ma_data_source_get_data_format(s->pDataSource, nullptr, &source_channels, nullptr, nullptr, 0) != MA_SUCCESS || !source_channels) return 0;
	const ma_uint64 frames_in_left = h->end_silence_taken? 0 : 1;
	auto fits = [resampler, frames_in_left](ma_uint64 count) {
		ma_uint64 needed = 0;
		return ma_resampler_get_required_input_frame_count(resampler, count, &needed) == MA_SUCCESS && needed <= frames_in_left;
	};
	ma_uint64 owed = 0, past = 1; // The most that fit, found between them.
	while (past < 0x100000000ull && fits(past)) {
		owed = past;
		past *= 2;
	}
	while (past - owed > 1) {
		ma_uint64 middle = owed + (past - owed) / 2;
		if (fits(middle)) owed = middle;
		else past = middle;
	}
	if (!owed) return 0;
	std::fill_n(s->pProcessingCache, source_channels, 0.0f); // Fed again once taken, so that MiniAudio's processing runs the resampler, which then takes none.
	s->processingCacheFramesRemaining = 1;
	std::atomic<ma_bool32>& at_end = *reinterpret_cast<std::atomic<ma_bool32>*>(&s->atEnd);
	h->flushing.store(true);
	at_end.store(MA_FALSE);
	ma_uint32 count = (ma_uint32)std::min<ma_uint64>(room, owed);
	g_ma_sound_process(node, frames_in, frame_count_in, &out, &count);
	if (!h->end_silence_taken && !s->processingCacheFramesRemaining) h->end_silence_taken = true;
	s->processingCacheFramesRemaining = 0;
	at_end.store(MA_TRUE);
	h->flushing.store(false);
	if (count < owed) h->end_state = held_sound::end_flush::giving; // The rest in the next block.
	return count;
}
// MiniAudio's processing of a sound plays first from a cache of the source's frames it read and converted to float but hadn't played yet, up to a block of them. A seek, made there from seekTarget, moved the source but kept the cache, so a sound not read in whole blocks, at a pitch other than 1 or a source rate other than the engine's, played up to that many frames from where it had been, at a pitch of 0.3 for 18 ms; the seek is made here, from the sound's own target, the cache emptied with it, and the target cleared only after it, as MiniAudio does, as the sound's position reads the target until then. MiniAudio's seekTarget is left unset: taken over from there, a seek stored just after the takeover looked was still made by MiniAudio's own code in the call that followed. A sound at its end is stopped in the block first, and a seek kept for when it plays again, as MiniAudio keeps it. And when a read that refills the cache returns MA_BUSY with frames, as a stream does while its next page is being decoded or a seek is being made, MiniAudio ends the call before playing them, so the rest of the block was silent while they waited a block; it is called again then, for the rest of the block, playing the cache first. On the thread reading the engine.
// Whether a sound is at its end, as another thread than the audio thread sees it: give_end() turns the end flag off while it flushes the end (see held_sound::flushing), which then read as a sound playing on, so that play() was left by ma_sound_start() to a sound about to stop, and at_end read false. Read so that the flag turned back on between the reads is seen.
static bool at_end_seen(ma_sound* s) { return ma_sound_at_end(s) || held(s)->flushing.load() || ma_sound_at_end(s); }
// Plays a sound at its end on from its start, as ma_sound_start() does, by a seek made in held_sound_process(), one made meanwhile standing.
static void start_from_start(ma_sound* s) {
	ma_uint64 none = ~(ma_uint64)0;
	held(s)->seek_target.compare_exchange_strong(none, 0);
	reinterpret_cast<std::atomic<ma_bool32>*>(&s->atEnd)->store(MA_FALSE);
}
// MiniAudio's fader stops at 2^32 - 1 frames from where its fade was set, processing no frames after, so a sound or group played on unfaded from there, part of a block first: a sound held at a fade of its own, or faded to silence, came back at full volume some 25 hours on at 48 kHz. One whose cursor passed 2^31 is set afresh from where it got to, its cursor back at 0: at its end volume past its fade, the rest of its fade from the volume it reached otherwise. Only the thread reading the engine writes the fader; the script's fades reach it through MiniAudio's fade settings.
static void keep_fader_in_range(ma_sound* s) {
	ma_fader& fader = s->engineNode.fader;
	if (fader.cursorInFrames <= (ma_int64)INT_MAX) return;
	if ((ma_uint64)fader.cursorInFrames >= fader.lengthInFrames) {
		fader.volumeBeg = fader.volumeEnd;
		fader.lengthInFrames = 0;
	} else {
		fader.volumeBeg = ma_fader_get_current_volume(&fader);
		fader.lengthInFrames -= (ma_uint64)fader.cursorInFrames;
	}
	fader.cursorInFrames = 0;
}
// MiniAudio places a fade given an absolute start, as ma_sound_stop_with_fade_in_*() gives one, by setting its fader's cursor to how far the engine's time is past that start when it takes the fade: with the engine's time moved on past 2^32 frames meanwhile, as set_time_in_frames() can, that cursor overran MiniAudio's fader processing, which wrote past the block. NVGT's own fades wait in the sound instead (see held_sound::fade_at); one C++ code or a plugin gave MiniAudio itself, more than 2^31 frames behind, is taken here from the current frame, over what is left, as give_deferred_fade() gives one. One less far behind is left to MiniAudio, which counts the time since its start whenever it takes it. It narrows rather than closes the window, as MiniAudio reads the engine's time again later in the block.
static void take_past_fade(ma_sound* s) {
	auto& settings = s->engineNode.fadeSettings;
	std::atomic<ma_uint64>& length_field = *reinterpret_cast<std::atomic<ma_uint64>*>(&settings.fadeLengthInFrames);
	std::atomic<ma_uint64>& at_field = *reinterpret_cast<std::atomic<ma_uint64>*>(&settings.absoluteGlobalTimeInFrames);
	const ma_uint64 length = length_field.load();
	if (length == ~(ma_uint64)0) return; // None waiting.
	const ma_uint64 at = at_field.load(), now = ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(s));
	if (at == ~(ma_uint64)0 || at >= now || now - at <= (ma_uint64)INT_MAX) return; // Now, ahead, or near enough for MiniAudio to place itself.
	std::atomic<float>& beg_field = *reinterpret_cast<std::atomic<float>*>(&settings.volumeBeg);
	const float end = reinterpret_cast<std::atomic<float>*>(&settings.volumeEnd)->load();
	const ma_uint64 elapsed = now - at;
	const float beg = beg_field.load();
	if (elapsed < length) {
		if (beg >= 0) beg_field.store(beg + (end - beg) * (float)((double)elapsed / (double)length)); // A negative beginning is the volume the sound is at, which it fades from over what is left, as give_deferred_fade() gives it.
		length_field.store(length - elapsed);
	} else {
		beg_field.store(end);
		length_field.store(0);
	}
	at_field.store(~(ma_uint64)0);
}
// Gives MiniAudio the fade scheduled ahead in the sound in the block of frames its time falls in (see held_sound::fade_at), before MiniAudio's processing, which takes it in the same block. Under fade_locked.
static void give_deferred_fade(ma_sound* s, ma_uint32 frames) {
	held_sound* h = held(s);
	if (!h->fade_pending.load(std::memory_order_relaxed)) return;
	// The block's first frame the sound plays, which is its start when that is scheduled within the block, MiniAudio then processing it from there.
	ma_uint64 now = ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(s)), start = ma_node_get_state_time(s, ma_node_state_started);
	if (start > now) now = start;
	const ma_uint64 at = h->fade_at;
	if (at != ~(ma_uint64)0 && (at <= now || at - now < frames)) {
		// Given in the block it begins in, from the sound's first frame there, rather than in the first block starting past it: a stop's fade beginning and ending within one block, as a short one did more often than not, was never given, the sound stopped before the next, and cut off unfaded. It may begin up to a block early, still ending when it would have.
		// Given at the volume it got to by then, never with its past start, from which MiniAudio would count its fader's cursor: past 2^32 frames that cursor overran the fader's processing, which wrote past the block.
		const ma_uint64 length = h->fade_length, elapsed = at < now? now - at : 0;
		// One from the volume the sound is at, replacing in MiniAudio's settings a fade set at once that MiniAudio hasn't taken, begins at the volume that fade puts the sound at, also when given again: from the fader's own, a stop's fade after play() reset a sound pause_fade() had faded to 0 began at 0, cut to silence rather than fading.
		if (h->fade_beg < 0 && h->now_given_volume >= 0) h->fade_beg = h->now_given_volume;
		h->now_given_volume = -1;
		float beg = h->fade_beg, end = h->fade_end;
		ma_uint64 given = 0;
		if (elapsed < length) {
			if (beg >= 0) beg += (end - beg) * (float)((double)elapsed / (double)length); // A negative beginning is the volume the sound is at.
			const ma_uint64 early = at > now? at - now : 0, left = length - elapsed;
			given = left >= UINT_MAX - early? UINT_MAX : left + early; // MiniAudio's own limit, under its ~0 for no fade, which lost a fade that long.
		} else beg = end;
		ma_sound_set_fade_start_in_pcm_frames(s, beg, end, given, ~(ma_uint64)0);
		h->fade_given = true;
		h->given_length = given;
		h->fade_pending.store(false, std::memory_order_relaxed);
	}
}
// Gives MiniAudio, before its processing and under one try of the fade lock, the fade set at once (see held_sound::now_pending), then the fade scheduled ahead if it begins in this block, which replaces it in MiniAudio's settings, as when the script's thread wrote the one and the audio thread gave the other. A scheduled fade is given only once no fade set at once still waits, which would otherwise be given in a later block and replace the fade the script scheduled after it: a stop's fade lost, the sound back at full volume and cut at the stop. When the lock is busy, as while the script sets a fade, both wait for the next block.
static void give_fades(ma_sound* s, ma_uint32 frames) {
	held_sound* h = held(s);
	if (!h->now_pending.load(std::memory_order_acquire) && !h->fade_pending.load(std::memory_order_acquire)) return;
	if (h->fade_locked.exchange(true)) return;
	// Once MiniAudio took the fade set at once, it marked its settings so, and a fade replacing them begins from the fader's own volume.
	if (h->now_given_volume >= 0 && reinterpret_cast<std::atomic<ma_uint64>*>(&s->engineNode.fadeSettings.fadeLengthInFrames)->load() == ~(ma_uint64)0) h->now_given_volume = -1;
	if (h->now_pending.load(std::memory_order_relaxed) && !h->fade_given && !h->given_stale) { // Not before take_back_fade() dealt with a fade given before, which it would take this one for.
		ma_sound_set_fade_start_in_pcm_frames(s, h->now_beg, h->now_end, h->now_length, ~(ma_uint64)0);
		h->now_pending.store(false, std::memory_order_relaxed);
		h->now_given_volume = h->now_length? h->now_beg : h->now_end;
	}
	if (!h->now_pending.load(std::memory_order_relaxed)) give_deferred_fade(s, frames);
	h->unlock_fade();
}
// After the sound's processing: a fade given in this block that MiniAudio didn't take, as it takes one only when it has frames to process, none while a stream seeks or waits for data, is taken back to be given again with the time since counted, rather than taken later from where it was given and cut off by its stop; one it took is done with. A fade the script replaced meanwhile, or one MiniAudio was given since by other code, is left alone.
// Removes from MiniAudio's settings a fade the sound gave it, this long, that MiniAudio hasn't taken: whether it did. Under fade_locked.
static bool remove_untaken_fade(ma_sound* s, ma_uint64 given) {
	std::atomic<ma_uint64>& length_field = *reinterpret_cast<std::atomic<ma_uint64>*>(&s->engineNode.fadeSettings.fadeLengthInFrames);
	return length_field.load() == given && reinterpret_cast<std::atomic<ma_uint64>*>(&s->engineNode.fadeSettings.absoluteGlobalTimeInFrames)->load() == ~(ma_uint64)0 && length_field.compare_exchange_strong(given, ~(ma_uint64)0);
}
static void take_back_fade(ma_sound* s) {
	held_sound* h = held(s);
	if ((!h->fade_given && !h->given_stale) || h->fade_locked.exchange(true)) return; // Only the audio thread sets fade_given; under the lock, the script only clears it, or turns it into given_stale.
	if (h->fade_given || h->given_stale) {
		const bool untaken = remove_untaken_fade(s, h->given_length);
		// A replaced one MiniAudio didn't take is removed, never heard, as one replaced after it was taken back is dropped; the one scheduled since stays.
		if (h->fade_given) {
			if (untaken) h->fade_pending.store(true, std::memory_order_release);
			else h->fade_at = ~(ma_uint64)0;
		}
		h->fade_given = false;
		h->given_stale = false;
	}
	h->unlock_fade();
}
static void held_sound_process(ma_node* node, const float** frames_in, ma_uint32* frame_count_in, float** frames_out, ma_uint32* frame_count_out) {
	hold_rate(node);
	ma_sound* s = (ma_sound*)node;
	held(s)->processed.fetch_add(1, std::memory_order_relaxed);
	held(s)->block_set.store(held(s)->time_sets? held(s)->time_sets->load() : 0);
	held(s)->block_at.store(ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(s))); // Before the fade's lock is tried, in the order a script thread holding it reads them (see sound_impl::schedule_stop_and_fade()).
	take_back_fade(s); // One the end of the block before couldn't, the script holding the fade's lock then.
	keep_fader_in_range(s);
	std::atomic<ma_uint64>& seek_target = held(s)->seek_target;
	// A seek given to MiniAudio itself, as by C++ code holding the ma_sound, is moved to the sound's target, to be made as the script's are; MiniAudio's own processing would keep the cache and seek a stream every block.
	std::atomic<ma_uint64>& given_target = *reinterpret_cast<std::atomic<ma_uint64>*>(&s->seekTarget);
	if (given_target.load() != ~(ma_uint64)0) {
		ma_uint64 given = given_target.exchange(~(ma_uint64)0);
		if (given != ~(ma_uint64)0) seek_target.store(given);
	}
	// A stream seeks on the resource manager's job thread, taking a place in its job queue and in the stream's order of execution before it posts the job; when the queue was full, MiniAudio kept both, and the stream returned MA_BUSY for good and couldn't be closed. A sound seeked every block, read faster than it plays, filled it. While a stream's seek is still being made, so that it would only return MA_BUSY and play nothing, the block is left silent without making the next seek, which waits for the stream.
	ma_resource_manager_data_stream* stream = held(s)->stream;
	if (stream && seek_target.load() != ~(ma_uint64)0 && reinterpret_cast<std::atomic<ma_bool32>*>(&stream->seekCounter)->load() > 0) {
		*frame_count_out = 0;
		held(s)->block_done.store(held(s)->block_at.load());
		return;
	}
	give_fades(s, *frame_count_out);
	take_past_fade(s);
	held_sound* h = held(s);
	int asked = held_sound::restart_asked;
	if (h->restart.compare_exchange_strong(asked, held_sound::restart_taking)) {
		if (ma_sound_at_end(s)) start_from_start(s);
		h->restart.store(held_sound::restart_none);
	}
	// Looping turned on at the source's end, while what the resampler owed was being given or before MiniAudio stopped the sound for it: it plays on from the loop's start, as from a looping source's end, rather than stopping, as play_looped() says it plays. Before a seek made meanwhile, which then is made. Not when the source can't seek there, nor when its pass gave nothing since the last such start, as for a source with no frames, which MiniAudio stops at its end, rather than started over every block.
	if (ma_sound_at_end(s) && ma_data_source_is_looping(s->pDataSource)) {
		ma_uint64 loop_begin = 0, loop_end = 0, cursor = ~(ma_uint64)0;
		ma_data_source_get_loop_point_in_pcm_frames(s->pDataSource, &loop_begin, &loop_end);
		ma_data_source_get_cursor_in_pcm_frames(s->pDataSource, &cursor);
		if (cursor != h->restart_cursor && ma_data_source_seek_to_pcm_frame(s->pDataSource, loop_begin) == MA_SUCCESS) {
			h->restart_cursor = loop_begin;
			ma_data_source_get_cursor_in_pcm_frames(s->pDataSource, &h->restart_cursor); // Where the seek left it, as a decoder that finished stays at its end (see held_decoder_seek()), started over every block otherwise.
			s->processingCacheFramesRemaining = 0;
			reinterpret_cast<std::atomic<ma_bool32>*>(&s->atEnd)->store(MA_FALSE);
		}
	}
	ma_uint64 target = seek_target.load();
	if (target != ~(ma_uint64)0 && !ma_sound_at_end(s)) { // ~0 is "no seek", as for MiniAudio.
		// Moved only by a seek the source made: one it refused, as a datastream that can't seek back past what it kept, plays on from where it was, which its time jumping to the target no longer followed.
		ma_uint64 cursor_before = 0, at = target;
		const bool had_cursor = ma_data_source_get_cursor_in_pcm_frames(s->pDataSource, &cursor_before) == MA_SUCCESS;
		bool sought = ma_data_source_seek_to_pcm_frame(s->pDataSource, target) == MA_SUCCESS;
		// One refused having moved the source all the same, as a short seek forward of a stream that can't seek which reads it on to its end, moves the time to where the source now is, and the frames cached from before go: kept, the sound played them and ended with its time at the old place.
		ma_uint64 cursor_after = 0;
		if (!sought && had_cursor && ma_data_source_get_cursor_in_pcm_frames(s->pDataSource, &cursor_after) == MA_SUCCESS && cursor_after != cursor_before) {
			sought = true;
			at = cursor_after;
		}
		// The node's time counts the engine's frames, the target the source's, as MiniAudio's own seek mixes them: converted, rather than reading 551 ms after a seek to 1200 of a 22050 Hz source on a 48000 Hz engine.
		ma_uint32 source_rate = 0, engine_rate = ma_engine_get_sample_rate(ma_sound_get_engine(s));
		ma_data_source_get_data_format(s->pDataSource, nullptr, nullptr, &source_rate, nullptr, 0);
		if (sought) {
			ma_node_set_time(s, source_rate && engine_rate && source_rate != engine_rate? (ma_uint64)((double)at * engine_rate / source_rate) : at);
			s->processingCacheFramesRemaining = 0;
		}
		seek_target.compare_exchange_strong(target, ~(ma_uint64)0); // A seek made meanwhile stays for the next block.
	}
	ma_uint32 wanted = *frame_count_out, done = 0, channels = ma_node_get_output_channels(node, 0);
	if (!ma_sound_at_end(s)) { // Playing since its last end, if any.
		h->end_state = held_sound::end_flush::none;
		h->end_silence_taken = false;
	}
	bool ending = ma_sound_at_end(s) && h->end_state != held_sound::end_flush::given; // The source's end read in an earlier block, what the resampler owed then not all given yet.
	for (bool first = true; !ending; first = false) {
		if (!first) hold_rate(node); // The doppler ratio MiniAudio's spatializer worked out in the call before, which it applies in this one, held as for the first. A seek made during the block is made at the start of the next.
		ma_uint32 cached = s->processingCacheFramesRemaining;
		float* out = frames_out[0] + (size_t)done * channels;
		ma_uint32 count = wanted - done;
		s->processingCacheCap = bound_read(s, count);
		g_ma_sound_process(node, frames_in, frame_count_in, &out, &count);
		s->processingCacheCap = h->cache_cap;
		done += count;
		// Again while the block has room, the sound isn't at its end and the call got somewhere, as it doesn't on a source not ready.
		if (done >= wanted || ma_sound_at_end(s) || !count && s->processingCacheFramesRemaining == cached) break;
	}
	if (ma_sound_at_end(s) && h->end_state != held_sound::end_flush::given && done < wanted) done += give_end(node, frames_in, frame_count_in, frames_out[0] + (size_t)done * channels, wanted - done);
	asked = held_sound::restart_asked;
	if (!ma_sound_is_playing(s) && ma_sound_at_end(s) && h->restart.compare_exchange_strong(asked, held_sound::restart_taking)) { // Stopped by MiniAudio at its end in this block, after play() came.
		start_from_start(s);
		ma_node_set_state(s, ma_node_state_started);
		h->restart.store(held_sound::restart_none);
	}
	take_back_fade(s);
	zero_non_finite(frames_out[0], (size_t)done * channels); // Every sound's output, whatever its source, before its effects and its mixer (see zero_non_finite()).
	*frame_count_out = done;
	h->block_done.store(h->block_at.load());
}
// MiniAudio's buffer of a sound it decodes asynchronously gives, while its job threads decode it, as many frames as the buffer holds rather than as were decoded, the rest the silence it was filled with before the decode or a page half written, and moves its cursor past them: a sound read ahead of the decode, as by an engine without a device read at once, or by any engine after a seek made just after loading or while the job threads were busy, skipped what wasn't decoded yet. Read through this, a buffer still decoding gives no frame past those decoded, returning MA_BUSY, as MiniAudio's buffer of unknown length does, so that a sound at that point waits for them; once decoded, reads go straight through. A count of decoded frames, which MiniAudio stores without ordering the frames before it, is trusted only once the job that may have been writing it is done, so that the frames are seen with it: up to a page behind the decode. A stream, which MiniAudio holds to what it decoded, is read through this too, which ends it at the end of the pass being played when it isn't looping (see decode_front_read()).
struct decode_front_view {
	ma_data_source_base base;
	ma_resource_manager_data_source* inner;
	// The decode as last seen, on the thread reading the sound: the buffer's execution pointer, the count of decoded frames read then, and the count trusted.
	ma_uint32 seen_job = 0;
	ma_uint64 seen_frames = 0, ready_frames = 0;
	bool seen = false;
	// Where a stream played to, its cursor before its last read that gave frames and those frames, unwrapped: a looping stream wraps its cursor at its end, as one of unknown length, a URL's, does at the length it learns there, even when its source can't go back to its start, which then reads nothing more, so that the sound ended with its position at the loop's start rather than where it played to (see sound_impl::get_cursor()).
	std::atomic<ma_uint64> played_to{~(ma_uint64)0};
	~decode_front_view() { ma_data_source_uninit(&base); } // Only views made in full are kept.
};
static ma_result decode_front_read(ma_data_source* source, void* frames_out, ma_uint64 frame_count, ma_uint64* frames_read) {
	decode_front_view* view = (decode_front_view*)source;
	// A stream decodes its pages ahead, looping while it loops, so once looping is turned off its pages can hold its next pass already: read to the end of the pass being played, its end then, which MiniAudio wraps its cursor at.
	if (view->inner->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM) {
		ma_uint64 cursor = 0, length = 0;
		if (!ma_data_source_is_looping(source) && ma_data_source_get_length_in_pcm_frames((ma_data_source*)view->inner, &length) == MA_SUCCESS && length && ma_data_source_get_cursor_in_pcm_frames((ma_data_source*)view->inner, &cursor) == MA_SUCCESS) {
			if (cursor >= length) {
				if (frames_read) *frames_read = 0;
				return MA_AT_END;
			}
			frame_count = std::min(frame_count, length - cursor);
		}
		ma_uint64 before = 0, got = 0;
		bool placed = ma_data_source_get_cursor_in_pcm_frames((ma_data_source*)view->inner, &before) == MA_SUCCESS;
		ma_result result = ma_data_source_read_pcm_frames((ma_data_source*)view->inner, frames_out, frame_count, &got);
		if (got && placed) view->played_to.store(before + got);
		if (frames_read) *frames_read = got;
		return result;
	}
	ma_resource_manager_data_buffer* buffer = &view->inner->backend.buffer;
	ma_resource_manager_data_buffer_node* node = buffer->pNode;
	bool held_back = false;
	// The node's result, which its last page's job sets once its frames are written, rather than the buffer's, set only when the buffer's own job runs again after that.
	const ma_resource_manager_data_supply_type supply = node? reinterpret_cast<std::atomic<ma_resource_manager_data_supply_type>*>(&node->data.type)->load() : ma_resource_manager_data_supply_type_unknown;
	// Pages too: at what's decoded so far a looping buffer took MiniAudio's end for its loop's and went back to its start, rather than waiting for the rest as load() says.
	if (node && reinterpret_cast<std::atomic<ma_result>*>(&node->result)->load() == MA_BUSY && (supply == ma_resource_manager_data_supply_type_decoded || supply == ma_resource_manager_data_supply_type_decoded_paged)) {
		std::atomic<ma_uint32>& pointer = *reinterpret_cast<std::atomic<ma_uint32>*>(&node->executionPointer);
		ma_uint32 job = pointer.load(std::memory_order_acquire);
		if (!view->seen || job != view->seen_job) {
			ma_uint64 frames = reinterpret_cast<std::atomic<ma_uint64>*>(supply == ma_resource_manager_data_supply_type_decoded? &node->data.backend.decoded.decodedFrameCount : &node->data.backend.decodedPaged.decodedFrameCount)->load(std::memory_order_acquire);
			// Kept only when the pointer hasn't moved meanwhile, so that the count is from the job it was at or an earlier one: a count the next job stored, before it moved the pointer past itself, would otherwise be taken for one of a job done.
			if (pointer.load(std::memory_order_acquire) == job) {
				if (view->seen) view->ready_frames = view->seen_frames; // Written by a job done since.
				view->seen = true;
				view->seen_job = job;
				view->seen_frames = frames;
			}
		}
		ma_uint64 cursor = 0;
		ma_resource_manager_data_buffer_get_cursor_in_pcm_frames(buffer, &cursor);
		ma_uint64 ready = view->ready_frames > cursor? view->ready_frames - cursor : 0;
		if (frame_count > ready) {
			frame_count = ready;
			held_back = true;
		}
		if (!frame_count) {
			if (frames_read) *frames_read = 0;
			return MA_BUSY;
		}
	}
	ma_result result = ma_data_source_read_pcm_frames((ma_data_source*)view->inner, frames_out, frame_count, frames_read);
	return held_back && result == MA_SUCCESS? MA_BUSY : result;
}
static ma_result decode_front_seek(ma_data_source* source, ma_uint64 frame) {
	ma_data_source* inner = (ma_data_source*)((decode_front_view*)source)->inner;
	ma_result result = ma_data_source_seek_to_pcm_frame(inner, frame);
	// MiniAudio's paged buffer refuses a seek to its very end, whose check reads past its last page: the last frame is sought and read past. Nothing is told of the failure, so that the sound played on from where it was.
	ma_uint64 length = 0;
	if (result == MA_BAD_SEEK && frame && ma_data_source_get_length_in_pcm_frames(inner, &length) == MA_SUCCESS && frame == length && (result = ma_data_source_seek_to_pcm_frame(inner, frame - 1)) == MA_SUCCESS) {
		ma_uint8 last_frame[MA_MAX_CHANNELS * 8];
		ma_uint64 got = 0;
		result = ma_data_source_read_pcm_frames(inner, last_frame, 1, &got);
	}
	return result;
}
static ma_result decode_front_get_data_format(ma_data_source* source, ma_format* format, ma_uint32* channels, ma_uint32* sample_rate, ma_channel* channel_map, size_t channel_map_capacity) { return ma_data_source_get_data_format((ma_data_source*)((decode_front_view*)source)->inner, format, channels, sample_rate, channel_map, channel_map_capacity); }
static ma_result decode_front_get_cursor(ma_data_source* source, ma_uint64* cursor) { return ma_data_source_get_cursor_in_pcm_frames((ma_data_source*)((decode_front_view*)source)->inner, cursor); }
static ma_result decode_front_get_length(ma_data_source* source, ma_uint64* length) { return ma_data_source_get_length_in_pcm_frames((ma_data_source*)((decode_front_view*)source)->inner, length); }
static ma_result decode_front_set_looping(ma_data_source* source, ma_bool32 looping) { return ma_data_source_set_looping((ma_data_source*)((decode_front_view*)source)->inner, looping); }
static ma_data_source_vtable g_decode_front_vtable = {decode_front_read, decode_front_seek, decode_front_get_data_format, decode_front_get_cursor, decode_front_get_length, decode_front_set_looping, 0};
// The source a sound reads a resource manager's source through: a decode_front_view of it made in view, which for a stream, which MiniAudio already holds to what it decoded, only ends it at its pass's end when not looping.
static ma_data_source* decode_front(ma_resource_manager_data_source* source, unique_ptr<decode_front_view>& view) {
	view.reset();
	view = make_unique<decode_front_view>();
	ma_data_source_config cfg = ma_data_source_config_init();
	cfg.vtable = &g_decode_front_vtable;
	if (ma_data_source_init(&cfg, &view->base) != MA_SUCCESS) {
		view.reset();
		return (ma_data_source*)source;
	}
	view->inner = source;
	return &view->base;
}
// MiniAudio converts a sound's source that isn't in float in steps, the last of which reads its end and marks the sound at it, ending the block, while that read's frames are still in its cache, so the sound stopped before playing them: sounds from 16-bit files, PCM, tones and speech lost up to a block at their end, a sound shorter than a block played nothing, and the lost part played first when the sound played again. A source in float is read whole, with no such step. So a sound reads a source in another format through this, which reads it and gives its frames in float, everything else passing through: MiniAudio's end then comes with nothing left unplayed in that cache, and the frame its resampler holds is given by held_sound_process(). The sound's own source stays what scripts see, by sound.datasource and in the format sound.get_data_format() gives.
struct float_view {
	ma_data_source_base base;
	ma_data_source* inner;
	ma_format format;
	ma_uint32 channels;
	ma_uint32 channels_out; // What it gives: channels, or its engine's when the source has more, mixed down with mixer.
	bool mixing = false;
	ma_channel_converter mixer;
	~float_view() { // Only views made in full are kept.
		if (mixing) ma_channel_converter_uninit(&mixer, nullptr);
		ma_data_source_uninit(&base);
	}
};
static ma_result float_view_read(ma_data_source* source, void* frames_out, ma_uint64 frame_count, ma_uint64* frames_read) {
	float_view* view = (float_view*)source;
	alignas(16) ma_uint8 temp[4096];
	float wide[4096]; // temp in float, for mixer.
	ma_uint64 capacity = sizeof(temp) / ma_get_bytes_per_frame(view->format, view->channels), total = 0;
	ma_result result = MA_SUCCESS;
	while (total < frame_count) {
		ma_uint64 wanted = std::min(capacity, frame_count - total), got = 0;
		result = ma_data_source_read_pcm_frames(view->inner, temp, wanted, &got);
		if (frames_out) { // None for a read that skips, as MiniAudio allows.
			float* out = (float*)frames_out + total * view->channels_out;
			if (!view->mixing) ma_convert_pcm_frames_format(out, ma_format_f32, temp, view->format, got, view->channels, ma_dither_mode_none);
			else if (view->format == ma_format_f32) ma_channel_converter_process_pcm_frames(&view->mixer, out, temp, got);
			else {
				ma_convert_pcm_frames_format(wide, ma_format_f32, temp, view->format, got, view->channels, ma_dither_mode_none);
				ma_channel_converter_process_pcm_frames(&view->mixer, out, wide, got);
			}
		}
		total += got;
		if (result != MA_SUCCESS || got < wanted) break;
	}
	if (frames_read) *frames_read = total;
	return total? MA_SUCCESS : result;
}
static ma_result float_view_seek(ma_data_source* source, ma_uint64 frame) { return ma_data_source_seek_to_pcm_frame(((float_view*)source)->inner, frame); }
static ma_result float_view_get_data_format(ma_data_source* source, ma_format* format, ma_uint32* channels, ma_uint32* sample_rate, ma_channel* channel_map, size_t channel_map_capacity) {
	float_view* view = (float_view*)source;
	ma_result result = ma_data_source_get_data_format(view->inner, nullptr, channels, sample_rate, channel_map, channel_map_capacity);
	if (format) *format = ma_format_f32;
	if (view->mixing) {
		if (channels) *channels = view->channels_out;
		if (channel_map) ma_channel_map_init_standard(ma_standard_channel_map_default, channel_map, channel_map_capacity, view->channels_out);
	}
	return result;
}
static ma_result float_view_get_cursor(ma_data_source* source, ma_uint64* cursor) { return ma_data_source_get_cursor_in_pcm_frames(((float_view*)source)->inner, cursor); }
static ma_result float_view_get_length(ma_data_source* source, ma_uint64* length) { return ma_data_source_get_length_in_pcm_frames(((float_view*)source)->inner, length); }
static ma_result float_view_set_looping(ma_data_source* source, ma_bool32 looping) { return ma_data_source_set_looping(((float_view*)source)->inner, looping); } // A stream loops seamlessly only when it loops itself.
static ma_data_source_vtable g_float_view_vtable = {float_view_read, float_view_seek, float_view_get_data_format, float_view_get_cursor, float_view_get_length, float_view_set_looping, 0};
// The source a sound reads: the one given if it is in float with its engine's channels in its engine's order, or a single channel on a stereo engine, which its panner places, or else a float_view of it made in view, which mixes its channels into the engine's by their places (see nvgt_channel_weights()). MiniAudio's sound mixes in its simple mode, which drops every channel the engine has no place of: a 5.1 file on a stereo engine lost its centre and surrounds, a 3-channel source its third, and a quad one on a 5.1 engine its rear pair. A spatialized sound was mixed by its spatializer otherwise, which copies a single channel into every one, an LFE included, wherever the sound is, so that turning spatialization on or off changed the speakers it played in.
static ma_data_source* float_source(ma_data_source* source, unique_ptr<float_view>& view, ma_uint32 engine_channels, bool default_map = false) {
	view.reset();
	ma_format format = ma_format_unknown;
	ma_uint32 channels = 0;
	ma_channel channel_map[MA_MAX_CHANNELS];
	if (ma_data_source_get_data_format(source, &format, &channels, nullptr, channel_map, MA_MAX_CHANNELS) != MA_SUCCESS || format == ma_format_unknown || !channels) return source;
	if (channels > MA_MAX_CHANNELS) return source; // More than a channel map holds, as a stream_pcm() queue can have: as given, converted by MiniAudio's own engine node, as it always was, rather than by a view whose maps hold no more.
	if (default_map || ma_channel_map_is_blank(channel_map, channels)) ma_channel_map_init_standard(ma_standard_channel_map_default, channel_map, MA_MAX_CHANNELS, channels); // A stream, whose decoder isn't held yet, and gives its input's map for its output's (see held_decoder_get_data_format()); or one that names none, as raw PCM.
	ma_channel map_out[MA_MAX_CHANNELS];
	if (engine_channels) ma_channel_map_init_standard(ma_standard_channel_map_default, map_out, MA_MAX_CHANNELS, engine_channels);
	const bool mixing = engine_channels && (channels > 1? channels != engine_channels || !ma_channel_map_is_equal(channel_map, map_out, channels) : engine_channels > 2);
	if (format == ma_format_f32 && !mixing) return source;
	view = make_unique<float_view>();
	ma_data_source_config cfg = ma_data_source_config_init();
	cfg.vtable = &g_float_view_vtable;
	if (ma_data_source_init(&cfg, &view->base) != MA_SUCCESS) {
		view.reset();
		return source;
	}
	view->inner = source;
	view->format = format;
	view->channels = channels;
	view->channels_out = channels;
	if (mixing) {
		ma_channel_converter_config mixer_cfg = ma_channel_converter_config_init(ma_format_f32, channels, channel_map, engine_channels, map_out, ma_channel_mix_mode_rectangular);
		std::vector<float> weights((size_t)channels * engine_channels);
		std::vector<float*> rows(channels);
		for (ma_uint32 i = 0; i < channels; i++) rows[i] = &weights[(size_t)i * engine_channels];
		if (nvgt_channel_weights(channel_map, channels, map_out, engine_channels, rows.data())) {
			mixer_cfg.mixingMode = ma_channel_mix_mode_custom_weights;
			mixer_cfg.ppWeights = rows.data();
			// Named otherwise than mono, which MiniAudio expands or averages itself before it looks at custom weights.
			if (channel_map[0] == MA_CHANNEL_MONO) channel_map[0] = MA_CHANNEL_FRONT_CENTER;
			if (map_out[0] == MA_CHANNEL_MONO) map_out[0] = MA_CHANNEL_FRONT_CENTER;
		}
		if (ma_channel_converter_init(&mixer_cfg, nullptr, &view->mixer) == MA_SUCCESS) {
			view->mixing = true;
			view->channels_out = engine_channels;
		} else if (format == ma_format_f32) { // As MiniAudio would have played it.
			view.reset();
			return source;
		}
	}
	return &view->base;
}
// A chain of sources a sound plays, from the one its head was on when the sound opened it, read as one source: its length is the chain's, its cursor the place in the whole chain, a seek moves the head onto the source the frame falls in, and its end is the chain's, so MiniAudio loops the whole chain and plays it again from its start once it ended. MiniAudio's own seek, restart and looping reached only the head's own source, while the head read on from wherever the chain had got to: a seek to 0 read 0 and played on in the second source, and a looped chain looped its first source. The links can't change while a sound plays the head, so they are taken once.
struct chain_view {
	ma_data_source_base base;
	ma_data_source* head;
	static constexpr ma_uint64 unknown = ~(ma_uint64)0; // A link's length until known: 0 told an empty source from one not yet known no more, so a chain with an empty source never had a length.
	std::vector<std::pair<ma_data_source*, ma_uint64>> links; // Each source in order, with its length, unknown until known (see learn_lengths()).
	// A link's length, which the audio thread learns as it plays while a script thread reads it.
	std::atomic<ma_uint64>& length_of(size_t index) { return *reinterpret_cast<std::atomic<ma_uint64>*>(&links[index].second); }
	// A source of unknown length that was played through is as long as its cursor reached at its end, which the cursor and length count from then on, rather than as nothing, so the position went back once the chain passed it, and seeks past it were refused for good.
	std::atomic<size_t> last_on{~(size_t)0}; // The link the head was last seen on, none before it was on one.
	void learn_lengths(bool chain_ended, bool was_on_one) {
		ma_data_source* current = ma_data_source_get_current(head);
		size_t on = 0, passed;
		while (on < links.size() && links[on].first != current) on++;
		if (on < links.size()) {
			passed = chain_ended? on + 1 : on; // The links before the one it is on, and that one once the chain ended on it, as MiniAudio leaves a chain's last source current: past the last, it was never learned.
			last_on.store(on, std::memory_order_relaxed);
		} else if (!current && was_on_one && !links.empty()) { // Put on no source by this read, which only an empty pass of the last source, linked to itself, does, once every source from the one it was on played through: all were passed, the last included, rather than only up to the one it was on as the read began. MiniAudio ends such a read with success for the frames it gave.
			passed = links.size();
			last_on.store(links.size() - 1, std::memory_order_relaxed);
		} else {
			size_t last = last_on.load(std::memory_order_relaxed);
			passed = last == ~(size_t)0? 0 : last + 1; // Put on no source or another from outside: passed up to the one it was last on, and none before it was on one, whose cursors at 0 would be learned as empty sources.
		}
		for (size_t index = 0; index < passed; index++) {
			ma_uint64 cursor = 0;
			if (length_of(index).load(std::memory_order_relaxed) == unknown && ma_data_source_get_cursor_in_pcm_frames(links[index].first, &cursor) == MA_SUCCESS) length_of(index).store(cursor, std::memory_order_relaxed); // Passed, so as long as it reached, nothing for an empty one.
		}
	}
	bool endless = false; // The last source links back into the chain, as one set as its own next does, so the chain never ends.
	bool read_through = false; // The last read gave the chain's end.
	bool exhausted = false; // Ended by chain_view_seek(), its links unable to all play again, until a seek it makes.
	std::vector<ma_data_source*> looping_set_aside; // Sources whose own looping is off while the sound plays the chain (see chain_source()), given back after.
	~chain_view() { // Only views made in full are kept.
		for (ma_data_source* source : looping_set_aside) ma_data_source_set_looping(source, MA_TRUE);
		ma_data_source_uninit(&base);
	}
};
static ma_result chain_view_read(ma_data_source* source, void* frames_out, ma_uint64 frame_count, ma_uint64* frames_read) {
	chain_view* view = (chain_view*)source;
	if (view->exhausted) {
		if (frames_read) *frames_read = 0;
		return MA_AT_END;
	}
	bool was_on_one = ma_data_source_get_current(view->head) != nullptr;
	ma_result result = ma_data_source_read_pcm_frames(view->head, frames_out, frame_count, frames_read);
	if (result != MA_SUCCESS && result != MA_AT_END && result != MA_BUSY && decoder_finished(ma_data_source_get_current(view->head))) result = frames_read && *frames_read? MA_SUCCESS : MA_AT_END; // A ring of links that finished (see held_decoder_seek()): the chain's end.
	view->read_through = result == MA_AT_END;
	view->learn_lengths(result == MA_AT_END, was_on_one);
	return result;
}
static ma_result chain_view_seek(ma_data_source* source, ma_uint64 frame) {
	chain_view* view = (chain_view*)source;
	size_t index = 0;
	ma_uint64 offset = 0;
	for (ma_uint64 length; index + 1 < view->links.size() && (length = view->length_of(index).load(std::memory_order_relaxed)) != chain_view::unknown && frame - offset >= length; index++) offset += length; // The source the frame falls in, past empty ones, or the last.
	// A chain read to its end, as when its loop or play() starts it again, whose links from the one sought can't all play again, as one that played through a source that can't seek: exhausted, which ends it where it is, rather than playing for good only the links that can; a script's call is told the error. Not by putting the head on no source, which MiniAudio reads as the head itself when it has no next of its own, and which would undo a head's set_current().
	if (view->read_through) {
		for (size_t later = index; later < view->links.size(); later++) {
			ma_result again = start_again(view->links[later].first);
			if (again == MA_SUCCESS) continue;
			if (t_script_seek) return again;
			view->exhausted = true;
			return MA_SUCCESS;
		}
	}
	ma_result result = ma_data_source_seek_to_pcm_frame(view->links[index].first, frame - offset);
	if (result == MA_SUCCESS) {
		view->read_through = false;
		view->exhausted = false;
		ma_data_source_set_current(view->head, view->links[index].first);
		view->last_on.store(index, std::memory_order_relaxed);
	}
	return result;
}
static ma_result chain_view_get_data_format(ma_data_source* source, ma_format* format, ma_uint32* channels, ma_uint32* sample_rate, ma_channel* channel_map, size_t channel_map_capacity) { return ma_data_source_get_data_format(((chain_view*)source)->head, format, channels, sample_rate, channel_map, channel_map_capacity); } // A chain's sources all have the head's (see audio_data_source_impl::can_chain()).
static ma_result chain_view_get_cursor(ma_data_source* source, ma_uint64* cursor) {
	chain_view* view = (chain_view*)source;
	ma_data_source* current = ma_data_source_get_current(view->head);
	ma_uint64 offset = 0;
	for (size_t index = 0; index < view->links.size(); index++) {
		if (view->links[index].first == current) {
			ma_uint64 within = 0;
			ma_result result = ma_data_source_get_cursor_in_pcm_frames(current, &within);
			*cursor = saturated_sum(offset, within);
			return result;
		}
		ma_uint64 length = view->length_of(index).load(std::memory_order_relaxed);
		if (length != chain_view::unknown) offset = saturated_sum(offset, length); // One not yet known is ahead of the current source, which passing it learns.
	}
	// On no source: past the one it was last on, the last once an empty pass ended the chain, or at the start before it was on one, rather than past every source.
	offset = 0;
	size_t last = view->last_on.load(std::memory_order_relaxed);
	for (size_t index = 0; last != ~(size_t)0 && index <= last && index < view->links.size(); index++) {
		ma_uint64 length = view->length_of(index).load(std::memory_order_relaxed);
		if (length != chain_view::unknown) offset = saturated_sum(offset, length);
	}
	*cursor = offset;
	return MA_SUCCESS;
}
static ma_result chain_view_get_length(ma_data_source* source, ma_uint64* length) {
	chain_view* view = (chain_view*)source;
	*length = 0;
	if (view->endless && view->links.size() > 1) return MA_NOT_IMPLEMENTED; // A single source linked to itself has its own length.
	for (size_t index = 0; index < view->links.size(); index++) {
		ma_uint64 link_length = view->length_of(index).load(std::memory_order_relaxed);
		if (link_length == chain_view::unknown) {
			*length = 0;
			return MA_NOT_IMPLEMENTED;
		}
		*length = saturated_sum(*length, link_length);
	}
	return MA_SUCCESS;
}
static ma_data_source_vtable g_chain_view_vtable = {chain_view_read, chain_view_seek, chain_view_get_data_format, chain_view_get_cursor, chain_view_get_length, nullptr, 0}; // Looping is the view's own, which MiniAudio keeps, rather than the head's, which loops only the source it is on.
// The source a sound opening head reads: a chain_view made in view when head is in a chain, or is on another source, else head itself.
static ma_data_source* chain_source(ma_data_source* head, audio_engine* engine, unique_ptr<chain_view>& view) {
	view.reset();
	ma_data_source* start = ma_data_source_get_current(head);
	if (!start) { // On no source, as after set_current(null) or an empty pass that ended it, which reads as the chain's end: put back on itself and at its start, as a rewind does, so the first play plays the chain from the head rather than ending at once, or playing nothing from the end a pass left the head at.
		ma_data_source_set_current(head, head);
		ma_data_source_seek_to_pcm_frame(head, 0);
		start = head;
	}
	std::vector<std::pair<ma_data_source*, ma_uint64>> links;
	bool endless = false;
	for (ma_data_source* link = start; link; link = next_in_chain(link)) {
		if (std::any_of(links.begin(), links.end(), [link](const auto& known) { return known.first == link; })) {
			endless = true;
			break;
		}
		ma_uint64 length = 0;
		if (audio_data_source* wrapper = audio_data_source_get(link, engine)) { // Its length worked out, as a decoder's is only while nothing reads it.
			auto impl = dynamic_cast<audio_data_source_impl*>(wrapper);
			length = !impl || impl->whole_length_frames()? wrapper->get_length_frames() : 0; // With its whole length unknown or 0, a range with an end counts as its own length, which may run past what the source holds: unknown instead, learned once passed.
			wrapper->release();
		} else if (ma_data_source_get_length_in_pcm_frames(link, &length) != MA_SUCCESS) length = 0;
		links.emplace_back(link, length? length : chain_view::unknown); // 0 is also unknown, which an empty source is learned as once passed.
	}
	if (start == head && links.size() < 2 && !endless) return head; // No chain: read as it is. A source linked to itself is read through a view, whose seek puts it back on itself once an empty pass ended it (see next_of_self_linked()).
	view = make_unique<chain_view>();
	ma_data_source_config cfg = ma_data_source_config_init();
	cfg.vtable = &g_chain_view_vtable;
	if (ma_data_source_init(&cfg, &view->base) != MA_SUCCESS) {
		view.reset();
		return head;
	}
	view->head = head;
	view->links = std::move(links);
	view->endless = endless;
	// The sound's looping alone decides, as play() and play_looped() set a single source's own: a head's own looping looped only the source it was on, so the chain never got past it while the sound read as not looping, and a source's own looping ended its part at its loop point. Set aside while the sound plays the chain and given back after; the sources can't be changed meanwhile.
	auto set_aside = [&view](ma_data_source* source) {
		if (!ma_data_source_is_looping(source) || std::find(view->looping_set_aside.begin(), view->looping_set_aside.end(), source) != view->looping_set_aside.end()) return;
		view->looping_set_aside.push_back(source);
		ma_data_source_set_looping(source, MA_FALSE);
	};
	set_aside(head);
	for (const auto& link : view->links) set_aside(link.first);
	return &view->base;
}
static void held_group_process(ma_node* node, const float** frames_in, ma_uint32* frame_count_in, float** frames_out, ma_uint32* frame_count_out) {
	held_sound* h = held((ma_sound*)node);
	h->block_set.store(h->time_sets? h->time_sets->load() : 0);
	h->block_at.store(ma_engine_get_time_in_pcm_frames(ma_sound_get_engine((ma_sound*)node))); // As for a sound, by which a stop within the block a mixer played past counts as come (see mixer_impl::heard_until()).
	hold_rate(node);
	keep_fader_in_range((ma_sound*)node);
	give_fades((ma_sound*)node, *frame_count_out);
	take_past_fade((ma_sound*)node);
	g_ma_group_process(node, frames_in, frame_count_in, frames_out, frame_count_out);
	h->block_done.store(h->block_at.load());
}
// Gives a sound or group that was made but isn't attached to anything yet hold_rate()'s processing: a copy of MiniAudio's node vtable for its kind, whose processing holds the rate first.
static void hold_rate_of(ma_sound* s, audio_engine* engine) {
	if (audio_engine_impl* impl = dynamic_cast<audio_engine_impl*>(engine)) held(s)->time_sets = impl->time_sets; // Per engine: another engine's time set leaves this one's records alone.
	static std::mutex vtables_mutex;
	std::lock_guard<std::mutex> lock(vtables_mutex);
	ma_node_base* node = (ma_node_base*)s;
	bool group = ma_node_get_input_bus_count(node) > 0; // Sounds read their source and have no input.
	ma_node_vtable& vtable = group? g_held_group_vtable : g_held_sound_vtable;
	auto& process = group? g_ma_group_process : g_ma_sound_process;
	if (!process) {
		vtable = *node->vtable;
		process = vtable.onProcess;
		vtable.onProcess = group? held_group_process : held_sound_process;
	}
	node->vtable = &vtable;
}
ma_sound* rate_bridge_create(audio_engine* engine, unsigned int channels, unsigned int sample_rate) {
	held_sound_ptr bridge(new held_sound());
	ma_sound_group_config cfg = ma_sound_group_config_init_2(engine->get_ma_engine());
	cfg.flags = MA_SOUND_FLAG_NO_DEFAULT_ATTACHMENT | MA_SOUND_FLAG_NO_SPATIALIZATION;
	cfg.channelsIn = cfg.channelsOut = channels;
	if ((g_soundsystem_last_error = ma_sound_group_init_ex(engine->get_ma_engine(), &cfg, &*bridge)) != MA_SUCCESS) return nullptr;
	// Its input at the given rate, as a sound's source of another rate: resampled from it exactly, at a pitch of 1, rather than at a pitch of the ratio, which MiniAudio keeps to a thousandth, cut down.
	bridge->engineNode.sampleRate = sample_rate;
	if ((g_soundsystem_last_error = ma_resampler_set_rate(&bridge->engineNode.resampler, sample_rate, ma_engine_get_sample_rate(engine->get_ma_engine()))) != MA_SUCCESS) {
		ma_sound_group_uninit(&*bridge);
		return nullptr;
	}
	hold_rate_of(&*bridge, engine); // As a mixer's group, so that what is read through it is held to max_pitch_ratio with its rate counted.
	return bridge.release();
}
void rate_bridge_destroy(ma_sound* bridge) {
	ma_sound_group_uninit(bridge);
	held_sound_delete()(bridge);
}
class mixer_impl : public audio_node_impl, public virtual mixer {
	friend class audio_node_impl;
	// In miniaudio, a sound_group is really just a sound. A typical ma_sound_group_x function looks like float ma_sound_group_get_pan(const ma_sound_group* pGroup) { return ma_sound_get_pan(pGroup); }.
	// Furthermore ma_sound_group is just a typedef for ma_sound. As such, for the sake of less code and better inheritance, we will directly call the ma_sound APIs in this class even though it deals with sound groups and not sounds.
protected:
	held_sound_ptr snd;
	mixer *parent_mixer;
	sound_shape* shape;
	CScriptHandle shape_handle;
	// With a shape, the position the script set, which MiniAudio's is moved from to the shape's point nearest the listener. Kept here rather than in the shape, as one shape can be given to several sounds.
	vector3 shape_anchor = vector3(0, 0, 0);
	mutable audio_spatializer *spatializer;
	mutable mutex spatialization_params_mutex;
	audio_node_chain* node_chain;
	audio_node_chain* effects_chain;
public:
	mixer_impl(audio_engine *e, bool sound_group = true) : audio_node_impl(nullptr, e), snd(nullptr), shape(nullptr), node_chain(audio_node_chain::create(nullptr, nullptr, e)), effects_chain(nullptr), parent_mixer(nullptr), spatializer(nullptr) {
		// What the constructor made is let go of if it throws, as on running out of memory, which runs no destructor: the chain, holding the engine through its endpoint, and the group stayed alive for good, the engine and its device with them.
		bool group_made = false;
		try {
			init_sound_context();
			node_chain->set_endpoint(e->get_endpoint());
			if (sound_group) {
				snd = held_sound_ptr(new held_sound());
				// Not attached by MiniAudio, which would attach a group without a parent to the endpoint at once, while it still had MiniAudio's own processing; it is attached to its chain below.
				{
					std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
					if ((g_soundsystem_last_error = ma_sound_group_init(e->get_ma_engine(), MA_SOUND_FLAG_NO_DEFAULT_ATTACHMENT, nullptr, &*snd)) != MA_SUCCESS) throw std::runtime_error("failed to create mixer"); // Not configured, attached and played as before.
					group_made = true;
					hold_rate_of(&*snd, e);
				}
				node = (ma_node_base *)&*snd;
				set_max_distance(50);
				ma_sound_group_set_rolloff(&*snd, 0); // Our own spatializer controls attenuation.
				// With MiniAudio's attenuation linear, which a rolloff of 0 leaves at 1: its default inverse model divided 0 by 0 for a min_distance of 0, and the NaN, clamped to the maximum gain, turned the cones off and raised the sound by a maximum gain above 1.
				ma_sound_group_set_attenuation_model(&*snd, ma_attenuation_model_linear);
				ma_sound_group_set_directional_attenuation_factor(&*snd, 0); // Our spatializer also controls panning.
				attach_output_bus(0, node_chain, 0);
				play();
			}
			record_node_hold(static_cast<audio_node*>(this), node_chain); // As every node a mixer holds (see claim_node_hold()); only once made, as a constructor that throws must leave none behind, which a node made later at the same address took for its own.
			// Its group's output goes into its chain and its chain's into its parent, which no user chain or reverb3d may take (see own_output()): taken, the mixer skipped its effects, spatializer and parent, and once let go of was silent for good.
			own_output(static_cast<audio_node*>(this), static_cast<audio_node*>(this));
			own_output(node_chain, static_cast<audio_node*>(this));
		} catch (...) {
			last_error_kept kept;
			drop_node_holds(static_cast<audio_node*>(this));
			disown_output(static_cast<audio_node*>(this), static_cast<audio_node*>(this));
			disown_output(node_chain, static_cast<audio_node*>(this));
			if (group_made) {
				std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // As the destructor uninitialises it.
				ma_sound_group_uninit(&*snd);
			}
			node = nullptr;
			snd.reset();
			node_chain->release();
			throw;
		}
	}
	~mixer_impl() {
		last_error_kept kept;
		drop_node_holds(static_cast<audio_node*>(this));
		disown_output(static_cast<audio_node*>(this), static_cast<audio_node*>(this));
		disown_output(node_chain, static_cast<audio_node*>(this));
		track_shape(false);
		stop();
		unique_lock<mutex> lock(spatialization_params_mutex);
		if (spatializer) {
			spatializer->forget_mixer(); // A spatializer the script kept must not read this mixer once it is gone.
			try {
				node_chain->remove_node(spatializer);
			} catch (...) {} // Out of memory rewiring around it: left in the chain, which goes with this mixer, rather than the program ended from a destructor.
			spatializer->release();
		}
		if (node_chain)
			node_chain->release();
		if (effects_chain)
			effects_chain->release();
		if (parent_mixer)
			parent_mixer->release();
		if (shape) shape->release();
		if (snd) { std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); ma_sound_group_uninit(&*snd); } // a sound group is a graph node: its uninit edits the endpoint's input list
	}
	audio_spatializer* get_spatializer() const {
		if (!spatializer) {
			audio_spatializer* made = audio_spatializer::create(const_cast<mixer_impl*>(this), get_engine());
			try {
				record_node_hold(static_cast<const audio_node*>(this), made); // Held by this mixer too, which a script can take out of internal_node_chain.
				// After the effects chain, which runs first wherever it is made, so that a mixer's effects are positioned with it rather than applied to it once positioned, whichever was made first; a chain the script took out of internal_node_chain leaves the spatializer first.
				if (!(effects_chain && node_chain->add_node(made, effects_chain)) && !node_chain->add_node(made)) { // Refused, as where the graph is too deep for one more node: not published, rather than a spatializer outside the chain taking components that process nothing.
					last_error_kept kept;
					drop_node_hold(static_cast<const audio_node*>(this), made);
					made->forget_mixer();
					made->release();
					return nullptr;
				}
			} catch (...) { // As on running out of memory: not kept by this mixer, which forgets it rather than leaving it tracked and its engine held for good.
				last_error_kept kept;
				drop_node_hold(static_cast<const audio_node*>(this), made);
				made->forget_mixer();
				node_chain->remove_node(made);
				made->release();
				throw;
			}
			// Published once made, as the loop check reads it from other threads (see get_reverb3d_sent_to()), which must not see the pointer before what it points to.
			reinterpret_cast<std::atomic<audio_spatializer*>&>(spatializer).store(made, std::memory_order_release);
		}
		return spatializer;
	}
	// Runs f on the spatializer, made for it if none was: one made for a change the graph was too deep for, as a panner refused, is taken off again, rather than left empty in the chain, taking depth and processing for nothing.
	// A change of components is undone should the graph be too deep for it, under the spatializer's chain lock (see spatializer_change()); a reverb3d change (components false) isn't run under that lock, as it takes the topology lock, which is taken before any chain lock: under it, it deadlocked with set_mixer() on another thread, which holds the topology lock and reads spatializers' reverb3ds under their chain locks. It keeps the old reverb3d itself on any refusal and changes no component, so there is nothing to undo.
	template <class F> void with_spatializer(F f, bool components = true) {
		const bool had = made_spatializer() != nullptr;
		audio_spatializer* s = get_spatializer();
		if (!s) return; // None to be made, its refusal set.
		g_soundsystem_last_error = MA_SUCCESS;
		if (components) spatializer_change(s, f); // A component added before another was refused taken out again, as for an hrtf switch on a spatializer without components.
		else f(s);
		if (g_soundsystem_last_error == MA_SUCCESS) return;
		last_error_kept kept;
		if (!had) let_go_of_spatializer(); // Any refusal, as a reverb3d's loop: kept, it stayed empty in the chain.
	}
	// Takes the spatializer off this mixer or sound, as closing a sound does and a refused positioning does with the one it made.
	void let_go_of_spatializer() {
		if (!spatializer) return;
		// Not under this sound's lock, which no chain's lock is taken inside: forgetting the mixer takes the spatializer's, and taking it out of the chain rewires the chains around it, and each of these, like letting go of the spatializer itself, can let go of the last reference to a mixer, such as one a reverb3d made or one the script pointed a chain at. A mixer's destructor takes g_shaped_mixers_mutex, which a listener's move holds while it waits for this sound's lock.
		// The spatializer forgets this sound before the sound lets go of it, so that it stops asking the sound for its parameters first.
		audio_spatializer *forgotten = spatializer;
		forgotten->forget_mixer();
		{
			std::lock_guard<std::recursive_mutex> topology(g_audio_topology_mutex); // A loop check walking mixers reads this spatializer (see mixer_reaches()).
			unique_lock<mutex> lock(spatialization_params_mutex);
			spatializer = nullptr;
		}
		try {
			node_chain->remove_node(forgotten);
		} catch (...) {} // Out of memory rewiring around it: left in the chain, which this sound still holds, rather than thrown out of close() before the sound is off the graph, which a destructor's close() then left attached as its parts were freed.
		drop_node_hold(static_cast<audio_node*>(this), forgotten);
		forgotten->release();
	}
	// The spatializer if one was made, for reading a setting: get_spatializer() made one, putting a node into the chain to be processed and tracked, for a value a new one starts with anyway.
	audio_spatializer* made_spatializer() const { return reinterpret_cast<const std::atomic<audio_spatializer*>&>(spatializer).load(std::memory_order_acquire); }
	inline void duplicate() override { audio_node_impl::duplicate(); }
	inline void release() override { audio_node_impl::release(); }
	bool set_mixer(mixer *mix) override {
		if (mix && mix->get_engine() != get_engine()) { // Another engine's mixer is in that engine's graph, which would play this one's sound.
			g_soundsystem_last_error = MA_INVALID_ARGS; // As the other cross-engine refusals give.
			return false;
		}
		mixer* old;
		{
			std::lock_guard<std::recursive_mutex> topology(g_audio_topology_mutex);
			if (mix == parent_mixer)
				return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // Already where it was asked to go.
			// Not into itself, nor into a mixer that already goes into this one, through parents or a reverb3d's send: that loop never reaches the engine, and its references to each other keep it all alive.
			if (mix && mixer_reaches(mix, [this](mixer* m) { return m == static_cast<mixer*>(this); })) {
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return false;
			}
			audio_node *target = mix? mix : get_engine()->get_endpoint();
			// Held by this mixer too, not only through the chain, whose endpoint the rewiring below lets go of and a script can change through internal_node_chain. Recorded first, unchecked, as the chain's claim on it below refuses one that holds this mixer, and dropped again if the chain doesn't go there: recorded after, running out of memory left the reference taken and the old parent in place with the chain already at the new one.
			record_node_hold(static_cast<audio_node*>(this), mix);
			try {
				node_chain->set_endpoint(target);
			} catch (...) {
				drop_node_hold(static_cast<audio_node*>(this), mix);
				throw;
			}
			if (node_chain->get_endpoint() != target) { // It couldn't attach, as to a node without an input, which leaves this where it was.
				drop_node_hold(static_cast<audio_node*>(this), mix);
				return false;
			}
			if (mix) mix->duplicate();
			old = parent_mixer;
			parent_mixer = mix;
			drop_node_hold(static_cast<audio_node*>(this), old);
		}
		if (old) old->release(); // After the topology lock: it can be the last reference.
		return true;
	}
	mixer *get_mixer() const override { return parent_mixer; }
	void set_3d_panner(int panner_id) override {
		if (!audio_panner_exists(panner_id)) { // Refused before a spatializer is made for it, which the refusal left in the chain.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		with_spatializer([panner_id](audio_spatializer* s) { s->set_panner_by_id(panner_id); });
	}
	int get_3d_panner() const override { audio_spatializer* made = made_spatializer(); return made? made->get_current_panner_id() : -1; }
	void set_3d_attenuator(int attenuator_id) override {
		if (!audio_attenuator_exists(attenuator_id)) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		with_spatializer([attenuator_id](audio_spatializer* s) { s->set_attenuator_by_id(attenuator_id); });
	}
	int get_3d_attenuator() const override { audio_spatializer* made = made_spatializer(); return made? made->get_current_attenuator_id() : -1; }
	int get_preferred_3d_panner() const override { audio_spatializer* made = made_spatializer(); return made? made->get_preferred_panner_id() : -1; }
	int get_preferred_3d_attenuator() const override { audio_spatializer* made = made_spatializer(); return made? made->get_preferred_attenuator_id() : -1; }
	void set_hrtf(bool enabled) override {
		with_spatializer([enabled](audio_spatializer* s) {
			s->set_panner_by_id(enabled? g_audio_hrtf_panner : g_audio_basic_panner);
			const ma_result panner_result = g_soundsystem_last_error;
			s->set_attenuator_by_id(enabled? g_audio_hrtf_attenuator : g_audio_basic_attenuator);
			if (panner_result != MA_SUCCESS) g_soundsystem_last_error = panner_result; // The panner's refusal kept over the attenuator's success, so that the switch is undone rather than read as done half way.
		});
	}
	bool get_hrtf() const override { return get_3d_panner() == g_audio_hrtf_panner && get_3d_attenuator() == g_audio_hrtf_attenuator; } // The components in use, rather than those asked for: one that couldn't be made, as for an engine that isn't stereo, falls back to the basic one, which read as HRTF though none was heard.
	bool set_shape(CScriptHandle new_shape) override {
		// A type no shape is made from leaves the old shape in place.
		int ot = new_shape.GetTypeId() & ~asTYPEID_OBJHANDLE;
		if (new_shape.GetRef() && !g_sound_shape_setup_callbacks.contains(ot)) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Said nothing, as the setup giving none below didn't.
		// The position the script set, kept with the old shape; MiniAudio's is the one the shape moved to its edge.
		vector3 position = get_position_3d();
		// release old shape, swapped out under the lock the audio thread reads the shape under, through get_spatialization_parameters().
		sound_shape* old_shape;
		{
			unique_lock<mutex> lock(spatialization_params_mutex);
			old_shape = shape;
			shape = nullptr;
		}
		shape_handle = CScriptHandle();
		if (old_shape) old_shape->release();
		// Without a shape, back at the position the script set.
		auto unshaped = [&]() {
			track_shape(false);
			if (snd && get_spatialization_enabled()) set_position_3d(position.GetX(), position.GetY(), position.GetZ());
			else if (snd) { // Back at the script's position without spatializing it, rather than left at the shape's point, which the position read and the sound played from once spatialized.
				unique_lock<mutex> lock(spatialization_params_mutex);
				ma_sound_set_position(&*snd, position.GetX(), position.GetY(), position.GetZ());
			}
		};
		if (!new_shape.GetRef()) { // A null shape clears it, which isn't a shape set, as documented.
			unshaped();
			g_soundsystem_last_error = MA_SUCCESS; // As a call that succeeded reads, rather than an earlier refusal.
			return false;
		}
		sound_shape* new_shape_obj = g_sound_shape_setup_callbacks[ot](this, &new_shape);
		if (!new_shape_obj) { // The old shape already let go of, as for a null one: left at its point, the sound played from where no shape was any more.
			unshaped();
			return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		}
		new_shape_obj->set_position(position);
		try {
			track_shape(true); // Before the shape is in place: an insert that ran out of memory left it in place, with no listener's move placing the mixer in it again.
		} catch (...) { // Without a shape, at the position the script set, as for a null one.
			new_shape_obj->release();
			if (snd) {
				unique_lock<mutex> lock(spatialization_params_mutex);
				ma_sound_set_position(&*snd, position.GetX(), position.GetY(), position.GetZ());
			}
			throw;
		}
		{
			unique_lock<mutex> lock(spatialization_params_mutex);
			shape = new_shape_obj;
			shape_anchor = position;
		}
		shape_handle = new_shape;
		g_soundsystem_last_error = MA_SUCCESS;
		if (snd && get_spatialization_enabled()) set_position_3d(position.GetX(), position.GetY(), position.GetZ()); // Applied now rather than at the next set_position_3d(), for a sound already placed, which set_position_3d() would otherwise make spatialized.
		return true;
	}
	CScriptHandle get_shape() const override {
		if (!shape) return CScriptHandle();
		return shape_handle;
	}
	sound_shape* get_shape_object() const override { return shape; }
	// Clearing a reverb without a spatializer has nothing to clear, rather than making one for it, as reading the settings doesn't (see made_spatializer()).
	// What the spatializer refuses, refused before one is made for it, which the refusal left in the chain: a placement that doesn't exist and a reverb3d of another engine. A loop is left to the spatializer, which checks it under the topology lock.
	bool reverb3d_takeable(reverb3d* verb, audio_spatializer_reverb3d_placement placement) const {
		if ((placement == prepan || placement == postpan || placement == postattenuate) && (!verb || verb->get_engine() == get_engine())) return true;
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	void set_reverb3d(reverb3d* verb) override { if (reverb3d_takeable(verb, postpan) && (verb || made_spatializer())) with_spatializer([verb](audio_spatializer* s) { s->set_reverb3d(verb); }, false); }
	void set_reverb3d_at(reverb3d* verb, audio_spatializer_reverb3d_placement placement) override { if (reverb3d_takeable(verb, placement) && (verb || made_spatializer())) with_spatializer([verb, placement](audio_spatializer* s) { s->set_reverb3d(verb, placement); }, false); }
	reverb3d* get_reverb3d() const override { audio_spatializer* made = made_spatializer(); return made? made->get_reverb3d() : nullptr; }
	reverb3d* get_reverb3d_sent_to() const override { // Read by the loop check of another thread, under the topology lock, which close() clears this under (see get_spatializer()).
		audio_spatializer* sending = reinterpret_cast<std::atomic<audio_spatializer*>&>(spatializer).load(std::memory_order_acquire);
		return sending? sending->get_reverb3d() : nullptr;
	}
	audio_node* get_reverb3d_attachment() const override { audio_spatializer* made = made_spatializer(); return made? made->get_reverb3d_attachment() : nullptr; }
	audio_spatializer_reverb3d_placement get_reverb3d_placement() const override { audio_spatializer* made = made_spatializer(); return made? made->get_reverb3d_placement() : postpan; }
	audio_node_chain* get_effects_chain() override {
		if (!effects_chain) {
			// Kept only once it is in the chain: kept before, a throw, as on running out of memory, or a refused add left every later call giving a chain nothing reads, its effects never heard.
			audio_node_chain* made = audio_node_chain::create(nullptr, nullptr, get_engine());
			bool added = false;
			try {
				record_node_hold(static_cast<audio_node*>(this), made);
				added = node_chain->add_node(made); // First, before the spatializer: see get_spatializer().
			} catch (...) {
				last_error_kept kept;
				drop_node_hold(static_cast<audio_node*>(this), made);
				made->release();
				throw;
			}
			if (!added) {
				drop_node_hold(static_cast<audio_node*>(this), made);
				made->release();
				return nullptr;
			}
			effects_chain = made;
		}
		return effects_chain;
	}
	audio_node_chain* get_internal_node_chain() override { return node_chain; }
	// The cone and the gain range the script set, which NVGT's attenuators apply with the distance's volume, clamping the two together once (see get_cone_volume()). MiniAudio's own are left at their defaults, which apply nothing: it applied the cone's volume clamped to the gain range, smoothed, and the attenuators clamping again applied max_gain twice, while dividing MiniAudio's part back out couldn't follow its smoothing.
	cone_snapshot cone;
	std::atomic<float> min_gain{0}, max_gain{1};
	void reset_cone_and_gain_range() { cone.set(6.283185f, 6.283185f, 0); min_gain = 0; max_gain = 1; } // MiniAudio's defaults, which a newly made sound had.
	bool last_parameters_valid = false; // What get_spatialization_parameters() last answered; only the audio thread reads and writes it.
	bool get_spatialization_parameters(audio_spatialization_parameters& params) override {
		// The audio thread mustn't wait for the lock, which a script thread holds briefly, as set_position_3d() does at each call. While it is busy the spatializer keeps the parameters it was last given, which params still holds, rather than playing that block unattenuated and unpanned, as answering that there were none did.
		if (!spatialization_params_mutex.try_lock()) return last_parameters_valid;
		// Checked under the lock a sound's loads hand snd over and close() lets go of the spatializer under; without a spatializer there is no rolloff to give, and get_spatializer() would make one, which the audio thread mustn't.
		if (!snd || !spatializer || !get_spatialization_enabled()) {
			if (snd) { // Where it then plays as at, for a reverb's send.
				vector3 listener_pos = get_engine()->get_listener_position(get_listener());
				params.listener_x = listener_pos.GetX();
				params.listener_y = listener_pos.GetY();
				params.listener_z = listener_pos.GetZ();
			}
			spatialization_params_mutex.unlock();
			return last_parameters_valid = false;
		}
		vector3 listener_pos = get_engine()->get_listener_position(get_listener()), listener_dir = get_direction_to_listener();
		ma_vec3f pos = ma_sound_get_position(&*snd); // Where the sound plays from, which the distance and direction above are from too: a shaped sound's get_position_3d() is the position the script set, not the shape's point it plays from.
		params.listener_x = listener_pos.GetX();
		params.listener_y = listener_pos.GetY();
		params.listener_z = listener_pos.GetZ();
		params.listener_direction_x = listener_dir.GetX() * -1;
		params.listener_direction_y = listener_dir.GetY() * -1;
		params.listener_direction_z = listener_dir.GetZ() * -1;
		params.listener_distance = get_distance_to_listener();
		params.sound_x = pos.x;
		params.sound_y = pos.y;
		params.sound_z = pos.z;
		params.min_distance = get_min_distance();
		params.max_distance = get_max_distance();
		params.min_volume = get_min_gain();
		params.max_volume = get_max_gain();
		params.rolloff = spatializer->get_rolloff();
		params.cone_volume = get_cone_volume();
		params.distance_model = linear;
		params.attenuator = spatializer->get_current_attenuator_id();
		spatialization_params_mutex.unlock();
		return last_parameters_valid = true;
	}
	// The gain MiniAudio's spatializer gives the sound for its cone and its listener's, worked out as ma_spatializer_process_pcm_frames() does with the listener it uses, before it clamps that to the minimum and maximum gain.
	float get_cone_volume() const {
		ma_engine* e = get_engine()->get_ma_engine();
		ma_uint32 listener = ma_sound_get_listener_index(&*snd);
		if (listener >= ma_engine_get_listener_count(e)) return 1;
		float listener_inner, listener_outer, listener_outer_gain;
		get_engine()->get_listener_cone(listener, &listener_inner, &listener_outer, &listener_outer_gain);
		const ma_spatializer_listener* l = &e->listeners[listener];
		double position[3], facing[3];
		if (!sound_relative_position(&*snd, position, facing)) return 1;
		// The sound's direction, relative to the listener, in the frame of its position, of unit length: angular_gain() compares a dot product with the cone's angles, so that a direction set longer or shorter than 1 widened or narrowed the cone, as in MiniAudio's own spatializer, which NVGT's attenuators stand in for.
		const double facing_length = sqrt(facing[0] * facing[0] + facing[1] * facing[1] + facing[2] * facing[2]), unit = facing_length > 0? facing_length : 1;
		ma_vec3f direction{(float)(facing[0] / unit), (float)(facing[1] / unit), (float)(facing[2] / unit)};
		double distance = sqrt(position[0] * position[0] + position[1] * position[1] + position[2] * position[2]);
		if (!(distance > 0.001)) return 1; // As MiniAudio, which has no direction to the listener then.
		ma_vec3f to_sound{(float)(position[0] / distance), (float)(position[1] / distance), (float)(position[2] / distance)}, from_sound{-to_sound.x, -to_sound.y, -to_sound.z};
		float cone_inner, cone_outer, cone_outer_gain;
		cone.get(cone_inner, cone_outer, cone_outer_gain);
		float gain = angular_gain(direction, from_sound, cone_inner, cone_outer, cone_outer_gain);
		if (listener_inner < 6.283185f) gain *= angular_gain(l->config.handedness == ma_handedness_right? ma_vec3f{0, 0, -1} : ma_vec3f{0, 0, 1}, to_sound, listener_inner, listener_outer, listener_outer_gain);
		return gain;
	}
	// MiniAudio's ma_calculate_angular_gain(), which it keeps to itself.
	static float angular_gain(ma_vec3f a, ma_vec3f b, float inner_radians, float outer_radians, float outer_gain) {
		if (inner_radians >= 6.283185f) return 1;
		float cutoff_inner = (float)cos(inner_radians * 0.5f), cutoff_outer = (float)cos(outer_radians * 0.5f), d = a.x * b.x + a.y * b.y + a.z * b.z;
		if (d > cutoff_inner) return 1;
		if (d > cutoff_outer) {
			float t = (d - cutoff_outer) / (cutoff_inner - cutoff_outer);
			return outer_gain * (1 - t) + t;
		}
		return outer_gain;
	}
	bool fade_from_stop = false; // The fade is one a stop with a fade set, as pause_fade() does, rather than one the script set since.
	// Decibels to the linear volumes MiniAudio fades between, on an engine with PERCENTAGE_ATTRIBUTES; FLT_MAX starts from the current volume.
	void fade_volumes_to_linear(float &start_volume, float &end_volume) const {
		if (start_volume == FLT_MAX) start_volume = -1; // On every engine, as documented.
		else if (get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES) start_volume = start_volume == -INFINITY? 0 : ma_volume_db_to_linear(start_volume < -100? -100 : start_volume); // No lower than -100 dB, as volumes are set and read; minus infinity silence, as a volume is (see set_volume()).
		if (!(get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES)) return;
		end_volume = end_volume == -INFINITY? 0 : ma_volume_db_to_linear(end_volume < -100? -100 : end_volume);
	}
	// MiniAudio keeps a sound or group stopped once its scheduled stop has come, and its fade where the stop left it, until both are cleared, so starting it clears them then. With pending, a stop still to come is cleared too, as one pause_fade() scheduled. The fade is cleared only when that stop set it, so a fade the script set since, such as one to fade back in, is kept.
	void clear_stop_for_restart(bool pending = false) {
		ma_uint64 stop_time = ma_node_get_state_time(&*snd, ma_node_state_stopped);
		if (stop_time == ~(ma_uint64)0) return;
		if (!pending && stop_time > heard_until()) return;
		ma_sound_reset_stop_time(&*snd);
		reset_stop_fade();
	}
	// The engine's time up to which the sound has been played, by which a stop has come: while the audio thread processes a block, the engine's time is that block's start, but a sound processed in it already played to its end, so that a stop within it came, MiniAudio stopping the sound there, though it read as still to come: play() then left it, and the sound didn't play, and a later stop played it again. A race of the few instructions between reading this and acting on it remains.
	ma_uint64 heard_until() const {
		const ma_uint64 now = ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(&*snd)), block = current_block(now);
		return block != ~(ma_uint64)0? block + SOUNDSYSTEM_FRAMESIZE : now;
	}
	// The block the sound was last processed in when that is the one under way at now, or the next should the audio thread have moved on: an older one, or one from before the engine's time was set back, which lies ahead of it, says nothing of the block under way. ~0 for none.
	ma_uint64 current_block(ma_uint64 now) const {
		const ma_uint64 sets = held(&*snd)->time_sets? held(&*snd)->time_sets->load() : 0, block = held(&*snd)->block_at.load();
		if (held(&*snd)->block_set.load() != sets) return ~(ma_uint64)0;
		return block != ~(ma_uint64)0 && block >= now && now <= ~(ma_uint64)0 - 2 * SOUNDSYSTEM_FRAMESIZE && block <= now + SOUNDSYSTEM_FRAMESIZE? block : ~(ma_uint64)0;
	}
	// Schedules a fade from volume_beg to volume_end over length frames, beginning at the engine's time at, which the sound gives MiniAudio when that time comes (see held_sound::fade_at), replacing one scheduled before.
	void defer_fade(float volume_beg, float volume_end, ma_uint64 length, ma_uint64 at) {
		held_sound* h = held(&*snd);
		h->lock_fade();
		h->fade_beg = volume_beg;
		h->fade_end = volume_end;
		h->fade_length = length;
		h->fade_at = at;
		if (h->fade_given) h->given_stale = true; // Given to MiniAudio in the block under way but replaced: removed if MiniAudio didn't take it (see take_back_fade()).
		h->fade_given = false;
		h->fade_pending.store(true, std::memory_order_release);
		h->unlock_fade();
	}
	// Sets a fade to begin at once, as ma_sound_set_fade_in_pcm_frames() does, given to MiniAudio by the audio thread at its next block (see held_sound::now_pending).
	void set_fade_now(float volume_beg, float volume_end, ma_uint64 length) {
		held_sound* h = held(&*snd);
		h->lock_fade();
		h->now_beg = volume_beg;
		h->now_end = volume_end;
		h->now_length = length;
		h->now_pending.store(true, std::memory_order_release);
		h->unlock_fade();
	}
	// Drops a fade scheduled ahead that hasn't begun, which left the sound's fader as it was: whether there was one.
	bool drop_deferred_fade() {
		if (!snd) return false;
		held_sound* h = held(&*snd);
		h->lock_fade();
		bool dropped = h->fade_at != ~(ma_uint64)0 && !h->fade_given; // One given to MiniAudio in the block under way may have begun.
		// One given to MiniAudio that it hasn't taken is removed there, before a fade the caller sets, if it does, is given: left, MiniAudio took it once it had frames, untracked. The audio thread removes it (see take_back_fade()), as only that thread writes MiniAudio's fade settings.
		if (h->fade_given) h->given_stale = true;
		h->fade_at = ~(ma_uint64)0;
		h->fade_given = false;
		h->fade_pending.store(false, std::memory_order_relaxed);
		h->unlock_fade();
		return dropped;
	}
	// Undoes the fade a stop with a fade set, as pause_fade()'s, putting the sound back at full volume, unless that fade was still waiting for its time, which left the fader at whatever fade the script set.
	void reset_stop_fade() {
		if (fade_from_stop && !drop_deferred_fade()) set_fade_now(0, 1, 0); // As ma_sound_reset_fade() sets it.
		fade_from_stop = false;
	}
	// A call on a sound with nothing loaded, refused with MA_INVALID_OPERATION, as a decoder's or encoder's with nothing open: it said nothing.
	static bool nothing_loaded() { return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; }
	bool play(bool reset_loop_state = true) override {
		if (snd == nullptr)
			return nothing_loaded();
		if (reset_loop_state)
			ma_sound_set_looping(&*snd, MA_FALSE);
		clear_stop_for_restart();
		script_seek told; // MiniAudio seeks a sound at its end to its start here.
		return (g_soundsystem_last_error = ma_sound_start(&*snd)) == MA_SUCCESS;
	}
	bool play_looped() override {
		if (snd == nullptr)
			return nothing_loaded();
		ma_sound_set_looping(&*snd, true);
		clear_stop_for_restart();
		script_seek told; // As in play().
		return (g_soundsystem_last_error = ma_sound_start(&*snd)) == MA_SUCCESS;
	}
	ma_sound *get_ma_sound() const override { return &*snd; }
	audio_engine *get_engine() const override { return engine; }
	bool stop() override { return snd ? (g_soundsystem_last_error = ma_sound_stop(&*snd)) == MA_SUCCESS : nothing_loaded(); }
	void set_volume(float volume) override {
		if (!snd) return;
		const bool db = get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES;
		if (std::isnan(volume) || !db && !std::isfinite(volume)) { // NaN, or a linear gain of infinity, refused as finite_values() refuses them.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		const bool silence = db && volume == -INFINITY;
		if (db && volume < -100) volume = -100; // As it reads back (see readable_db()): below, a volume set read back louder than it was set, so that a loop fading down to a lower one never ended.
		float linear = db? (silence? 0 : ma_volume_db_to_linear(volume)) : volume; // Minus infinity a gain of exactly 0, which reads back -100 dB (see readable_db()).
		if (playable_volumes({linear}))
			ma_sound_set_volume(&*snd, linear);
	}
	float get_volume() const override { return snd ? (get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES ? readable_db(ma_sound_get_volume(&*snd)) : ma_sound_get_volume(&*snd)) : NAN; }
	// A linear volume in decibels no lower than -100, as sound_master_volume reads: a volume of 0, as a pause_fade() ends at or a setting of -1000 dB underflows to, read -inf, which a script adding to it then had refused.
	static float readable_db(float linear) {
		const float db = ma_volume_linear_to_db(linear);
		return db >= -100? db : -100;
	}
	void set_pan(float pan) override {
		if (!snd) return;
		if (std::isnan(pan)) { // MiniAudio's clamp turns NaN into 1, all the way right. An infinite pan is all the way to its side, as it always was (6e258565 refused it).
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		ma_sound_set_pan(&*snd, get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES ? pan_db_to_linear(pan) : pan);
	}
	float get_pan() const override {
		return snd ? (get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES ? pan_linear_to_db(ma_sound_get_pan(&*snd)) : ma_sound_get_pan(&*snd)) : NAN;
	}
	void set_pan_mode(ma_pan_mode mode) override {
		if (mode != ma_pan_mode_balance && mode != ma_pan_mode_pan) { // Kept and read back otherwise.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		if (snd)
			ma_sound_set_pan_mode(&*snd, mode);
	}
	ma_pan_mode get_pan_mode() const override {
		return snd ? ma_sound_get_pan_mode(&*snd) : ma_pan_mode_balance;
	}
	void set_pitch(float pitch) override {
		if (!snd || !finite_values({pitch})) return;
		float ratio = get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES ? pitch / 100.0f : pitch;
		if (ratio <= 0) { // MiniAudio ignores it, keeping the pitch the sound had.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		held(&*snd)->requested_pitch.store(ratio);
		held(&*snd)->pitch.store(std::clamp(ratio, min_pitch_ratio, max_pitch_ratio)); // MiniAudio is given it held, by hold_rate().
	}
	float get_pitch() const override {
		if (!snd) return NAN;
		float pitch = held(&*snd)->pitch.load(); // The one set, rather than the one MiniAudio was given (see hold_rate()).
		const float requested = held(&*snd)->requested_pitch.load();
		if (std::clamp(requested, min_pitch_ratio, max_pitch_ratio) == pitch) pitch = requested; // As set, past the hold too, unless the pitch was changed since by other means.
		return get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES ? pitch * 100 : pitch;
	}
	void set_spatialization_enabled(bool enabled) override {
		if (!snd) return;
		ma_sound_set_spatialization_enabled(&*snd, enabled);
		if (!enabled) return;
		// With the default panner and attenuator unless the sound has its own, as set_position_3d() gives them: spatialization turned on by hand, as after a load, which lets go of them, left the sound placed but neither panned nor attenuated.
		const bool had = made_spatializer() != nullptr;
		g_soundsystem_last_error = MA_SUCCESS;
		audio_spatializer* s = get_spatializer();
		if (s) spatializer_change(s, [](audio_spatializer* sp) { sp->use_default_components(); }); // Undone should the graph be too deep for it, on one made earlier, as for rolloff: the panner it took before the attenuator was refused taken out again.
		if (!s || g_soundsystem_last_error == MA_TOO_BIG) { // Refused where the graph is too deep: positioned all or not at all, rather than panned and never attenuated, playing at full volume however far.
			last_error_kept kept;
			if (s && !had) let_go_of_spatializer();
			ma_sound_set_spatialization_enabled(&*snd, false);
			return;
		}
		place_in_shape(); // A shaped sound isn't placed while not spatialized, as a listener moves or the sound loads anew: placed in its shape once it is, rather than played from where it was last placed or from the origin.
	}
	bool get_spatialization_enabled() const override {
		if (snd)
			return ma_sound_is_spatialization_enabled(&*snd);
		return false;
	}
	// MiniAudio ignores a listener the engine doesn't have, which is refused here, and MA_LISTENER_INDEX_CLOSEST too, which unpins the sound so that it follows the closest listener, and is set directly; a sound starts pinned to listener 0.
	void set_pinned_listener(unsigned int index) override {
		if (!snd) return;
		if (index == MA_LISTENER_INDEX_CLOSEST) reinterpret_cast<std::atomic<ma_uint32>*>(&snd->engineNode.pinnedListenerIndex)->store(index, std::memory_order_release); // As MiniAudio stores it.
		else if (index < ma_engine_get_listener_count(ma_sound_get_engine(&*snd))) ma_sound_set_pinned_listener_index(&*snd, index);
		else {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		place_in_shape(); // In its shape as the listener it follows now hears it, rather than as the last one did until a listener moved.
	}
	unsigned int get_pinned_listener() const override {
		return snd ? ma_sound_get_pinned_listener_index(&*snd) : 0;
	}
	unsigned int get_listener() const override {
		return snd ? ma_sound_get_listener_index(&*snd) : 0;
	}
	vector3 get_direction_to_listener() const override {
		if (!snd)
			return vector3();
		double relative[3];
		if (!sound_relative_position(&*snd, relative)) return vector3(0, 0, -1); // As MiniAudio's ma_sound_get_direction_to_listener() without an engine.
		double length = sqrt(relative[0] * relative[0] + relative[1] * relative[1] + relative[2] * relative[2]);
		if (length == 0) return vector3(0, 0, 0);
		return vector3(-relative[0] / length, -relative[1] / length, -relative[2] / length);
	}
	float get_distance_to_listener() const override { return snd && get_spatialization_enabled()? ma_sound_get_distance_to_listener(&*snd) : 0.0; }
	void set_position_3d(float x, float y, float z) override {
		if (!snd || !finite_values({x, y, z})) // A NaN or infinite position or direction poisons what positions it, for good.
			return;
		set_spatialization_enabled(true); // With the default panner and attenuator, the first time.
		if (!ma_sound_is_spatialization_enabled(&*snd)) return; // Refused, as where the graph is too deep for them: not moved either, keeping what it had.
		unique_lock<mutex> lock(spatialization_params_mutex); // Which a listener's move places a shaped sound under.
		if (shape) {
			shape_anchor = vector3(x, y, z);
			place_in_shape_locked();
		} else ma_sound_set_position(&*snd, x, y, z);
	}
	// Under spatialization_params_mutex, with snd and shape set: plays the sound from the shape's point nearest the listener, or from the listener within the shape. A sound positioned relative to the listener has its shape in the listener's space, where the listener is at the origin: tested against the listener's place in the world, and played from it as an offset from the listener, a shape attached to the listener moved with it through the world.
	void place_in_shape_locked() {
		vector3 pos = shape_anchor, listener = ma_sound_get_positioning(&*snd) == ma_positioning_relative? vector3(0, 0, 0) : get_engine()->get_listener_position(get_listener());
		if (shape->contains(listener, pos)) pos = listener;
		if (!std::isfinite(pos.GetX()) || !std::isfinite(pos.GetY()) || !std::isfinite(pos.GetZ())) pos = shape_anchor; // A box of infinite ranges, or of a shape's closest point worked out with them, has no such point: at the position the script set, rather than one no setter takes, which made the sound NaN.
		ma_sound_set_position(&*snd, pos.GetX(), pos.GetY(), pos.GetZ());
	}
	// After a listener of this mixer's engine moved, on the thread that moved it.
	void place_in_shape() {
		unique_lock<mutex> lock(spatialization_params_mutex);
		if (snd && shape && ma_sound_is_spatialization_enabled(&*snd)) place_in_shape_locked();
	}
	// Whether a listener's move places this mixer again; taken out first by its destructors, before anything they free.
	void track_shape(bool shaped) {
		std::lock_guard<std::mutex> lock(g_shaped_mixers_mutex);
		if (shaped) g_shaped_mixers.insert(this);
		else g_shaped_mixers.erase(this);
	}
	void set_position_3d_vector(const vector3& position) override { set_position_3d(position.GetX(), position.GetY(), position.GetZ()); }
	vector3 get_position_3d() const override {
		if (!snd)
			return vector3();
		std::lock_guard<std::mutex> lock(spatialization_params_mutex); // Which the shape and its anchor are changed under, as by a listener moving on another thread.
		if (shape) return shape_anchor; // The position the script set, as MiniAudio's may have been moved by the shape.
		const auto pos = ma_sound_get_position(&*snd);
		return vector3(pos.x, pos.y, pos.z);
	}
	void set_direction(float x, float y, float z) override {
		if (!snd) return;
		if (std::isnan(x) || std::isnan(y) || std::isnan(z)) { // Infinite components are taken, as they always were: only the cone reads a sound's direction, whose gain is then the outer one, or 1 with no cone (f453eb18 refused them).
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		const float squared = x * x + y * y + z * z;
		if (!(squared > 0)) { // No direction, which put the sound at its cone's outer gain wherever the listener was: refused as a listener's is.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		return ma_sound_set_direction(&*snd, x, y, z);
	}
	void set_direction_vector(const vector3& direction) override { set_direction(direction.GetX(), direction.GetY(), direction.GetZ()); }
	vector3 get_direction() const override {
		if (!snd)
			return vector3();
		const auto dir = ma_sound_get_direction(&*snd);
		return vector3(dir.x, dir.y, dir.z);
	}
	void set_velocity(float x, float y, float z) override {
		if (!snd || !finite_values({x, y, z}))
			return;
		return ma_sound_set_velocity(&*snd, x, y, z);
	}
	void set_velocity_vector(const vector3& velocity) override { set_velocity(velocity.GetX(), velocity.GetY(), velocity.GetZ()); }
	vector3 get_velocity() const override {
		if (!snd)
			return vector3();
		const auto vel = ma_sound_get_velocity(&*snd);
		return vector3(vel.x, vel.y, vel.z);
	}
	void set_positioning(ma_positioning positioning) override {
		if (positioning != ma_positioning_absolute && positioning != ma_positioning_relative) { // As set_pan_mode().
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		if (!snd) return;
		ma_sound_set_positioning(&*snd, positioning);
		place_in_shape(); // A shape's point is found in the space the positioning gives.
	}
	ma_positioning get_positioning() const override {
		return snd ? ma_sound_get_positioning(&*snd) : ma_positioning_absolute;
	}
	void set_rolloff(float rolloff) override { if (!std::isnan(rolloff)) if (audio_spatializer* s = get_spatializer()) s->set_rolloff(rolloff); } // A NaN, which the spatializer ignores, ignored before one is made for it.
	float get_rolloff() const override { audio_spatializer* made = made_spatializer(); return made? made->get_rolloff() : default_spatializer_rolloff; }
	void set_min_gain(float gain) override {
		if (snd && playable_volumes({gain})) // The attenuators raise the volume to it, so no louder than a volume.
			min_gain = gain;
	}
	float get_min_gain() const override {
		return snd ? min_gain.load() : NAN;
	}
	void set_max_gain(float gain) override {
		if (snd && playable_volumes({gain}))
			max_gain = gain;
	}
	float get_max_gain() const override {
		return snd ? max_gain.load() : NAN;
	}
	// Infinite distances are taken as they always were, an infinite maximum as no limit, but for a minimum of minus infinity, which made the distance's volume NaN; NaN is refused.
	void set_min_distance(float distance) override {
		if (snd && !std::isnan(distance) && distance != -INFINITY)
			ma_sound_set_min_distance(&*snd, distance);
	}
	float get_min_distance() const override {
		return snd ? ma_sound_get_min_distance(&*snd) : NAN;
	}
	void set_max_distance(float distance) override {
		if (snd && !std::isnan(distance))
			ma_sound_set_max_distance(&*snd, distance);
	}
	float get_max_distance() const override {
		return snd ? ma_sound_get_max_distance(&*snd) : NAN;
	}
	void set_cone(float inner_radians, float outer_radians, float outer_gain) override {
		if (snd && cone_angles(inner_radians, outer_radians) && playable_volumes({outer_gain})) { // A gain as volumes are, no louder and not negative, which the attenuators apply.
			cone.set(inner_radians, outer_radians, outer_gain);
		}
	}
	void get_cone(float *inner_radians, float *outer_radians, float *outer_gain) const override {
		if (snd) {
			float inner, outer, gain;
			cone.get(inner, outer, gain);
			if (inner_radians) *inner_radians = inner;
			if (outer_radians) *outer_radians = outer;
			if (outer_gain) *outer_gain = gain;
		} else {
			if (inner_radians)
				*inner_radians = NAN;
			if (outer_radians)
				*outer_radians = NAN;
			if (outer_gain)
				*outer_gain = NAN;
		}
	}
	void set_doppler_factor(float factor) override {
		if (snd && finite_values({factor}))
			ma_sound_set_doppler_factor(&*snd, factor);
	}
	float get_doppler_factor() const override {
		return snd ? ma_sound_get_doppler_factor(&*snd) : NAN;
	}
	void set_directional_attenuation_factor(float factor) override { if (!std::isnan(factor)) if (audio_spatializer* s = get_spatializer()) s->set_directional_attenuation_factor(factor); } // As set_rolloff().
	float get_directional_attenuation_factor() const override { audio_spatializer* made = made_spatializer(); return made? made->get_directional_attenuation_factor() : 1.0f; }
	void set_fade(float start_volume, float end_volume, ma_uint64 length) override {
		if (!snd)
			return;
		if (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES)
			set_fade_in_frames(start_volume, end_volume, length);
		else
			set_fade_in_milliseconds(start_volume, end_volume, length);
	}
	void set_fade_in_frames(float start_volume, float end_volume, ma_uint64 frames) override {
		if (!snd)
			return;
		fade_volumes_to_linear(start_volume, end_volume);
		if (!playable_fade(start_volume, end_volume)) return;
		drop_deferred_fade(); // A fade set now replaces one scheduled ahead, as in MiniAudio's only fader.
		fade_from_stop = false;
		set_fade_now(start_volume, end_volume, std::min<ma_uint64>(frames, UINT_MAX)); // MiniAudio's own limit, under its ~0 for no fade, which lost a fade that long.
	}
	void set_fade_in_milliseconds(float start_volume, float end_volume, ma_uint64 milliseconds) override {
		if (!snd)
			return;
		fade_volumes_to_linear(start_volume, end_volume);
		if (!playable_fade(start_volume, end_volume) || !frames_fit(milliseconds, ma_engine_get_sample_rate(ma_sound_get_engine(&*snd)))) return;
		drop_deferred_fade();
		fade_from_stop = false;
		set_fade_now(start_volume, end_volume, milliseconds * snd->engineNode.fader.config.sampleRate / 1000); // As ma_sound_set_fade_in_milliseconds() converts it.
	}
	float get_current_fade_volume() const override {
		return snd ? (get_engine()->get_flags() & audio_engine::PERCENTAGE_ATTRIBUTES ? readable_db(ma_sound_get_current_fade_volume(&*snd)) : ma_sound_get_current_fade_volume(&*snd)) : NAN;
	}
	void set_start_time(ma_uint64 absolute_time) override {
		if (!snd)
			return;
		if (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES)
			set_start_time_in_frames(absolute_time);
		else
			set_start_time_in_milliseconds(absolute_time);
	}
	void set_start_time_in_frames(ma_uint64 absolute_time) override {
		if (snd)
			ma_sound_set_start_time_in_pcm_frames(&*snd, absolute_time);
	}
	void set_start_time_in_milliseconds(ma_uint64 absolute_time) override {
		if (snd && frames_fit(absolute_time, ma_engine_get_sample_rate(ma_sound_get_engine(&*snd))))
			ma_sound_set_start_time_in_milliseconds(&*snd, absolute_time);
	}
	void set_stop_time(ma_uint64 absolute_time) override {
		if (!snd)
			return;
		if (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES)
			set_stop_time_in_frames(absolute_time);
		else
			set_stop_time_in_milliseconds(absolute_time);
	}
	// MiniAudio leaves a sound or group started once its scheduled stop has come, reading it stopped only while that stop is past, so a later stop given to it played it again without play(), where it reads as stopped everywhere else. It is stopped first, as stop() leaves it, and play() starts it on until the new stop.
	void stop_if_stop_came() {
		if (!snd || ma_node_get_state(&*snd) != ma_node_state_started) return;
		ma_uint64 stop_time = ma_node_get_state_time(&*snd, ma_node_state_stopped);
		if (stop_time != ~(ma_uint64)0 && stop_time <= heard_until()) ma_sound_stop(&*snd);
	}
	void set_stop_time_in_frames(ma_uint64 absolute_time) override {
		if (!snd) return;
		stop_if_stop_came();
		ma_sound_set_stop_time_in_pcm_frames(&*snd, absolute_time);
	}
	void set_stop_time_in_milliseconds(ma_uint64 absolute_time) override {
		if (!snd || !frames_fit(absolute_time, ma_engine_get_sample_rate(ma_sound_get_engine(&*snd)))) return;
		stop_if_stop_came();
		ma_sound_set_stop_time_in_milliseconds(&*snd, absolute_time);
	}
	ma_uint64 get_time() const override {
		return snd ? ((get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES) ? get_time_in_frames() : get_time_in_milliseconds()) : 0;
	}
	// In the unit get_time() reads, milliseconds unless the engine counts durations in frames.
	bool set_time(unsigned long long time) override {
		if (!snd) return nothing_loaded();
		if (!(get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES)) {
			ma_uint32 rate = ma_engine_get_sample_rate(ma_sound_get_engine(&*snd));
			if (!frames_fit(time, rate)) return false;
			time = frames_of_milliseconds(time, rate);
		}
		return (g_soundsystem_last_error = ma_node_set_time(&*snd, time)) == MA_SUCCESS;
	}
	ma_uint64 get_time_in_frames() const override {
		return snd ? ma_sound_get_time_in_pcm_frames(&*snd) : 0;
	}
	ma_uint64 get_time_in_milliseconds() const override {
		return snd ? milliseconds_of_frames(ma_sound_get_time_in_pcm_frames(&*snd), ma_engine_get_sample_rate(ma_sound_get_engine(&*snd))) : 0ULL; // As the engine's, see milliseconds_of_frames().
	}
	bool get_playing() const override {
		if (!snd || !ma_sound_is_playing(&*snd)) return false;
		return ma_node_get_state_time(&*snd, ma_node_state_stopped) > ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(&*snd)); // Not at the frame of a stop, which isn't played: MiniAudio counts a stop as come only past it, so that playing read true, and paused false, for a block after the sound's last frame, on an engine without a device until it was read again.
	}
};
// MiniAudio's resource manager takes a buffer whose synchronous load failed out of its cache without the cache's own lock, which its asynchronous loads take for that. Every buffer is therefore loaded asynchronously, except by load_special()'s retry without flags, which loads synchronously as only that leaves the cached file it unregisters reliably. That retry and its unregister hold this exclusively; every other making and freeing of a source in the cache holds it shared, so those wait only for such a retry and not for one another's loading. Streams don't use the cache.
static std::shared_mutex g_resource_tree_mutex;
// The names claimed in each resource manager by their hash: see sound_impl::claim_buffer_name().
struct buffer_name_claim {
	std::string name;
	unsigned users; // Loads and sounds holding the claim.
};
static std::mutex g_buffer_names_mutex;
static std::map<std::pair<ma_resource_manager*, ma_uint32>, buffer_name_claim> g_buffer_names;
static void place_shaped_mixers(audio_engine* engine) {
	std::lock_guard<std::mutex> lock(g_shaped_mixers_mutex);
	for (mixer_impl* m : g_shaped_mixers) {
		if (m->get_engine() == engine) m->place_in_shape();
	}
}
// The lock a script's stream_pcm() call holds on its sound, which the call lets go of while it waits for the queue to have room (see sound_impl::wait_for_room() and sound_stream_pcm_script()).
struct pcm_write_letting_go {
	static thread_local pcm_write_letting_go* current;
	const sound_impl* writer;
	std::unique_lock<std::recursive_mutex>& lock;
	pcm_write_letting_go* previous;
	pcm_write_letting_go(const sound_impl* w, std::unique_lock<std::recursive_mutex>& l) : writer(w), lock(l), previous(current) { current = this; }
	~pcm_write_letting_go() { current = previous; }
};
thread_local pcm_write_letting_go* pcm_write_letting_go::current = nullptr;
class sound_impl final : public mixer_impl, public virtual sound {
	// Tracks an asynchronous load, which MiniAudio reports done through a notification, the last thing its job thread does with it. A fence won't do: miniaudio still touches one after its counter reaches zero, which is all a waiter sees, so a sound destroyed just as its load finished had its memory written after it was freed. The state therefore lives on the heap, and whichever of the sound and the job thread lets go of it last frees it. Only asynchronous loads get one; the others complete before they return and are given no notification.
	struct async_load_state;
	struct async_load_notification {
		ma_async_notification_callbacks cb; // First, as MiniAudio passes this struct as the notification.
		async_load_state *state;
	};
	struct async_load_state {
		async_load_notification notification;
		std::mutex mtx;
		std::condition_variable cv;
		sound_impl *owner; // Under mtx; cleared when the sound lets go of the state.
		bool done = false; // Under mtx.
		std::atomic<int> refs{2}; // The sound's and the pending notification's.
		async_load_state(sound_impl *o) : owner(o) { notification.cb.onSignal = &async_notification_callback; notification.state = this; }
		void release() { if (--refs == 0) delete this; }
		void abandon() {
			{
				std::lock_guard<std::mutex> lock(mtx);
				owner = nullptr;
			}
			release();
		}
	};
	async_load_state *load_state; // Of the current load while it is asynchronous, else null.
	// The resource manager source a sound loaded through load_special() plays. Made here and the sound made from it, rather than both made by MiniAudio from the file's name, so that a source can be freed only once MiniAudio's jobs let go of it: see free_failed_source().
	unique_ptr<ma_resource_manager_data_source> source;
	// MiniAudio's job threads keep touching a resource manager buffer after reporting it done: the job that loaded it, the one that decoded the last page of its node and the one that frees a buffer whose load failed each count themselves finished in the object after signalling. Freeing the sound in between had that count written to freed memory. These read and write those fields as MiniAudio's jobs do, atomically.
	static ma_uint32 load_job_field(const ma_uint32 *field) {
		#ifdef _MSC_VER
		return (ma_uint32)_InterlockedCompareExchange((volatile long *)field, 0, 0);
		#else
		return __atomic_load_n(field, __ATOMIC_SEQ_CST);
		#endif
	}
	static void store_job_field(ma_result *field, ma_result value) {
		#ifdef _MSC_VER
		_InterlockedExchange((volatile long *)field, value);
		#else
		__atomic_store_n(field, value, __ATOMIC_SEQ_CST);
		#endif
	}
	// Each job takes a number from the counter when posted and advances the pointer when it is done, so they match once none is left. Yielding a while, then sleeping: a buffer's load job posts itself again until its node is decoded, so a wait for a buffer still decoding lasts the decode, through which yielding alone kept a processor busy, slowing the decode it waited for.
	static void wait_for_jobs(const ma_uint32 *counter, const ma_uint32 *pointer) {
		for (int tries = 0; load_job_field(pointer) != load_job_field(counter); tries++) {
			if (tries < 64) std::this_thread::yield();
			else std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
	}
	// Called once the load is done, before the source is freed. Returns the source's buffer if its load failed: such a buffer is freed through a job that counts itself finished after the sound frees it, so the caller frees it on this thread instead, as that job would, with free_failed_buffer().
	static ma_resource_manager_data_buffer *finish_load_jobs(ma_resource_manager_data_source *src) {
		if (!src || (src->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM)) return nullptr; // A stream is freed through a job ordered after its others, which signals last.
		ma_resource_manager_data_buffer *buffer = &src->backend.buffer;
		wait_for_jobs(&buffer->executionCounter, &buffer->executionPointer);
		if (ma_resource_manager_data_buffer_node *node = buffer->pNode) {
			// The buffer's load is done once the node is decoded, unless the buffer failed first; the node's decoding then ends on its own.
			while ((ma_result)load_job_field((const ma_uint32 *)&node->result) == MA_BUSY) std::this_thread::sleep_for(std::chrono::milliseconds(1));
			wait_for_jobs(&node->executionCounter, &node->executionPointer);
		}
		return ma_resource_manager_data_buffer_result(buffer) == MA_SUCCESS? nullptr : buffer;
	}
	// With the sound already taken off the graph, which waited for the audio thread to stop reading it, so nothing reads the failed buffer once it is marked loaded, which makes ma_resource_manager_data_source_uninit() free it at once.
	static void free_failed_buffer(ma_resource_manager_data_buffer *buffer) { store_job_field(&buffer->result, MA_SUCCESS); }
	// Frees a source whose making failed. The job that loads or opens a source reports its failure and only then counts itself finished in the source, which MiniAudio, making the source itself, had already freed by then; so the source is freed once that count shows the job finished. A job that was never posted, as when the job queue was full, never counts, so a source whose count hasn't caught up soon is left allocated rather than freed under a job that may still run.
	static void free_failed_source(unique_ptr<ma_resource_manager_data_source> &src) {
		const bool stream = src->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM;
		const ma_uint32 *counter = stream? &src->backend.stream.executionCounter : &src->backend.buffer.executionCounter;
		const ma_uint32 *pointer = stream? &src->backend.stream.executionPointer : &src->backend.buffer.executionPointer;
		for (int waited = 0; load_job_field(pointer) != load_job_field(counter); waited++) {
			if (waited == 100) {
				src.release();
				return;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
		src.reset();
	}
	// Frees a source that was made, whether or not it loaded, once its jobs are done, as close() frees a sound's; no sound may be playing it. tree_held tells that the caller holds g_resource_tree_mutex already.
	static void discard_source(unique_ptr<ma_resource_manager_data_source> &src, bool tree_held = false) {
		ma_resource_manager_data_buffer *failed_buffer = finish_load_jobs(&*src);
		if (failed_buffer) free_failed_buffer(failed_buffer);
		{
			std::shared_lock<std::shared_mutex> tree_lock(g_resource_tree_mutex, std::defer_lock);
			if (!tree_held && !(src->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM)) tree_lock.lock();
			uninit_resource_source(&*src);
		}
		src.reset();
	}
	// Whether MiniAudio's jobs still decode a source's buffer, which freeing it waits for (see finish_load_jobs()).
	static bool decoding(ma_resource_manager_data_source *src) {
		if (!src || (src->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM)) return false;
		ma_resource_manager_data_buffer *buffer = &src->backend.buffer;
		if ((ma_result)load_job_field((const ma_uint32 *)&buffer->result) == MA_BUSY) return true;
		ma_resource_manager_data_buffer_node *node = buffer->pNode;
		return node && (ma_result)load_job_field((const ma_uint32 *)&node->result) == MA_BUSY;
	}
	// A source close() let go of while its buffer was still being decoded, with what the decoding reads and the name it was claimed under.
	struct source_reap {
		unique_ptr<ma_resource_manager_data_source> source;
		std::string pcm_buffer; // The memory a source loaded from memory decodes from.
		ma_resource_manager *manager = nullptr; // The source's.
		std::string claimed_name; // Claimed in manager, if not empty.
		bool network = false; // A URL's stream (see g_network_reaps).
	};
	// Frees it once MiniAudio's jobs are done with it, as close() frees a source.
	static void free_reaped(source_reap &r) {
		ma_resource_manager_data_buffer *failed_buffer = finish_load_jobs(&*r.source);
		if (failed_buffer) free_failed_buffer(failed_buffer);
		{
			std::shared_lock<std::shared_mutex> tree_lock(g_resource_tree_mutex, std::defer_lock);
			if (!(r.source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM)) tree_lock.lock(); // As close() frees one: a stream isn't in the tree, and freeing it waits for its reads.
			uninit_resource_source(&*r.source);
		}
		r.source.reset();
		if (!r.claimed_name.empty()) let_go_of_buffer_name(r.manager, r.claimed_name);
	}
	// Frees it on a thread of its own, in a place reserve_reap() gave: freed by close(), it held the script closing, reloading or letting go of a sound just loaded for as long as its file took to decode, 80 ms for 30 seconds of speech, as an interrupting speak let go of. Freed here when no thread can be made.
	static void reap(unique_ptr<source_reap> r) {
		ma_resource_manager *manager = r->manager;
		const bool network = r->network;
		source_reap *handed = r.release();
		try {
			std::thread([handed, manager, network]() {
				unique_ptr<source_reap> owned(handed);
				free_reaped(*owned);
				owned.reset();
				end_reap(manager, network);
			}).detach();
			return;
		} catch (const std::exception &) {
			r.reset(handed);
		}
		free_reaped(*r);
		end_reap(manager, network);
	}
	// discard_source() for a source load_source() made, handed to a reap on an audio thread, as close() frees a source there: freeing it waits for its decode and the cache's lock, which held the device up on a load's failure. Freed here when no reap can be made.
	// The memory a source loaded from memory reads, pcm_buffer, goes with it, as close() hands it over: freed by the sound while the reap still waited out the decode reading it, it was read after it was freed. A URL's stream is reaped as one (see g_network_reaps).
	void discard_made_source(unique_ptr<ma_resource_manager_data_source> &src, ma_resource_manager* manager, bool tree_held = false) {
		if (src && !tree_held && audio_engine_impl::on_audio_thread()) {
			const bool network = (src->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM) && (src->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_UNKNOWN_LENGTH);
			unique_ptr<source_reap> late;
			try {
				late = make_unique<source_reap>();
			} catch (...) {}
			if (late && reserve_reap(manager, true, network)) {
				const char *decoded_from = pcm_buffer.data();
				late->pcm_buffer = std::move(pcm_buffer);
				if (late->pcm_buffer.empty() || late->pcm_buffer.data() == decoded_from) { // Moved with its memory, which a string short enough to keep within itself isn't: then freed here, as close() does.
					late->manager = manager;
					late->network = network;
					late->source = std::move(src);
					reap(std::move(late));
					return;
				}
				pcm_buffer = std::move(late->pcm_buffer);
				late.reset();
				end_reap(manager, network);
			}
		}
		discard_source(src, tree_held);
	}
	std::string pcm_buffer;      // When loading from raw PCM (like TTS) we store the intermediate wav data here so we can take advantage of async loading to return quickly. Makes a substantial difference in the responsiveness of TTS calls.
	std::string claimed_name; // The name the sound's source was loaded under, claimed in claimed_manager until the source is freed, else empty.
	ma_resource_manager* claimed_manager = nullptr;
	std::string loaded_filename; // Contains the loaded filename as passed in the load/stream method, used just for convenience.
	mutable std::atomic_flag load_completed;
	unique_ptr<pcm_queue> pcm_stream;
public:
	std::mutex pcm_writer_mutex; // Held by a script's stream_pcm() for the whole call, before the sound's lock, so that another thread's call queues its chunk after this one's rather than into it while this one lets go of that lock to wait for room (see sound_stream_pcm_script()).
private:
	unique_ptr<float_view> view; // What the sound reads its source through when that isn't in float, freed after the sound.
	unique_ptr<decode_front_view> front; // What the sound reads a source it loaded through, under view, freed after the sound and view.
	unique_ptr<chain_view> chain; // What a sound playing a chain of sources reads it through, freed after the sound and view.
	unsigned long long chain_length_frames() const { // The length of the chain chain reads, 0 when unknown.
		ma_uint64 length = 0;
		return chain_view_get_length((ma_data_source*)&chain->base, &length) == MA_SUCCESS? length : 0;
	}
	ma_data_source* own_source() const { return front? (ma_data_source*)front->inner : view? view->inner : snd->pDataSource; } // With snd set.
	bool paused;
	bool paused_idle = false; // pause() or pause_fade() on a sound not playing, as one stopped or never started, which reads as paused as it always did; only paused, of one paused while playing, has play() resume a stream_pcm() sound's queue rather than drop it as on any start.
	bool fade_paused = false; // Paused by pause_fade(), whose stop is still scheduled, unlike one the script scheduled itself.
	bool should_autoclose; // If this is true, the release method defers sound destruction until playback has complete.
	mutable audio_data_source* datasource; // Avoid the need to keep looking up the pointer to the c++ ma_data_source wrapper associated with this sound.
	bool datasource_opened = false; // datasource is one open() was given and plays, rather than a wrapper of the sound's own source.
	bool source_looped = false; // Whether that source looped on its own before the sound took it, given back at close(): MiniAudio's sound sets it, as play() and play_looped() do, so that a decoder a script had looping lost that, and one a sound played looped read on endlessly once let go of.
	void adopt_sound(held_sound_ptr made) {
		hold_rate_of(&*made, get_engine()); // Before it is attached, by postload().
		unique_lock<mutex> lock(spatialization_params_mutex);
		snd = std::move(made);
		reset_cone_and_gain_range(); // As a sound loaded anew had MiniAudio's defaults.
	}
	// Runs postload() for a sound just adopted, closing it should that throw, as attaching it running out of memory, or refuse, as for a graph too deep (see max_graph_depth): the sound read as loaded while attached to nothing, playing nothing. False when refused, the sound closed and the refusal kept.
	template <class F> bool loaded_or_closed(F postloading) {
		bool attached = false;
		try {
			attached = postloading();
		} catch (...) {
			last_error_kept kept;
			try {
				close();
			} catch (...) {}
			throw;
		}
		if (!attached) {
			last_error_kept kept;
			try {
				close();
			} catch (...) {}
		}
		return attached;
	}
	// False when the sound can't be attached to its chain, as where the graph is too deep for it: an empty sound's chain counts as one node, so a sound can be put one level deeper than a loaded one fits.
	inline bool postload(const string& filename, bool async_load = false) {
		loaded_filename = filename;
		node = (ma_node_base *)&*snd;
		set_spatialization_enabled(false);                  // The user must call set_position_3d or manually enable spatialization or else their ambience and UI sounds will be spatialized.
		set_max_distance(50);
		ma_sound_set_rolloff(&*snd, 0);
		ma_sound_set_attenuation_model(&*snd, ma_attenuation_model_linear); // As for a mixer.
		ma_sound_set_directional_attenuation_factor(&*snd, 0);
		if (!attach_output_bus(0, node_chain, 0)) return false;
		// If we didn't load our sound asynchronously or if we streamed it, then we simply mark it as load_completed or we'll end up with a deadlock at destruction time.
		if (!async_load) load_completed.test_and_set();
		return true;
	}
public:
	static void async_notification_callback(ma_async_notification *pNotification) {
		async_load_state *state = ((async_load_notification *)pNotification)->state;
		{
			std::lock_guard<std::mutex> lock(state->mtx);
			if (state->owner) state->owner->load_completed.test_and_set();
			state->done = true;
		}
		state->cv.notify_all();
		state->release();
	}
	sound_impl(audio_engine *e) : paused(false), should_autoclose(false), datasource(nullptr), pcm_stream(nullptr), mixer_impl(dynamic_cast <audio_engine_impl*> (e), false), load_state(nullptr), pcm_buffer() {
		init_sound_context();
		snd = nullptr;
		garbage_collect_inline_sounds(); // Autoclosed sounds that finished are freed whenever sounds are made or loaded, which scripts do all the time, not only by engine.play().
	}
	~sound_impl() {
		last_error_kept kept;
		track_shape(false);
		try {
			close();
			// A spatializer given since the sound closed, as by set_3d_panner() or hrtf, which close() keeps for a sound with nothing loaded, as for the load that follows: left to ~mixer_impl(), it was taken apart after this destructor, while the engine's audio thread still asked the half-destroyed sound for its parameters.
			let_go_of_spatializer();
		} catch (...) {} // Out of memory closing it, as reserving its reap: what close() didn't get to is left, rather than the program ended from a destructor.
	}
	// Takes the spatializer out of the chain and lets go of it, as close() does for a loaded sound and the destructor for any.
	inline void release() override {
		if (asAtomicDec(refcount) < 1) {
			if (!should_autoclose || !still_to_play()) delete this; // Kept while due to start too, its start scheduled ahead: get_playing() reads false until then, and the sound was freed unplayed.
			else {
				should_autoclose = false;
				duplicate();
				bool kept = false;
				try {
					unique_lock<mutex> lock(g_inlined_sounds_mutex);
					g_inlined_sounds.insert(this); // Freed with garbage_collect_inline_sounds();
					kept = true;
				} catch (...) {} // Out of memory: freed now, cut off, rather than thrown out of AngelScript's release and kept playing for good.
				if (!kept && asAtomicDec(refcount) < 1) delete this;
			}
		}
	}
	// MiniAudio's hash of a resource's name, ma_hash_string_32(), which isn't exported: MurmurHash3 x86_32 of the name up to its first NUL, read in little-endian blocks, with MiniAudio's seed, 42. Its resource manager keys loaded buffers by it alone.
	static ma_uint32 resource_name_hash(const char* name) {
		auto rotl = [](ma_uint32 x, int r) { return (x << r) | (x >> (32 - r)); };
		const ma_uint8* data = (const ma_uint8*)name;
		int len = (int)strlen(name), blocks = len / 4;
		ma_uint32 h1 = 42, c1 = 0xcc9e2d51, c2 = 0x1b873593, k1;
		for (int i = 0; i < blocks; i++) {
			k1 = data[i * 4] | data[i * 4 + 1] << 8 | data[i * 4 + 2] << 16 | (ma_uint32)data[i * 4 + 3] << 24;
			k1 *= c1; k1 = rotl(k1, 15); k1 *= c2;
			h1 ^= k1; h1 = rotl(h1, 13); h1 = h1 * 5 + 0xe6546b64;
		}
		const ma_uint8* tail = data + blocks * 4;
		k1 = 0;
		switch (len & 3) {
			case 3: k1 ^= tail[2] << 16; [[fallthrough]];
			case 2: k1 ^= tail[1] << 8; [[fallthrough]];
			case 1: k1 ^= tail[0]; k1 *= c1; k1 = rotl(k1, 15); k1 *= c2; h1 ^= k1;
		}
		h1 ^= len;
		h1 ^= h1 >> 16; h1 *= 0x85ebca6b; h1 ^= h1 >> 13; h1 *= 0xc2b2ae35; h1 ^= h1 >> 16;
		return h1;
	}
	// Whether the resource manager holds a buffer under the name already, which a load then shares rather than decoding the source again; searched as MiniAudio searches its tree, under its lock.
	static bool resource_cached(ma_resource_manager* manager, const std::string& name) {
		ma_uint32 hash = resource_name_hash(name.c_str());
		ma_mutex_lock(&manager->dataBufferBSTLock);
		ma_resource_manager_data_buffer_node* node = manager->pRootDataBufferNode;
		while (node && node->hashedName32 != hash) node = hash < node->hashedName32? node->pChildLo : node->pChildHi;
		ma_mutex_unlock(&manager->dataBufferBSTLock);
		return node != nullptr;
	}
	// MiniAudio's resource manager knows a cached buffer only by its name's 32-bit hash, so a load whose name hashed as a live buffer of another name's played that buffer instead, and each load of a name of its own, as every speech utterance gets, did so by about one in 4 million per buffer cached. Each load claims its name's hash in the resource manager until its source is freed; a hash claimed under another name, or cached with no claim, makes the load try its name with the next salt, which a name always gets in the same order, so loads of one name still share their buffer.
	static bool claim_buffer_name(ma_resource_manager* manager, const std::string& name) {
		std::pair<ma_resource_manager*, ma_uint32> key(manager, resource_name_hash(name.c_str()));
		std::lock_guard<std::mutex> lock(g_buffer_names_mutex);
		auto claim = g_buffer_names.find(key);
		if (claim != g_buffer_names.end()) {
			if (claim->second.name != name) return false;
			claim->second.users++;
			return true;
		}
		if (resource_cached(manager, name)) return false; // Kept with no claim, as by a source something else still holds, whose name isn't known.
		g_buffer_names.emplace(key, buffer_name_claim{name, 1});
		return true;
	}
	static void let_go_of_buffer_name(ma_resource_manager* manager, const std::string& name) {
		std::lock_guard<std::mutex> lock(g_buffer_names_mutex);
		auto claim = g_buffer_names.find({manager, resource_name_hash(name.c_str())});
		if (claim != g_buffer_names.end() && claim->second.name == name && !--claim->second.users) g_buffer_names.erase(claim);
	}
	// A source's own sample rate, from its header read by a decoder of its own through the sound service, or 0 when none could read it.
	static ma_uint32 native_sample_rate(const std::string& triplet, bool* length_impossible = nullptr) {
		ma_decoder_config cfg = ma_decoder_config_init(ma_format_unknown, 0, 0); // No conversion, so the decoder's output is the source's own format.
		if (!g_decoders.empty()) {
			cfg.ppCustomBackendVTables = &g_decoders[0];
			cfg.customBackendCount = g_decoders.size();
		}
		ma_decoder decoder;
		if (ma_decoder_init_vfs(g_sound_service->get_vfs(), triplet.c_str(), &cfg, &decoder) != MA_SUCCESS) return 0;
		ma_uint32 rate = decoder.outputSampleRate;
		if (length_impossible) {
			*length_impossible = file_length_impossible(&decoder); // Which MiniAudio would allocate and fill with silence before decoding a frame, 10 GB for an 8 KB MP3.
		}
		ma_decoder_uninit(&decoder);
		return rate;
	}
	bool load_special(const std::string &filename, const size_t protocol_slot = 0, directive_t protocol_directive = nullptr, const size_t filter_slot = 0, directive_t filter_directive = nullptr, ma_uint32 ma_flags = MA_SOUND_FLAG_DECODE) override {
		return load_source(filename, protocol_slot, protocol_directive, filter_slot, filter_directive, ma_flags, false);
	}
	// Marks a load that closed what the sound had and left it with nothing, as one that failed, complete: nothing is left to decode, as a load of a missing file always read, and a script waiting on it rather than on the call's result goes on.
	struct complete_if_failed {
		sound_impl* s;
		~complete_if_failed() { if (!s->snd) s->load_completed.test_and_set(); }
	};
	// whole_in_pages is set for a stream loaded again as a buffer because it fitted in its two pages (see below), whose rate isn't checked again: the buffer takes no more than the pages it filled, and the stream itself wasn't refused. Its length is, as a short file's header can claim any. Its buffer is shared with no other sound, so the file is read as it is now, as a stream reads it, rather than taken as another sound loaded it before it changed.
	bool load_source(const std::string &filename, const size_t protocol_slot, directive_t protocol_directive, const size_t filter_slot, directive_t filter_directive, ma_uint32 ma_flags, bool whole_in_pages) {
		// Not a load that waits for its whole decode, as load_memory()'s, on an audio thread, as in a processing callback, which held the device's audio up for as long as the sound took to decode: refused before the sound loaded goes, as engines and microphones are refused there. A short stream loaded again whole (whole_in_pages) waits only for its few frames.
		if (!(ma_flags & (MA_SOUND_FLAG_ASYNC | MA_SOUND_FLAG_STREAM)) && !whole_in_pages && audio_engine_impl::on_audio_thread()) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		// Nor a URL's stream, which waits for the server's name to be looked up, the connection and its first pages, as long as a network takes, up to Poco's timeout of about a minute.
		if ((ma_flags & MA_SOUND_FLAG_UNKNOWN_LENGTH) && audio_engine_impl::on_audio_thread()) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		garbage_collect_inline_sounds();
		if (snd) {
			// A name the sound service can't make a triplet of, such as an empty one or one that isn't valid UTF-8, refused before the sound loaded goes, as load_pcm() and a decoder's open() refuse theirs: it closed the sound first.
			const std::string checked = g_sound_service->prepare_triplet(filename, protocol_slot, protocol_directive, filter_slot, filter_directive, whole_in_pages, 0);
			if (checked.empty()) {
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return false;
			}
			g_sound_service->cleanup_triplet(checked);
			close_to_reload();
		}
		// This load's, rather than what an earlier one left: a failed load, whose done notification MiniAudio signals at once, left it set, so that the next asynchronous load read complete at once while it still decoded, its length read short.
		load_completed.clear();
		complete_if_failed failed{this};
		// Made here and handed to snd only once it loaded, under the lock the audio thread reads snd under, so the audio thread never reads a sound half made or freed after a failed load.
		held_sound_ptr made(new held_sound());
		// The sound service converts our file name into a "tripplet" which includes information about the origin an asset is expected to come from. This guarantees that we don't mistake assets from different origins as the same just because they have the same name.
		ma_resource_manager* manager = ma_engine_get_resource_manager(engine->get_ma_engine());
		std::string triplet;
		for (unsigned salt = 0;; salt++) { // See claim_buffer_name().
			triplet = g_sound_service->prepare_triplet(filename, protocol_slot, protocol_directive, filter_slot, filter_directive, whole_in_pages, salt);
			if (triplet.empty()) { // A name the sound service can't make one of, such as one that isn't valid UTF-8.
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return false;
			}
			bool claimed;
			try {
				claimed = claim_buffer_name(manager, triplet);
			} catch (...) { // Out of memory claiming it: the triplet's entry, holding a pack, cleaned up rather than left for good.
				g_sound_service->cleanup_triplet(triplet);
				throw;
			}
			if (claimed) break;
			g_sound_service->cleanup_triplet(triplet);
		}
		unique_ptr<ma_resource_manager_data_source> made_source;
		unique_ptr<decode_front_view> made_front;
		unique_ptr<float_view> made_view;
		bool sound_made = false;
		// A throw from here until the sound is this one's, as on running out of memory, undoes what was made and claimed: left, the source was freed with its load still running on a job thread, which then wrote into it, the sound freed initialised, and the name and the triplet's entry, holding a pack, claimed for good.
		on_unwind unwinding([&]() {
			last_error_kept kept;
			if (sound_made && made) ma_sound_uninit(&*made);
			if (made_source) discard_made_source(made_source, manager);
			if (load_state) {
				load_state->abandon();
				load_state = nullptr;
			}
			let_go_of_buffer_name(manager, triplet);
			g_sound_service->cleanup_triplet(triplet);
		});
		// A buffer is decoded at the resource manager's rate, the engine's. So one whose own rate was far below it, as a header could claim 1 Hz, came out that many times larger: a 4 KB file took 192 MB and seconds to decode, and one of 400 KB more memory than there was. A source below min_sample_rate, which PCM and decoders are refused under too, is refused; from it on, what a buffer takes follows the sound's length, as for any file, rather than a ratio to the engine's rate, which refused rates PCM and decoders take on an engine above 48000 Hz. The resource manager gives a source's own rate no way out, so the file's header is read first by a decoder of its own, unless the resource manager holds the buffer already, as for a sound played again by its name, which that cost many times over; a source of unknown length isn't, as opening it twice would read it from its start again.
		bool buffered = (ma_flags & MA_SOUND_FLAG_DECODE) && !(ma_flags & MA_SOUND_FLAG_STREAM);
		if (!(ma_flags & MA_SOUND_FLAG_UNKNOWN_LENGTH) && (whole_in_pages || buffered && !resource_cached(manager, triplet))) {
			bool length_impossible = false;
			ma_uint32 own_rate = native_sample_rate(triplet, buffered? &length_impossible : nullptr);
			// Refused below min_sample_rate only where the engine's rate is more than 48 times the source's, the ratio the user's rule set ("Oranı 48'le sınırla"), as 384 kHz is to 8 kHz: refused whatever the engine's rate (7ab84e9a), a source of 918 to 999 Hz under a 44.1 kHz engine, which decoded no larger than that rule lets one, no longer loaded.
			const ma_uint32 decoded_rate = manager->config.decodedSampleRate;
			if (!whole_in_pages && own_rate && own_rate < min_sample_rate && (!decoded_rate || (ma_uint64)own_rate * (ma_standard_sample_rate_max / ma_standard_sample_rate_8000) < decoded_rate)) {
				let_go_of_buffer_name(manager, triplet);
				g_sound_service->cleanup_triplet(triplet);
				g_soundsystem_last_error = MA_FORMAT_NOT_SUPPORTED;
				return false;
			}
			if (length_impossible) ma_flags |= MA_SOUND_FLAG_UNKNOWN_LENGTH; // Decoded in pages as far as the file really goes, rather than into a buffer of that length.
		}
		// A buffer MiniAudio would load synchronously, as for load_memory(), is loaded asynchronously and waited for: see g_resource_tree_mutex.
		bool wait_for_load = !(ma_flags & (MA_SOUND_FLAG_ASYNC | MA_SOUND_FLAG_STREAM));
		ma_uint32 flags = ma_flags | (wait_for_load? MA_SOUND_FLAG_ASYNC : 0);
		bool tree_held = false; // The retry below holds g_resource_tree_mutex around its attempt.
		// Each attempt gets its own load state, so one a failed attempt left with MiniAudio can't be mistaken for the next. It makes the source and then the sound from it, as ma_sound_init_ex() would from the file's name, but keeps the source: see source.
		auto attempt_init = [&]() {
			// Not for a stream, whose done notification MiniAudio signals only when its load fails early: made with WAIT_INIT, a stream has its decoder open and its pages filled once it is made.
			async_load_state *state = (flags & MA_SOUND_FLAG_ASYNC) && !(flags & MA_SOUND_FLAG_STREAM)? new async_load_state(this) : nullptr;
			ma_resource_manager_pipeline_notifications notifications = ma_resource_manager_pipeline_notifications_init();
			if (state) notifications.done.pNotification = &state->notification;
			ma_resource_manager_data_source_config source_cfg = ma_resource_manager_data_source_config_init();
			source_cfg.pFilePath = triplet.c_str();
			source_cfg.flags = flags | MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_WAIT_INIT; // A sound's loading flags are the resource manager's; the sound needs its source's format, so the source is waited for that far, as ma_sound_init_ex() does.
			source_cfg.pNotifications = &notifications;
			try {
				made_source = make_unique<ma_resource_manager_data_source>();
			} catch (...) {
				delete state; // Never handed to MiniAudio: both its references are this one's.
				throw;
			}
			{
				std::shared_lock<std::shared_mutex> shared_tree_lock(g_resource_tree_mutex, std::defer_lock);
				std::unique_lock<std::shared_mutex> tree_lock(g_resource_tree_mutex, std::defer_lock);
				bool locked = true;
				if (!tree_held && !(flags & MA_SOUND_FLAG_STREAM)) {
					// Only tried on an audio thread, as in a processing callback, as close() tries it: another thread's load holding it whole, as one tried again without flags, held the device's audio up for as long.
					const bool audio_thread = audio_engine_impl::on_audio_thread();
					if (flags & MA_SOUND_FLAG_ASYNC) locked = audio_thread? shared_tree_lock.try_lock() : (shared_tree_lock.lock(), true);
					else locked = audio_thread? tree_lock.try_lock() : (tree_lock.lock(), true);
				}
				if (!locked) {
					made_source.reset(); // Never initialised.
					delete state; // Never handed to MiniAudio: both its references are this one's.
					g_soundsystem_last_error = MA_BUSY;
					return;
				}
				g_soundsystem_last_error = ma_resource_manager_data_source_init_ex(ma_engine_get_resource_manager(engine->get_ma_engine()), &source_cfg, &*made_source);
			}
			if (g_soundsystem_last_error != MA_SUCCESS) free_failed_source(made_source);
			else {
				ma_sound_config cfg = ma_sound_config_init_2(engine->get_ma_engine()); // With the engine's monoExpansionMode, as a sound made from a data source has.
				// Not attached to the endpoint by MiniAudio, as postload() attaches it to its chain; so making it changes no node's lists and needs no graph lock.
				cfg.flags = flags | MA_SOUND_FLAG_NO_DEFAULT_ATTACHMENT;
				try {
					cfg.pDataSource = float_source(decode_front(&*made_source, made_front), made_view, engine->get_channels(), (flags & MA_SOUND_FLAG_STREAM) != 0);
				} catch (...) { // The source's load still running: its jobs finished before it goes, under the tree's lock as held here.
					discard_made_source(made_source, manager, tree_held);
					if (state) state->abandon();
					throw;
				}
				if ((g_soundsystem_last_error = ma_sound_init_ex(engine->get_ma_engine(), &cfg, &*made)) != MA_SUCCESS) discard_made_source(made_source, manager, tree_held);
				else if ((sound_made = true), wait_for_load) {
					{
						std::unique_lock<std::mutex> lock(state->mtx);
						state->cv.wait(lock, [state]() { return state->done; });
					}
					ma_result loaded = ma_resource_manager_data_source_result(&*made_source);
					if (loaded != MA_SUCCESS) {
						ma_sound_uninit(&*made);
						sound_made = false;
						discard_made_source(made_source, manager);
						g_soundsystem_last_error = loaded;
					}
				}
			}
			if (!state) return;
			if (g_soundsystem_last_error == MA_SUCCESS && !wait_for_load) load_state = state;
			else {
				state->abandon(); // The notification's reference stays with MiniAudio in case it still signals.
				if (g_soundsystem_last_error != MA_SUCCESS) load_completed.clear(); // Set by this attempt's failure, signalled before it was abandoned: kept, a later attempt that succeeds, as after the job queue's backlog, read complete while it decoded. None can set it once abandoned.
			}
		};
		/*
		MiniAudio currently returns an error code of MA_OUT_OF_MEMORY (-4) if sound initialization fails due to the job queue being at capacity.
		IMHO this is a poor choice of error code; MA_BUSY would be better as it conveys the temporary nature of the situation.
		I'll raise an issue with MA to see if he'd be okay with this change. For now we'll just wait a few milliseconds for the backlog to clear and fail permanently if we see multiple MA_OUT_OF_MEMORY conditions back  to back. This should give the job queue time
		*/
		for (int i = 0; i < 10; i++) {
			const unsigned int opens_out_of_memory = sound_service::opens_out_of_memory(), allocations_failed = g_resource_allocations_failed.load();
			attempt_init();
			// Not when an open or an allocation of MiniAudio's ran out of memory meanwhile, which MiniAudio reports the same way: memory short rather than a full job queue, each try of which opened the file again, a URL with another request to its server, and decoded it again.
			if (g_soundsystem_last_error == MA_OUT_OF_MEMORY && !audio_engine_impl::on_audio_thread() && sound_service::opens_out_of_memory() == opens_out_of_memory && g_resource_allocations_failed.load() == allocations_failed) { // Not slept out on an audio thread, which the device waits for.
				// See above; this is probably job queue backlog rather than an actual out of memory. Take a break and try again. Not the script's wait(), which can collect garbage, whose destructors could load this very sound meanwhile, its sound then overwritten here while attached to the graph.
				std::this_thread::sleep_for(std::chrono::milliseconds(5));
				continue;
			}
			break; // Don't retry any other failure case.
		}
		// For the time being, give it one more try without any flags if we got -10 (MA_INVALID_FILE) because MA's support for loading mp3 is limited.
		// Not for a source of unknown length, such as a URL: loading without flags reads the source in whole, which needs its size, so it only opened the source again to fail with an error in place of the decoder's.
		// Nor for a stream, which the same decoders read from the same source: it read a file the script meant to stream, which can be gigabytes, in whole into memory, under the cache's lock that every other load waits for, to fail as it had.
		if (g_soundsystem_last_error == MA_INVALID_FILE && !(ma_flags & (MA_SOUND_FLAG_UNKNOWN_LENGTH | MA_SOUND_FLAG_STREAM)) && !audio_engine_impl::on_audio_thread()) { // Not on an audio thread, which the retry's synchronous load under the cache's whole lock held up for as long as other loads held it.
			// Synchronously: an asynchronous load leaves the cached file below only at times, and unregistering a name MiniAudio doesn't find hangs every later load. Under the cache's lock throughout, with the unregister: another thread's load of that name in between found the cached file, failed on it too and kept it cached for good.
			std::lock_guard<std::shared_mutex> tree_lock(g_resource_tree_mutex);
			tree_held = true;
			flags = 0;
			wait_for_load = false;
			attempt_init();
			// Loading without flags reads the file in whole and then decodes it; when the decoding fails, MiniAudio keeps the file it read, cached under the file's name with nothing holding it, so each later load of that name failed on those bytes even once the file changed. That cached entry is let go here.
			// Only for the decoder's own failures, which come after the file was read and cached: a file that couldn't be read, such as an empty one, leaves no entry, and MiniAudio's unregister of a name it doesn't find returns without unlocking its cache, hanging every later load.
			if (g_soundsystem_last_error == MA_INVALID_FILE || g_soundsystem_last_error == MA_NO_BACKEND)
				ma_resource_manager_unregister_file(ma_engine_get_resource_manager(get_engine()->get_ma_engine()), triplet.c_str());
			// The decoders' error stands for a retry that failed too: reading the file in whole fails for its own reasons, as at the end of an empty file or for a device without a size, so that one file read one error from load() and another from stream() and audio_decoder.open().
			if (g_soundsystem_last_error != MA_SUCCESS) g_soundsystem_last_error = MA_INVALID_FILE;
		}

		// A stream fills two pages, of about a second each, before it is made, its decoder not yet looping, and MiniAudio's page fill ends after meeting a looping decoder's end twice with nothing read between; a stream wholly read into its pages so went silent where it looped, at its first loop and, under half a page, every second one. Such a source, its decoder at its end once the pages are filled, is loaded as a buffer instead, which loops seamlessly in no more memory; one of unknown length isn't, as loading it again would read it from its start again.
		if (g_soundsystem_last_error == MA_SUCCESS && (made_source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM) && !(ma_flags & MA_SOUND_FLAG_UNKNOWN_LENGTH) && reinterpret_cast<std::atomic<ma_bool32>*>(&made_source->backend.stream.isDecoderAtEnd)->load()) {
			unwinding.armed = false; // Undone here, by hand: a throw from the load below undid it again, uninitialising the sound twice and letting go of a name another sound may have claimed since.
			ma_sound_uninit(&*made);
			made_view.reset();
			made_front.reset();
			discard_made_source(made_source, manager, tree_held);
			let_go_of_buffer_name(manager, triplet);
			g_sound_service->cleanup_triplet(triplet);
			return load_source(filename, protocol_slot, protocol_directive, filter_slot, filter_directive, (ma_flags & ~MA_SOUND_FLAG_STREAM) | MA_SOUND_FLAG_DECODE, true);
		}
		if (g_soundsystem_last_error == MA_SUCCESS) {
			if (made_source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM) {
				held(&*made)->stream = &made_source->backend.stream;
				if (!(ma_flags & MA_SOUND_FLAG_UNKNOWN_LENGTH) && file_length_impossible(&made_source->backend.stream.decoder)) made_source->backend.stream.totalLengthInPCMFrames = 0; // Unknown, ending where the file does, as load() does: taken as its length, the stream played silence up to it, for practical purposes for good.
				// The stream's job thread fills its pages through its decoder's data source functions, and seeks the decoder, so that NVGT's (see hold_decoder()) make the read at its end that gave nothing once more, count the resampling from where a seek left it and, for a source that can seek, keep the seek from being skipped and give silence for what the file lacks of its length. Given here, before the sound first reads the stream, which no job touches until then.
				hold_decoder(&made_source->backend.stream.decoder, !(ma_flags & MA_SOUND_FLAG_UNKNOWN_LENGTH), made_source->backend.stream.totalLengthInPCMFrames); // A URL's source can't seek.
				std::istream* file = static_cast<std::istream*>(made_source->backend.stream.decoder.data.vfs.file);
				file = encryption_filter::source_of(file); // An encrypted URL's, which otherwise kept up to 16 MiB to come back to for as long as it played.
				if (auto url_stream = dynamic_cast<prebuffer_istream*>(file)) url_stream->opened(); // Open, so that it needn't keep so much to come back to.
			}
			std::string name = triplet; // Copied first, as copying can run out of memory: copied once the sound held its source, a throw left a source with no sound, which close() passed over, never freeing it, its decode still running.
			unwinding.armed = false; // This sound's from here, closed by loaded_or_closed() should postload() throw.
			source = std::move(made_source);
			view = std::move(made_view);
			front = std::move(made_front);
			claimed_name = std::move(name);
			claimed_manager = manager;
			adopt_sound(std::move(made));
			try {
				loaded_or_closed([&]() { return postload(filename, (flags & MA_SOUND_FLAG_ASYNC) && !(flags & MA_SOUND_FLAG_STREAM) && !wait_for_load); }); // Refused, the sound closed with the refusal kept, which the result below reads.
			} catch (...) {
				g_sound_service->cleanup_triplet(triplet); // As below, which the throw skips.
				throw;
			}
		}
		else let_go_of_buffer_name(manager, triplet);
		// Sound service has to store data pertaining to our triplet, and this is the earliest point at which it's safe to clean that up.
		g_sound_service->cleanup_triplet(triplet);
		return g_soundsystem_last_error == MA_SUCCESS;
	}
	bool load(const string &filename, const pack_interface* pack_file) override {
		return load_special(filename, pack_file && pack_file->get_is_active()? g_pack_protocol_slot : sound_service::fs_protocol_slot, pack_file && pack_file->get_is_active()? immutable_pack(pack_file) : nullptr, 0, nullptr, MA_SOUND_FLAG_DECODE | MA_SOUND_FLAG_ASYNC);
	}
	bool stream(const std::string &filename, const pack_interface* pack_file) override {
		return load_special(filename, pack_file && pack_file->get_is_active()? g_pack_protocol_slot : sound_service::fs_protocol_slot, pack_file && pack_file->get_is_active()? immutable_pack(pack_file) : nullptr, 0, nullptr, MA_SOUND_FLAG_STREAM);
	}
	bool stream_url(const std::string &url) override {
		return load_special(url, g_netstream_protocol_slot, nullptr, 0, nullptr, MA_SOUND_FLAG_STREAM | MA_SOUND_FLAG_UNKNOWN_LENGTH);
	}
	bool load_string(const std::string &data) override { return count_fits(data.size()) && load_memory(data.data(), data.size()); }
	bool load_string_async(const std::string &data) override {
		// Same as load_pcm, but without the setup. A loaded sound is closed first, since closing empties pcm_buffer, which the directive points into.
		if (snd) close_to_reload();
		complete_if_failed failed{this}; // As in load_source(), should building the load throw.
		pcm_buffer = data;
		if (load_special(":quickstring", g_memory_protocol_slot, memory_protocol::directive(&pcm_buffer[0], pcm_buffer.size()), sound_service::null_filter_slot, nullptr, MA_SOUND_FLAG_DECODE | MA_SOUND_FLAG_ASYNC)) return true;
		std::string().swap(pcm_buffer); // Not kept for a load that failed, until the sound loaded again or went.
		return false;
	}
	bool load_memory(const void *buffer, unsigned int size) override {
		return load_special("::memory", g_memory_protocol_slot, memory_protocol::directive(buffer, size));
	}
	bool load_pcm(void *buffer, unsigned int size, ma_format format, int samplerate, int channels) override {
		if (channels < 1 || channels > MA_MAX_CHANNELS || !pcm_frame_size(format, channels)) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // What pcm_to_wav() refuses, refused before the sound loaded goes too, rather than after it was closed, which read as success.
		if (!pcm_fits_in_wav(size, format, channels)) return false; // Refused before the sound loaded goes, as for any other refusal here.
		if (snd)
			close_to_reload();
		complete_if_failed failed{this}; // As in load_source(), should writing the WAV it loads throw.
		pcm_buffer.clear();
		// At least for now, the strat here is just to write the PCM to wav and then load it the normal way.
		// Should optimization become necessary (this does result in a couple of copies), a protocol could be written that simulates its input having a RIFF header on it.
		if (!pcm_to_wav(buffer, size, format, samplerate, channels, pcm_buffer)) {
			std::string().swap(pcm_buffer);
			return false;
		}
		// At this point we can just use the sound service to load this. We use the low level API though because we need to be clear that no filters apply.
		// Also, our PCM buffer is a permanent class property so we can enjoy the speed of async loading.
		if (load_special(":pcm", g_memory_protocol_slot, memory_protocol::directive(&pcm_buffer[0], pcm_buffer.size()), sound_service::null_filter_slot, nullptr, MA_SOUND_FLAG_DECODE | MA_SOUND_FLAG_ASYNC)) return true;
		std::string().swap(pcm_buffer); // As in load_string_async().
		return false;
	}
	// The WAV a sound loaded from PCM or a string decodes from, which MiniAudio is done with once it decoded it: it was kept until the sound closed, so that each such sound, as each utterance speech queued, held its audio twice. Let go of when the sound is played after that.
	void let_go_of_decoded_wav() {
		if (!pcm_buffer.empty() && load_completed.test() && !decoding(source.get())) std::string().swap(pcm_buffer);
	}
	// A script's PCM at a sample rate of a few hertz was resampled up to the engine's as it loaded, so that a second at 1 Hz took gigabytes: below min_sample_rate, it is refused. Above the highest, and with a channel count past MA_MAX_CHANNELS, it was refused only once the sound already loaded had been closed, and dr_wav keeps the count in 16 bits, so one past 65535 loaded other audio, or at a multiple of 65536 divided by zero.
	static bool pcm_format_in_range(int samplerate, int channels) {
		if (samplerate >= int(min_sample_rate) && samplerate <= ma_standard_sample_rate_max && channels >= 1 && channels <= MA_MAX_CHANNELS) return true;
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	bool load_pcm_script_array(CScriptArray *buffer, int samplerate, int channels) override {
		if (!buffer)
			return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As sound.open(null) says, which this didn't.
		ma_format format = ma_format_from_angelscript_type(buffer->GetElementTypeId());
		if (format == ma_format_unknown || !pcm_format_in_range(samplerate, channels)) return false;
		if (!count_fits((unsigned long long)buffer->GetSize() * buffer->GetElementSize())) return false; // Past 4 GiB, which the 32-bit product wrapped to a few bytes, loaded as a sliver of the array, as the memory_buffer overload refuses it.
		return load_pcm(buffer->GetBuffer(), buffer->GetSize() * buffer->GetElementSize(), format, samplerate, channels);
	}
	bool load_pcm_script_memory_buffer(script_memory_buffer* buffer, int samplerate, int channels) override {
		if (!buffer)
			return false;
		ma_format format = ma_format_from_angelscript_type(buffer->subtypeid);
		if (format == ma_format_unknown || !pcm_format_in_range(samplerate, channels)) return false;
		if (!count_fits((unsigned long long)buffer->size * buffer->get_element_size())) return false;
		return load_pcm(buffer->ptr, buffer->size * buffer->get_element_size(), format, samplerate, channels);
	}
	bool stream_pcm(const void* data, unsigned int size_in_frames, ma_format format, unsigned int sample_rate, unsigned int channels, unsigned int buffer_size) override {
		if (format != ma_format_unknown) {
			if (!buffer_size) buffer_size = size_in_frames > UINT_MAX / 2? UINT_MAX : size_in_frames * 2; // Twice it, which wrapped in 32 bits past 2^31 frames to a ring of a frame or two the rest was queued through, a frame at a time.
			if (!channels) channels = get_engine()->get_channels();
			if (!buffer_size) { // Nothing to size a buffer by: refused before the sound loaded already goes. More than MA_MAX_CHANNELS channels are taken, as they always were (549537e5 refused them): a sound's queue is no node, whose channel count MiniAudio keeps in 8 bits, and MiniAudio's engine node converts it (see float_source()).
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return false;
			}
			unique_ptr<pcm_queue> made_queue = make_unique<pcm_queue>(); // Made before the sound loaded goes: a queue MiniAudio refuses, as one too big, closed it before refusing, as no other refusal here does.
			if ((g_soundsystem_last_error = made_queue->init(format, channels, buffer_size)) != MA_SUCCESS) return false;
			// A first chunk more than the new queue holds, on an audio thread, where nothing waits for room (see below): refused here, before the sound loaded goes, rather than after it was closed for a queue that then took none of it. A chunk that fits always fits the empty queue.
			if (audio_engine_impl::on_audio_thread() && ma_pcm_rb_available_write(&made_queue->rb) < size_in_frames) return (g_soundsystem_last_error = MA_TOO_BIG) == MA_SUCCESS;
			if (snd) close_to_reload();
			complete_if_failed failed{this}; // As in load_source(): a queue whose sound couldn't be made, as on running out of memory.
			if (!sample_rate) sample_rate = get_engine()->get_sample_rate();
			// As load_special() makes a sound: not attached by MiniAudio, so without the graph lock, and handed to snd once made. The queue is the sound's only once the sound is made: before, running out of memory making the sound, or the view it reads the queue through, left a queue with no sound to read it, taken by every later stream_pcm() for one running, which then refused or timed out.
			held_sound_ptr made(new held_sound());
			ma_pcm_rb_set_sample_rate(&made_queue->rb, sample_rate);
			ma_data_source* reading;
			try {
				reading = float_source(&made_queue->base, view, get_engine()->get_channels());
			} catch (...) {
				view.reset();
				throw;
			}
			if ((g_soundsystem_last_error = ma_sound_init_from_data_source(get_engine()->get_ma_engine(), reading, MA_SOUND_FLAG_NO_DEFAULT_ATTACHMENT, nullptr, &*made)) != MA_SUCCESS) {
				view.reset();
				return false; // The queue freed with made_queue.
			}
			pcm_stream = std::move(made_queue);
			adopt_sound(std::move(made));
			if (!loaded_or_closed([&]() { return postload(":pcm", false); })) return false; // Closed: its queue went with it, rather than taking frames nothing reads.
			play(true);
		}
		if (!pcm_stream) { // No sample type to start one with, as for an array of a type that isn't one.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		// All of it or none where nothing can be waited on for room: on an audio thread (see below), and for a sound not playing, paused or stopped, which nothing reads until play(), or fading out to a pause_fade() stop, after which the rest waited on would be given up. A part queued before giving up the rest left the script unable to tell what was taken, to send the rest again, and play() resuming a paused sound played that part. The audio thread only makes room meanwhile.
		audio_engine_impl* const own_engine = dynamic_cast<audio_engine_impl*>(get_engine());
		const bool own_thread = audio_engine_impl::on_audio_thread() && own_engine && own_engine->mixed_on_this_thread(); // An audio thread mixing this sound's engine, which makes no room while it waits; another engine's is waited on as it always was.
		if ((own_thread || fade_paused || !(snd && ma_sound_is_playing(&*snd))) && ma_pcm_rb_available_write(&pcm_stream->rb) < size_in_frames) {
			g_soundsystem_last_error = size_in_frames > ma_pcm_rb_get_subbuffer_size(&pcm_stream->rb)? MA_TOO_BIG : MA_BUSY; // More than the whole queue holds, which no later call can take either, to be sent in parts.
			return false;
		}
		const char* input = (const char*)data;
		unsigned int frames_written = 0;
		pcm_queue* const queue = pcm_stream.get(); // The queue written to, which another thread's close() or load can take while the wait below lets go of the sound's lock.
		unsigned int frame_size = ma_get_bytes_per_frame(ma_pcm_rb_get_format(&pcm_stream->rb), ma_pcm_rb_get_channels(&pcm_stream->rb));
		// A full buffer is waited on while the sound plays it out; when nothing has made room for a second, as when the sound was stopped meanwhile or its engine is never read, the rest is given up rather than waited on forever.
		std::chrono::steady_clock::time_point waiting_since;
		bool waiting = false;
		while (size_in_frames) {
			void* buffer_ptr = nullptr;
			unsigned int frames_requested = size_in_frames;
			if ((g_soundsystem_last_error = ma_pcm_rb_acquire_write(&pcm_stream->rb, &frames_requested, &buffer_ptr)) != MA_SUCCESS || !buffer_ptr) return false;
			if (!frames_requested) {
				ma_pcm_rb_commit_write(&pcm_stream->rb, 0);
				if (own_thread) { // Not waited on the audio thread mixing this sound, which makes the room only once the wait is given up; another engine's audio thread waits, holding its own engine up meanwhile, as it always did.
					g_soundsystem_last_error = MA_BUSY;
					return false;
				}
				if (!waiting) {
					waiting = true;
					waiting_since = std::chrono::steady_clock::now();
				} else if (std::chrono::steady_clock::now() - waiting_since >= std::chrono::seconds(1)) {
					g_soundsystem_last_error = MA_TIMEOUT;
					return false;
				}
				if (!wait_for_room(queue)) return false;
				continue;
			}
			waiting = false;
			memcpy(buffer_ptr, input + (size_t)frames_written * frame_size, frames_requested * frame_size); // In 64 bits: a call waiting on through more than 4 GiB wrapped back into what it had written.
			if ((g_soundsystem_last_error = ma_pcm_rb_commit_write(&pcm_stream->rb, frames_requested)) != MA_SUCCESS) return false;
			pcm_stream->wrote(frames_requested);
			frames_written += frames_requested;
			size_in_frames -= frames_requested;
		}
		return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // An empty chunk too, which wrote nothing to say so.
	}
	// A millisecond for the sound to play room free in queue, the script's lock on this sound let go of meanwhile when a script's call holds it (see sound_stream_pcm_script()): held, another thread's stop(), pause(), close() and getters, and a processing callback's reads, which were refused on every block, waited for the whole chunk to be queued. False, with MA_INVALID_OPERATION, once the queue is gone, as another thread's close() or load takes it with what was queued.
	bool wait_for_room(pcm_queue* queue) {
		pcm_write_letting_go* letting_go = pcm_write_letting_go::current;
		if (letting_go && letting_go->writer == this && letting_go->lock.owns_lock()) {
			letting_go->lock.unlock();
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
			letting_go->lock.lock();
		} else std::this_thread::sleep_for(std::chrono::milliseconds(1));
		if (pcm_stream.get() == queue) return true; // No other queue can be made at its address meanwhile: only stream_pcm() makes one, which pcm_writer_mutex keeps to one at a time.
		g_soundsystem_last_error = MA_INVALID_OPERATION;
		return false;
	}
	bool stream_pcm_script_array(CScriptArray *buffer, unsigned int sample_rate, unsigned int channels, unsigned int buffer_size) override {
		if (!buffer)
			return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		ma_format format = ma_format_from_angelscript_type(buffer->GetElementTypeId());
		if (pcm_stream) {
			if (format != ma_pcm_rb_get_format(&pcm_stream->rb)) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Not the sample type the stream was started with.
			if (sample_rate && sample_rate != ma_pcm_rb_get_sample_rate(&pcm_stream->rb) || channels && channels != ma_pcm_rb_get_channels(&pcm_stream->rb)) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Nor another rate or channel count, which were ignored, the data read in the first call's layout; 0 keeps the stream's.
			format = ma_format_unknown;
		}
		int nchannels = pcm_stream? ma_pcm_rb_get_channels(&pcm_stream->rb) : channels? channels : get_engine()->get_channels();
		if (buffer->GetSize() && buffer->GetSize() < (asUINT)nchannels) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Less than a frame, which queued nothing while reporting true.
		return stream_pcm(buffer->GetBuffer(), buffer->GetSize() / nchannels, format, sample_rate, channels, buffer_size);
	}
	bool stream_pcm_script_memory_buffer(script_memory_buffer* buffer, unsigned int sample_rate, unsigned int channels, unsigned int buffer_size) override {
		if (!buffer)
			return false;
		ma_format format = ma_format_from_angelscript_type(buffer->subtypeid);
		if (pcm_stream) {
			if (format != ma_pcm_rb_get_format(&pcm_stream->rb)) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
			if (sample_rate && sample_rate != ma_pcm_rb_get_sample_rate(&pcm_stream->rb) || channels && channels != ma_pcm_rb_get_channels(&pcm_stream->rb)) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
			format = ma_format_unknown;
		}
		int nchannels = pcm_stream? ma_pcm_rb_get_channels(&pcm_stream->rb) : channels? channels : get_engine()->get_channels();
		if (!count_fits(buffer->size / nchannels)) return false;
		if (buffer->size && buffer->size < (size_t)nchannels) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As for an array.
		return stream_pcm(buffer->ptr, buffer->size / nchannels, format, sample_rate, channels, buffer_size);
	}
	bool open(audio_data_source* ds) override {
		if (!ds) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		complete_if_failed failed{this}; // For the whole call, as in load_source(): declared in the try below, a refusal after it, or the sound closed at the depth limit, left load_complete false, as no other failed load does.
		if (snd && datasource_opened && ds == datasource) close_to_reload(); // The source it plays, which is_used() below counts this sound as reading: closed and opened anew, as open() does with another source, rather than refused.
		// A reference of this call's own, let go of after the lock below: the script's, which the releases below let go of, can be the last.
		ds->duplicate();
		struct call_reference { audio_data_source* ds; ~call_reference() { ds->release(); } } kept_alive{ds};
		// The source's lock, from the checks below until this sound counts as its user: another thread's ds.close() or open() would free the decoder this sound is being made on, and another sound's open() would pass the same checks.
		auto source_guard = audio_data_source_impl::lock_source_of(ds);
		// Refused with the reference let go of: busy, on an audio thread, or a source that can't be opened. A sound's own source is freed by that sound when it closes, as this one does to open it, and one another sound or chain reads would be read from two places.
		auto refused = [&]() {
			if (audio_data_source_impl::is_ours(ds) && !source_guard) return true;
			if (ds->get_active() && !audio_data_source_impl::is_sound_owned(ds) && !audio_data_source_impl::is_used(ds)) return false;
			g_soundsystem_last_error = ds->get_active()? MA_INVALID_OPERATION : MA_INVALID_ARGS;
			return true;
		};
		if (refused()) {
			ds->release();
			return false;
		}
		if (snd) { // Closed without the source's lock, as closing rewires this sound's chains, whose locks a chain adding the source takes before the source's (see audio_data_source_impl::attach_output_bus()); checked again once it is taken anew.
			if (source_guard.owns_lock()) source_guard.unlock();
			close_to_reload();
			source_guard = audio_data_source_impl::lock_source_of(ds);
			if (refused()) {
				ds->release();
				return false;
			}
		}
		// The script's reference is this sound's from here, let go of on a throw too, as on running out of memory, and the source's looping put back once chain_source() set it aside: kept, the source was never freed.
		ma_bool32 looped = MA_FALSE;
		bool looping_read = false;
		try {
		audio_data_source_impl::prepare_length_of(ds); // Before the sound reads it.
		looped = ma_data_source_is_looping(ds->get_ma_data_source()); // Before chain_source() sets it aside.
		looping_read = true;
		held_sound_ptr made(new held_sound()); // As load_special() makes a sound.
		if ((g_soundsystem_last_error = ma_sound_init_from_data_source(get_engine()->get_ma_engine(), float_source(chain_source(ds->get_ma_data_source(), get_engine(), chain), view, get_engine()->get_channels()), MA_SOUND_FLAG_NO_DEFAULT_ATTACHMENT, nullptr, &*made)) != MA_SUCCESS) {
			view.reset();
			chain.reset();
			ma_data_source_set_looping(ds->get_ma_data_source(), looped);
			ds->release();
			return false;
		}
		adopt_sound(std::move(made));
		} catch (...) {
			last_error_kept kept;
			view.reset();
			chain.reset();
			if (looping_read) ma_data_source_set_looping(ds->get_ma_data_source(), looped);
			ds->release();
			throw;
		}
		source_looped = looped;
		datasource = ds;
		datasource_opened = true;
		audio_data_source_impl::add_user(ds); // So it can't be closed while this sound reads it.
		if (source_guard.owns_lock()) source_guard.unlock(); // Before the sound is attached, as for close_to_reload() above.
		return loaded_or_closed([&]() { return postload(":datasource", false); });
	}
	bool is_load_completed() const override {
		return load_completed.test();
	}
	// It's possible that this sound could still be loading in a job thread when we let go of its load. Unfortunately there isn't a way to cancel this, so we have to just wait.
	void let_go_of_load_state() {
		if (!load_state) return;
		{
			std::unique_lock<std::mutex> lock(load_state->mtx);
			load_state->cv.wait(lock, [this]() { return load_state->done; });
		}
		load_state->abandon();
		load_state = nullptr;
	}
	bool close() override {
		// A source still being decoded is handed to reap() once the sound is off it, when reserve_reap() gives it a place, rather than waited for here, and its load state let go of without waiting for its end. The memory a source loaded from memory decodes from goes with it, at the same place: a string that kept it within itself, which no file's header is small enough for, would move it, and then the source is waited for here.
		unique_ptr<source_reap> reaped;
		ma_resource_manager *source_manager = source? (claimed_manager? claimed_manager : ma_engine_get_resource_manager(get_engine()->get_ma_engine())) : nullptr;
		// On an audio thread, as when a processing callback lets a sound go, which mustn't wait out the rest of a decode, nor a stream's last read, a stalled network read included, a stream too, and past the places reserve_reap() otherwise gives.
		const bool audio_thread = audio_engine_impl::on_audio_thread();
		// A URL's stream on any thread: waited for here, a stalled read held close(), a reload and the script behind it for up to a minute.
		const bool network = source && (source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM) && (source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_UNKNOWN_LENGTH);
		if (decoding(source.get()) || network || audio_thread && source && (source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM)) {
			// Made before its place is taken: running out of memory after left the place taken for good, which the engine's destruction and the process's exit then waited for.
			try {
				reaped = make_unique<source_reap>();
			} catch (...) {} // Waited for here instead, as with no place.
			if (reaped && !reserve_reap(source_manager, audio_thread || network, network)) reaped.reset();
		}
		if (reaped) {
			reaped->manager = source_manager;
			reaped->network = network;
			const char *decoded_from = pcm_buffer.data();
			reaped->pcm_buffer = std::move(pcm_buffer);
			if (!reaped->pcm_buffer.empty() && reaped->pcm_buffer.data() != decoded_from) {
				pcm_buffer = std::move(reaped->pcm_buffer);
				reaped.reset();
				end_reap(source_manager, network);
			}
		}
		if (reaped && load_state) {
			load_state->abandon();
			load_state = nullptr;
		} else let_go_of_load_state();
		if (!snd) {
			if (!source) std::string().swap(pcm_buffer); // A load_pcm() that failed, with no source left to decode it.
			if (pcm_stream) { // Nothing reads a queue without a sound.
				pcm_stream->uninit();
				pcm_stream.reset();
			}
			load_completed.clear(); // As for a sound closed after loading: a load that failed left it set.
			return nothing_loaded();
		}
		let_go_of_spatializer();
		// Taken out of snd under the lock a listener's move and the audio thread read snd under, so neither reads the sound while it is freed.
		held_sound_ptr closing;
		{
			unique_lock<mutex> lock(spatialization_params_mutex);
			closing = std::move(snd);
		}
		ma_resource_manager_data_buffer *failed_buffer = reaped? nullptr : finish_load_jobs(source.get());
		// Off the graph first, which waits for the audio thread to stop reading the sound, so nothing reads what is let go of below.
		std::vector<audio_node*> attached; // What its output was attached to, as by the script by hand, let go of after the graph lock: kept, the references lasted until the next load or the sound's end, an encoder it went into left open and output_attached() reading true for a closed sound.
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
			ma_node_detach_all_output_buses(&*closing);
			attached.swap(output_connections);
			drop_rate_bridges();
			node = nullptr; // Under the lock attaching reads it under, before the sound is freed: cleared after, an attach into the sound read the freed node.
		}
		for (audio_node* n : attached) if (n) n->release();
		// A wrapper the script got of the sound's own source is emptied before the source is freed with the sound, rather than left pointing at it; this also lets go of sources chained to it. Not under the graph lock, which the wrapper takes after its own.
		if (datasource && !datasource_opened) {
			if (auto impl = dynamic_cast<audio_data_source_impl*>(datasource)) impl->forget_source();
		}
		// Already off the graph, and a sound takes no input, so uninitializing it changes no node's lists: the graph lock isn't held across it, nor across freeing its source, as freeing a stream waits for its reads, a stalled network read included. A buffer in the resource cache is freed under the cache's lock, as it is made.
		if (failed_buffer) free_failed_buffer(failed_buffer);
		ma_sound_uninit(&*closing); // The sound doesn't own its source, which is freed after it.
		view.reset();
		front.reset();
		chain.reset();
		if (reaped) {
			reaped->source = std::move(source);
			if (claimed_manager) {
				reaped->claimed_name = std::move(claimed_name);
				claimed_manager = nullptr;
				claimed_name.clear();
			}
			reap(std::move(reaped));
		} else if (source) {
			std::shared_lock<std::shared_mutex> tree_lock(g_resource_tree_mutex, std::defer_lock);
			bool tree_held = true;
			if (!(source->flags & MA_RESOURCE_MANAGER_DATA_SOURCE_FLAG_STREAM)) {
				if (!audio_thread) tree_lock.lock();
				else tree_held = tree_lock.try_lock();
			}
			// On an audio thread the tree's lock is only tried: a load holding the tree whole, as one tried again without flags for a file that couldn't be decoded, held a processing callback letting a sound go for as long, 100 ms for a large file; the source is then freed on a thread of its own. Its jobs are done (see finish_load_jobs() above), so it no longer reads memory this sound keeps.
			unique_ptr<source_reap> late;
			if (!tree_held) { // As above, made before its place is taken.
				try {
					late = make_unique<source_reap>();
				} catch (...) {}
				if (late && !reserve_reap(source_manager, true)) late.reset();
			}
			if (late) {
				late->manager = source_manager;
				late->source = std::move(source);
				if (claimed_manager) {
					late->claimed_name = std::move(claimed_name);
					claimed_manager = nullptr;
					claimed_name.clear();
				}
				reap(std::move(late));
			} else {
				if (!tree_held) tree_lock.lock();
				uninit_resource_source(&*source);
				if (tree_lock.owns_lock()) tree_lock.unlock();
				source.reset();
			}
		}
		if (claimed_manager) {
			let_go_of_buffer_name(claimed_manager, claimed_name);
			claimed_manager = nullptr;
			claimed_name.clear();
		}
		closing.reset();
		if (datasource) {
			if (datasource_opened) {
				ma_data_source_set_looping(datasource->get_ma_data_source(), source_looped);
				audio_data_source_impl::remove_user(datasource);
			}
			datasource->release();
			datasource = nullptr;
		}
		datasource_opened = false;
		node = nullptr;
		if (pcm_stream) pcm_stream->uninit();
		pcm_stream.reset();
		std::string().swap(pcm_buffer); // Its memory too, which resize(0) kept with the object.
		loaded_filename.clear();
		load_completed.clear();
		paused = paused_idle = fade_paused = fade_from_stop = should_autoclose = false;
		g_soundsystem_last_error = MA_SUCCESS; // Closed, rather than reading as an earlier call's refusal.
		return true;
	}
	// close() before a load, play or open puts something new in the sound: keeping autoclose, which a script's own close() clears, so that a sound set to autoclose before it loaded again wasn't freed the moment the script let go of it.
	void close_to_reload() {
		const bool autoclose = should_autoclose;
		close();
		should_autoclose = autoclose;
	}
	void set_autoclose(bool enabled) override { should_autoclose = enabled; }
	bool get_autoclose() const override { return should_autoclose; }
	const std::string &get_loaded_filename() const override { return loaded_filename; }
	audio_data_source* get_datasource() const override {
		if (!datasource && snd) {
			if ((datasource = audio_data_source_get(own_source(), get_engine())) == nullptr) return nullptr;
			if (auto impl = dynamic_cast<audio_data_source_impl*>(datasource)) impl->mark_sound_owned();
		}
		return datasource;
	}
	bool get_active() override {
		return snd ? true : false;
	}
	// Not once it played to its end, as one does while pause_fade() fades it out, as its page says a sound that isn't playing doesn't read as paused: play() then starts it from its start rather than resuming it.
	bool get_paused() override {
		return snd ? !get_playing() && (paused || paused_idle) && !at_end_seen(&*snd) : false; // As playing reads, at a stop's frame too.
	}
	// Playing, or started and due to play, its start scheduled ahead with set_start_time(), which ma_sound_is_playing() reads as stopped until then: not a sound stopped, played to its end or never started, nor one whose scheduled stop has come, which MiniAudio leaves started (see clear_stop_for_restart()).
	bool started_to_play() {
		if (!snd || ma_node_get_state(&*snd) != ma_node_state_started) return false;
		return ma_node_get_state_time(&*snd, ma_node_state_stopped) > heard_until();
	}
	// Whether an autoclosed sound the script let go of has anything left to play: started_to_play(), but not for a sound playing a queue, which never ends as it pads every read with silence, so that it was kept, mixed every block, for good. A stream_pcm() sound, which nothing can feed once let go of, is done once its queue is empty; one playing a ring buffer or microphone it opened, which goes on as long as that is written to, isn't kept.
	bool still_to_play() {
		if (!started_to_play()) return false;
		if (pcm_stream) return pcm_stream->readable() > 0;
		return !(datasource_opened && audio_data_source_impl::live_queue(datasource));
	}
	bool play(bool reset_loop_state = true) override {
		if (!on_an_audio_thread()) let_go_of_decoded_wav(); // Not on an audio thread, where speech's fallback starts its next utterance: freeing megabytes of WAV there held up the mix; a later play or close lets go of it.
		const bool resuming = paused; // Paused by pause() or pause_fade() while playing.
		if (fade_paused && snd) clear_stop_for_restart(true); // A pause_fade() still fading out is called off.
		paused = paused_idle = fade_paused = false;
		// A sound that isn't playing drops what was queued before it is started again, through its reader: see pcm_queue. One already playing or due to start keeps its queue, as does one resumed from a pause.
		if (pcm_stream && !resuming && !started_to_play()) pcm_stream->discard();
		wait_out_flush();
		bool looping = snd && ma_sound_is_looping(&*snd);
		if (still_ending() && restart_if_ending()) {
			if (reset_loop_state) ma_sound_set_looping(&*snd, MA_FALSE);
			clear_stop_for_restart();
			g_soundsystem_last_error = MA_SUCCESS;
			return true;
		}
		return started_or_undone(mixer_impl::play(reset_loop_state), looping);
	}
	bool play_looped() override {
		if (pcm_stream) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // Fed by stream_pcm(), it has no end to loop from, as play_wait() says; one playing a ring buffer or microphone it opened plays, as it always did.
		if (!on_an_audio_thread()) let_go_of_decoded_wav(); // As play() leaves it there.
		if (fade_paused && snd) clear_stop_for_restart(true);
		paused = paused_idle = fade_paused = false;
		wait_out_flush();
		bool looping = snd && ma_sound_is_looping(&*snd);
		if (still_ending() && restart_if_ending()) {
			ma_sound_set_looping(&*snd, MA_TRUE);
			clear_stop_for_restart();
			g_soundsystem_last_error = MA_SUCCESS;
			return true;
		}
		return started_or_undone(mixer_impl::play_looped(), looping);
	}
	// A sound that read its end in a block of the audio thread, which stops it in its next, counts as playing until then, so that ma_sound_start() left it to be stopped while play() returned true. play() waits that stop out, a block or two at most, and then starts the sound as any at its end: from its start, or not, with the error, when its source can't go back there. Whether the sound is still in that window: so it is with no audio thread to wait for, as for an engine without a device, which the script reads, or on the audio thread itself, as in a processing callback, or once the wait ran out, as for a device not running, when the audio thread is asked to start it instead (see restart_if_ending()).
	bool still_ending() {
		if (!snd || !at_end_seen(&*snd) || !ma_sound_is_playing(&*snd)) return false;
		held_sound* h = held(&*snd);
		if ((get_engine()->get_flags() & audio_engine::NO_DEVICE) || audio_engine_impl::on_audio_thread() || h->restart.load() == held_sound::restart_asked) return true; // An ask left by an earlier call stands.
		// Waited out only while the audio thread goes on processing the sound, as it does in each block it reads the engine, however far apart a device asks for its blocks: not for an engine stopped, nor once the engine's time moved 50 ms without a call of the sound's processing, as for a mixer stopped, nor for longer than 200 ms, as for a device lost.
		audio_engine_impl* engine_impl = dynamic_cast<audio_engine_impl*>(get_engine());
		if (engine_impl && !engine_impl->meant_to_run()) return true;
		ma_engine* engine = ma_sound_get_engine(&*snd);
		const ma_uint64 idle_frames = std::max<ma_uint64>(1, ma_engine_get_sample_rate(engine) / 20);
		const auto give_up = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
		ma_uint32 calls = h->processed.load();
		ma_uint64 processed_at = ma_engine_get_time_in_pcm_frames(engine);
		while (at_end_seen(&*snd) && ma_sound_is_playing(&*snd) && std::chrono::steady_clock::now() < give_up && !(engine_impl && !engine_impl->meant_to_run())) {
			std::this_thread::sleep_for(std::chrono::microseconds(500));
			const ma_uint32 now_calls = h->processed.load();
			const ma_uint64 now_time = ma_engine_get_time_in_pcm_frames(engine);
			if (now_calls != calls) {
				calls = now_calls;
				processed_at = now_time;
			} else if (now_time - processed_at > idle_frames) break;
		}
		return at_end_seen(&*snd) && ma_sound_is_playing(&*snd);
	}
	// MiniAudio's ma_sound_start() reads the end flag itself, which give_end() turns off while it flushes the end (see held_sound::flushing), so that a play() of a sound stopped during that flush started it without going back to its start, and the audio thread stopped it at its end again: waited out first, one call of the sound's processing at most, which never waits on this thread.
	void wait_out_flush() {
		while (snd && held(&*snd)->flushing.load()) std::this_thread::yield();
	}
	// The audio thread is asked to play a sound still in that window on from its start, which it does in its next block, or once it stopped it in the block under way; a sound stopped meanwhile is taken back and started as any at its end. Whether the audio thread was asked. Its seek can't tell play() that a source can't go back to its start, which then reads nothing more and ends.
	bool restart_if_ending() {
		if (!snd || !at_end_seen(&*snd) || !ma_sound_is_playing(&*snd)) return false;
		held_sound* h = held(&*snd);
		ma_uint64 none = ~(ma_uint64)0;
		h->seek_target.compare_exchange_strong(none, 0); // Its position reads its start at once, as after ma_sound_start(); made once the audio thread clears its end.
		h->restart.store(held_sound::restart_asked);
		if (ma_sound_is_playing(&*snd)) return true;
		int asked = held_sound::restart_asked;
		return !h->restart.compare_exchange_strong(asked, held_sound::restart_none); // Stopped meanwhile: unless the block that stopped it took the ask, started by MiniAudio.
	}
	// Calls off a play() at the sound's end the audio thread hasn't started it for, and waits out one it is starting it for, before the sound is stopped.
	void call_off_restart() {
		if (!snd) return;
		std::atomic<int>& restart = held(&*snd)->restart;
		int asked = held_sound::restart_asked;
		restart.compare_exchange_strong(asked, held_sound::restart_none);
		while (restart.load() == held_sound::restart_taking) std::this_thread::yield(); // A few atomic operations on the audio thread, which never waits on this one.
	}
	// A sound at its end makes a seek once started again (see held_sound_process()); one that can't start again, its source unable to go back to its start, can't make it either, and its position read the seek's frame for good: the seek is dropped, the position reading its end again. Its looping is put back as it was, rather than left as the failed call set it.
	bool started_or_undone(bool started, bool looping) {
		if (started || !snd) return started;
		ma_sound_set_looping(&*snd, looping);
		if (ma_sound_at_end(&*snd)) held(&*snd)->seek_target.store(~(ma_uint64)0);
		return started;
	}
	bool play_wait() override {
		audio_engine_impl* mixing = nullptr;
		if (!begin_play_wait(mixing)) return false;
		struct wait_end { ~wait_end() { audio_engine_impl::end_audio_wait(); } } ending;
		bool refused = false;
		while (waits_for_end(mixing, refused)) wait(5);
		return !refused;
	}
	// play_wait() in two parts, for the script's, which lets go of the sound's lock while it waits (see sound_play_wait_script()).
	// On an audio thread, as in a processing callback, a sound of another engine is waited for as it always was, holding this thread's engine up meanwhile; one its own engine plays, or one mixed into it, which plays nothing while it waits, is refused, as is a wait on an engine whose callback waits for this one, which waited for good. A wait begun is ended with audio_engine_impl::end_audio_wait().
	bool begin_play_wait(audio_engine_impl*& mixing) {
		audio_engine_impl* const own = dynamic_cast<audio_engine_impl*>(get_engine());
		mixing = audio_engine_impl::on_audio_thread() && own? own->mixing_device_engine() : nullptr;
		if (audio_engine_impl::on_audio_thread() && !audio_engine_impl::begin_audio_wait(mixing)) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		if (pcm_stream) { // Fed by stream_pcm(), it has no end to wait for; one playing a ring buffer or microphone it opened is played and waited for until another thread stops or pauses it, as it always was.
			audio_engine_impl::end_audio_wait();
			return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		}
		if (play()) return true;
		audio_engine_impl::end_audio_wait();
		return false;
	}
	// Whether play_wait() waits on: the sound playing or due to start, its start scheduled ahead, which get_playing() reads as not playing until then, so play_wait() returned before it played. On an audio thread, its engine mixed into this thread's meanwhile, which would never play it, ends the wait refused.
	bool waits_for_end(audio_engine_impl*& mixing, bool& refused) {
		if (!started_to_play()) return false;
		if (!audio_engine_impl::on_audio_thread()) return true;
		audio_engine_impl* const own = dynamic_cast<audio_engine_impl*>(get_engine());
		audio_engine_impl* const now = own? own->mixing_device_engine() : nullptr;
		if (now == mixing) return true;
		audio_engine_impl::end_audio_wait();
		if (audio_engine_impl::begin_audio_wait(mixing = now)) return true;
		refused = true;
		g_soundsystem_last_error = MA_INVALID_OPERATION;
		return false;
	}
	bool stop() override {
		if (fade_paused && snd) clear_stop_for_restart(true); // Stopped now, so the pause_fade() stop still to come would stop the sound once it plays again.
		paused = paused_idle = fade_paused = false;
		call_off_restart(); // A play() just before, at the sound's end, isn't made after it.
		if (!mixer_impl::stop()) return false;
		if (!chain && get_length_in_frames() == 0 && !rewinds_without_length()) return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // A stream without a length, such as PCM or a URL, has no start to go back to; a chain always has (see seek_in_frames()). Stopped, rather than with the length's MA_NOT_IMPLEMENTED left behind.
		return seek(0);
	}
	// Not a stream_pcm() sound, which pause() always left playing, returning false; pause_fade() pauses one, and play() resumes its queue.
	// A sound not playing or due to start, as one stopped or never started, reads as paused, as it always did, but play() starts it as any start does, dropping a stream_pcm() sound's queue rather than resuming what stop() ended.
	bool pause() override {
		if (snd && pcm_stream) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		if (snd) {
			call_off_restart(); // As in stop().
			const bool playing = started_to_play();
			g_soundsystem_last_error = ma_sound_stop(&*snd);
			if (g_soundsystem_last_error == MA_SUCCESS) (playing? paused : paused_idle) = true;
			return g_soundsystem_last_error == MA_SUCCESS;
		}
		return nothing_loaded();
	}
	bool pause_fade(unsigned long long length) override {
		return (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES) ? pause_fade_in_frames(length) : pause_fade_in_milliseconds(length);
	}
	bool pause_fade_in_frames(unsigned long long frames) override {
		if (snd) {
			if (!started_to_play()) return paused_idle = (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // Read as paused, as pause() leaves a sound that isn't playing, with no stop scheduled for it, which play() called off.
			if (drop_deferred_fade()) fade_from_stop = false; // Its fade, which begins now, replaces one scheduled ahead; a stop's that never began left the fader as it was, the script's own fade, which pause_fade(0), a plain stop, then kept.
			stop_fade_set(schedule_pause_fade(frames));
			paused = fade_paused = true; // As pause() does, so play() resumes it.
			return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS;
		}
		return nothing_loaded();
	}
	bool pause_fade_in_milliseconds(unsigned long long frames) override {
		if (!snd) return nothing_loaded();
		if (frames_fit(frames, ma_engine_get_sample_rate(ma_sound_get_engine(&*snd)))) {
			if (!started_to_play()) return paused_idle = (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // As above.
			if (drop_deferred_fade()) fade_from_stop = false;
			stop_fade_set(schedule_pause_fade(frames * ma_engine_get_sample_rate(ma_sound_get_engine(&*snd)) / 1000)); // As MiniAudio counts the fade's frames.
			paused = fade_paused = true;
			return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS;
		}
		return false;
	}
	void set_timed_fade(float start_volume, float end_volume, unsigned long long length, unsigned long long absolute_time) override {
		return (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES) ? set_timed_fade_in_frames(start_volume, end_volume, length, absolute_time) : set_timed_fade_in_milliseconds(start_volume, end_volume, length, absolute_time);
	}
	// The volumes are linear gains on every engine, as MiniAudio takes them and as these always took them; only FLT_MAX, the current volume, is MiniAudio's -1. Converted from decibels on an engine with PERCENTAGE_ATTRIBUTES, as set_fade()'s are, a script's set_timed_fade(0, 1, ...) no longer faded in from silence.
	static void timed_fade_start(float &start_volume) { if (start_volume == FLT_MAX) start_volume = -1; }
	void set_timed_fade_in_frames(float start_volume, float end_volume, unsigned long long frames, unsigned long long absolute_time_in_frames) override {
		if (!snd) return;
		timed_fade_start(start_volume);
		if (!playable_fade(start_volume, end_volume)) return;
		reset_stop_fade(); // It replaces a stop's fade, as in MiniAudio's only fader.
		if (absolute_time_in_frames == ~(ma_uint64)0) return set_timed_fade_now(start_volume, end_volume, frames);
		defer_fade(start_volume, end_volume, frames, absolute_time_in_frames);
	}
	// ~0 is now to MiniAudio, which then begins the fade where it takes it, over its whole length, as a fade set at once: counted from the engine's time instead, which is the start of the block under way while the audio thread processes one, a fade shorter than a block given in the next jumped to its end.
	void set_timed_fade_now(float start_volume, float end_volume, ma_uint64 frames) {
		drop_deferred_fade(); // It replaces one scheduled ahead, as set_fade() does.
		set_fade_now(start_volume, end_volume, std::min<ma_uint64>(frames, UINT_MAX));
	}
	void set_timed_fade_in_milliseconds(float start_volume, float end_volume, unsigned long long frames, unsigned long long absolute_time_in_frames) override {
		if (!snd) return;
		timed_fade_start(start_volume);
		if (!playable_fade(start_volume, end_volume)) return;
		ma_uint32 rate = ma_engine_get_sample_rate(ma_sound_get_engine(&*snd));
		const bool now = absolute_time_in_frames == ~(ma_uint64)0; // Now, as in frames, rather than refused for its size.
		if (!frames_fit(frames, rate) || !now && !frames_fit(absolute_time_in_frames, rate)) return;
		reset_stop_fade();
		if (now) return set_timed_fade_now(start_volume, end_volume, frames * rate / 1000);
		defer_fade(start_volume, end_volume, frames * rate / 1000, absolute_time_in_frames * rate / 1000); // As MiniAudio converts both.
	}
	void set_stop_time_with_fade(unsigned long long absolute_time, unsigned long long fade_length) override {
		return (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES) ? set_stop_time_with_fade_in_frames(absolute_time, fade_length) : set_stop_time_with_fade_in_milliseconds(absolute_time, fade_length);
	}
	// A stop the script schedules replaces one pause_fade() scheduled, which play() then keeps.
	void set_stop_time_with_fade_in_frames(unsigned long long absolute_time, unsigned long long fade_length) override {
		if (!snd) return;
		stop_if_stop_came();
		pause_called_off();
		stop_fade_set(schedule_stop_with_fade(absolute_time, fade_length));
		fade_paused = false;
	}
	// The stop is MiniAudio's, its fade waits in the sound for its time (see held_sound::fade_at), to fade from the volume the sound is at then. It replaces the fade of a stop before it, which goes back to full volume if it began, as a sound pause_fade() stopped is at 0 though it plays on at full volume once started.
	// pause_fade()'s stop, now and the fade's length on, as ma_sound_stop_with_fade_in_pcm_frames() makes it, its fade waiting in the sound as a stop's does rather than given to MiniAudio with that absolute start, from which MiniAudio counted its fader's cursor: with the engine's time moved on past 2^32 frames before it took the fade, as set_time_in_frames() can, the cursor overran its fader's processing, which wrote past the block. The length is cut to MiniAudio's limit for fades, so that the stop can't wrap past 2^64 to now, or to ~0, which is no stop at all. Returns that length.
	ma_uint64 schedule_pause_fade(ma_uint64 frames) {
		frames = std::min<ma_uint64>(frames, UINT_MAX);
		const ma_uint64 now = ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(&*snd)), stop = now < ~(ma_uint64)0 - frames? now + frames : ~(ma_uint64)0 - 1;
		if (frames > 0) schedule_stop_and_fade(stop, frames, now);
		else ma_node_set_state_time(&*snd, ma_node_state_stopped, stop);
		return frames;
	}
	// Returns the fade's length as limited, none for a stop at 0, which is a plain stop.
	ma_uint64 schedule_stop_with_fade(ma_uint64 stop, ma_uint64 fade) {
		if (fade > stop) fade = stop; // As MiniAudio limits it.
		fade = std::min<ma_uint64>(fade, UINT_MAX); // MiniAudio's limit for a fade, which the fade is given at most (see give_deferred_fade()): longer, it began that much before the stop, reached silence UINT_MAX frames later and played on silent, as playing, until the stop. As schedule_pause_fade() limits it.
		if (fade > 0) {
			reset_stop_fade(); // Replaced by this one, as MiniAudio's one fader is.
			schedule_stop_and_fade(stop, fade);
		} else { // No fade, which MiniAudio sets none for: a plain stop, which leaves an earlier stop's fade as set_stop_time() does, forgotten only when this stop is later (reset whatever the times, a stop at or before it made the volume jump back to full until then).
			const ma_uint64 previous = ma_node_get_state_time(&*snd, ma_node_state_stopped);
			ma_node_set_state_time(&*snd, ma_node_state_stopped, stop);
			if (stop > previous) {
				forget_stop_fade();
				fade_from_stop = false;
			}
		}
		return fade;
	}
	// A stop at stop with a fade of fade frames before it, from the volume the sound is at. The fade waits in the sound before the stop is set, so the audio thread never takes the stop without it. While the audio thread processes a block, the engine's time is that block's start, and the sound may have been processed in it already, without the fade, which it then gives in its next block: a stop before that block was taken there without processing the sound, the fade never heard and the sound cut at full volume, as a pause_fade() or a TTS interruption shorter than a block mostly were with the engine read on another thread, and a fade beginning before it was heard only in part. The fade then begins at that next block, the stop its length after. The audio thread records the block before it tries the fade's lock, so a block it gave nothing in, the script holding the lock, is seen too.
	// from: the engine's time a fade from now, as pause_fade()'s, whose length counts, was counted from; ~0 for a stop at an absolute time, which counts, and which is moved only when it would come before the sound could be processed with its fade, a stop that had come already being taken at once without one, as before. The block under way is judged at the time the stop was counted from: judged at a time read later, it could already be past the block that played the sound without the fade.
	void schedule_stop_and_fade(ma_uint64 stop, ma_uint64 fade, ma_uint64 from = ~(ma_uint64)0) {
		const bool relative = from != ~(ma_uint64)0;
		const ma_uint64 now = relative? from : ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(&*snd)), at = stop - fade;
		defer_fade(-1, 0, fade, at);
		ma_node_set_state_time(&*snd, ma_node_state_stopped, stop);
		held_sound* h = held(&*snd);
		const ma_uint64 block = current_block(now); // The block under way, if the sound was processed in it.
		if (block == ~(ma_uint64)0 || !h->fade_pending.load()) return; // Given in time in the next block the sound is processed in.
		const ma_uint64 next = block + SOUNDSYSTEM_FRAMESIZE;
		// From now, the fade begins in that block, which played the sound already; at a time, a stop from that block's end on lets the next give what is left of the fade, from the volume the sound is at, as for a fade given late.
		if (relative? at >= next : stop >= next || stop < block) return; // A stop before the block that played the sound came already, as audio past it was played.
		// Whether that block gave it is known once the audio thread is done with the sound there, a few microseconds at most: in it after the fade waited, it gives it, unless the lock was held, and then read the stop only after it was set, as MiniAudio reads a sound's state before processing it, so that the stop is moved before MiniAudio took it. A sound the audio thread is held up in, as by a slow datastream, isn't waited for past a few milliseconds.
		if (!audio_engine_impl::on_audio_thread()) {
			const auto give_up = std::chrono::steady_clock::now() + std::chrono::milliseconds(5);
			while (h->block_done.load() != block && h->block_at.load() == block && std::chrono::steady_clock::now() < give_up) std::this_thread::yield();
		}
		h->lock_fade();
		if (h->fade_pending.load() && !h->fade_given && h->fade_at == at) { // Not given since, nor replaced.
			// The block after it, or after the one under way should the audio thread have moved on, or the engine's time been set back, meanwhile, its stop passing before it could process the sound.
			const ma_uint64 time = ma_engine_get_time_in_pcm_frames(ma_sound_get_engine(&*snd)), still = current_block(time);
			const ma_uint64 later = still != ~(ma_uint64)0? std::max(still, time) : time;
			const ma_uint64 moved = later <= ~(ma_uint64)0 - SOUNDSYSTEM_FRAMESIZE? later + SOUNDSYSTEM_FRAMESIZE : later;
			h->fade_at = moved;
			ma_node_set_state_time(&*snd, ma_node_state_stopped, moved < ~(ma_uint64)0 - fade && moved + fade > stop? moved + fade : stop);
		}
		h->unlock_fade();
	}
	void set_stop_time_with_fade_in_milliseconds(unsigned long long absolute_time, unsigned long long fade_length) override {
		if (!snd) return;
		ma_uint32 rate = ma_engine_get_sample_rate(ma_sound_get_engine(&*snd));
		if (!frames_fit(absolute_time, rate) || !frames_fit(fade_length, rate)) return;
		stop_if_stop_came();
		pause_called_off();
		stop_fade_set(schedule_stop_with_fade(absolute_time * rate / 1000, fade_length * rate / 1000)); // As MiniAudio converts both.
		fade_paused = false;
	}
	// A plain stop replaces a stop with a fade too. Later than that stop, the fade goes with it, rather than leaving the sound silent until the new stop; at or before it, the fade runs on as MiniAudio left it, the sound stopping at the new stop faded as far as it got (forgotten there too, as af19a118 had it, the volume jumped back to full until the stop).
	void set_stop_time_in_frames(ma_uint64 absolute_time) override {
		const ma_uint64 previous = snd? ma_node_get_state_time(&*snd, ma_node_state_stopped) : ~(ma_uint64)0;
		mixer_impl::set_stop_time_in_frames(absolute_time);
		pause_called_off();
		replace_stop_fade(previous);
	}
	void set_stop_time_in_milliseconds(ma_uint64 absolute_time) override {
		frames_fit(absolute_time, snd? ma_engine_get_sample_rate(ma_sound_get_engine(&*snd)) : 0);
		const ma_uint64 previous = snd? ma_node_get_state_time(&*snd, ma_node_state_stopped) : ~(ma_uint64)0;
		mixer_impl::set_stop_time_in_milliseconds(absolute_time);
		pause_called_off();
		replace_stop_fade(previous);
	}
	void replace_stop_fade(ma_uint64 previous_stop) {
		if (!snd) return;
		if (ma_node_get_state_time(&*snd, ma_node_state_stopped) > previous_stop) forget_stop_fade();
		else fade_paused = false; // A stop the script scheduled, which play() keeps.
	}
	// A pause_fade() whose stop hasn't come, which a stop the script schedules replaces: the sound plays on, so it is no longer paused, which play() took for a resume after that stop came, a stream_pcm() sound keeping its queue as no other stopped sound does. One whose pause came, which stop_if_stop_came() stopped, or which pause() stopped since, stays paused.
	void pause_called_off() {
		if (fade_paused && snd && ma_node_get_state(&*snd) == ma_node_state_started) paused = false;
	}
	void forget_stop_fade() {
		if (!snd) return;
		reset_stop_fade();
		fade_paused = false;
	}
	// After a stop with a fade was scheduled, its fade being this many frames long. MiniAudio sets no fade of no length, so such a stop is a plain one, after which play() mustn't reset the script's own fade, and which replaces a stop with a fade, forgetting that stop's fade only when it is later, as set_stop_time() does.
	void stop_fade_set(ma_uint64 fade_frames) {
		if (fade_frames) fade_from_stop = true; // One of no length leaves what came before (see schedule_stop_with_fade()), as a plain stop does.
	}
	void set_looping(bool looping) override {
		if (looping && (pcm_stream || datasource_opened && audio_data_source_impl::live_queue(datasource))) { // As play_looped() refuses it: a queue has no end to loop from, and looping read true while nothing looped.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return;
		}
		if (snd)
			ma_sound_set_looping(&*snd, looping);
	}
	bool get_looping() override {
		return snd ? ma_sound_is_looping(&*snd) : false;
	}
	bool get_at_end() override {
		return snd ? at_end_seen(&*snd) : false;
	}
	// Whether the sound's source can go back to its start though its length isn't known, as a stream of a FLAC file without its total, or an audio_decoder of one, can: a seek to 0 and stop()'s rewind were refused for it as for a source that can't, a URL's, a PCM stream's or a queue's, so that play() after stop() went on from where it stopped.
	bool rewinds_without_length() const {
		if (!snd || pcm_stream) return false;
		if (datasource_opened) return datasource && audio_data_source_impl::seekable_source(datasource);
		held_sound* h = held(&*snd);
		if (!h->stream) return source != nullptr; // A buffer, whose first page is being decoded, or that was opened on a source of no length.
		held_file* file = file_held(h->stream->decoder.pBackend);
		return file && file->can_seek;
	}
	bool seek(unsigned long long position) override { return get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES? seek_in_frames(position) : seek_in_milliseconds(position); }
	bool seek_in_frames(unsigned long long position) override {
		unsigned long long length = get_length_in_frames();
		if (!length && !(chain && !position) && !(position == 0 && rewinds_without_length())) { // A chain of unknown length can still be sought to its start, which its view always finds, as can a source of unknown length that can seek.
			g_soundsystem_last_error = MA_INVALID_OPERATION; // A stream without a length, which left no error.
			return false;
		}
		if (length && position > length) // To the end, where a streamed sound's decoder always took it, rather than refused: MiniAudio ignored such a seek on a buffered sound while its position read the target.
			position = length;
		if (!snd->pDataSource) { // As ma_sound_seek_to_pcm_frame() refuses it.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		held(&*snd)->seek_target.store(position); // Made on the thread reading the engine, at the start of a block (see held_sound_process()).
		g_soundsystem_last_error = MA_SUCCESS;
		return true;
	}
	bool seek_in_milliseconds(unsigned long long offset) override {
		ma_uint32 sample_rate = 0; // The sound's own, which its frames count in; the engine's differs for a file at another rate.
		if (!snd) return nothing_loaded();
		if (ma_sound_get_data_format(&*snd, nullptr, nullptr, &sample_rate, nullptr, 0) != MA_SUCCESS || !sample_rate || !frames_fit(offset, sample_rate)) return false;
		return seek_in_frames(frames_of_milliseconds(offset, sample_rate));
	}
	unsigned long long get_position() override {
		if (!snd) return 0;
		if (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES)
			return get_position_in_frames();
		else
			return get_position_in_milliseconds();
	}
	// The frame a seek not yet made asked for, as MiniAudio reports its own, or the source's cursor, which is the length once the sound played to its end: a resampling decoder gives a few frames more or fewer than the length it reports, and MiniAudio's stream counts its cursor modulo that length, so a stream that played to its end read a position near 0.
	ma_result get_cursor(ma_uint64& pos) {
		ma_uint64 target = held(&*snd)->seek_target.load();
		if (target != ~(ma_uint64)0) {
			pos = target;
			return MA_SUCCESS;
		}
		ma_result result = ma_sound_get_cursor_in_pcm_frames(&*snd, &pos);
		if (result == MA_SUCCESS && at_end_seen(&*snd) && front) { // A stream ended where it played to, rather than where a looping one that couldn't go back wrapped its cursor (see decode_front_view::played_to).
			ma_uint64 to = front->played_to.load();
			if (to != ~(ma_uint64)0) pos = to;
		}
		if (result == MA_SUCCESS && at_end_seen(&*snd) && !ma_sound_is_looping(&*snd)) {
			unsigned long long length = get_length_in_frames();
			if (length) pos = length;
		}
		return result;
	}
	unsigned long long get_position_in_frames() override {
		if (snd) {
			ma_uint64 pos = 0;
			g_soundsystem_last_error = get_cursor(pos);
			return g_soundsystem_last_error == MA_SUCCESS ? pos : 0;
		}
		return 0;
	}
	unsigned long long get_position_in_milliseconds() override {
		if (snd) {
			ma_uint64 frames = 0;
			ma_uint32 sample_rate = 0;
			if ((g_soundsystem_last_error = get_cursor(frames)) != MA_SUCCESS || (g_soundsystem_last_error = ma_sound_get_data_format(&*snd, nullptr, nullptr, &sample_rate, nullptr, 0)) != MA_SUCCESS) return 0;
			return frames_to_milliseconds(frames, sample_rate);
		}
		return 0;
	}
	unsigned long long get_length() override {
		if (!snd)
			return 0;
		if (get_engine()->get_flags() & audio_engine::DURATIONS_IN_FRAMES)
			return get_length_in_frames();
		else
			return get_length_in_milliseconds();
	}
	unsigned long long get_length_in_frames() override {
		if (snd && chain) return chain_length_frames(); // The whole chain's.
		if (snd && datasource_opened && datasource) return datasource->get_length_frames(); // The source the script opened answers for itself, as a decoder's length is worked out only while nothing reads it.
		if (snd) {
			ma_uint64 len;
			g_soundsystem_last_error = ma_sound_get_length_in_pcm_frames(&*snd, &len);
			return g_soundsystem_last_error == MA_SUCCESS ? len : 0;
		}
		return 0;
	}
	unsigned long long get_length_in_milliseconds() override {
		if (snd && chain) {
			ma_uint32 sample_rate = 0;
			return ma_data_source_get_data_format(chain->head, nullptr, nullptr, &sample_rate, nullptr, 0) == MA_SUCCESS && sample_rate? milliseconds_of_frames(chain_length_frames(), sample_rate) : 0; // Not past 2^64 / 1000 frames, as everywhere else.
		}
		if (snd && datasource_opened && datasource) { // As get_length_in_frames(), counted exactly as below rather than through the source's float milliseconds.
			ma_uint32 sample_rate = 0;
			if ((g_soundsystem_last_error = ma_sound_get_data_format(&*snd, nullptr, nullptr, &sample_rate, nullptr, 0)) != MA_SUCCESS) return 0;
			return frames_to_milliseconds(datasource->get_length_frames(), sample_rate);
		}
		if (snd) {
			ma_uint64 len = 0;
			ma_uint32 sample_rate = 0;
			if ((g_soundsystem_last_error = ma_sound_get_length_in_pcm_frames(&*snd, &len)) != MA_SUCCESS || (g_soundsystem_last_error = ma_sound_get_data_format(&*snd, nullptr, nullptr, &sample_rate, nullptr, 0)) != MA_SUCCESS) return 0;
			return frames_to_milliseconds(len, sample_rate);
		}
		return 0;
	}
	// Exactly, as seek_in_milliseconds() counts the other way: through a float, as MiniAudio's seconds go, a position or length past about 2^24 frames, six minutes at 48 kHz, came out rounded, by milliseconds after an hour, so that a position read and sought back drifted.
	static unsigned long long frames_to_milliseconds(ma_uint64 frames, ma_uint32 sample_rate) { return milliseconds_of_frames(frames, sample_rate); }
	bool get_data_format(ma_format *format, unsigned int *channels, unsigned int *sample_rate) override {
		if (format) *format = ma_format_unknown; // As MiniAudio sets them when it fails, for a sound without anything loaded.
		if (channels) *channels = 0;
		if (sample_rate) *sample_rate = 0;
		if (snd) {
			g_soundsystem_last_error = ma_data_source_get_data_format(own_source(), format, channels, sample_rate, nullptr, 0); // The source's own, which a float_view gives in float.
			return g_soundsystem_last_error == MA_SUCCESS;
		}
		return false;
	}
	// A completely pointless API here, but needed for code that relies on legacy BGT includes. Always returns 0.
	double get_pitch_lower_limit() override {
		return 0;
	}
};
// Whether an autoclosed sound is kept: playing, or due to start, with something left to play (see sound_impl::still_to_play()), as release() keeps it: a stream_pcm() sound let go of with frames queued was kept by every collection after, its queue padding its reads with silence once empty, mixed every block for good.
static bool sound_due_to_play(sound* s) {
	sound_impl* impl = dynamic_cast<sound_impl*>(s);
	return impl? impl->still_to_play() : s->get_playing();
}

class microphone_impl : public audio_ring_buffer_impl, public virtual microphone {
	unique_ptr<ma_device> capture_device;
	std::mutex capture_write_mutex; // See reset().
	bool follows_default = true; // Opened as the system's default, which reads as -1, rather than as a device of the list.
	ma_device_id device_id{}; // The device of the list it was opened as, whose index is looked up in the list as it is now.
	static void capture_data_callback(ma_device* pDevice, void* pOutput, const void* pInput, ma_uint32 frameCount) {
		microphone_impl* node = (microphone_impl*)pDevice->pUserData;
		if (!node || !pInput || !frameCount) return;
		std::unique_lock<std::mutex> lock(node->capture_write_mutex, std::try_to_lock);
		if (lock.owns_lock()) node->audio_ring_buffer_impl::write((float*)pInput, frameCount); // Not write(), which takes this lock.
	}
public:
	// set_device(), set_state() and the volume, one at a time, with capture_device, which set_device() opens anew: two threads changing the device at once uninitialised and opened it under each other.
	mutable std::mutex device_mutex;
	std::atomic<float> volume_db{0}; // The volume the script set, which MiniAudio's ma_device_init() sets back to 0 dB on each device opened, so that set_device() lost it.
	bool wants_recording = true; // Whether the microphone is meant to record: by the constructor and set_state(); the node's state, which reads stopped while no device records, left one that set_device() couldn't open a device for stopped once a later one could. Under device_mutex.
	// device_mutex, which an audio thread, as in a processing callback, only tries, as it mustn't wait while another thread opens a device; MA_BUSY then, and a lock not held.
	std::unique_lock<std::mutex> lock_device() const {
		std::unique_lock<std::mutex> lock(device_mutex, std::defer_lock);
		if (!audio_engine_impl::on_audio_thread()) lock.lock();
		else if (!lock.try_lock()) g_soundsystem_last_error = MA_BUSY;
		return lock;
	}
	// Opens capture_device on the device with that id, or the system's default for null, without starting it, at the volume the script set.
	bool open_capture(const ma_device_id* id) {
		ma_device_config device_config = ma_device_config_init(ma_device_type_capture);
		device_config.capture.format = ma_format_f32;
		device_config.capture.channels = get_engine()->get_channels();
		device_config.sampleRate = get_engine()->get_sample_rate();
		device_config.dataCallback = capture_data_callback;
		device_config.pUserData = this;
		device_config.periodSizeInFrames = SOUNDSYSTEM_FRAMESIZE * 2;
		device_config.capture.pDeviceID = id;
		// Android: MiniAudio leaves the input preset unset, so AAudio records with its default, VOICE_RECOGNITION, the preset of speech recognisers and assistants (OpenSL ES likewise with its default). Players of a game that opens the microphone for voice chat report that their phone's speech, the screen reader and the TTS voice on the accessibility stream, gets quiet while it records, which is how the system treats a recogniser's capture so that it doesn't hear that speech. The microphone now records with the generic preset, the plain microphone source. VOICE_COMMUNICATION isn't used instead: it puts the phone into its communication mode, which routes and lowers everything else that plays.
		#ifdef __ANDROID__
		device_config.aaudio.inputPreset = ma_aaudio_input_preset_generic;
		device_config.opensl.recordingPreset = ma_opensl_recording_preset_generic;
		#endif
		capture_device = make_unique<ma_device>();
		if ((g_soundsystem_last_error = ma_device_init(&g_sound_context, &device_config, &*capture_device)) != MA_SUCCESS) {
			capture_device.reset();
			return false;
		}
		if (volume_db.load() != 0) ma_device_set_master_volume_db(&*capture_device, volume_db.load());
		return true;
	}
	// An index out of range opens the default device, as -1 does, and reads as -1 then.
	microphone_impl(audio_engine* e, int device) : audio_ring_buffer_impl(e->get_channels(), 8192, e) {
		if (audio_engine_impl::on_audio_thread()) throw_refusal(MA_INVALID_OPERATION, "a microphone can't be made on an audio thread"); // As an engine with a device: opening and starting a capture device there held that audio up, as set_device() and set_state() are refused for.
		follows_default = !(device >= 0 && audio_device_id(ma_device_type_capture, device, device_id));
		if (!open_capture(follows_default? nullptr : &device_id)) throw std::runtime_error("failed to initialize capture device");
		if ((g_soundsystem_last_error = ma_device_start(&*capture_device)) != MA_SUCCESS) audio_node_impl::set_state(ma_node_state_stopped);
	}
	~microphone_impl() {
		if (capture_device) uninit_device(&*capture_device);
	}
	// The last reference let go on an audio thread, as in a processing callback, whose audio would be held up while the capture device closes, about 200 ms: destroyed on a thread of its own then, as an engine is (see audio_engine_impl::release()). Once the sound system shut down it is left to the process's exit on any thread, as an engine is: closing its capture device then can come after SDL took down what the backend needs.
	void release() override {
		if (asAtomicDec(refcount) >= 1) return;
		if (g_soundsystem_shut_down.test()) return;
		if (!audio_engine_impl::on_audio_thread()) {
			delete this;
			return;
		}
		delete_detached(this);
	}
	bool set_device(int device) override {
		if (audio_engine_impl::on_audio_thread()) { // Opening a device on an audio thread, as in a processing callback, would hold that thread up; refused there, as an engine's set_device() is.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		ma_device_id requested_id; // Copied: the list can be taken anew while the device opens.
		if (device < -1 || device > -1 && !audio_device_id(ma_device_type_capture, device, requested_id)) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		std::lock_guard<std::mutex> lock(device_mutex);
		// Without a device open, as after one failed to, or with one the backend stopped while the microphone is meant to record, it is opened anew.
		if (capture_device && (!wants_recording || ma_device_is_started(&*capture_device)) && (device == -1? follows_default : !follows_default && ma_device_id_equal(&requested_id, &device_id))) return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS;
		const bool had_device = capture_device != nullptr;
		if (had_device) {
			ma_device_stop(&*capture_device);
			uninit_device(&*capture_device);
			capture_device.reset(); // Not kept should opening another throw, as on running out of memory: get_device() read the closed device's index, and asking for that one again found it open.
		}
		// Left without a device, as when opening one throws, a microphone meant to record reads stopped, as when none opens, rather than its node reading as recording.
		struct stopped_without_device {
			microphone_impl* mic;
			~stopped_without_device() {
				if (mic->capture_device || !mic->wants_recording) return;
				last_error_kept kept;
				mic->audio_node_impl::set_state(ma_node_state_stopped);
			}
		} stopped{this};
		ma_result error;
		if (open_capture(device > -1? &requested_id : nullptr)) {
			// A microphone the script stopped stays stopped on the new device, as set_state() starts it, dropping what it held then; one meant to record records on it, as again after a spell without a device.
			if (!wants_recording || (error = ma_device_start(&*capture_device)) == MA_SUCCESS) {
				follows_default = device == -1;
				if (!follows_default) device_id = requested_id;
				if (wants_recording && get_state() != ma_node_state_started) {
					discard_queued();
					audio_node_impl::set_state(ma_node_state_started);
				}
				g_soundsystem_last_error = MA_SUCCESS;
				return true;
			}
			uninit_device(&*capture_device);
			capture_device.reset();
		} else error = g_soundsystem_last_error;
		// The device asked for couldn't be opened or started: the one in use before is opened again, as an engine's set_device() does, so that asking for it changes nothing. The error reported stays that of the device asked for. Without a device that records, the node reads stopped, the microphone still meant to record once a set_device() opens one.
		const bool recording = had_device && open_capture(follows_default? nullptr : &device_id) && wants_recording && ma_device_start(&*capture_device) == MA_SUCCESS;
		if (wants_recording) audio_node_impl::set_state(recording? ma_node_state_started : ma_node_state_stopped);
		g_soundsystem_last_error = error;
		return false;
	}
	int get_device() const override {
		std::unique_lock<std::mutex> lock = lock_device();
		if (!lock) return -1;
		return !capture_device || follows_default? -1 : audio_device_index(ma_device_type_capture, device_id);
	}
	// A ring buffer has one writer and one reader, and resetting it moves both positions: reset() while the capture thread wrote into it could leave that writer writing past its end. reset() therefore holds this, which the capture thread only tries for, dropping what it captured meanwhile rather than waiting.
	void reset() override {
		auto guard = lock_source(); // As audio_ring_buffer_impl::reset().
		if (!guard) return;
		bool used = is_used(this); // Before the capture lock, as reset_ring() says.
		std::lock_guard<std::mutex> lock(capture_write_mutex);
		reset_ring(used);
	}
	// The script's writes, which the capture thread's would otherwise overlap as a second writer, the two then committing over each other and leaving later writes granted space past the buffer's end. They take turns as reset() does.
	unsigned int write(const float* frames_in, unsigned int frame_count) override {
		std::lock_guard<std::mutex> lock(capture_write_mutex);
		return audio_ring_buffer_impl::write(frames_in, frame_count);
	}
	bool set_state(ma_node_state state) override {
		if (state != ma_node_state_started && state != ma_node_state_stopped) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // Not kept, as by other nodes.
		if (audio_engine_impl::on_audio_thread()) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // Starting or stopping the capture device waits for its thread, holding the audio thread up, as set_device() is refused there for.
		std::unique_lock<std::mutex> lock = lock_device();
		if (!lock) return false;
		if (state == ma_node_state_started || state == ma_node_state_stopped) wants_recording = state == ma_node_state_started; // Kept with no device too, as it always was: started then, the microphone records once set_device() opens one (7e7114f2 refused the start and left it stopped).
		// A microphone started again drops what it recorded before it stopped, through its reader (see pcm_queue), before its node is read again; one already recording keeps its queue.
		if (capture_device && state == ma_node_state_started && !ma_device_is_started(&*capture_device)) discard_queued();
		bool ret = audio_node_impl::set_state(state);
		if (!capture_device || !ret) return ret;
		if (state == ma_node_state_stopped) return (g_soundsystem_last_error = ma_device_stop(&*capture_device)) == MA_SUCCESS;
		if (state != ma_node_state_started) return false;
		ma_result result = ma_device_start(&*capture_device);
		if (result != MA_SUCCESS) audio_node_impl::set_state(ma_node_state_stopped); // A device that didn't start leaves the microphone stopped, as the constructor and set_device() do, rather than reading started.
		g_soundsystem_last_error = result;
		return result == MA_SUCCESS;
	}
	void set_volume(float volume) override {
		// Minus infinity is silence, a gain of exactly 0, as MiniAudio made it, rather than refused (28b60f73); it reads back -100 dB, the lowest a volume is read at.
		if (volume != -INFINITY && !finite_values({volume, ma_volume_db_to_linear(volume)}) || volume > 0) { // A device's volume goes no higher than 0 dB, which MiniAudio refuses, so that it was kept and read back while no device took it.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		std::unique_lock<std::mutex> lock = lock_device();
		if (!lock) return;
		volume_db = volume; // Kept for a device opened later, as without one now (see open_capture()).
		g_soundsystem_last_error = capture_device? ma_device_set_master_volume_db(&*capture_device, volume) : MA_SUCCESS;
	}
	float get_volume() const override { const float v = volume_db.load(); return v == -INFINITY? -100 : v; }
};
microphone* microphone::create(int device, audio_engine* engine) {
	if (engine) return new microphone_impl(engine, device);
	audio_engine *default_engine = acquire_default_engine(); // Without an engine, the default one, as other nodes take; the constructor needs its format first.
	if (!default_engine) throw runtime_error("no audio engine available");
	try {
		microphone *result = new microphone_impl(default_engine, device);
		default_engine->release();
		return result;
	} catch (...) {
		default_engine->release();
		throw;
	}
}

audio_engine *new_audio_engine(int flags, int sample_rate, int channels) { return new audio_engine_impl(flags, sample_rate, channels); }
bool engine_read_by_script(const audio_engine* e) {
	auto impl = dynamic_cast<const audio_engine_impl*>(e);
	return impl && impl->script_reading;
}
mixer *new_mixer(audio_engine *engine) { return new mixer_impl(engine); }
sound *new_sound(audio_engine *engine) { return new sound_impl(engine); }
// The default engine with a reference of the caller's own: another thread making a different engine the default lets go of the old one, which could otherwise be destroyed while it is used. Null when the sound system couldn't start.
audio_engine *acquire_default_engine() {
	if (!init_sound()) return nullptr;
	// Under the pointer's own lock, which an audio thread can wait for, rather than the setup lock, which 37091344 only tried for there: every script call taking the default engine holds that one for a moment, so that a processing callback's calls failed at random.
	std::lock_guard<std::mutex> lock(g_audio_engine_mutex);
	if (g_audio_engine) g_audio_engine->duplicate();
	return g_audio_engine;
}
// Holds such a reference for as long as a function uses the default engine.
struct default_engine_ref {
	audio_engine *engine = acquire_default_engine();
	default_engine_ref() = default;
	default_engine_ref(const default_engine_ref &) = delete;
	default_engine_ref &operator=(const default_engine_ref &) = delete;
	~default_engine_ref() { if (engine) engine->release(); }
	explicit operator bool() const { return engine != nullptr; }
	audio_engine *operator->() const { return engine; }
};
// Stops engines' processing callbacks from calling the script and waits for calls under way, so the script's module can go away while engines, which a script can keep past that, still run.
void sound_stop_script_callbacks() {
	stop_plugin_engine_sweeper(); // First: it lets go of engines, which then closed devices once SDL was gone and released callbacks once the module was.
	g_script_callbacks_stopped = true;
	while (g_script_callbacks_running) std::this_thread::sleep_for(std::chrono::milliseconds(1));
	// And for engines and microphones let go of on an audio thread, which could otherwise release a callback once the module is gone, or close a device once SDL is (see delete_detached()).
	std::unique_lock<std::mutex> lock(g_detached_deletes_mutex);
	g_detached_deletes_done.wait(lock, []() { return g_detached_deletes == 0; });
}
mixer *new_global_mixer() {
	default_engine_ref engine;
	if (!engine) throw runtime_error("no audio engine available");
	return new mixer_impl(engine.engine);
}
// A sound on the default engine that isn't attached to sound_default_mixer, which the script can pause or turn down, but plays straight to the engine's endpoint, as speech made for the sound system's own playback does.
sound *new_global_sound_unmixed() {
	default_engine_ref engine;
	if (!engine) return nullptr; // The sound system couldn't start.
	return new sound_impl(engine.engine);
}
// The script's sound factory, which throws when the sound system can't start, as a mixer's does and sound_system_available says, rather than giving null, which failed later as a null pointer. Speech, which catches what they throw, and the tone synth, which lets it through to the script as this does, use new_global_sound() and new_global_sound_unmixed().
sound *script_new_global_sound();
sound *new_global_sound() {
	sound* s = new_global_sound_unmixed();
	if (mixer* mix = s? acquire_default_mixer() : nullptr) { // Not a sound_default_mixer of an engine other than the default one, which leaves the sound on the default engine's endpoint, as set_mixer() refusing it did, but without an error left behind a sound made fine.
		if (mix->get_engine() == s->get_engine()) s->set_mixer(mix);
		mix->release();
	}
	return s;
}
sound *script_new_global_sound() {
	sound* s = new_global_sound();
	if (!s) throw runtime_error("no audio engine available");
	return s;
}
int get_sound_output_device() {
	default_engine_ref engine;
	return engine? engine->get_device() : -1;
}
void set_sound_output_device(int device) {
	default_engine_ref engine;
	if (engine) engine->set_device(device);
}
sound* sound_play(const string& path, const vector3& position, float volume, float pan, float pitch, mixer* mix, const pack_interface* pack_file, bool autoplay) {
	default_engine_ref engine;
	if (!engine) return nullptr;
	mixer* default_mix = mix? nullptr : acquire_default_mixer();
	if (default_mix && default_mix->get_engine() != engine.engine) { // sound_default_mixer of an engine that is no longer the default: the sound plays straight through the default engine, as sound_default_mixer's page says, rather than refused by play() as given another engine's mixer.
		default_mix->release();
		default_mix = nullptr;
	}
	sound* s;
	try {
		s = engine->play(path, position, volume, pan, pitch, mix? mix : default_mix, pack_file, autoplay); // Without a mixer of its own, on sound_default_mixer as other new sounds are.
	} catch (...) { // As when the load throws.
		if (default_mix) default_mix->release();
		throw;
	}
	if (default_mix) default_mix->release();
	return s;
}
vector3* sound_get_listener_position(unsigned int listener_index = 0) {
	default_engine_ref engine;
	if (!engine) return new_vec3(std::numeric_limits<float>::quiet_NaN(), std::numeric_limits<float>::quiet_NaN(), std::numeric_limits<float>::quiet_NaN()); // No default engine, as on an audio thread while another builds it: as for a listener it doesn't have, rather than the origin, a real position.
	return new_vec3(engine->get_listener_position(listener_index));
}
// True only when the position was set: MiniAudio ignores a listener it doesn't have, and the engine a position that isn't finite.
static bool listener_position_settable(audio_engine* engine, unsigned int listener_index, float x, float y, float z) {
	if (!finite_values({x, y, z})) return false;
	if (listener_index < engine->get_listener_count()) return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // Set next, which says nothing, as a call that succeeded reads.
	g_soundsystem_last_error = MA_INVALID_ARGS;
	return false;
}
bool sound_set_listener_position(float x, float y, float z, unsigned int listener_index = 0) {
	default_engine_ref engine;
	if (!engine || !listener_position_settable(engine.engine, listener_index, x, y, z)) return false;
	engine->set_listener_position(listener_index, x, y, z);
	return true;
}
bool sound_set_listener_position_vector(const vector3& position, unsigned int listener_index = 0) {
	default_engine_ref engine;
	if (!engine || !listener_position_settable(engine.engine, listener_index, position.GetX(), position.GetY(), position.GetZ())) return false;
	engine->set_listener_position_vector(listener_index, position);
	return true;
}
// Encryption.
void set_default_decryption_key(const std::string &key) {
	if (!init_sound_context())
		return;
	// The default filter first when it goes, as for the default pack: a load reading the old default and the new key between the two steps tried to decrypt with no key (see prepare_triplet()).
	if (key.empty()) g_sound_service->set_default_filter(sound_service::null_filter_slot);
	g_sound_service->set_filter_directive(g_encryption_filter_slot, std::make_shared < std::string > (key));
	if (!key.empty()) g_sound_service->set_default_filter(g_encryption_filter_slot);
}
// Set default pack storage for future sounds. Null means go back to local file system.
// Note: a pack must be marked immutable in order to be used with sound service.
void set_sound_default_storage(pack_interface *obj) {
	if (!init_sound_context())
		return;
	if (obj == nullptr) {
		g_sound_service->set_default_protocol(sound_service::fs_protocol_slot);
		g_sound_service->set_protocol_directive(g_pack_protocol_slot, nullptr);
		return;
	}
	g_sound_service->set_protocol_directive(g_pack_protocol_slot, immutable_pack(obj));
	g_sound_service->set_default_protocol(g_pack_protocol_slot);
}
const pack_interface *get_sound_default_storage() {
	if (!init_sound_context() || !g_sound_service->is_default_protocol(g_pack_protocol_slot))
		return nullptr;
	std::shared_ptr < const pack_interface > obj = std::static_pointer_cast < const pack_interface>(g_sound_service->get_protocol_directive(g_pack_protocol_slot));
	if (!obj) return nullptr;
	if (const pack_interface* made_from = obj->get_mutable()) return made_from;
	obj->duplicate(); // A plugin's pack that was read-only already, which is its own make_immutable() and was made from nothing: null here read as no default pack, so that load()'s default argument went to disk with the pack set.
	return obj.get();
}
int get_soundsystem_last_error() { return g_soundsystem_last_error; }
string get_soundsystem_last_error_text() {
	const char* msg = ma_result_description(g_soundsystem_last_error);
	return msg? msg : "";
}
void set_sound_master_volume(float db) {
	default_engine_ref engine;
	if (!engine)
		return;
	if (!(db <= 0 && db >= -100)) { // NaN fails both, and is ignored as other values out of range are, with the error other volumes refused set, rather than an earlier call's.
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return;
	}
	ma_engine_set_volume(engine->get_ma_engine(), ma_volume_db_to_linear(db));
}
float get_sound_master_volume() {
	default_engine_ref engine;
	if (!engine) // No default engine, as on an audio thread while another builds it: NaN, as sound_get_listener_position() gives the like, rather than 0, full volume.
		return std::numeric_limits<float>::quiet_NaN();
	const float db = ma_volume_linear_to_db(ma_engine_get_volume(engine->get_ma_engine()));
	return db >= -100? db : -100; // As quiet as it can be set, also for a volume of 0 set on the engine itself, which is -inf dB, outside the range it is read in.
}
// The reference goes to the script. Null, as it always read, once the sound system has shut down, and after the first failure to build the default engine, which throws: the build is tried anew on each read, and a later one that succeeds gives the engine. Throwing on every read, as 02554ddf and 1f6a8a37 made it, broke scripts that checked it for null; the calls that went on to use a null engine are refused as before.
static std::atomic<bool> g_default_engine_read_failed{false};
audio_engine* get_sound_default_engine() {
	if (g_soundsystem_shut_down.test() && !g_soundsystem_ready.test()) { // Ready again only when a script gave its own engine after shutdown, which it reads back.
		g_soundsystem_last_error = MA_INVALID_OPERATION;
		return nullptr;
	}
	try {
		return acquire_default_engine();
	} catch (...) {
		if (!g_default_engine_read_failed.exchange(true)) throw;
		return nullptr;
	}
}
// Whether there is a default engine, starting the sound system to build it if need be; unlike sound_default_engine, it reports one that can't be built, as on a machine without an output device, rather than throwing.
bool get_sound_system_available() {
	try {
		audio_engine *engine = acquire_default_engine();
		if (!engine) return false;
		engine->release();
		return true;
	} catch (const std::exception &) {
		return false;
	}
}
void set_sound_default_engine(audio_engine* engine) {
	if (!engine) throw_refusal(MA_INVALID_ARGS, "a default audio engine must exist");
	if (!g_soundsystem_initialized.test()) {
		engine->release(); // The script's reference, given to this function.
		throw_refusal(MA_INVALID_OPERATION, "soundsystem not initialized");
	}
	audio_engine *old;
	{
		std::unique_lock<std::recursive_mutex> lock(g_soundsystem_init_mutex, std::defer_lock); // Not while init_sound() builds the default engine on another thread, which an audio thread doesn't wait for (see init_sound()).
		if (!on_an_audio_thread()) lock.lock();
		else if (!lock.try_lock()) {
			engine->release();
			g_soundsystem_last_error = MA_BUSY;
			return;
		}
		// After shutdown too, as it always was: a script thread still running then can give its own engine, which sounds it makes afterwards use, as they could before 1d851a0c made this throw. The engine lives on to the process's exit, as an engine let go of after shutdown does (see audio_engine_impl::release()); init_sound() still refuses to build a default engine then.
		{
			std::lock_guard<std::mutex> pointer_lock(g_audio_engine_mutex);
			old = g_audio_engine;
			g_audio_engine = engine;
		}
		g_soundsystem_ready.test_and_set(); // The script's engine is the default now, possibly before init_sound() ever built one, which it then doesn't do over it.
	}
	if (old) old->release(); // After the lock: destroying the engine waits for its processing callback, which can be asking for the default engine.
	if (g_soundsystem_shut_down.test()) return; // The sweeper of lent engines has stopped (see uninit_sound()).
	let_go_of_plugin_lent_engines(engine); // The one a plugin was lent, now or once its second is up (see nvgt_plugin.cpp), rather than only on the plugin's next call, which can be never.
}
// Whether PCM of this size fits a RIFF chunk's 32-bit size, as pcm_to_wav() writes it; MA_TOO_BIG otherwise, which the sum of its sizes wrapped to a few bytes in, failing as a bad file.
static bool pcm_fits_in_wav(unsigned int size, ma_format format, int channels) {
	const int frame_size = pcm_frame_size(format, channels);
	const unsigned int data_size = frame_size? size - size % frame_size : size;
	if ((unsigned long long)data_size + data_size % 2 <= 0xFFFFFFFFull - 36) return true;
	g_soundsystem_last_error = MA_TOO_BIG;
	return false;
}
// The bytes in one frame of PCM, 0 for a format pcm_to_wav() can't write.
static int pcm_frame_size(ma_format format, int channels) {
	int frame_size = 0;
	switch (format) {
		case ma_format_u8:
			frame_size = 1;
			break;
		case ma_format_s16:
			frame_size = 2;
			break;
		case ma_format_s24:
			frame_size = 3;
			break;
		case ma_format_s32:
			frame_size = 4;
			break;
		case ma_format_f32:
			frame_size = 4;
			break;
		default:
			return 0;
	}
	return channels > 0? frame_size * channels : 0;
}
// Writes PCM as a wav file into output, which holds capacity bytes. The encoder completes the header when it is closed, so the stream is checked after that.
static bool write_pcm_as_wav(const void *buffer, unsigned int size, ma_format format, int samplerate, int channels, void *output, size_t capacity) {
	int frame_size = pcm_frame_size(format, channels);
	if (!frame_size)
		return false;
	Poco::MemoryOutputStream stream((char *)output, capacity);
	ma_encoder_config cfg = ma_encoder_config_init(ma_encoding_format_wav, format, channels, samplerate);
	ma_encoder encoder;
	std::ostream *output_stream = &stream; // The callbacks take the std::ostream, which isn't the first base of a MemoryOutputStream.
	g_soundsystem_last_error = ma_encoder_init(wav_write_proc, wav_seek_proc, output_stream, &cfg, &encoder);
	if (g_soundsystem_last_error != MA_SUCCESS)
		return false;
	// Should be okay to push the content in one go:
	ma_uint64 frames_written;
	g_soundsystem_last_error = ma_encoder_write_pcm_frames(&encoder, buffer, size / frame_size, &frames_written);
	ma_encoder_uninit(&encoder);
	if (g_soundsystem_last_error != MA_SUCCESS)
		return false;
	return stream.good();
}
bool sound::pcm_to_wav(const void *buffer, unsigned int size, ma_format format, int samplerate, int channels, std::string &output) {
	if (channels < 1 || channels > MA_MAX_CHANNELS) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // dr_wav keeps the count in 16 bits, and divided by it cut to 0.
	int frame_size = pcm_frame_size(format, channels);
	if (!frame_size) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // A format it can't write.
	unsigned int data_size = size - size % frame_size; // Whole frames only.
	if (!pcm_fits_in_wav(size, format, channels)) return false;
	output.resize(44 + (size_t)data_size + data_size % 2); // RIFF pads an odd number of data bytes with one more.
	if (write_pcm_as_wav(buffer, data_size, format, samplerate, channels, &output[0], output.size()))
		return true;
	output.clear();
	return false;
}

template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType virtual_call(T *object, Args... args) {
	return (object->*Function)(std::forward < Args > (args)...);
}
// A node's lock for a script's call (see audio_node_impl::api_mutex), waited for only briefly on an audio thread, as in a processing callback: a script thread's load or open can read a file or the network under it, which would hold that audio up. Not held then, with MA_BUSY. Another thread's ordinary call holds it for microseconds, which the wait covers.
struct mixer_api_lock {
	std::unique_lock<std::recursive_mutex> lock;
	bool held;
};
static mixer_api_lock lock_node_api(audio_node* n) {
	audio_node_impl* impl = n? dynamic_cast<audio_node_impl*>(n) : nullptr;
	if (!impl) return {std::unique_lock<std::recursive_mutex>(), true};
	if (!audio_engine_impl::on_audio_thread()) return {std::unique_lock<std::recursive_mutex>(impl->api_mutex), true};
	// Polled, as lock_for_audio() polls: MSVC's timed mutexes take an internal mutex even to try, which a preempted script thread could keep the audio thread waiting on past the 2 ms.
	std::unique_lock<std::recursive_mutex> lock(impl->api_mutex, std::try_to_lock);
	const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(2);
	while (!lock && std::chrono::steady_clock::now() < until) {
		std::this_thread::yield();
		if (lock.try_lock()) break; // As in lock_for_audio().
	}
	const bool held = lock.owns_lock();
	if (!held) g_soundsystem_last_error = MA_BUSY;
	return {std::move(lock), held};
}
// A refused call's &out results, which AngelScript leaves as they were, as it doesn't initialise them: 0, as the refusal says. Only those of a number or enum type, which a pointer to one that isn't const is.
template < typename A > static void zero_out_result(A arg) {
	if constexpr (std::is_pointer_v<A>) {
		using pointed = std::remove_pointer_t<A>;
		if constexpr (!std::is_const_v<pointed> && std::is_floating_point_v<pointed>) { if (arg) *arg = std::numeric_limits<pointed>::quiet_NaN(); } // NaN, as refused_result() gives a number: 0, a cone written back with it put the whole sound at its outer gain.
		else if constexpr (!std::is_const_v<pointed> && (std::is_arithmetic_v<pointed> || std::is_enum_v<pointed>)) if (arg) *arg = pointed{};
	}
}
// What a refused call gives: false or null; for a number NaN, as a sound with nothing loaded reads, rather than 0, which a callback writing back a value it read relative to it took as full volume, centred or the like; for an index (refuse_index) -1, the "none" those getters give, rather than 0, a real device, panner or position; for the enums whose 0 is a real state, the stopped state and the default placement, so that a callback refused on a busy node doesn't read a stopped node as started.
struct refuse_index {};
template < typename R, class Refusal = void > static R refused_result() {
	if constexpr (std::is_same_v<Refusal, refuse_index>) return R(-1);
	else if constexpr (std::is_same_v<R, ma_node_state>) return ma_node_state_stopped;
	else if constexpr (std::is_same_v<R, audio_spatializer_reverb3d_placement>) return postpan;
	else if constexpr (std::is_floating_point_v<R>) return std::numeric_limits<R>::quiet_NaN();
	else return R{};
}
// A script's call on a node, under the node's lock, as virtual_call() makes it for other objects.
template < class Refusal, class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call_refusing(T *object, Args... args) {
	if constexpr (std::is_base_of_v<audio_node, T>) {
		mixer_api_lock lock = lock_node_api(object);
		if (!lock.held) {
			(zero_out_result(args), ...);
			if constexpr (std::is_void_v<ReturnType>) return;
			else return refused_result<ReturnType, Refusal>();
		}
		return (object->*Function)(std::forward < Args > (args)...);
	} else return (object->*Function)(std::forward < Args > (args)...);
}
template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call(T *object, Args... args) { return api_call_refusing<void, T, Function, ReturnType, Args...>(object, std::forward < Args > (args)...); }
// For a getter reading what a chain or the graph's topology holds: it, and none of the setters, gives the inner lock up after 2 ms on an audio thread (see lock_for_audio()).
template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call_read(T *object, Args... args) { refusable_audio_read reading; return api_call<T, Function, ReturnType, Args...>(object, std::forward < Args > (args)...); }
template < class T, auto Function, class Result >
Result* api_acquire_read(T *object);
template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call_index(T *object, Args... args);
template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call_index_read(T *object, Args... args) { refusable_audio_read reading; return api_call_index<T, Function, ReturnType, Args...>(object, std::forward < Args > (args)...); }
// For a getter of an index, whose "none" is -1.
template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call_index(T *object, Args... args) { return api_call_refusing<refuse_index, T, Function, ReturnType, Args...>(object, std::forward < Args > (args)...); }
// A property setter whose C++ function returns whether it took the value: registered as AngelScript's void setter, as a property's must be, through this, rather than as the bool function itself, which only worked as the return register was ignored.
template < class T, auto Function, typename... Args >
void api_setter(T *object, Args... args) { api_call<T, Function, bool, Args...>(object, args...); }
// A handle the script gave with `@`, which the call itself lets go of: a refused call lets go of it instead, as it never got to.
static void let_go_of_given(asIScriptFunction* f) { if (f) f->Release(); }
static void let_go_of_given(datastream* ds) { if (ds) ds->release(); }
static void let_go_of_given(audio_data_source* ds) { if (ds) ds->release(); }
template < typename A > static void let_go_of_given(A) {}
// api_call() for a call given handles with `@`: refused, as on an audio thread while another thread uses the node, it leaked a delegate and its object, a datastream with its file open, or a source.
template < class T, auto Function, typename ReturnType, typename... Args >
ReturnType api_call_given(T *object, Args... args) {
	mixer_api_lock lock = lock_node_api(object);
	if (!lock.held) {
		(let_go_of_given(args), ...);
		if constexpr (std::is_void_v<ReturnType>) return;
		else return refused_result<ReturnType>();
	}
	return (object->*Function)(std::forward < Args > (args)...);
}
// A getter's object with a reference of the script's own, taken under the node's lock: given with `@+`, AngelScript took its reference once the call had returned, after another thread's setter could let the object go.
template < class T, auto Function, typename Result >
Result* api_acquire(T *object) {
	mixer_api_lock lock = lock_node_api(object);
	if (!lock.held) return nullptr;
	Result* got = (object->*Function)();
	if (got) got->duplicate();
	return got;
}
template < class T, auto Function, class Result >
Result* api_acquire_read(T *object) { refusable_audio_read reading; return api_acquire<T, Function, Result>(object); }
// Wrapper for virtual methods returning vector3 by value — returns heap-allocated Vec3* for AS scoped type
template<class T, auto MemberFn, typename... Args>
static vector3* sound_vec3(T* obj, Args... args) {
	if constexpr (std::is_base_of_v<audio_node, T>) {
		mixer_api_lock lock = lock_node_api(obj);
		if (!lock.held) return new_vec3(std::numeric_limits<float>::quiet_NaN(), std::numeric_limits<float>::quiet_NaN(), std::numeric_limits<float>::quiet_NaN()); // As refused_result() gives a number: the origin, a position written back relative to it moved the sound there.
		return new_vec3((obj->*MemberFn)(std::forward<Args>(args)...));
	} else return new_vec3((obj->*MemberFn)(std::forward<Args>(args)...));
}
// stream_pcm() for the script, which lets go of the sound's lock while it waits for room (see sound_impl::wait_for_room()), as play_wait() does while it waits. Another thread's stream_pcm() on the sound waits for this one's whole chunk, as it did for the lock, through pcm_writer_mutex, taken first; a processing callback's, which can't wait, is refused with MA_BUSY as one refused the lock was.
template <auto Function, class Buffer>
static bool sound_stream_pcm_script(sound* s, Buffer* buffer, unsigned int sample_rate, unsigned int channels, unsigned int buffer_size) {
	sound_impl* impl = dynamic_cast<sound_impl*>(s);
	std::unique_lock<std::mutex> writing;
	if (impl) {
		writing = std::unique_lock<std::mutex>(impl->pcm_writer_mutex, std::defer_lock);
		if (audio_engine_impl::on_audio_thread()) {
			if (!writing.try_lock()) return (g_soundsystem_last_error = MA_BUSY) == MA_SUCCESS;
		} else writing.lock();
	}
	mixer_api_lock lock = lock_node_api(s);
	if (!lock.held) return false;
	pcm_write_letting_go letting_go(impl, lock.lock);
	return (s->*Function)(buffer, sample_rate, channels, buffer_size);
}
// play_wait() for the script, which lets go of the sound's lock while it waits: held, another thread's stop() or pause(), which end the wait, waited for it instead.
static bool sound_play_wait_script(sound* s) {
	sound_impl* impl = dynamic_cast<sound_impl*>(s);
	if (!impl) return s->play_wait();
	audio_engine_impl* mixing = nullptr;
	{
		mixer_api_lock lock = lock_node_api(s);
		if (!lock.held || !impl->begin_play_wait(mixing)) return false;
	}
	struct wait_end { ~wait_end() { audio_engine_impl::end_audio_wait(); } } ending;
	bool refused = false;
	for (;;) {
		{
			mixer_api_lock lock = lock_node_api(s);
			if (!lock.held || !impl->waits_for_end(mixing, refused)) break;
		}
		wait(5);
	}
	return !refused;
}
static std::string sound_loaded_filename_script(sound* s) { // A copy, made under the sound's lock, which a load on another thread changes.
	mixer_api_lock lock = lock_node_api(s);
	return lock.held? s->get_loaded_filename() : std::string();
}
// A mixer's parent, as api_acquire() gives it, under the topology lock too: a reverb3d sending through the mixer moves it under that lock alone.
template < class T >
static mixer* mixer_parent_script(T *object) {
	mixer_api_lock lock = lock_node_api(object);
	if (!lock.held) return nullptr;
	refusable_audio_read reading;
	auto topology = lock_for_audio(g_audio_topology_mutex);
	if (!topology) return nullptr; // Refused on an audio thread after 2 ms, MA_BUSY.
	mixer* parent = object->get_mixer();
	if (parent) parent->duplicate();
	return parent;
}
// As api_acquire(), for the nodes of a chain, a reverb3d's reverb and mixer, and an engine's callback, under the locks they are changed under.
static audio_node* chain_endpoint_script(audio_node_chain* c) { refusable_audio_read reading; return audio_node_chain_acquire(c, chain_node_endpoint, 0); }
static audio_node* chain_first_script(audio_node_chain* c) { refusable_audio_read reading; return audio_node_chain_acquire(c, chain_node_first, 0); }
static audio_node* chain_last_script(audio_node_chain* c) { refusable_audio_read reading; return audio_node_chain_acquire(c, chain_node_last, 0); }
static audio_node* chain_at_script(audio_node_chain* c, unsigned int index) { refusable_audio_read reading; return audio_node_chain_acquire(c, chain_node_at, index); }
static audio_node* reverb3d_reverb_script(reverb3d* verb) {
	refusable_audio_read reading;
	auto topology = lock_for_audio(g_audio_topology_mutex);
	if (!topology) return nullptr; // Refused on an audio thread after 2 ms, MA_BUSY.
	audio_node* reverb = verb->get_reverb();
	if (reverb) reverb->duplicate();
	return reverb;
}
static mixer* reverb3d_mixer_script(reverb3d* verb) {
	refusable_audio_read reading;
	auto topology = lock_for_audio(g_audio_topology_mutex);
	if (!topology) return nullptr; // Refused on an audio thread after 2 ms, MA_BUSY.
	mixer* destination = verb->get_mixer();
	if (destination) destination->duplicate();
	return destination;
}
static asIScriptFunction* engine_processing_callback_script(audio_engine* e) {
	if (auto impl = dynamic_cast<audio_engine_impl*>(e)) return impl->acquire_processing_callback();
	asIScriptFunction* callback = e->get_processing_callback();
	if (callback) callback->AddRef();
	return callback;
}
template < class T > inline void RegisterSoundsystemAudioNode(asIScriptEngine *engine, const std::string &type) {
	engine->RegisterObjectType(type.c_str(), 0, asOBJ_REF);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_ADDREF, "void f()", asFUNCTION((virtual_call < T, &T::duplicate, void >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_RELEASE, "void f()", asFUNCTION((virtual_call < T, &T::release, void >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_input_bus_count() const property", asFUNCTION((api_call < T, &T::get_input_bus_count, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_output_bus_count() const property", asFUNCTION((api_call < T, &T::get_output_bus_count, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_input_channels(uint bus) const", asFUNCTION((api_call < T, &T::get_input_channels, unsigned int, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_output_channels(uint bus) const", asFUNCTION((api_call < T, &T::get_output_channels, unsigned int, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool attach_output_bus(uint output_bus, audio_node@+ destination, uint destination_input_bus)", asFUNCTION((api_call < T, &T::attach_output_bus, bool, unsigned int, audio_node *, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool detach_output_bus(uint bus)", asFUNCTION((api_call < T, &T::detach_output_bus, bool, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool detach_all_output_buses()", asFUNCTION((api_call < T, &T::detach_all_output_buses, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_output_bus_volume(uint bus, float volume)", asFUNCTION((api_call < T, &T::set_output_bus_volume, bool, unsigned int, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_output_bus_volume(uint bus) const", asFUNCTION((api_call < T, &T::get_output_bus_volume, float, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_state(audio_node_state state)", asFUNCTION((api_call < T, &T::set_state, bool, ma_node_state >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_node_state get_state() const property", asFUNCTION((api_call < T, &T::get_state, ma_node_state >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_state_time(audio_node_state state, uint64 time)", asFUNCTION((api_call < T, &T::set_state_time, bool, ma_node_state, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint64 get_state_time(audio_node_state state) const", asFUNCTION((api_call < T, &T::get_state_time, unsigned long long, ma_node_state >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_node_state get_state_by_time(uint64 global_time) const", asFUNCTION((api_call < T, &T::get_state_by_time, ma_node_state, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_node_state get_state_by_time_range(uint64 global_time_begin, uint64 global_time_end) const", asFUNCTION((api_call < T, &T::get_state_by_time_range, ma_node_state, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint64 get_time() const property", asFUNCTION((api_call < T, &T::get_time, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_time(uint64 local_time)", asFUNCTION((api_call < T, &T::set_time, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	if constexpr (!std::is_same < T, audio_node >::value) {
		engine->RegisterObjectMethod(type.c_str(), "audio_node@ opImplCast()", asFUNCTION((op_cast < T, audio_node >)), asCALL_CDECL_OBJFIRST);
		if constexpr (!std::is_same < T, plugin_node >::value) engine->RegisterObjectMethod("audio_node", Poco::format("%s@ opCast()", type).c_str(), asFUNCTION((op_cast < audio_node, T >)), asCALL_CDECL_OBJFIRST); // A plugin's node types are cast by plugin_node_cast().
	}
}
template <class T> inline void RegisterSoundsystemDataSource(asIScriptEngine *engine, const std::string &type) {
	RegisterSoundsystemAudioNode<T>(engine, type);
	engine->RegisterObjectMethod(type.c_str(), "uint get_advised_read_frame_count() const property", asFUNCTION((api_call<T, &T::get_advised_read_frame_count, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float[]@ read(uint64 frame_count = 0)", asFUNCTION((api_call<T, &T::read_script, CScriptArray*, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint64 skip_frames(uint64 frame_count)", asFUNCTION((api_call<T, &T::skip_frames, unsigned long long, unsigned long long>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float skip_milliseconds(float ms)", asFUNCTION((api_call<T, &T::skip_milliseconds, float, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool seek_frames(uint64 frame_index)", asFUNCTION((api_call<T, &T::seek_frames, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint64 get_cursor_frames() const property", asFUNCTION((api_call<T, &T::get_cursor_frames, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool seek_milliseconds(float ms)", asFUNCTION((api_call<T, &T::seek_milliseconds, bool, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_cursor_milliseconds() const property", asFUNCTION((api_call<T, &T::get_cursor_milliseconds, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint64 get_length_frames() const property", asFUNCTION((api_call<T, &T::get_length_frames, unsigned long long>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_length_milliseconds() const property", asFUNCTION((api_call<T, &T::get_length_milliseconds, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_looping(bool looping)", asFUNCTION((api_call<T, &T::set_looping, bool, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_looping() const property", asFUNCTION((api_call<T, &T::get_looping, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_range(uint64 start_frame, uint64 end_frame)", asFUNCTION((api_call<T, &T::set_range, bool, unsigned long long, unsigned long long>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void get_range(uint64&out start_frame, uint64&out end_frame) const", asFUNCTION((api_call<T, &T::get_range, void, unsigned long long*, unsigned long long*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_loop_point(uint64 start_frame, uint64 end_frame)", asFUNCTION((api_call<T, &T::set_loop_point, bool, unsigned long long, unsigned long long>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void get_loop_point(uint64&out start_frame, uint64&out end_frame) const", asFUNCTION((api_call<T, &T::get_loop_point, void, unsigned long long*, unsigned long long*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_current(audio_data_source@+ new_current)", asFUNCTION((api_call<T, &T::set_current, bool, audio_data_source*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_data_source@ get_current() const property", asFUNCTION((api_call<T, &T::get_current, audio_data_source*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_next(audio_data_source@+ new_next)", asFUNCTION((api_call<T, &T::set_next, bool, audio_data_source*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_data_source@ get_next() const property", asFUNCTION((api_call<T, &T::get_next, audio_data_source*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_channels() const property", asFUNCTION((api_call<T, &T::get_channels, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_sample_rate() const property", asFUNCTION((api_call<T, &T::get_sample_rate, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_active() const property", asFUNCTION((api_call<T, &T::get_active, bool>)), asCALL_CDECL_OBJFIRST);
	if constexpr (!std::is_same < T, audio_data_source >::value) {
		engine->RegisterObjectMethod(type.c_str(), "audio_data_source@ opImplCast()", asFUNCTION((op_cast<T, audio_data_source>)), asCALL_CDECL_OBJFIRST);
		engine->RegisterObjectMethod("audio_data_source", Poco::format("%s@ opCast()", type).c_str(), asFUNCTION((op_cast<audio_data_source, T>)), asCALL_CDECL_OBJFIRST);
	}
}
template<class T> inline void RegisterSoundsystemRingBuffer(asIScriptEngine* engine, const std::string& type) {
	RegisterSoundsystemDataSource<T>(engine, type);
	engine->RegisterObjectMethod(type.c_str(), "void reset()", asFUNCTION((api_call<T, &T::reset, void>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint write(const float[]@+ frames)", asFUNCTION((api_call<T, &T::write_script_array, unsigned int, CScriptArray*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint write(const memory_buffer<float>& frames)", asFUNCTION((api_call<T, &T::write_script_memory_buffer, unsigned int, script_memory_buffer*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_available_read() const property", asFUNCTION((api_call<T, &T::get_available_read, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_available_write() const property", asFUNCTION((api_call<T, &T::get_available_write, unsigned int>)), asCALL_CDECL_OBJFIRST);
	if constexpr (!std::is_same < T, audio_ring_buffer >::value) {
		engine->RegisterObjectMethod(type.c_str(), "audio_ring_buffer@ opImplCast()", asFUNCTION((op_cast<T, audio_ring_buffer>)), asCALL_CDECL_OBJFIRST);
		engine->RegisterObjectMethod("audio_ring_buffer", Poco::format("%s@ opCast()", type).c_str(), asFUNCTION((op_cast<audio_ring_buffer, T>)), asCALL_CDECL_OBJFIRST);
	}
}
void RegisterSoundsystemEngine(asIScriptEngine *engine) {
	RegisterSoundsystemAudioNode<audio_engine>(engine, "audio_engine");
	engine->RegisterFuncdef("void audio_engine_processing_callback(audio_engine@ engine, memory_buffer<float>& data, uint64 frames)");
	engine->RegisterObjectBehaviour("audio_engine", asBEHAVE_FACTORY, "audio_engine@ e(int flags, int sample_rate = 0, int channels = 0)", asFUNCTION(new_audio_engine), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_engine", "int get_flags() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_flags, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "int get_device() const", asFUNCTION((api_call_index < audio_engine, &audio_engine::get_device, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool set_device(int device)", asFUNCTION((api_call < audio_engine, &audio_engine::set_device, bool, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "audio_node@+ get_endpoint() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_endpoint, audio_node * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "float[]@ read(uint64 frame_count)", asFUNCTION((api_call < audio_engine, &audio_engine::read_script, CScriptArray *, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_processing_callback(audio_engine_processing_callback@ cb) property", asFUNCTION((api_call_given < audio_engine, &audio_engine::set_processing_callback, void, asIScriptFunction*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "audio_engine_processing_callback@ get_processing_callback() const property", asFUNCTION(engine_processing_callback_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "uint64 get_time_in_frames() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_time_in_frames, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool set_time_in_frames(uint64 time_frames)", asFUNCTION((api_call < audio_engine, &audio_engine::set_time_in_frames, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "uint64 get_time_in_milliseconds() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_time_in_milliseconds, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool set_time_in_milliseconds(uint64 time_ms)", asFUNCTION((api_call < audio_engine, &audio_engine::set_time_in_milliseconds, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "int get_channels() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_channels, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "int get_sample_rate() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_sample_rate, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool start()", asFUNCTION((api_call < audio_engine, &audio_engine::start, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool stop()", asFUNCTION((api_call < audio_engine, &audio_engine::stop, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool set_volume(float volume)", asFUNCTION((api_call < audio_engine, &audio_engine::set_volume, bool, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "float get_volume() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_volume, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool set_gain(float gain)", asFUNCTION((api_call < audio_engine, &audio_engine::set_gain, bool, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "float get_gain() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_gain, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "uint get_listener_count() const property", asFUNCTION((api_call < audio_engine, &audio_engine::get_listener_count, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "int find_closest_listener(float x, float y, float z) const", asFUNCTION((api_call_index < audio_engine, &audio_engine::find_closest_listener, int, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "int find_closest_listener(const vector&in position) const", asFUNCTION((api_call_index < audio_engine, &audio_engine::find_closest_listener_vector, int, const vector3 & >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_position(int index, float x, float y, float z)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_position, void, int, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_position(int index, const vector&in position)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_position_vector, void, int, const vector3 & >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "vector@ get_listener_position(int index) const", asFUNCTION((sound_vec3<audio_engine, &audio_engine::get_listener_position, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_direction(int index, float x, float y, float z)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_direction, void, int, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_direction(int index, const vector&in direction)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_direction_vector, void, int, const vector3 & >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "vector@ get_listener_direction(int index) const", asFUNCTION((sound_vec3<audio_engine, &audio_engine::get_listener_direction, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_velocity(int index, float x, float y, float z)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_velocity, void, int, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_velocity(int index, const vector&in velocity)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_velocity_vector, void, int, const vector3 & >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "vector@ get_listener_velocity(int index) const", asFUNCTION((sound_vec3<audio_engine, &audio_engine::get_listener_velocity, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_cone(int index, float inner_radians, float outer_radians, float outer_gain)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_cone, void, int, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void get_listener_cone(int index, float&out inner_radians, float&out outer_radians, float&out outer_gain) const", asFUNCTION((api_call < audio_engine, &audio_engine::get_listener_cone, void, int, float *, float *, float * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_world_up(int index, float x, float y, float z)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_world_up, void, int, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_world_up(int index, const vector&in world_up)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_world_up_vector, void, int, const vector3 & >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "vector@ get_listener_world_up(int index) const", asFUNCTION((sound_vec3<audio_engine, &audio_engine::get_listener_world_up, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "void set_listener_enabled(int index, bool enabled)", asFUNCTION((api_call < audio_engine, &audio_engine::set_listener_enabled, void, int, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "bool get_listener_enabled(int index) const", asFUNCTION((api_call < audio_engine, &audio_engine::get_listener_enabled, bool, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("void set_sound_default_engine(audio_engine@ engine) property", asFUNCTION(set_sound_default_engine), asCALL_CDECL);
	engine->RegisterGlobalFunction("audio_engine@ get_sound_default_engine() property", asFUNCTION(get_sound_default_engine), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_sound_system_available() property", asFUNCTION(get_sound_system_available), asCALL_CDECL);
}
void RegisterSoundsystemDataSources(asIScriptEngine* engine) {
	RegisterSoundsystemDataSource<audio_data_source>(engine, "audio_data_source");
	RegisterSoundsystemDataSource<audio_decoder>(engine, "audio_decoder");
	engine->RegisterObjectBehaviour("audio_decoder", asBEHAVE_FACTORY, "audio_decoder@ d(audio_engine@+ engine = sound_default_engine)", asFUNCTION(audio_decoder::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_decoder", "bool open(const string&in filename, const pack_interface@+ pack_file = sound_default_pack, uint sample_rate = 0, uint channels = 0)", asFUNCTION((api_call < audio_decoder, &audio_decoder::open, bool, const string&, const pack_interface*, unsigned int, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_decoder", "bool open(datastream@ stream, uint sample_rate = 0, uint channels = 0)", asFUNCTION((api_call_given < audio_decoder, &audio_decoder::open_stream, bool, datastream*, unsigned int, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_decoder", "bool close()", asFUNCTION((api_call < audio_decoder, &audio_decoder::close, bool >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemRingBuffer<audio_ring_buffer>(engine, "audio_ring_buffer");
	engine->RegisterObjectBehaviour("audio_ring_buffer", asBEHAVE_FACTORY, "audio_ring_buffer@ r(uint channels, uint size, audio_engine@+ engine = sound_default_engine)", asFUNCTION(audio_ring_buffer::create), asCALL_CDECL);
	RegisterSoundsystemRingBuffer<microphone>(engine, "microphone");
	engine->RegisterObjectBehaviour("microphone", asBEHAVE_FACTORY, "microphone@ m(int device = -1, audio_engine@+ engine = sound_default_engine)", asFUNCTION(microphone::create), asCALL_CDECL);
	engine->RegisterObjectMethod("microphone", "bool set_device(int device)", asFUNCTION((api_call < microphone, &microphone::set_device, bool, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("microphone", "int get_device() const property", asFUNCTION((api_call_index < microphone, &microphone::get_device, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("microphone", "void set_volume(float volume) property", asFUNCTION((api_call < microphone, &microphone::set_volume, void, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("microphone", "float get_volume() const property", asFUNCTION((api_call < microphone, &microphone::get_volume, float>)), asCALL_CDECL_OBJFIRST);
}
template <class T> void RegisterSoundsystemEncoder(asIScriptEngine* engine, const std::string& type) {
	RegisterSoundsystemAudioNode<T>(engine, type);
	engine->RegisterObjectMethod(type.c_str(), "uint get_default_open_flags() const property", asFUNCTION((api_call<T, &T::get_default_open_flags, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool open(uint sample_rate, uint channels, uint flags = AUDIO_ENCODER_DEFAULTS)", asFUNCTION((api_call<T, &T::open_pull, bool, unsigned int, unsigned int, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool open(const string&in filename, uint sample_rate, uint channels, uint flags = AUDIO_ENCODER_DEFAULTS)", asFUNCTION((api_call<T, &T::open_file, bool, const string&, unsigned int, unsigned int, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool open(datastream@ stream, uint sample_rate, uint channels, uint flags = AUDIO_ENCODER_DEFAULTS)", asFUNCTION((api_call_given<T, &T::open_stream, bool, datastream*, unsigned int, unsigned int, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool close()", asFUNCTION((api_call<T, &T::close, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_active() const property", asFUNCTION((api_call<T, &T::get_active, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint64 get_frames_written() const property", asFUNCTION((api_call<T, &T::get_frames_written, unsigned long long>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint write(const float[]@+ frames)", asFUNCTION((api_call<T, &T::write_script_array, unsigned int, CScriptArray*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint write(const memory_buffer<float>& frames)", asFUNCTION((api_call<T, &T::write_script_memory_buffer, unsigned int, script_memory_buffer*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "string read()", asFUNCTION((api_call<T, &T::read, string>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "string get_format() const property", asFUNCTION((api_call<T, &T::get_format, string>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_sample_rate() const property", asFUNCTION((api_call<T, &T::get_sample_rate, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_channels() const property", asFUNCTION((api_call<T, &T::get_channels, unsigned int>)), asCALL_CDECL_OBJFIRST);
	if constexpr (!std::is_same < T, audio_encoder >::value) {
		engine->RegisterObjectMethod(type.c_str(), "audio_encoder@ opImplCast()", asFUNCTION((op_cast<T, audio_encoder>)), asCALL_CDECL_OBJFIRST);
		engine->RegisterObjectMethod("audio_encoder", Poco::format("%s@ opCast()", type).c_str(), asFUNCTION((op_cast<audio_encoder, T>)), asCALL_CDECL_OBJFIRST);
	}
}
void RegisterSoundsystemEncoders(asIScriptEngine* engine) {
	engine->RegisterEnum("audio_encoder_flags");
	engine->RegisterEnumValue("audio_encoder_flags", "AUDIO_ENCODER_OVERWRITE", audio_encoder::ENCODER_OVERWRITE);
	engine->RegisterEnumValue("audio_encoder_flags", "AUDIO_ENCODER_DEFAULTS", audio_encoder::ENCODER_DEFAULTS);
	RegisterSoundsystemEncoder<audio_encoder>(engine, "audio_encoder");
	engine->RegisterEnum("audio_wav_encoder_flags");
	engine->RegisterEnumValue("audio_wav_encoder_flags", "AUDIO_ENCODER_WAV_U8", audio_wav_encoder::WAV_U8);
	engine->RegisterEnumValue("audio_wav_encoder_flags", "AUDIO_ENCODER_WAV_S16", audio_wav_encoder::WAV_S16);
	engine->RegisterEnumValue("audio_wav_encoder_flags", "AUDIO_ENCODER_WAV_S24", audio_wav_encoder::WAV_S24);
	engine->RegisterEnumValue("audio_wav_encoder_flags", "AUDIO_ENCODER_WAV_S32", audio_wav_encoder::WAV_S32);
	engine->RegisterEnumValue("audio_wav_encoder_flags", "AUDIO_ENCODER_WAV_F32", audio_wav_encoder::WAV_F32);
	RegisterSoundsystemEncoder<audio_wav_encoder>(engine, "audio_wav_encoder");
	engine->RegisterObjectBehaviour("audio_wav_encoder", asBEHAVE_FACTORY, "audio_wav_encoder@ e(audio_engine@+ engine = sound_default_engine)", asFUNCTION(audio_wav_encoder::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_wav_encoder", "audio_format get_wav_format() const property", asFUNCTION((api_call<audio_wav_encoder, &audio_wav_encoder::get_wav_format, ma_format>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterEnum("opus_signal_type");
	engine->RegisterEnumValue("opus_signal_type", "OPUS_AUTO", OPUS_AUTO);
	engine->RegisterEnumValue("opus_signal_type", "OPUS_SIGNAL_VOICE", OPUS_SIGNAL_VOICE);
	engine->RegisterEnumValue("opus_signal_type", "OPUS_SIGNAL_MUSIC", OPUS_SIGNAL_MUSIC);
	engine->RegisterEnum("opus_application_type");
	engine->RegisterEnumValue("opus_application_type", "OPUS_APPLICATION_VOIP", OPUS_APPLICATION_VOIP);
	engine->RegisterEnumValue("opus_application_type", "OPUS_APPLICATION_AUDIO", OPUS_APPLICATION_AUDIO);
	engine->RegisterEnumValue("opus_application_type", "OPUS_APPLICATION_RESTRICTED_LOWDELAY", OPUS_APPLICATION_RESTRICTED_LOWDELAY);
	RegisterSoundsystemEncoder<audio_opus_encoder>(engine, "audio_opus_encoder");
	engine->RegisterObjectBehaviour("audio_opus_encoder", asBEHAVE_FACTORY, "audio_opus_encoder@ e(audio_engine@+ engine = sound_default_engine)", asFUNCTION(audio_opus_encoder::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_opus_encoder", "int get_bitrate() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_bitrate, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_bitrate(int bitrate) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_bitrate, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "int get_complexity() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_complexity, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_complexity(int complexity) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_complexity, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "int get_signal_type() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_signal_type, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_signal_type(int signal_type) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_signal_type, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "int get_application() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_application, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_application(int application) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_application, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "int get_packet_loss_percent() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_packet_loss_percent, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_packet_loss_percent(int percent) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_packet_loss_percent, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "bool get_vbr() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_vbr, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_vbr(bool enabled) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_vbr, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "bool get_cvbr() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_cvbr, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_cvbr(bool enabled) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_cvbr, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "bool get_dtx() const property", asFUNCTION((api_call<audio_opus_encoder, &audio_opus_encoder::get_dtx, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_opus_encoder", "void set_dtx(bool enabled) property", asFUNCTION((api_setter<audio_opus_encoder, &audio_opus_encoder::set_dtx, bool>)), asCALL_CDECL_OBJFIRST);
}
template<class T> void RegisterSoundsystemMixer(asIScriptEngine *engine, const string &type) {
	RegisterSoundsystemAudioNode < T > (engine, type);
	engine->RegisterObjectMethod(type.c_str(), "audio_engine@+ get_engine() const property", asFUNCTION((api_call < T, &T::get_engine, audio_engine * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_mixer(mixer@+ parent_mixer)", asFUNCTION((api_call < T, &T::set_mixer, bool, mixer * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "mixer@ get_mixer() const", asFUNCTION(mixer_parent_script < T >), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_3d_panner(int panner_id)", asFUNCTION((api_call < T, &T::set_3d_panner, void, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "int get_3d_panner() const", asFUNCTION((api_call_index < T, &T::get_3d_panner, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_3d_attenuator(int attenuator_id)", asFUNCTION((api_call < T, &T::set_3d_attenuator, void, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "int get_3d_attenuator() const", asFUNCTION((api_call_index < T, &T::get_3d_attenuator, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "int get_preferred_3d_panner() const property", asFUNCTION((api_call_index < T, &T::get_preferred_3d_panner, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "int get_preferred_3d_attenuator() const property", asFUNCTION((api_call_index < T, &T::get_preferred_3d_attenuator, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_hrtf(bool enabled) property", asFUNCTION((api_call < T, &T::set_hrtf, void, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_hrtf() const property", asFUNCTION((api_call < T, &T::get_hrtf, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool set_shape(ref@ shape)", asFUNCTION((api_call < T, &T::set_shape, bool, CScriptHandle>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "ref@ get_shape() const property", asFUNCTION((api_call < T, &T::get_shape, CScriptHandle>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_reverb3d(reverb3d@+ reverb) property", asFUNCTION((api_call < T, &T::set_reverb3d, void, reverb3d*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_reverb3d_at(reverb3d@+ reverb, reverb3d_placement placement)", asFUNCTION((api_call < T, &T::set_reverb3d_at, void, reverb3d*, audio_spatializer_reverb3d_placement>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "reverb3d@ get_reverb3d() const property", asFUNCTION((api_acquire_read < T, &T::get_reverb3d, reverb3d >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_node@ get_reverb3d_attachment() const property", asFUNCTION((api_acquire_read < T, &T::get_reverb3d_attachment, audio_node >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "reverb3d_placement get_reverb3d_placement() const property", asFUNCTION((api_call < T, &T::get_reverb3d_placement, audio_spatializer_reverb3d_placement>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_node_chain@+ get_effects_chain() property", asFUNCTION((api_call < T, &T::get_effects_chain, audio_node_chain*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_node_chain@+ get_internal_node_chain() property", asFUNCTION((api_call < T, &T::get_internal_node_chain, audio_node_chain*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool play(bool reset_loop_state = true)", asFUNCTION((api_call < T, &T::play, bool, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool play_looped()", asFUNCTION((api_call < T, &T::play_looped, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool stop()", asFUNCTION((api_call < T, &T::stop, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_volume(float volume) property", asFUNCTION((api_call < T, &T::set_volume, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_volume() const property", asFUNCTION((api_call < T, &T::get_volume, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_pan(float pan) property", asFUNCTION((api_call < T, &T::set_pan, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_pan() const property", asFUNCTION((api_call < T, &T::get_pan, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_pan_mode(audio_pan_mode mode) property", asFUNCTION((api_call < T, &T::set_pan_mode, void, ma_pan_mode >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_pan_mode get_pan_mode() const property", asFUNCTION((api_call < T, &T::get_pan_mode, ma_pan_mode >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_pitch(float pitch) property", asFUNCTION((api_call < T, &T::set_pitch, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_pitch() const property", asFUNCTION((api_call < T, &T::get_pitch, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_spatialization_enabled(bool enabled) property", asFUNCTION((api_call < T, &T::set_spatialization_enabled, void, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_spatialization_enabled() const property", asFUNCTION((api_call < T, &T::get_spatialization_enabled, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_pinned_listener(uint index) property", asFUNCTION((api_call < T, &T::set_pinned_listener, void, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_pinned_listener() const property", asFUNCTION((api_call_index < T, &T::get_pinned_listener, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "uint get_listener() const property", asFUNCTION((api_call_index < T, &T::get_listener, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "vector@ get_direction_to_listener() const", asFUNCTION((sound_vec3<T, &T::get_direction_to_listener>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_distance_to_listener() const", asFUNCTION((api_call < T, &T::get_distance_to_listener, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_position_3d(float x, float y, float z)", asFUNCTION((api_call < T, &T::set_position_3d, void, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_position_3d(const vector&in position)", asFUNCTION((api_call < T, &T::set_position_3d_vector, void, const vector3&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "vector@ get_position_3d() const", asFUNCTION((sound_vec3<T, &T::get_position_3d>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_direction(float x, float y, float z)", asFUNCTION((api_call < T, &T::set_direction, void, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_direction(const vector&in direction)", asFUNCTION((api_call < T, &T::set_direction_vector, void, const vector3&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "vector@ get_direction() const", asFUNCTION((sound_vec3<T, &T::get_direction>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_velocity(float x, float y, float z)", asFUNCTION((api_call < T, &T::set_velocity, void, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_velocity(const vector&in velocity)", asFUNCTION((api_call < T, &T::set_velocity_vector, void, const vector3&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "vector@ get_velocity() const", asFUNCTION((sound_vec3<T, &T::get_velocity>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_positioning(audio_positioning_mode mode) property", asFUNCTION((api_call < T, &T::set_positioning, void, ma_positioning >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "audio_positioning_mode get_positioning() const property", asFUNCTION((api_call < T, &T::get_positioning, ma_positioning >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_rolloff(float rolloff) property", asFUNCTION((api_call < T, &T::set_rolloff, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_rolloff() const property", asFUNCTION((api_call < T, &T::get_rolloff, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_min_gain(float gain) property", asFUNCTION((api_call < T, &T::set_min_gain, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_min_gain() const property", asFUNCTION((api_call < T, &T::get_min_gain, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_max_gain(float gain) property", asFUNCTION((api_call < T, &T::set_max_gain, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_max_gain() const property", asFUNCTION((api_call < T, &T::get_max_gain, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_min_distance(float distance) property", asFUNCTION((api_call < T, &T::set_min_distance, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_min_distance() const property", asFUNCTION((api_call < T, &T::get_min_distance, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_max_distance(float distance) property", asFUNCTION((api_call < T, &T::set_max_distance, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_max_distance() const property", asFUNCTION((api_call < T, &T::get_max_distance, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_cone(float inner_radians, float outer_radians, float outer_gain)", asFUNCTION((api_call < T, &T::set_cone, void, float, float, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void get_cone(float &out inner_radians, float &out outer_radians, float &out outer_gain) const", asFUNCTION((api_call < T, &T::get_cone, void, float *, float *, float * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_doppler_factor(float factor) property", asFUNCTION((api_call < T, &T::set_doppler_factor, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_doppler_factor() const property", asFUNCTION((api_call < T, &T::get_doppler_factor, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_directional_attenuation_factor(float factor) property", asFUNCTION((api_call < T, &T::set_directional_attenuation_factor, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_directional_attenuation_factor() const property", asFUNCTION((api_call < T, &T::get_directional_attenuation_factor, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_fade(float start_volume, float end_volume, uint64 length)", asFUNCTION((api_call < T, &T::set_fade, void, float, float, ma_uint64 >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_fade_in_frames(float start_volume, float end_volume, uint64 length_frames)", asFUNCTION((api_call < T, &T::set_fade_in_frames, void, float, float, ma_uint64 >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_fade_in_milliseconds(float start_volume, float end_volume, uint64 length_ms)", asFUNCTION((api_call < T, &T::set_fade_in_milliseconds, void, float, float, ma_uint64 >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "float get_current_fade_volume() const property", asFUNCTION((api_call < T, &T::get_current_fade_volume, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_start_time(uint64 absolute_time) property", asFUNCTION((api_call < T, &T::set_start_time, void, ma_uint64 >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void set_stop_time(uint64 absolute_time)", asFUNCTION((api_call < T, &T::set_stop_time, void, ma_uint64 >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_playing() const property", asFUNCTION((api_call < T, &T::get_playing, bool >)), asCALL_CDECL_OBJFIRST);
}
// The chain's script calls made through these, under its lock as every other node call is (see api_call()).
static bool audio_node_chain_add_node_script(audio_node_chain* chain, audio_node* node, audio_node* after, unsigned int input_bus_index) {
	mixer_api_lock lock = lock_node_api(chain);
	if (!lock.held) return false;
	return after? chain->add_node(node, after, input_bus_index) : chain->append_node(node, input_bus_index); } // Scripts expect a node added without a position to go at the end, while C++ callers such as the spatializer pass null to insert at the start.
static bool audio_node_chain_add_nodes(audio_node_chain* chain, CScriptArray* nodes) {
	mixer_api_lock lock = lock_node_api(chain);
	if (!lock.held) return false;
	if (!nodes) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
	bool success = true;
	ma_result refused = MA_SUCCESS; // The first node's refusal, which the next one added read as success over.
	for (asUINT i = 0; i < nodes->GetSize(); i++) {
		if (chain->append_node(*static_cast<audio_node**>(nodes->At(i)), 0)) continue;
		if (success) refused = g_soundsystem_last_error;
		success = false;
	}
	g_soundsystem_last_error = refused;
	return success;
}
static audio_node_chain* audio_node_chain_add_assign(audio_node_chain* chain, audio_node* node) { audio_node_chain_add_node_script(chain, node, nullptr, 0); chain->duplicate(); return chain; }
static audio_node_chain* audio_node_chain_add_assign_array(audio_node_chain* chain, CScriptArray* nodes) { audio_node_chain_add_nodes(chain, nodes); chain->duplicate(); return chain; }
static audio_node_chain* audio_node_chain_sub_assign(audio_node_chain* chain, audio_node* node) {
	{
		mixer_api_lock lock = lock_node_api(chain);
		if (lock.held) chain->remove_node(node);
	}
	chain->duplicate();
	return chain;
}
void RegisterSoundsystemNodes(asIScriptEngine *engine) {
	engine->RegisterObjectBehaviour("audio_node_chain", asBEHAVE_FACTORY, "audio_node_chain@ c(audio_node@+ source = null, audio_node@+ endpoint = null, audio_engine@+ engine = sound_default_engine)", asFUNCTION(audio_node_chain::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_node_chain", "bool add_node(audio_node@+ node, audio_node@+ after = null, uint input_bus_index = 0)", asFUNCTION(audio_node_chain_add_node_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "bool add_node(audio_node@+ node, int after, uint input_bus_index = 0)", asFUNCTION((api_call < audio_node_chain, &audio_node_chain::add_node_at, bool, audio_node*, int, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "bool add_nodes(const audio_node@[]@+ nodes)", asFUNCTION(audio_node_chain_add_nodes), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node_chain@ opAddAssign(audio_node@+ node)", asFUNCTION(audio_node_chain_add_assign), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node_chain@ opAddAssign(const audio_node@[]@+ nodes)", asFUNCTION(audio_node_chain_add_assign_array), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node_chain@ opSubAssign(audio_node@+ node)", asFUNCTION(audio_node_chain_sub_assign), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "bool remove_node(audio_node@+ node)", asFUNCTION((api_call < audio_node_chain, &audio_node_chain::remove_node, bool, audio_node*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "bool remove_node(uint index)", asFUNCTION((api_call < audio_node_chain, &audio_node_chain::remove_node_at, bool, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "bool clear(bool detach_nodes = true)", asFUNCTION((api_call < audio_node_chain, &audio_node_chain::clear, bool, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "void set_endpoint(audio_node@+ endpoint, uint input_bus_index = 0)", asFUNCTION((api_call < audio_node_chain, &audio_node_chain::set_endpoint, void, audio_node*, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node@ get_endpoint() const property", asFUNCTION(chain_endpoint_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node@ get_first() const property", asFUNCTION(chain_first_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node@ get_last() const property", asFUNCTION(chain_last_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "audio_node@ opIndex(uint index) const", asFUNCTION(chain_at_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "int find(audio_node@+ node) const", asFUNCTION((api_call_index_read < audio_node_chain, &audio_node_chain::index_of, int, audio_node*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_node_chain", "uint get_node_count() const property", asFUNCTION((api_call_read < audio_node_chain, &audio_node_chain::get_node_count, unsigned int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("bool set_sound_global_hrtf(bool enabled)", asFUNCTION(set_global_hrtf), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_sound_global_hrtf() property", asFUNCTION(get_global_hrtf), asCALL_CDECL);
	engine->RegisterObjectBehaviour("audio_splitter_node", asBEHAVE_FACTORY, "audio_splitter_node@ n(audio_engine@+ engine = sound_default_engine, int channels = 0)", asFUNCTION(splitter_node::create), asCALL_CDECL);
	RegisterSoundsystemAudioNode <low_pass_filter_node> (engine, "audio_low_pass_filter");
	engine->RegisterObjectBehaviour("audio_low_pass_filter", asBEHAVE_FACTORY, "audio_low_pass_filter@ f(double cutoff_frequency, uint order, audio_engine@+ engine = sound_default_engine)", asFUNCTION(low_pass_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_low_pass_filter", "void set_cutoff_frequency(double frequency) property", asFUNCTION((api_call < low_pass_filter_node, &low_pass_filter_node::set_cutoff_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_pass_filter", "double get_cutoff_frequency() const property", asFUNCTION((api_call < low_pass_filter_node, &low_pass_filter_node::get_cutoff_frequency, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_pass_filter", "void set_order(uint order) property", asFUNCTION((api_call < low_pass_filter_node, &low_pass_filter_node::set_order, void, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_pass_filter", "uint get_order() const property", asFUNCTION((api_call < low_pass_filter_node, &low_pass_filter_node::get_order, unsigned int >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <high_pass_filter_node> (engine, "audio_high_pass_filter");
	engine->RegisterObjectBehaviour("audio_high_pass_filter", asBEHAVE_FACTORY, "audio_high_pass_filter@ f(double cutoff_frequency, uint order, audio_engine@+ engine = sound_default_engine)", asFUNCTION(high_pass_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_high_pass_filter", "void set_cutoff_frequency(double frequency) property", asFUNCTION((api_call < high_pass_filter_node, &high_pass_filter_node::set_cutoff_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_pass_filter", "double get_cutoff_frequency() const property", asFUNCTION((api_call < high_pass_filter_node, &high_pass_filter_node::get_cutoff_frequency, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_pass_filter", "void set_order(uint order) property", asFUNCTION((api_call < high_pass_filter_node, &high_pass_filter_node::set_order, void, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_pass_filter", "uint get_order() const property", asFUNCTION((api_call < high_pass_filter_node, &high_pass_filter_node::get_order, unsigned int >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <band_pass_filter_node> (engine, "audio_band_pass_filter");
	engine->RegisterObjectBehaviour("audio_band_pass_filter", asBEHAVE_FACTORY, "audio_band_pass_filter@ f(double cutoff_frequency, uint order, audio_engine@+ engine = sound_default_engine)", asFUNCTION(band_pass_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_band_pass_filter", "void set_cutoff_frequency(double frequency) property", asFUNCTION((api_call < band_pass_filter_node, &band_pass_filter_node::set_cutoff_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_band_pass_filter", "double get_cutoff_frequency() const property", asFUNCTION((api_call < band_pass_filter_node, &band_pass_filter_node::get_cutoff_frequency, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_band_pass_filter", "void set_order(uint order) property", asFUNCTION((api_call < band_pass_filter_node, &band_pass_filter_node::set_order, void, unsigned int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_band_pass_filter", "uint get_order() const property", asFUNCTION((api_call < band_pass_filter_node, &band_pass_filter_node::get_order, unsigned int >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <notch_filter_node> (engine, "audio_notch_filter");
	engine->RegisterObjectBehaviour("audio_notch_filter", asBEHAVE_FACTORY, "audio_notch_filter@ f(double frequency, double q = 0.707, audio_engine@+ engine = sound_default_engine)", asFUNCTION(notch_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_notch_filter", "void set_q(double q) property", asFUNCTION((api_call < notch_filter_node, &notch_filter_node::set_q, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_notch_filter", "double get_q() const property", asFUNCTION((api_call < notch_filter_node, &notch_filter_node::get_q, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_notch_filter", "void set_frequency(double frequency) property", asFUNCTION((api_call < notch_filter_node, &notch_filter_node::set_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_notch_filter", "double get_frequency() const property", asFUNCTION((api_call < notch_filter_node, &notch_filter_node::get_frequency, double >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <peak_filter_node> (engine, "audio_peak_filter");
	engine->RegisterObjectBehaviour("audio_peak_filter", asBEHAVE_FACTORY, "audio_peak_filter@ f(double frequency, double gain_db, double q = 0.707, audio_engine@+ engine = sound_default_engine)", asFUNCTION(peak_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_peak_filter", "void set_gain(double gain) property", asFUNCTION((api_call < peak_filter_node, &peak_filter_node::set_gain, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_peak_filter", "double get_gain() const property", asFUNCTION((api_call < peak_filter_node, &peak_filter_node::get_gain, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_peak_filter", "void set_q(double q) property", asFUNCTION((api_call < peak_filter_node, &peak_filter_node::set_q, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_peak_filter", "double get_q() const property", asFUNCTION((api_call < peak_filter_node, &peak_filter_node::get_q, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_peak_filter", "void set_frequency(double frequency) property", asFUNCTION((api_call < peak_filter_node, &peak_filter_node::set_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_peak_filter", "double get_frequency() const property", asFUNCTION((api_call < peak_filter_node, &peak_filter_node::get_frequency, double >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <low_shelf_filter_node> (engine, "audio_low_shelf_filter");
	engine->RegisterObjectBehaviour("audio_low_shelf_filter", asBEHAVE_FACTORY, "audio_low_shelf_filter@ f(double frequency, double gain_db, double q = 0.707, audio_engine@+ engine = sound_default_engine)", asFUNCTION(low_shelf_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_low_shelf_filter", "void set_gain(double gain) property", asFUNCTION((api_call < low_shelf_filter_node, &low_shelf_filter_node::set_gain, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_shelf_filter", "double get_gain() const property", asFUNCTION((api_call < low_shelf_filter_node, &low_shelf_filter_node::get_gain, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_shelf_filter", "void set_q(double q) property", asFUNCTION((api_call < low_shelf_filter_node, &low_shelf_filter_node::set_q, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_shelf_filter", "double get_q() const property", asFUNCTION((api_call < low_shelf_filter_node, &low_shelf_filter_node::get_q, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_shelf_filter", "void set_frequency(double frequency) property", asFUNCTION((api_call < low_shelf_filter_node, &low_shelf_filter_node::set_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_low_shelf_filter", "double get_frequency() const property", asFUNCTION((api_call < low_shelf_filter_node, &low_shelf_filter_node::get_frequency, double >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <high_shelf_filter_node> (engine, "audio_high_shelf_filter");
	engine->RegisterObjectBehaviour("audio_high_shelf_filter", asBEHAVE_FACTORY, "audio_high_shelf_filter@ f(double frequency, double gain_db, double q = 0.707, audio_engine@+ engine = sound_default_engine)", asFUNCTION(high_shelf_filter_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_high_shelf_filter", "void set_gain(double gain) property", asFUNCTION((api_call < high_shelf_filter_node, &high_shelf_filter_node::set_gain, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_shelf_filter", "double get_gain() const property", asFUNCTION((api_call < high_shelf_filter_node, &high_shelf_filter_node::get_gain, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_shelf_filter", "void set_q(double q) property", asFUNCTION((api_call < high_shelf_filter_node, &high_shelf_filter_node::set_q, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_shelf_filter", "double get_q() const property", asFUNCTION((api_call < high_shelf_filter_node, &high_shelf_filter_node::get_q, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_shelf_filter", "void set_frequency(double frequency) property", asFUNCTION((api_call < high_shelf_filter_node, &high_shelf_filter_node::set_frequency, void, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_high_shelf_filter", "double get_frequency() const property", asFUNCTION((api_call < high_shelf_filter_node, &high_shelf_filter_node::get_frequency, double >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <delay_node> (engine, "audio_delay_node");
	engine->RegisterObjectBehaviour("audio_delay_node", asBEHAVE_FACTORY, "audio_delay_node@ d(uint delay_in_frames, float decay, audio_engine@+ engine = sound_default_engine)", asFUNCTION(delay_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_delay_node", "void set_wet(float wet) property", asFUNCTION((api_call < delay_node, &delay_node::set_wet, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_delay_node", "float get_wet() const property", asFUNCTION((api_call < delay_node, &delay_node::get_wet, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_delay_node", "void set_dry(float dry) property", asFUNCTION((api_call < delay_node, &delay_node::set_dry, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_delay_node", "float get_dry() const property", asFUNCTION((api_call < delay_node, &delay_node::get_dry, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_delay_node", "void set_decay(float decay) property", asFUNCTION((api_call < delay_node, &delay_node::set_decay, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_delay_node", "float get_decay() const property", asFUNCTION((api_call < delay_node, &delay_node::get_decay, float >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <fdn_reverb_node> (engine, "audio_fdn_reverb_node");
	engine->RegisterObjectBehaviour("audio_fdn_reverb_node", asBEHAVE_FACTORY, "audio_fdn_reverb_node@ n(audio_engine@+ engine = sound_default_engine)", asFUNCTION(fdn_reverb_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void reset()", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::reset, void >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_tail_length() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_tail_length, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_wet(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_wet, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_wet() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_wet, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_dry(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_dry, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_dry() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_dry, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_width(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_width, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_width() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_width, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_input_lowpass(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_input_lowpass, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_input_lowpass() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_input_lowpass, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_input_highpass(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_input_highpass, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_input_highpass() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_input_highpass, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_mean_free_path(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_mean_free_path, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_mean_free_path() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_mean_free_path, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_t60(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_t60, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_t60() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_t60, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_lf_rolloff(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_lf_rolloff, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_lf_rolloff() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_lf_rolloff, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_lf_reference(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_lf_reference, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_lf_reference() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_lf_reference, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_hf_rolloff(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_hf_rolloff, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_hf_rolloff() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_hf_rolloff, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_hf_reference(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_hf_reference, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_hf_reference() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_hf_reference, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_diffusion(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_diffusion, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_diffusion() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_diffusion, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_modulation_depth(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_modulation_depth, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_modulation_depth() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_modulation_depth, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_modulation_frequency(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_modulation_frequency, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_modulation_frequency() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_modulation_frequency, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_late_reflections_delay(float value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_late_reflections_delay, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "float get_late_reflections_delay() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_late_reflections_delay, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "void set_frozen(bool value) property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::set_frozen, void, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_fdn_reverb_node", "bool get_frozen() const property", asFUNCTION((api_call < fdn_reverb_node, &fdn_reverb_node::get_frozen, bool >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemAudioNode <freeverb_node> (engine, "audio_freeverb_node");
	engine->RegisterObjectBehaviour("audio_freeverb_node", asBEHAVE_FACTORY, "audio_freeverb_node@ n(audio_engine@+ engine = sound_default_engine)", asFUNCTION(freeverb_node::create), asCALL_CDECL);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_room_size(float size) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_room_size, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "float get_room_size() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_room_size, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_damping(float damping) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_damping, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "float get_damping() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_damping, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_width(float width) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_width, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "float get_width() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_width, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_wet(float wet) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_wet, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "float get_wet() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_wet, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_dry(float dry) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_dry, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "float get_dry() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_dry, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_input_width(float width) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_input_width, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "float get_input_width() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_input_width, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "void set_frozen(bool frozen) property", asFUNCTION((api_call < freeverb_node, &freeverb_node::set_frozen, void, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_freeverb_node", "bool get_frozen() const property", asFUNCTION((api_call < freeverb_node, &freeverb_node::get_frozen, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("reverb3d", asBEHAVE_FACTORY, "reverb3d@ n(audio_node@+ reverb, mixer@+ destination = null, audio_engine@+ engine = sound_default_engine)", asFUNCTION(reverb3d::create), asCALL_CDECL);
	engine->RegisterObjectMethod("reverb3d", "void set_reverb(audio_node@+ reverb) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_reverb, void, audio_node*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "audio_node@ get_reverb() const property", asFUNCTION(reverb3d_reverb_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "void set_mixer(mixer@+ mix) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_mixer, void, mixer*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "mixer@ get_mixer() const property", asFUNCTION(reverb3d_mixer_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "void set_min_volume(float min_volume) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_min_volume, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "float get_min_volume() const property", asFUNCTION((api_call < reverb3d, &reverb3d::get_min_volume, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "void set_max_volume(float max_volume) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_max_volume, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "float get_max_volume() const property", asFUNCTION((api_call < reverb3d, &reverb3d::get_max_volume, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "void set_max_volume_distance(float distance) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_max_volume_distance, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "float get_max_volume_distance() const property", asFUNCTION((api_call < reverb3d, &reverb3d::get_max_volume_distance, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "void set_max_audible_distance(float distance) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_max_audible_distance, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "float get_max_audible_distance() const property", asFUNCTION((api_call < reverb3d, &reverb3d::get_max_audible_distance, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "void set_volume_curve(float volume_curve) property", asFUNCTION((api_call < reverb3d, &reverb3d::set_volume_curve, void, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "float get_volume_curve() const property", asFUNCTION((api_call < reverb3d, &reverb3d::get_volume_curve, float >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "float get_volume_at(float distance) const", asFUNCTION((api_call < reverb3d, &reverb3d::get_volume_at, float, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("reverb3d", "audio_splitter_node@ create_attachment(audio_node@+ dry_input = null, audio_node@+ dry_output = null)", asFUNCTION((api_call < reverb3d, &reverb3d::create_attachment, splitter_node*, audio_node*, audio_node*>)), asCALL_CDECL_OBJFIRST);
}
void RegisterSoundsystemShapes(asIScriptEngine* engine) {
	int ot = engine->RegisterObjectType("sound_aabb_shape", 0, asOBJ_REF); assert(ot >= 0);
	g_sound_shape_setup_callbacks[ot] = sound_shape_builtin_standard_setup;
	engine->RegisterObjectBehaviour("sound_aabb_shape", asBEHAVE_FACTORY, "sound_aabb_shape@ s(float left_range, float right_range, float backward_range, float forward_range, float lower_range, float upper_range)", asFUNCTION(create_sound_aabb_shape), asCALL_CDECL);
	engine->RegisterObjectBehaviour("sound_aabb_shape", asBEHAVE_ADDREF, "void f()", asMETHOD(sound_aabb_shape, duplicate), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("sound_aabb_shape", asBEHAVE_RELEASE, "void f()", asMETHOD(sound_aabb_shape, release), asCALL_THISCALL);
	// Through accessors, as the ranges are atomic: a listener moving on another thread reads them.
	#define AABB_RANGE(name) \
		engine->RegisterObjectMethod("sound_aabb_shape", "float get_" #name "() const property", asFUNCTIONPR([](const sound_aabb_shape* s) { return s->name.load(); }, (const sound_aabb_shape*), float), asCALL_CDECL_OBJFIRST); \
		engine->RegisterObjectMethod("sound_aabb_shape", "void set_" #name "(float value) property", asFUNCTIONPR([](sound_aabb_shape* s, float value) { s->name = value; }, (sound_aabb_shape*, float), void), asCALL_CDECL_OBJFIRST);
	AABB_RANGE(left_range) AABB_RANGE(right_range) AABB_RANGE(backward_range) AABB_RANGE(forward_range) AABB_RANGE(lower_range) AABB_RANGE(upper_range)
	#undef AABB_RANGE
}
void RegisterSoundsystem(asIScriptEngine *engine) {
	engine->RegisterEnum("audio_error_state");
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_SUCCESS", MA_SUCCESS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_ERROR", MA_ERROR);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_INVALID_ARGS", MA_INVALID_ARGS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_INVALID_OPERATION", MA_INVALID_OPERATION);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_OUT_OF_MEMORY", MA_OUT_OF_MEMORY);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_OUT_OF_RANGE", MA_OUT_OF_RANGE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_ACCESS_DENIED", MA_ACCESS_DENIED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DOES_NOT_EXIST", MA_DOES_NOT_EXIST);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_ALREADY_EXISTS", MA_ALREADY_EXISTS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_TOO_MANY_OPEN_FILES", MA_TOO_MANY_OPEN_FILES);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_INVALID_FILE", MA_INVALID_FILE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_TOO_BIG", MA_TOO_BIG);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_PATH_TOO_LONG", MA_PATH_TOO_LONG);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NAME_TOO_LONG", MA_NAME_TOO_LONG);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NOT_DIRECTORY", MA_NOT_DIRECTORY);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_IS_DIRECTORY", MA_IS_DIRECTORY);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DIRECTORY_NOT_EMPTY", MA_DIRECTORY_NOT_EMPTY);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_AT_END", MA_AT_END);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_SPACE", MA_NO_SPACE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BUSY", MA_BUSY);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_IO_ERROR", MA_IO_ERROR);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_INTERRUPT", MA_INTERRUPT);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_UNAVAILABLE", MA_UNAVAILABLE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_ALREADY_IN_USE", MA_ALREADY_IN_USE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BAD_ADDRESS", MA_BAD_ADDRESS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BAD_SEEK", MA_BAD_SEEK);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BAD_PIPE", MA_BAD_PIPE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DEADLOCK", MA_DEADLOCK);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_TOO_MANY_LINKS", MA_TOO_MANY_LINKS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NOT_IMPLEMENTED", MA_NOT_IMPLEMENTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_MESSAGE", MA_NO_MESSAGE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BAD_MESSAGE", MA_BAD_MESSAGE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_DATA_AVAILABLE", MA_NO_DATA_AVAILABLE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_INVALID_DATA", MA_INVALID_DATA);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_TIMEOUT", MA_TIMEOUT);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_NETWORK", MA_NO_NETWORK);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NOT_UNIQUE", MA_NOT_UNIQUE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NOT_SOCKET", MA_NOT_SOCKET);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_ADDRESS", MA_NO_ADDRESS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BAD_PROTOCOL", MA_BAD_PROTOCOL);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_PROTOCOL_UNAVAILABLE", MA_PROTOCOL_UNAVAILABLE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_PROTOCOL_NOT_SUPPORTED", MA_PROTOCOL_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_PROTOCOL_FAMILY_NOT_SUPPORTED", MA_PROTOCOL_FAMILY_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_ADDRESS_FAMILY_NOT_SUPPORTED", MA_ADDRESS_FAMILY_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_SOCKET_NOT_SUPPORTED", MA_SOCKET_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_CONNECTION_RESET", MA_CONNECTION_RESET);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_ALREADY_CONNECTED", MA_ALREADY_CONNECTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NOT_CONNECTED", MA_NOT_CONNECTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_CONNECTION_REFUSED", MA_CONNECTION_REFUSED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_HOST", MA_NO_HOST);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_IN_PROGRESS", MA_IN_PROGRESS);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_CANCELLED", MA_CANCELLED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_MEMORY_ALREADY_MAPPED", MA_MEMORY_ALREADY_MAPPED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_CRC_MISMATCH", MA_CRC_MISMATCH);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_FORMAT_NOT_SUPPORTED", MA_FORMAT_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DEVICE_TYPE_NOT_SUPPORTED", MA_DEVICE_TYPE_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_SHARE_MODE_NOT_SUPPORTED", MA_SHARE_MODE_NOT_SUPPORTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_BACKEND", MA_NO_BACKEND);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_NO_DEVICE", MA_NO_DEVICE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_API_NOT_FOUND", MA_API_NOT_FOUND);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_INVALID_DEVICE_CONFIG", MA_INVALID_DEVICE_CONFIG);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_LOOP", MA_LOOP);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_BACKEND_NOT_ENABLED", MA_BACKEND_NOT_ENABLED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DEVICE_NOT_INITIALIZED", MA_DEVICE_NOT_INITIALIZED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DEVICE_ALREADY_INITIALIZED", MA_DEVICE_ALREADY_INITIALIZED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DEVICE_NOT_STARTED", MA_DEVICE_NOT_STARTED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_DEVICE_NOT_STOPPED", MA_DEVICE_NOT_STOPPED);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_FAILED_TO_INIT_BACKEND", MA_FAILED_TO_INIT_BACKEND);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_FAILED_TO_OPEN_BACKEND_DEVICE", MA_FAILED_TO_OPEN_BACKEND_DEVICE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_FAILED_TO_START_BACKEND_DEVICE", MA_FAILED_TO_START_BACKEND_DEVICE);
	engine->RegisterEnumValue("audio_error_state", "AUDIO_ERROR_STATE_FAILED_TO_STOP_BACKEND_DEVICE", MA_FAILED_TO_STOP_BACKEND_DEVICE);
	engine->RegisterEnum("audio_node_state");
	engine->RegisterEnumValue("audio_node_state", "AUDIO_NODE_STATE_STARTED", ma_node_state_started);
	engine->RegisterEnumValue("audio_node_state", "AUDIO_NODE_STATE_STOPPED", ma_node_state_stopped);
	engine->RegisterEnum("audio_format");
	engine->RegisterEnumValue("audio_format", "AUDIO_FORMAT_UNKNOWN", ma_format_unknown);
	engine->RegisterEnumValue("audio_format", "AUDIO_FORMAT_U8", ma_format_u8);
	engine->RegisterEnumValue("audio_format", "AUDIO_FORMAT_S16", ma_format_s16);
	engine->RegisterEnumValue("audio_format", "AUDIO_FORMAT_S24", ma_format_s24);
	engine->RegisterEnumValue("audio_format", "AUDIO_FORMAT_S32", ma_format_s32);
	engine->RegisterEnumValue("audio_format", "AUDIO_FORMAT_F32", ma_format_f32);
	engine->RegisterEnum("audio_pan_mode");
	engine->RegisterEnumValue("audio_pan_mode", "AUDIO_PAN_MODE_BALANCE", ma_pan_mode_balance);
	engine->RegisterEnumValue("audio_pan_mode", "AUDIO_PAN_MODE_PAN", ma_pan_mode_pan);
	engine->RegisterEnum("audio_positioning_mode");
	engine->RegisterEnumValue("audio_positioning_mode", "AUDIO_POSITIONING_ABSOLUTE", ma_positioning_absolute);
	engine->RegisterEnumValue("audio_positioning_mode", "AUDIO_POSITIONING_RELATIVE", ma_positioning_relative);
	engine->RegisterEnum("audio_engine_flags");
	engine->RegisterEnumValue("audio_engine_flags", "AUDIO_ENGINE_DURATIONS_IN_FRAMES", audio_engine::DURATIONS_IN_FRAMES);
	engine->RegisterEnumValue("audio_engine_flags", "AUDIO_ENGINE_NO_AUTO_START", audio_engine::NO_AUTO_START);
	engine->RegisterEnumValue("audio_engine_flags", "AUDIO_ENGINE_NO_DEVICE", audio_engine::NO_DEVICE);
	engine->RegisterEnumValue("audio_engine_flags", "AUDIO_ENGINE_NO_CLIP", audio_engine::NO_CLIP);
	engine->RegisterEnumValue("audio_engine_flags", "AUDIO_ENGINE_PERCENTAGE_ATTRIBUTES", audio_engine::PERCENTAGE_ATTRIBUTES);
	engine->RegisterEnum("audio_panner");
	engine->RegisterEnumValue("audio_panner", "audio_panner_basic", g_audio_basic_panner);
	engine->RegisterEnumValue("audio_panner", "audio_panner_hrtf", g_audio_hrtf_panner);
	engine->RegisterEnum("audio_attenuator");
	engine->RegisterEnumValue("audio_attenuator", "audio_attenuator_basic", g_audio_basic_attenuator);
	engine->RegisterEnumValue("audio_attenuator", "audio_attenuator_hrtf", g_audio_hrtf_attenuator);
	engine->RegisterEnum("reverb3d_placement");
	engine->RegisterEnumValue("reverb3d_placement", "reverb3d_prepan", prepan);
	engine->RegisterEnumValue("reverb3d_placement", "reverb3d_postpan", postpan);
	engine->RegisterEnumValue("reverb3d_placement", "reverb3d_postattenuate", postattenuate);
	RegisterSoundsystemAudioNode < audio_node > (engine, "audio_node");
	RegisterSoundsystemEngine(engine);
	RegisterSoundsystemAudioNode < audio_node_chain > (engine, "audio_node_chain");
	RegisterSoundsystemAudioNode < splitter_node > (engine, "audio_splitter_node");
	RegisterSoundsystemAudioNode <reverb3d> (engine, "reverb3d");
	RegisterSoundsystemMixer < mixer > (engine, "mixer");
	engine->RegisterObjectBehaviour("mixer", asBEHAVE_FACTORY, "mixer@ m()", asFUNCTION(new_global_mixer), asCALL_CDECL);
	RegisterSoundsystemMixer < sound > (engine, "sound");
	engine->RegisterObjectMethod("audio_engine", "sound@ play(const string&in path, const vector&in position = vector(FLOAT_MAX, FLOAT_MAX, FLOAT_MAX), float volume = FLOAT_MAX, float pan = FLOAT_MAX, float pitch = FLOAT_MAX, mixer@+ mix = null, const pack_interface@+ pack_file = sound_default_pack, bool autoplay = true)", asFUNCTION((api_call < audio_engine, &audio_engine::play, sound*, const string &, const vector3&, float, float, float, mixer*, const pack_interface*, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "mixer@ mixer()", asFUNCTION((api_call < audio_engine, &audio_engine::new_mixer, mixer * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("audio_engine", "sound@ sound()", asFUNCTION((api_call < audio_engine, &audio_engine::new_sound, sound * >)), asCALL_CDECL_OBJFIRST);
	RegisterSoundsystemDataSources(engine);
	RegisterSoundsystemNodes(engine);
	RegisterSoundsystemEncoders(engine);
	RegisterSoundsystemShapes(engine);
	engine->RegisterObjectBehaviour("sound", asBEHAVE_FACTORY, "sound@ s()", asFUNCTION(script_new_global_sound), asCALL_CDECL);
	engine->RegisterObjectMethod("sound", "bool load(const string&in filename, const pack_interface@+ pack = sound_default_pack)", asFUNCTION((api_call < sound, &sound::load, bool, const string &, pack_interface * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream(const string&in filename, const pack_interface@+ pack = sound_default_pack)", asFUNCTION((api_call < sound, &sound::stream, bool, const string &, pack_interface * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_url(const string&in url)", asFUNCTION((api_call < sound, &sound::stream_url, bool, const string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_memory(const string&in data)", asFUNCTION((api_call < sound, &sound::load_string, bool, const string & >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const float[]@+ data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_array, bool, CScriptArray *, int, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const int[]@+ data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_array, bool, CScriptArray *, int, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const int16[]@+ data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_array, bool, CScriptArray *, int, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const uint8[]@+ data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_array, bool, CScriptArray *, int, int >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const memory_buffer<float>&in data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_memory_buffer, bool, script_memory_buffer*, int, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const memory_buffer<int>&in data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_memory_buffer, bool, script_memory_buffer*, int, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const memory_buffer<int16>&in data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_memory_buffer, bool, script_memory_buffer*, int, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool load_pcm(const memory_buffer<uint8>&in data, int samplerate, int channels)", asFUNCTION((api_call < sound, &sound::load_pcm_script_memory_buffer, bool, script_memory_buffer*, int, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const float[]@+ data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_array, CScriptArray>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const int[]@+ data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_array, CScriptArray>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const int16[]@+ data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_array, CScriptArray>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const uint8[]@+ data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_array, CScriptArray>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const memory_buffer<float>&in data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_memory_buffer, script_memory_buffer>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const memory_buffer<int>&in data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_memory_buffer, script_memory_buffer>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const memory_buffer<int16>&in data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_memory_buffer, script_memory_buffer>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool stream_pcm(const memory_buffer<uint8>&in data, uint sample_rate = 0, uint channels = 0, uint buffer_size = 0)", asFUNCTION((sound_stream_pcm_script<&sound::stream_pcm_script_memory_buffer, script_memory_buffer>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool open(audio_data_source@ datasource)", asFUNCTION((api_call_given<sound, &sound::open, bool, audio_data_source*>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool close()", asFUNCTION((api_call < sound, &sound::close, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_autoclose(bool enabled = true) property", asFUNCTION((api_call < sound, &sound::set_autoclose, void, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_autoclose() const property", asFUNCTION((api_call < sound, &sound::get_autoclose, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "string get_loaded_filename() const property", asFUNCTION(sound_loaded_filename_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "audio_data_source@ get_datasource() const property", asFUNCTION((api_acquire < sound, &sound::get_datasource, audio_data_source >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_load_complete() const property", asFUNCTION((api_call < sound, &sound::is_load_completed, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_active() const property", asFUNCTION((api_call < sound, &sound::get_active, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_paused() const property", asFUNCTION((api_call < sound, &sound::get_paused, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool play_wait()", asFUNCTION(sound_play_wait_script), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool pause()", asFUNCTION((api_call < sound, &sound::pause, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool pause_fade(const uint64 length)", asFUNCTION((api_call < sound, &sound::pause_fade, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool pause_fade_in_frames(const uint64 length_in_frames)", asFUNCTION((api_call < sound, &sound::pause_fade_in_frames, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool pause_fade_in_milliseconds(const uint64 length_in_milliseconds)", asFUNCTION((api_call < sound, &sound::pause_fade_in_milliseconds, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_timed_fade(float start_volume, float end_volume, uint64 length, uint64 absolute_time)", asFUNCTION((api_call < sound, &sound::set_timed_fade, void, float, float, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_timed_fade_in_frames(float start_volume, float end_volume, uint64 length, uint64 absolute_time)", asFUNCTION((api_call < sound, &sound::set_timed_fade_in_frames, void, float, float, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_timed_fade_in_milliseconds(float start_volume, float end_volume, uint64 length, uint64 absolute_time)", asFUNCTION((api_call < sound, &sound::set_timed_fade_in_milliseconds, void, float, float, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_stop_time_with_fade(uint64 absolute_time, uint64 fade_length)", asFUNCTION((api_call < sound, &sound::set_stop_time_with_fade, void, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_stop_time_with_fade_in_frames(uint64 absolute_time, uint64 fade_length)", asFUNCTION((api_call < sound, &sound::set_stop_time_with_fade_in_frames, void, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_stop_time_with_fade_in_milliseconds(uint64 absolute_time, uint64 fade_length)", asFUNCTION((api_call < sound, &sound::set_stop_time_with_fade_in_milliseconds, void, unsigned long long, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "void set_looping(bool looping) property", asFUNCTION((api_call < sound, &sound::set_looping, void, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_looping() const property", asFUNCTION((api_call < sound, &sound::get_looping, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_at_end() const property", asFUNCTION((api_call < sound, &sound::get_at_end, bool >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool seek(const uint64 position)", asFUNCTION((api_call < sound, &sound::seek, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool seek_in_frames(const uint64 position)", asFUNCTION((api_call < sound, &sound::seek_in_frames, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool seek_in_milliseconds(const uint64 position)", asFUNCTION((api_call < sound, &sound::seek_in_milliseconds, bool, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_position() const property", asFUNCTION((api_call < sound, &sound::get_position, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_position_in_frames() const property", asFUNCTION((api_call < sound, &sound::get_position_in_frames, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_position_in_milliseconds() const property", asFUNCTION((api_call < sound, &sound::get_position_in_milliseconds, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_length() const property", asFUNCTION((api_call < sound, &sound::get_length, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_length_in_frames( ) const property", asFUNCTION((api_call < sound, &sound::get_length_in_frames, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_length_in_ms() const property", asFUNCTION((api_call < sound, &sound::get_length_in_milliseconds, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "uint64 get_length_in_milliseconds() const property", asFUNCTION((api_call < sound, &sound::get_length_in_milliseconds, unsigned long long >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "bool get_data_format(audio_format&out format, uint32&out channels, uint32&out sample_rate) const", asFUNCTION((api_call < sound, &sound::get_data_format, bool, ma_format *, unsigned int *, unsigned int * >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound", "double get_pitch_lower_limit() const property", asFUNCTION((api_call < sound, &sound::get_pitch_lower_limit, double >)), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("const string[]@ get_sound_input_devices() property", asFUNCTION(get_sound_input_devices), asCALL_CDECL);
	engine->RegisterGlobalFunction("const string[]@ get_sound_output_devices() property", asFUNCTION(get_sound_output_devices), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_sound_output_device() property", asFUNCTION(get_sound_output_device), asCALL_CDECL);
	engine->RegisterGlobalFunction("mixer@ get_sound_default_mixer() property", asFUNCTION(get_sound_default_mixer), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_default_mixer(mixer@ mix) property", asFUNCTION(set_sound_default_mixer), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_output_device(int device) property", asFUNCTION(set_sound_output_device), asCALL_CDECL);
	engine->RegisterGlobalFunction("sound@ sound_play(const string&in path, const vector&in position = vector(FLOAT_MAX, FLOAT_MAX, FLOAT_MAX), float volume = FLOAT_MAX, float pan = FLOAT_MAX, float pitch = FLOAT_MAX, mixer@+ mix = null, const pack_interface@+ pack_file = sound_default_pack, bool autoplay = true)", asFUNCTION(sound_play), asCALL_CDECL);
	engine->RegisterGlobalFunction("vector@ sound_get_listener_position(uint listener_index = 0)", asFUNCTION(sound_get_listener_position), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool sound_set_listener_position(float x, float y, float z, uint listener_index = 0)", asFUNCTION(sound_set_listener_position), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool sound_set_listener_position(const vector&in position, uint listener_index = 0)", asFUNCTION(sound_set_listener_position_vector), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_default_decryption_key(const string& in key) property", asFUNCTION(set_default_decryption_key), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_default_pack(pack_interface@+ storage) property", asFUNCTION(set_sound_default_storage), asCALL_CDECL);
	engine->RegisterGlobalFunction("pack_interface@ get_sound_default_pack() property", asFUNCTION(get_sound_default_storage), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_master_volume(float db) property", asFUNCTION(set_sound_master_volume), asCALL_CDECL);
	engine->RegisterGlobalFunction("float get_sound_master_volume() property", asFUNCTION(get_sound_master_volume), asCALL_CDECL);
	engine->RegisterGlobalFunction("audio_error_state get_SOUNDSYSTEM_LAST_ERROR() property", asFUNCTION(get_soundsystem_last_error), asCALL_CDECL);
	engine->RegisterGlobalFunction("string get_SOUNDSYSTEM_LAST_ERROR_TEXT() property", asFUNCTION(get_soundsystem_last_error_text), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_default_3d_panner(int panner_id)", asFUNCTION(sound_set_default_3d_panner), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_sound_default_3d_panner() property", asFUNCTION(sound_get_default_3d_panner), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_default_3d_attenuator(int attenuator_id)", asFUNCTION(sound_set_default_3d_attenuator), asCALL_CDECL);
	engine->RegisterGlobalFunction("int get_sound_default_3d_attenuator() property", asFUNCTION(sound_get_default_3d_attenuator), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_3d_panner_enabled(int panner_id, bool enabled)", asFUNCTION(set_audio_panner_enabled), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_sound_3d_panner_enabled(int panner_id)", asFUNCTION(get_audio_panner_enabled), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_sound_3d_attenuator_enabled(int attenuator_id, bool enabled)", asFUNCTION(set_audio_attenuator_enabled), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_sound_3d_attenuator_enabled(int attenuator_id)", asFUNCTION(get_audio_attenuator_enabled), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool sound_set_spatialization(int panner, int attenuator, bool disable_previous = false, bool set_default = true)", asFUNCTION(sound_set_spatialization), asCALL_CDECL);
}
// The script types plugins registered as audio node types. Every plugin node is one C++ class, plugin_node_impl, so a dynamic_cast took a node of any of them for any other, and a cast to one plugin's type handed a node of another plugin's to that plugin's methods, which then took its implementation for their own.
static std::mutex g_plugin_node_types_mutex;
static std::unordered_set<int> g_plugin_node_types;
// The cast from audio_node to a plugin's node type: null for a node made as another of those types, as known from the call that made it (see nvgt_audio_plugin_node_create()); a node whose type isn't known is cast as before.
static void plugin_node_cast(asIScriptGeneric* gen) {
	audio_node* node = (audio_node*)gen->GetObject();
	plugin_node* result = node? dynamic_cast<plugin_node*>(node) : nullptr;
	if (result) {
		int made_as = result->get_script_type_id();
		asITypeInfo* target = gen->GetEngine()->GetTypeInfoById(gen->GetFunction()->GetReturnTypeId());
		if (made_as && target && target->GetTypeId() != made_as) result = nullptr;
	}
	gen->SetReturnObject(result);
}
void nvgt_audio_plugin_node_register(const string& nodename) {
	RegisterSoundsystemAudioNode<plugin_node>(g_ScriptEngine, nodename);
	g_ScriptEngine->RegisterObjectMethod("audio_node", Poco::format("%s@ opCast()", nodename).c_str(), asFUNCTION(plugin_node_cast), asCALL_GENERIC);
	if (asITypeInfo* type = g_ScriptEngine->GetTypeInfoByName(nodename.c_str())) {
		std::lock_guard<std::mutex> lock(g_plugin_node_types_mutex);
		g_plugin_node_types.insert(type->GetTypeId());
	}
}
// The node is made as the plugin's node type the script function calling the plugin returns, as its factory does; a node made otherwise, as outside a call from a script, has no type known.
// A node that can't be made gives null rather than an exception, which a plugin built apart from NVGT can't reliably catch; impl then stays the plugin's, release() never being called for it.
plugin_node* nvgt_audio_plugin_node_create(audio_plugin_node_interface* impl, unsigned char input_bus_count, unsigned char output_bus_count, unsigned int flags, audio_engine* engine) {
	if (!engine) { // The node is made in that engine's graph, which the constructor reads.
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return nullptr;
	}
	plugin_node* node;
	g_soundsystem_last_error = MA_SUCCESS; // So that a refusal the create made, which sets its own error, is told from a throw that set none.
	try {
		node = plugin_node::create(impl, input_bus_count, output_bus_count, flags, engine);
	} catch (const std::bad_alloc&) {
		g_soundsystem_last_error = MA_OUT_OF_MEMORY;
		return nullptr;
	} catch (...) { // Rather than null read with an earlier call's result.
		if (g_soundsystem_last_error == MA_SUCCESS) g_soundsystem_last_error = MA_ERROR;
		return nullptr;
	}
	asIScriptContext* ctx = asGetActiveContext();
	asIScriptFunction* calling = ctx? ctx->GetSystemFunction() : nullptr;
	asITypeInfo* type = calling? g_ScriptEngine->GetTypeInfoById(calling->GetReturnTypeId()) : nullptr;
	if (node && type) {
		std::lock_guard<std::mutex> lock(g_plugin_node_types_mutex);
		if (g_plugin_node_types.count(type->GetTypeId())) node->set_script_type_id(type->GetTypeId());
	}
	return node;
}
audio_plugin_node_interface* nvgt_audio_plugin_node_get(plugin_node* node) { return node->get_plugin_interface(); }
