/* aaudio_guard.h - keeps closing an AAudio stream from crashing inside Android
 *
 * NVGT - NonVisual Gaming Toolkit (https://nvgt.dev)
 * Copyright (c) 2022-2026 Sam Tupy
 * license: zlib
 *
 * This software is provided "as-is", without any express or implied warranty. In no event will the authors be held liable for any damages arising from the use of this software.
 * Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
 * 1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
*/

#pragma once
#ifdef __ANDROID__
#include <android/api-level.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <exception>
#include <mutex>
#include <new>
#include <thread>
#include <unordered_map>
#include <unordered_set>

// MiniAudio and BASS both look AAudio's functions up by name. The few that matter for closing a stream are replaced for them by the ones here, see guarded_aaudio_function.
// AAudio's framework callbacks run on binder threads and can still be under way when a stream is closed: a device update that finds the stream disconnected goes on using it after calling the error callback, in answer to which the stream is closed on another thread. Android then crashes inside libaaudio on the freed stream. Oboe, Google's AAudio library, stops a stream and sleeps for one burst, 10 to 100 ms, before closing it for this reason, and so does this.
// Android 11 and 12 need more than that. When the phone starts ringing and when a call ends, the audio service sets the volume of every stream an app has, stopped ones too, and AAudio carries that out without the lock that closing a stream takes (Android 13 takes it), so a stream closed at that very moment is used after it was freed. The first releases of Android 11 do the same when they tell a stream, a recording one too, that its device changed. The same events change the audio route, which is when a stream is closed because another was opened in its place. So there the stream is only stopped at first, and closed some seconds later by a thread of its own, when the call's start or end is over.
// Whoever closes a stream lets go of what its callbacks use as soon as closing returns, so the stream mustn't call them in those seconds. For that, the callbacks go through a relay, which closing cuts once a callback still running has returned. A relay is never freed, as AAudio may hold on to it longer than to the stream.
struct aaudio_callbacks {
	void *data = nullptr, *data_user = nullptr, *error = nullptr, *error_user = nullptr;
};
struct aaudio_relay {
	aaudio_callbacks callbacks;
	int32_t silence_bytes = 0; // Of one frame, 0 for a recording stream.
	std::atomic<bool> cut = false;
	std::atomic<int> running = 0;
};
struct aaudio_guard {
	typedef int32_t (*stream_function)(void*);
	stream_function close = nullptr, request_stop = nullptr, get_sample_rate = nullptr, get_frames_per_burst = nullptr;
	// The rest is for Android 11 and 12.
	bool closes_later = false, android_11 = false;
	stream_function get_direction = nullptr, get_format = nullptr, get_channel_count = nullptr, delete_builder = nullptr;
	bool (*is_mmap_used)(void*) = nullptr;
	void (*set_data_callback)(void*, void*, void*) = nullptr;
	void (*set_error_callback)(void*, void*, void*) = nullptr;
	int32_t (*open_stream)(void*, void**) = nullptr;
	std::mutex relays_mutex;
	std::unordered_map<void*, aaudio_callbacks> builders; // What each was given. BASS opens two streams with one builder.
	std::unordered_map<void*, aaudio_relay*> relays; // By stream, null for one without callbacks.
	std::timed_mutex closing;
	std::unordered_set<void*> waiting; // The streams that are stopped but not closed yet, under closing.
};
inline aaudio_guard* get_aaudio_guard() { // Null without AAudio. Never freed, as its threads can outlive the program's static objects.
	static aaudio_guard* guard = []() -> aaudio_guard* {
		void* library = dlopen("libaaudio.so", RTLD_NOW);
		if (!library) return nullptr;
		aaudio_guard* g = new aaudio_guard;
		auto load = [library](auto& function, const char* name) { return (function = (std::remove_reference_t<decltype(function)>)dlsym(library, name)) != nullptr; };
		if (!load(g->close, "AAudioStream_close") || !load(g->request_stop, "AAudioStream_requestStop") || !load(g->get_sample_rate, "AAudioStream_getSampleRate") || !load(g->get_frames_per_burst, "AAudioStream_getFramesPerBurst")) return nullptr;
		int sdk = android_get_device_api_level();
		if (sdk < 30 || sdk > 32) return g;
		g->android_11 = sdk == 30;
		load(g->is_mmap_used, "AAudioStream_isMMapUsed");
		g->closes_later = load(g->get_direction, "AAudioStream_getDirection") && load(g->get_format, "AAudioStream_getFormat") && load(g->get_channel_count, "AAudioStream_getChannelCount") && load(g->delete_builder, "AAudioStreamBuilder_delete") && load(g->set_data_callback, "AAudioStreamBuilder_setDataCallback") && load(g->set_error_callback, "AAudioStreamBuilder_setErrorCallback") && load(g->open_stream, "AAudioStreamBuilder_openStream");
		return g;
	}();
	return guard;
}
inline int32_t relay_aaudio_data(void* stream, void* user, void* audio, int32_t frames) {
	aaudio_relay* relay = (aaudio_relay*)user;
	int32_t result = 0; // Continue.
	relay->running++;
	if (!relay->cut) result = ((int32_t (*)(void*, void*, void*, int32_t))relay->callbacks.data)(stream, relay->callbacks.data_user, audio, frames);
	else if (frames > 0) memset(audio, 0, size_t(frames) * relay->silence_bytes);
	relay->running--;
	return result;
}
inline void relay_aaudio_error(void* stream, void* user, int32_t error) {
	aaudio_relay* relay = (aaudio_relay*)user;
	relay->running++;
	if (!relay->cut) ((void (*)(void*, void*, int32_t))relay->callbacks.error)(stream, relay->callbacks.error_user, error);
	relay->running--;
}
inline void guarded_aaudio_set_data_callback(void* builder, void* callback, void* user) {
	aaudio_guard& guard = *get_aaudio_guard();
	guard.set_data_callback(builder, callback, user);
	try {
		std::lock_guard<std::mutex> lock(guard.relays_mutex);
		aaudio_callbacks& callbacks = guard.builders[builder];
		callbacks.data = callback;
		callbacks.data_user = user;
	} catch (std::bad_alloc&) {} // Its streams are then opened and closed as if they had no callbacks.
}
inline void guarded_aaudio_set_error_callback(void* builder, void* callback, void* user) {
	aaudio_guard& guard = *get_aaudio_guard();
	guard.set_error_callback(builder, callback, user);
	try {
		std::lock_guard<std::mutex> lock(guard.relays_mutex);
		aaudio_callbacks& callbacks = guard.builders[builder];
		callbacks.error = callback;
		callbacks.error_user = user;
	} catch (std::bad_alloc&) {}
}
inline int32_t guarded_aaudio_delete_builder(void* builder) {
	aaudio_guard& guard = *get_aaudio_guard();
	{
		std::lock_guard<std::mutex> lock(guard.relays_mutex);
		guard.builders.erase(builder);
	}
	return guard.delete_builder(builder);
}
inline int32_t guarded_aaudio_open_stream(void* builder, void** stream) {
	aaudio_guard& guard = *get_aaudio_guard();
	aaudio_callbacks callbacks;
	{
		std::lock_guard<std::mutex> lock(guard.relays_mutex);
		auto found = guard.builders.find(builder);
		if (found != guard.builders.end()) callbacks = found->second;
	}
	aaudio_relay* relay = nullptr;
	if (callbacks.data || callbacks.error) {
		relay = new (std::nothrow) aaudio_relay;
		if (!relay) return guard.open_stream(builder, stream); // Without an entry in relays it's closed as on other versions.
		relay->callbacks = callbacks;
	}
	if (callbacks.data) guard.set_data_callback(builder, (void*)relay_aaudio_data, relay);
	if (callbacks.error) guard.set_error_callback(builder, (void*)relay_aaudio_error, relay);
	int32_t result = guard.open_stream(builder, stream);
	if (callbacks.data) guard.set_data_callback(builder, callbacks.data, callbacks.data_user);
	if (callbacks.error) guard.set_error_callback(builder, callbacks.error, callbacks.error_user);
	if (result != 0) {
		delete relay;
		return result;
	}
	if (relay && guard.get_direction(*stream) == 0) relay->silence_bytes = guard.get_channel_count(*stream) * (guard.get_format(*stream) == 1 ? 2 : 4); // 16 bit or float, neither library opens another.
	try {
		std::lock_guard<std::mutex> lock(guard.relays_mutex);
		guard.relays[*stream] = relay;
	} catch (std::bad_alloc&) {}
	return result;
}
// Cuts a stopped stream off its callbacks, and true if it will be closed later.
inline bool close_aaudio_stream_later(aaudio_guard& guard, void* stream) {
	if (!guard.closes_later) return false;
	aaudio_relay* relay = nullptr;
	{
		std::lock_guard<std::mutex> lock(guard.relays_mutex);
		auto node = guard.relays.extract(stream);
		if (!node) return false;
		relay = node.mapped();
	}
	if (relay) {
		relay->cut = true;
		while (relay->running) std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	bool recording = guard.get_direction(stream) != 0, fast = guard.is_mmap_used && guard.is_mmap_used(stream);
	if (guard.android_11 ? recording && fast : recording || fast) return false; // On Android 12 only a playback stream that isn't a fast (MMAP) one has the defect, on Android 11 all but a fast recording one.
	try {
		std::lock_guard<std::timed_mutex> lock(guard.closing);
		if (guard.waiting.size() >= 8) return false; // Each holds one of the tracks the system has for an app, of which there are 40.
		guard.waiting.insert(stream);
		static bool registered = false;
		if (!registered) {
			std::atexit([]() { // What still waits is closed now, while the system's libraries are all there.
				aaudio_guard& guard = *get_aaudio_guard();
				if (!guard.closing.try_lock_for(std::chrono::seconds(1))) return;
				if (!guard.waiting.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(20));
				for (void* stream : guard.waiting) guard.close(stream);
				guard.waiting.clear();
				guard.closing.unlock();
			});
			registered = true;
		}
		try {
			std::thread([stream, &guard]() {
				std::this_thread::sleep_for(std::chrono::seconds(5));
				std::lock_guard<std::timed_mutex> lock(guard.closing);
				if (guard.waiting.erase(stream)) guard.close(stream);
			}).detach();
		} catch (std::exception&) {
			guard.waiting.erase(stream);
			return false;
		}
		return true;
	} catch (std::exception&) {
		return false;
	}
}
inline int32_t guarded_aaudio_close(void* stream) {
	aaudio_guard& guard = *get_aaudio_guard();
	guard.request_stop(stream);
	if (close_aaudio_stream_later(guard, stream)) return 0;
	long long rate = guard.get_sample_rate(stream), burst = guard.get_frames_per_burst(stream);
	std::this_thread::sleep_for(std::chrono::milliseconds(std::clamp(rate > 0 && burst > 0 ? 1 + burst * 1000 / rate : 0LL, 10LL, 100LL)));
	return guard.close(stream);
}
// What to use instead of the AAudio function of this name, null if nothing.
inline void* guarded_aaudio_function(const char* name) {
	aaudio_guard* guard = get_aaudio_guard();
	if (!guard) return nullptr;
	if (!strcmp(name, "AAudioStream_close")) return (void*)guarded_aaudio_close;
	if (!guard->closes_later) return nullptr;
	if (!strcmp(name, "AAudioStreamBuilder_setDataCallback")) return (void*)guarded_aaudio_set_data_callback;
	if (!strcmp(name, "AAudioStreamBuilder_setErrorCallback")) return (void*)guarded_aaudio_set_error_callback;
	if (!strcmp(name, "AAudioStreamBuilder_openStream")) return (void*)guarded_aaudio_open_stream;
	if (!strcmp(name, "AAudioStreamBuilder_delete")) return (void*)guarded_aaudio_delete_builder;
	return nullptr;
}
#endif
