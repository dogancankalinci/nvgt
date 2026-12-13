/* midi_in.cpp - MIDI input (keyboards, pads) on Android (android.media.midi) and iOS / macOS (CoreMIDI)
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

// Script API (every platform; the compiler defines the word nvgt_midi_input, so a script can test for it with #if):
//   bool midi_input_supported()                  the platform has a MIDI input API (devices may still be none)
//   string[]@ midi_input_devices()               names of the inputs now; midi_input_open takes an index into this list
//   bool midi_input_open(int index)              opens that input (one at a time; opening another closes the first).
//                                                Android opens asynchronously: watch midi_input_state()
//   void midi_input_close()
//   int midi_input_state()                       0 closed, 1 opening, 2 open, -1 failed (midi_input_error() says why)
//   string midi_input_error()
//   int[]@ midi_input_read(uint max = 512)       waiting messages, oldest first, packed like winmm's short messages:
//                                                status | data1 << 8 | data2 << 16. Only channel messages (0x80-0xEF);
//                                                clock, active sensing and system exclusive are dropped. At most 1024
//                                                wait; beyond that the oldest are dropped.
// Windows and Linux have no backend here (Windows scripts can talk to winmm through the library object); there
// midi_input_supported() is false, the list is empty and midi_input_open fails.
// Nothing is opened before a script calls one of these functions: Android looks its Java class up at the first call,
// CoreMIDI's client and port are made at the first midi_input_supported / devices / open.
// Apple stubs: only the *_midi stubs (nvgt_ios_midi.bin, nvgt_ios_iap_midi.bin, ... chosen by the bundler when a script
// calls midi_input_*, like the _iap stubs for iap_*) carry midi_in_apple.mm and link CoreMIDI. Every other Apple stub is
// built with NVGT_NO_MIDI, so this file then behaves as on Windows and Linux and no CoreMIDI symbol is referenced.

#include "midi_in.h"
#if defined(__APPLE__) && !defined(NVGT_NO_MIDI)
#define NVGT_APPLE_MIDI // the CoreMIDI backend (midi_in_apple.mm) is linked
#endif
#include <algorithm>
#include <deque>
#include <mutex>
#include <scriptarray.h>
#ifdef __ANDROID__
#include <jni.h>
#include <SDL3/SDL.h>
#include "android.h"
#endif

static std::mutex g_midi_mutex;
static std::deque<uint32_t> g_midi_queue; // Apple backend only (Android keeps its queue in MidiInput.java)
static int g_midi_state = MIDI_INPUT_CLOSED;
static std::string g_midi_error;
static const size_t MIDI_INPUT_QUEUE_MAX = 1024;

void midi_in_push(uint32_t packed) {
	std::lock_guard<std::mutex> lock(g_midi_mutex);
	if (g_midi_queue.size() >= MIDI_INPUT_QUEUE_MAX) g_midi_queue.pop_front();
	g_midi_queue.push_back(packed);
}
void midi_in_set_state(int state, const std::string& error) {
	std::lock_guard<std::mutex> lock(g_midi_mutex);
	g_midi_state = state;
	g_midi_error = error;
	if (state != MIDI_INPUT_OPEN) g_midi_queue.clear();
}

#ifdef __ANDROID__
// The class and its static methods are looked up once, on whichever thread asks first; a failed lookup is tried again
// at the next call. JNIEnv and local references are never kept.
static std::mutex g_midi_jni_mutex;
static jclass g_midi_class = nullptr; // global reference
static jmethodID g_mid_supported, g_mid_devices, g_mid_open, g_mid_close, g_mid_state, g_mid_error, g_mid_read;
// FindClass searches with the class loader of the Java method that called into native code. On a thread NVGT
// started itself there is no such method, so the VM falls back to the system class loader, which knows only the
// platform's classes; there the class is loaded through the activity's class loader instead.
static jclass midi_find_app_class(JNIEnv* env, const char* name) {
	jclass cls = env->FindClass(name);
	if (cls) return cls;
	env->ExceptionClear();
	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	if (!activity.get()) { env->ExceptionClear(); return nullptr; }
	LocalRef<jclass> contextClass(env, env->FindClass("android/content/Context"));
	if (!contextClass.get()) { env->ExceptionClear(); return nullptr; }
	jmethodID midGetClassLoader = env->GetMethodID(contextClass.get(), "getClassLoader", "()Ljava/lang/ClassLoader;");
	if (!midGetClassLoader) { env->ExceptionClear(); return nullptr; }
	LocalRef<jobject> loader(env, env->CallObjectMethod(activity.get(), midGetClassLoader));
	if (env->ExceptionCheck() || !loader.get()) { env->ExceptionClear(); return nullptr; }
	LocalRef<jclass> loaderClass(env, env->FindClass("java/lang/ClassLoader"));
	if (!loaderClass.get()) { env->ExceptionClear(); return nullptr; }
	jmethodID midLoadClass = env->GetMethodID(loaderClass.get(), "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
	if (!midLoadClass) { env->ExceptionClear(); return nullptr; }
	std::string binary_name = name; // loadClass takes a binary name: dots between packages, $ before a nested class.
	std::replace(binary_name.begin(), binary_name.end(), '/', '.');
	LocalRef<jstring> jname(env, env->NewStringUTF(binary_name.c_str()));
	if (!jname.get()) { env->ExceptionClear(); return nullptr; }
	cls = (jclass)env->CallObjectMethod(loader.get(), midLoadClass, jname.get());
	if (env->ExceptionCheck()) { env->ExceptionClear(); return nullptr; }
	return cls;
}
static std::string midi_from_jstring(JNIEnv* env, jstring jstr) {
	if (!jstr) return "";
	const char* utf = env->GetStringUTFChars(jstr, nullptr);
	if (!utf) {
		// If we can't get chars, clear exception if any and return empty
		if (env->ExceptionCheck()) env->ExceptionClear();
		return "";
	}
	std::string result(utf);
	env->ReleaseStringUTFChars(jstr, utf);
	return result;
}
static JNIEnv* midi_jni() {
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) return nullptr;
	std::lock_guard<std::mutex> lock(g_midi_jni_mutex);
	if (g_midi_class) return env;
	jclass cls = midi_find_app_class(env, "com/samtupy/nvgt/MidiInput");
	if (!cls) return nullptr;
	jmethodID m[7];
	const char* names[7] = {"isSupported", "getDevices", "open", "close", "getState", "getError", "read"};
	const char* sigs[7] = {"(Landroid/content/Context;)Z", "(Landroid/content/Context;)[Ljava/lang/String;", "(Landroid/content/Context;I)Z", "()V", "()I", "()Ljava/lang/String;", "(I)[I"};
	for (int i = 0; i < 7; i++) {
		m[i] = env->GetStaticMethodID(cls, names[i], sigs[i]);
		if (!m[i]) {
			env->ExceptionClear();
			env->DeleteLocalRef(cls);
			return nullptr;
		}
	}
	jclass global = (jclass)env->NewGlobalRef(cls);
	env->DeleteLocalRef(cls);
	if (!global) {
		env->ExceptionClear();
		return nullptr;
	}
	g_mid_supported = m[0]; g_mid_devices = m[1]; g_mid_open = m[2]; g_mid_close = m[3]; g_mid_state = m[4]; g_mid_error = m[5]; g_mid_read = m[6];
	g_midi_class = global;
	return env;
}
static bool midi_jni_ok(JNIEnv* env) {
	if (!env->ExceptionCheck()) return true;
	env->ExceptionDescribe();
	env->ExceptionClear();
	return false;
}
#endif

static bool midi_input_supported() {
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (!env) return false;
	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	jboolean r = env->CallStaticBooleanMethod(g_midi_class, g_mid_supported, activity.get());
	return midi_jni_ok(env) && r;
#elif defined(NVGT_APPLE_MIDI)
	return apple_midi_in_supported();
#else
	return false;
#endif
}

static std::vector<std::string> midi_device_names() {
	std::vector<std::string> names;
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (!env) return names;
	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	LocalRef<jobjectArray> arr(env, (jobjectArray)env->CallStaticObjectMethod(g_midi_class, g_mid_devices, activity.get()));
	if (!midi_jni_ok(env) || !arr.get()) return names;
	jsize n = env->GetArrayLength(arr.get());
	for (jsize i = 0; i < n; i++) {
		LocalRef<jstring> s(env, (jstring)env->GetObjectArrayElement(arr.get(), i));
		if (!midi_jni_ok(env)) break;
		names.push_back(midi_from_jstring(env, s.get()));
	}
#elif defined(NVGT_APPLE_MIDI)
	names = apple_midi_in_devices();
#endif
	return names;
}

static CScriptArray* midi_input_devices() {
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return nullptr;
	CScriptArray* arr = CScriptArray::Create(ctx->GetEngine()->GetTypeInfoByDecl("array<string>"));
	if (!arr) return nullptr;
	std::vector<std::string> names = midi_device_names();
	for (const std::string& n : names) arr->InsertLast((void*)&n);
	return arr;
}

static bool midi_input_open(int index) {
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (!env) {
		midi_in_set_state(MIDI_INPUT_FAILED, "MIDI is not available in this app");
		return false;
	}
	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	jboolean r = env->CallStaticBooleanMethod(g_midi_class, g_mid_open, activity.get(), (jint)index);
	return midi_jni_ok(env) && r;
#elif defined(NVGT_APPLE_MIDI)
	std::string err;
	midi_in_set_state(MIDI_INPUT_OPENING, "");
	if (!apple_midi_in_open(index, err)) {
		midi_in_set_state(MIDI_INPUT_FAILED, err);
		return false;
	}
	midi_in_set_state(MIDI_INPUT_OPEN, "");
	return true;
#else
	(void)index;
	midi_in_set_state(MIDI_INPUT_FAILED, "MIDI input is not available on this platform");
	return false;
#endif
}

static void midi_input_close() {
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (!env) return;
	env->CallStaticVoidMethod(g_midi_class, g_mid_close);
	midi_jni_ok(env);
#elif defined(NVGT_APPLE_MIDI)
	apple_midi_in_close();
	midi_in_set_state(MIDI_INPUT_CLOSED, "");
#else
	midi_in_set_state(MIDI_INPUT_CLOSED, "");
#endif
}

static int midi_input_state() {
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (!env) {
		std::lock_guard<std::mutex> lock(g_midi_mutex);
		return g_midi_state; // set by a failed midi_input_open
	}
	jint r = env->CallStaticIntMethod(g_midi_class, g_mid_state);
	return midi_jni_ok(env) ? (int)r : MIDI_INPUT_FAILED;
#else
	std::lock_guard<std::mutex> lock(g_midi_mutex);
	return g_midi_state;
#endif
}

static std::string midi_input_error() {
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (env) {
		LocalRef<jstring> s(env, (jstring)env->CallStaticObjectMethod(g_midi_class, g_mid_error));
		if (midi_jni_ok(env)) return midi_from_jstring(env, s.get());
		return "";
	}
#endif
	std::lock_guard<std::mutex> lock(g_midi_mutex);
	return g_midi_error;
}

static CScriptArray* midi_input_read(unsigned int max) {
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return nullptr;
	CScriptArray* arr = CScriptArray::Create(ctx->GetEngine()->GetTypeInfoByDecl("array<int>"));
	if (!arr) return nullptr;
	if (max > MIDI_INPUT_QUEUE_MAX) max = (unsigned int)MIDI_INPUT_QUEUE_MAX;
#ifdef __ANDROID__
	JNIEnv* env = midi_jni();
	if (!env || max == 0) return arr;
	LocalRef<jintArray> got(env, (jintArray)env->CallStaticObjectMethod(g_midi_class, g_mid_read, (jint)max));
	if (!midi_jni_ok(env) || !got.get()) return arr;
	jsize n = env->GetArrayLength(got.get());
	if (n <= 0) return arr;
	std::vector<jint> buf(n);
	env->GetIntArrayRegion(got.get(), 0, n, buf.data());
	if (!midi_jni_ok(env)) return arr;
	arr->Resize((asUINT)n);
	for (jsize i = 0; i < n; i++) *(int*)arr->At((asUINT)i) = (int)buf[i];
#else
	std::vector<int> taken;
	{
		std::lock_guard<std::mutex> lock(g_midi_mutex);
		while (!g_midi_queue.empty() && taken.size() < max) {
			taken.push_back((int)g_midi_queue.front());
			g_midi_queue.pop_front();
		}
	}
	if (!taken.empty()) {
		arr->Resize((asUINT)taken.size());
		for (size_t i = 0; i < taken.size(); i++) *(int*)arr->At((asUINT)i) = taken[i];
	}
#endif
	return arr;
}

void RegisterMidiIn(asIScriptEngine* engine) {
	engine->RegisterGlobalFunction("bool midi_input_supported()", asFUNCTION(midi_input_supported), asCALL_CDECL);
	engine->RegisterGlobalFunction("array<string>@ midi_input_devices()", asFUNCTION(midi_input_devices), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool midi_input_open(int index)", asFUNCTION(midi_input_open), asCALL_CDECL);
	engine->RegisterGlobalFunction("void midi_input_close()", asFUNCTION(midi_input_close), asCALL_CDECL);
	engine->RegisterGlobalFunction("int midi_input_state()", asFUNCTION(midi_input_state), asCALL_CDECL);
	engine->RegisterGlobalFunction("string midi_input_error()", asFUNCTION(midi_input_error), asCALL_CDECL);
	engine->RegisterGlobalFunction("array<int>@ midi_input_read(uint max = 512)", asFUNCTION(midi_input_read), asCALL_CDECL);
}
