/* android.cpp - module containing functions only applicable to the Android platform, usually wrapping java counterparts via JNI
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

#ifdef __ANDROID__
#include "android.h"
#include "UI.h"
#include <jni.h>
#include <time.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>
#include <Poco/Exception.h>
#include <Poco/Format.h>
#include <SDL3/SDL.h>
#include <algorithm>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <memory>

// Define global error variable so linker can find it
extern int g_LastError;

static jclass TTSClass = nullptr;
static jclass DialogUtilsClass = nullptr;
static jmethodID midIsScreenReaderActive = nullptr;
static jmethodID midScreenReaderDetect = nullptr;
static jmethodID midScreenReaderSpeak = nullptr;
static jmethodID midScreenReaderSilence = nullptr;
static jmethodID midTTSGetEnginePackages = nullptr;
static jmethodID midTTSGetDefaultEnginePackage = nullptr;
static jmethodID midGetExceptionInfo = nullptr;

void android_setup_jni() {
	if (TTSClass && DialogUtilsClass) return;
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) throw Poco::Exception("cannot retrieve JNI environment");
	
	TTSClass = env->FindClass("com/samtupy/nvgt/TTS");
	if (!TTSClass) throw Poco::Exception("cannot find TTS class");
	TTSClass = (jclass)env->NewGlobalRef(TTSClass);
	
	DialogUtilsClass = env->FindClass("com/samtupy/nvgt/DialogUtils");
	if (!DialogUtilsClass) throw Poco::Exception("cannot find DialogUtils class");
	DialogUtilsClass = (jclass)env->NewGlobalRef(DialogUtilsClass);

	midIsScreenReaderActive = env->GetStaticMethodID(TTSClass, "isScreenReaderActive", "()Z");
	midScreenReaderDetect = env->GetStaticMethodID(TTSClass, "screenReaderDetect", "()Ljava/lang/String;");
	midScreenReaderSpeak = env->GetStaticMethodID(TTSClass, "screenReaderSpeak", "(Ljava/lang/String;Z)Z");
	midScreenReaderSilence = env->GetStaticMethodID(TTSClass, "screenReaderSilence", "()Z");
	midTTSGetEnginePackages = env->GetStaticMethodID(TTSClass, "getEnginePackages", "()Ljava/util/List;");
	midTTSGetDefaultEnginePackage = env->GetStaticMethodID(TTSClass, "getDefaultEnginePackage", "()Ljava/lang/String;");
	midGetExceptionInfo = env->GetStaticMethodID(DialogUtilsClass, "getExceptionInfo", "(Ljava/lang/Throwable;)Ljava/lang/String;");
}

std::string get_java_exception_details(JNIEnv* env, jthrowable ex) {
	if (!midGetExceptionInfo) {
		try {
			android_setup_jni();
		} catch(...) {
			return "CRITICAL: Unable to setup JNI to print exception.";
		}
	}
	jstring jdetails = (jstring)env->CallStaticObjectMethod(DialogUtilsClass, midGetExceptionInfo, ex);
	if (!jdetails) return "Unknown Java Exception (null details)";
	
	const char* utf = env->GetStringUTFChars(jdetails, nullptr);
	if (!utf) return "Unknown Java Exception (utf error)";
	std::string details(utf);
	env->ReleaseStringUTFChars(jdetails, utf);
	return details;
}

void check_jni_exception(JNIEnv* env, const std::string& context) {
	if (env->ExceptionCheck()) {
		LocalRef<jthrowable> ex(env, env->ExceptionOccurred());
		env->ExceptionClear();
		std::string details = get_java_exception_details(env, ex.get());
		throw JNIException(Poco::format("JNI exception:\nContext: %s\nException details: %s", context, details));
	}
}

// Utility function to convert jstring to std::string
// Removes duplicated code across many functions
inline std::string from_jstring(JNIEnv* env, jstring jstr) {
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

// Files added to a build with #pragma asset are packed into the APK's assets rather than written to the
// filesystem, so stat(), opendir() and Poco::File cannot see them even though SDL_IOFromFile opens them
// transparently by falling back to the asset manager, which is how sound.load, pack and the datastreams reach
// them. The helpers below reproduce that lookup for the filesystem functions. Only relative paths are
// considered, matching SDL: an absolute path always addresses the real filesystem and is never an asset.
static std::mutex g_asset_manager_mutex;
static jobject g_asset_manager_object = nullptr; // Global ref; the pointer AAssetManager_fromJava hands back is only valid while this lives.
static AAssetManager* g_asset_manager = nullptr;
// Fetches the app's AssetManager, as the Java object and/or as the NDK pointer derived from it, caching both.
static bool android_get_asset_manager(JNIEnv* env, jobject* java_out, AAssetManager** native_out) {
	std::lock_guard<std::mutex> lock(g_asset_manager_mutex);
	if (!g_asset_manager) {
		LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
		if (!activity.get()) return false;
		LocalRef<jclass> activityClass(env, env->GetObjectClass(activity.get()));
		if (!activityClass.get()) return false;
		jmethodID midGetAssets = env->GetMethodID(activityClass.get(), "getAssets", "()Landroid/content/res/AssetManager;");
		if (!midGetAssets) { env->ExceptionClear(); return false; }
		LocalRef<jobject> assets(env, env->CallObjectMethod(activity.get(), midGetAssets));
		if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
		if (!assets.get()) return false;
		g_asset_manager_object = env->NewGlobalRef(assets.get());
		g_asset_manager = AAssetManager_fromJava(env, g_asset_manager_object);
		if (!g_asset_manager) {
			env->DeleteGlobalRef(g_asset_manager_object);
			g_asset_manager_object = nullptr;
			return false;
		}
	}
	if (java_out) *java_out = g_asset_manager_object;
	if (native_out) *native_out = g_asset_manager;
	return true;
}
// The asset manager addresses everything by a plain relative path, so strip the leading ./ that a script may
// reasonably have written and that the filesystem would have accepted.
static std::string android_asset_path(const std::string& path) {
	std::string p = path;
	while (p.compare(0, 2, "./") == 0) p.erase(0, 2);
	return p;
}
// The same, for a path naming a directory, which AssetManager.list wants as "sounds" rather than "sounds/".
static std::string android_asset_dir_path(const std::string& path) {
	std::string p = android_asset_path(path);
	while (!p.empty() && p.back() == '/') p.pop_back();
	return p;
}
// Opens an asset purely to learn whether it is there, since only a regular file can be opened. The caller must
// already hold a usable asset manager.
static bool android_asset_openable(AAssetManager* mgr, const std::string& path) {
	AAsset* asset = AAssetManager_open(mgr, path.c_str(), AASSET_MODE_UNKNOWN);
	if (!asset) return false;
	AAsset_close(asset);
	return true;
}
// Lists the names of everything directly inside an asset directory, files and subdirectories alike. The empty
// path is the asset root. AssetManager.list is used rather than the NDK's AAssetDir, because
// AAssetDir_getNextFileName enumerates only regular files, which would make a directory holding nothing but
// subdirectories look empty. It is documented as slow, but none of the callers here are hot paths. A missing
// path and a plain file both list as empty, so a non-empty listing is also what identifies a directory.
static bool android_asset_list_raw(const std::string& path, std::vector<std::string>& out) {
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) return false;
	jobject assets = nullptr;
	if (!android_get_asset_manager(env, &assets, nullptr)) return false;
	LocalRef<jclass> assetsClass(env, env->GetObjectClass(assets));
	if (!assetsClass.get()) return false;
	jmethodID midList = env->GetMethodID(assetsClass.get(), "list", "(Ljava/lang/String;)[Ljava/lang/String;");
	if (!midList) { env->ExceptionClear(); return false; }
	LocalRef<jstring> jpath(env, env->NewStringUTF(path.c_str()));
	if (!jpath.get()) { env->ExceptionClear(); return false; }
	LocalRef<jobjectArray> entries(env, (jobjectArray)env->CallObjectMethod(assets, midList, jpath.get()));
	if (env->ExceptionCheck()) { env->ExceptionClear(); return false; } // list throws IOException for paths it cannot read.
	if (!entries.get()) return false;
	jsize count = env->GetArrayLength(entries.get());
	out.reserve(out.size() + count);
	for (jsize i = 0; i < count; i++) {
		LocalRef<jstring> entry(env, (jstring)env->GetObjectArrayElement(entries.get(), i));
		if (entry.get()) out.push_back(from_jstring(env, entry.get()));
	}
	return true;
}

bool android_asset_file_exists(const std::string& path) {
	std::string p = android_asset_path(path);
	if (p.empty() || p[0] == '/') return false;
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) return false;
	AAssetManager* mgr = nullptr;
	if (!android_get_asset_manager(env, nullptr, &mgr)) return false;
	return android_asset_openable(mgr, p);
}

bool android_asset_directory_exists(const std::string& path) {
	std::string p = android_asset_dir_path(path);
	if (p.empty() || p[0] == '/') return false;
	std::vector<std::string> entries;
	// A directory with no entries at all therefore reads as absent, which is harmless in practice because an
	// empty directory cannot be packed into an APK to begin with.
	return android_asset_list_raw(p, entries) && !entries.empty();
}

int64_t android_asset_file_size(const std::string& path) {
	std::string p = android_asset_path(path);
	if (p.empty() || p[0] == '/') return -1;
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) return -1;
	AAssetManager* mgr = nullptr;
	if (!android_get_asset_manager(env, nullptr, &mgr)) return -1;
	AAsset* asset = AAssetManager_open(mgr, p.c_str(), AASSET_MODE_UNKNOWN);
	if (!asset) return -1;
	int64_t size = AAsset_getLength64(asset);
	AAsset_close(asset);
	return size;
}

bool android_asset_list(const std::string& path, bool directories, std::vector<std::string>& out) {
	std::string p = android_asset_dir_path(path); // May legitimately be empty here, which is the asset root.
	if (!p.empty() && p[0] == '/') return false;
	std::vector<std::string> entries;
	if (!android_asset_list_raw(p, entries)) return false;
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) return false;
	AAssetManager* mgr = nullptr;
	if (!android_get_asset_manager(env, nullptr, &mgr)) return false;
	for (const std::string& entry : entries) {
		// An asset entry is either a file or a directory, and only a file opens, which is a much cheaper
		// question than listing the entry to see whether it has children of its own.
		bool is_file = android_asset_openable(mgr, p.empty() ? entry : p + "/" + entry);
		if (is_file != directories) out.push_back(entry);
	}
	return true;
}

std::string android_get_device_id() {
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env) return "";
	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	if (!activity.get()) return "";
	LocalRef<jclass> activityClass(env, env->GetObjectClass(activity.get()));
	if (!activityClass.get()) return "";
	jmethodID midGetCR = env->GetMethodID(activityClass.get(), "getContentResolver", "()Landroid/content/ContentResolver;");
	if (!midGetCR) return "";
	LocalRef<jobject> cr(env, env->CallObjectMethod(activity.get(), midGetCR));
	if (!cr.get()) return "";
	LocalRef<jclass> settingsClass(env, env->FindClass("android/provider/Settings$Secure"));
	if (!settingsClass.get()) return "";
	jmethodID midGetStr = env->GetStaticMethodID(settingsClass.get(), "getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;");
	if (!midGetStr) return "";
	LocalRef<jstring> key(env, env->NewStringUTF("android_id"));
	LocalRef<jstring> jresult(env, (jstring)env->CallStaticObjectMethod(settingsClass.get(), midGetStr, cr.get(), key.get()));
	if (env->ExceptionCheck()) { env->ExceptionClear(); return ""; }
	return from_jstring(env, jresult.get());
}

bool android_is_screen_reader_active() {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	return env->CallStaticBooleanMethod(TTSClass, midIsScreenReaderActive);
}

std::string android_screen_reader_detect() {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	jstring jreader = (jstring)env->CallStaticObjectMethod(TTSClass, midScreenReaderDetect);
	std::string result = from_jstring(env, jreader);
	if (jreader) env->DeleteLocalRef(jreader);
	return result;
}

bool android_screen_reader_speak(const std::string& text, bool interrupt) {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	jstring jtext = env->NewStringUTF(text.c_str());
	bool result = env->CallStaticBooleanMethod(TTSClass, midScreenReaderSpeak, jtext, interrupt);
	env->DeleteLocalRef(jtext);
	return result;
}

bool android_screen_reader_silence() {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	return env->CallStaticBooleanMethod(TTSClass, midScreenReaderSilence);
}

std::string android_input_box(const std::string& title, const std::string& text, const std::string& default_value) {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	
	jmethodID mid = env->GetStaticMethodID(DialogUtilsClass, "inputBoxSync", "(Landroid/app/Activity;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
	if (!mid) {
		check_jni_exception(env, "GetStaticMethodID inputBoxSync");
		throw JNIException("Unable to find inputBoxSync method");
	}

	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	LocalRef<jstring> caption(env, env->NewStringUTF(title.c_str()));
	LocalRef<jstring> prompt(env, env->NewStringUTF(text.c_str()));
	LocalRef<jstring> default_text(env, env->NewStringUTF(default_value.c_str()));

	LocalRef<jstring> jresult(env, static_cast<jstring>(env->CallStaticObjectMethod(DialogUtilsClass, mid, activity.get(), caption.get(), prompt.get(), default_text.get())));
	check_jni_exception(env, "CallStaticObjectMethod inputBoxSync");
	
	std::string result = from_jstring(env, jresult.get());
	
	// FIX: Check for UTF-8 encoded 'ÿ' (\xC3\xBF) which is returned on cancel
	if (result == "\xC3\xBF") {
		g_LastError = -12;
		return "";
	}
	return result;
}

bool android_info_box(const std::string& title, const std::string& text, const std::string& value) {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();

	jmethodID mid = env->GetStaticMethodID(DialogUtilsClass, "infoBoxSync", "(Landroid/app/Activity;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
	if (!mid) {
		check_jni_exception(env, "GetStaticMethodID infoBoxSync");
		throw JNIException("Unable to find infoBoxSync method");
	}

	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	LocalRef<jstring> caption(env, env->NewStringUTF(title.c_str()));
	LocalRef<jstring> prompt(env, env->NewStringUTF(text.c_str()));
	LocalRef<jstring> info(env, env->NewStringUTF(value.c_str()));

	env->CallStaticVoidMethod(DialogUtilsClass, mid, activity.get(), caption.get(), prompt.get(), info.get());
	check_jni_exception(env, "CallStaticVoidMethod infoBoxSync");
	return true;
}

bool android_is_window_active() {
	android_setup_jni();
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();

	jmethodID mid = env->GetStaticMethodID(DialogUtilsClass, "isWindowActive", "(Landroid/app/Activity;)Z");
	if (!mid) {
		check_jni_exception(env, "GetStaticMethodID isWindowActive");
		return false;
	}

	LocalRef<jobject> activity(env, (jobject)SDL_GetAndroidActivity());
	bool result = env->CallStaticBooleanMethod(DialogUtilsClass, mid, activity.get());
	check_jni_exception(env, "CallStaticBooleanMethod isWindowActive");
	
	return result;
}

std::vector<std::string> android_get_tts_engine_packages() {
	try {
		android_setup_jni();
	} catch (...) {
		return {};
	}
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env || !midTTSGetEnginePackages) return {};
	jobject jpackageList = env->CallStaticObjectMethod(TTSClass, midTTSGetEnginePackages);
	if (env->ExceptionCheck()) {
		env->ExceptionClear();
		return {};
	}
	if (!jpackageList) return {};
	jclass listClass = env->FindClass("java/util/List");
	if (!listClass) {
		env->DeleteLocalRef(jpackageList);
		return {};
	}
	jmethodID midSize = env->GetMethodID(listClass, "size", "()I");
	jmethodID midGet = env->GetMethodID(listClass, "get", "(I)Ljava/lang/Object;");
	if (!midSize || !midGet) {
		env->DeleteLocalRef(listClass);
		env->DeleteLocalRef(jpackageList);
		return {};
	}
	jint size = env->CallIntMethod(jpackageList, midSize);
	std::vector<std::string> result;
	for (int i = 0; i < size; i++) {
		jstring jpackage = (jstring)env->CallObjectMethod(jpackageList, midGet, i);
		if (jpackage) {
			result.push_back(from_jstring(env, jpackage));
			env->DeleteLocalRef(jpackage);
		}
	}
	env->DeleteLocalRef(listClass);
	env->DeleteLocalRef(jpackageList);
	return result;
}

std::string android_get_default_tts_engine_package() {
	try { android_setup_jni(); } catch (...) { return ""; }
	JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
	if (!env || !midTTSGetDefaultEnginePackage) return "";
	jstring jresult = (jstring)env->CallStaticObjectMethod(TTSClass, midTTSGetDefaultEnginePackage);
	if (env->ExceptionCheck()) { env->ExceptionClear(); return ""; }
	std::string result = from_jstring(env, jresult);
	if (jresult) env->DeleteLocalRef(jresult);
	return result;
}

static void register_android_tts_engine(const std::string& engine_pkg) { tts_engine_register(engine_pkg, [engine_pkg]() -> std::shared_ptr<tts_engine> { return std::make_shared<android_tts_engine>(engine_pkg); }); }
// The user's preferred engine as it is set now, which they can change while the program runs. One installed since the engines were registered is registered first.
static std::string android_preferred_tts_engine() {
	std::string pkg = android_get_default_tts_engine_package();
	if (pkg.empty()) return pkg;
	std::vector<std::string> registered = tts_get_engine_names();
	if (std::find(registered.begin(), registered.end(), pkg) != registered.end()) return pkg;
	// The setting can name an engine that was uninstalled, which is then looked for at most every 30 seconds rather than on every call.
	static std::mutex missing_mutex;
	static std::string missing_pkg;
	static std::chrono::steady_clock::time_point missing_since;
	auto now = std::chrono::steady_clock::now();
	{
		std::lock_guard<std::mutex> lock(missing_mutex);
		if (pkg == missing_pkg && now - missing_since < std::chrono::seconds(30)) return pkg;
	}
	std::vector<std::string> installed = android_get_tts_engine_packages();
	if (std::find(installed.begin(), installed.end(), pkg) == installed.end()) { // Not installed, so there is nothing to register; binding it fails as before.
		std::lock_guard<std::mutex> lock(missing_mutex);
		missing_pkg = pkg;
		missing_since = now;
		return pkg;
	}
	for (const auto& engine_pkg : installed) register_android_tts_engine(engine_pkg);
	return pkg;
}
void register_native_tts() {
	std::vector<std::string> android_engines = android_get_tts_engine_packages();
	std::string default_pkg = android_get_default_tts_engine_package();
	if (!default_pkg.empty()) tts_set_preferred_engine(default_pkg);
	for (const auto& engine_pkg : android_engines) register_android_tts_engine(engine_pkg);
	tts_set_preferred_engine_reader(android_preferred_tts_engine);
}

android_tts_engine::android_tts_engine(const std::string& enginePkg) : tts_engine_impl(enginePkg.empty()? "Android" : enginePkg), engine_package(enginePkg) {
	env = (JNIEnv *)SDL_GetAndroidJNIEnv();
	if (!env) throw std::runtime_error("Cannot retrieve JNI environment");
	TTSClass = env->FindClass("com/samtupy/nvgt/TTS");
	if (!TTSClass) throw std::runtime_error("Cannot find NVGT TTS class!");
	constructor = env->GetMethodID(TTSClass, "<init>", "(Ljava/lang/String;)V");
	if (!constructor) throw std::runtime_error("Cannot find NVGT TTS constructor!");
	jstring jengine = engine_package.empty()? nullptr : env->NewStringUTF(engine_package.c_str());
	TTSObj = env->NewObject(TTSClass, constructor, jengine);
	if (jengine) env->DeleteLocalRef(jengine);
	// A restricted engine (e.g. Sao Mai Myanmar TTS) can raise a SecurityException while binding to its service. Even though the Java side now swallows it, clear any pending Java exception here as well so it can never poison a subsequent JNI call and abort the process with "No pending exception expected".
	if (env->ExceptionCheck()) env->ExceptionClear();
	if (!TTSObj) throw std::runtime_error("Can't instantiate TTS object!");
	midIsActive = env->GetMethodID(TTSClass, "isActive", "()Z");
	midIsSpeaking = env->GetMethodID(TTSClass, "isSpeaking", "()Z");
	midSpeak = env->GetMethodID(TTSClass, "speak", "(Ljava/lang/String;Z)Z");
	midSilence = env->GetMethodID(TTSClass, "silence", "()Z");
	midGetVoice = env->GetMethodID(TTSClass, "getVoice", "()Ljava/lang/String;");
	midSetRate = env->GetMethodID(TTSClass, "setRate", "(F)Z");
	midSetPitch = env->GetMethodID(TTSClass, "setPitch", "(F)Z");
	midSetPan = env->GetMethodID(TTSClass, "setPan", "(F)V");
	midSetVolume = env->GetMethodID(TTSClass, "setVolume", "(F)V");
	midGetVoices = env->GetMethodID(TTSClass, "getVoices", "()Ljava/util/List;");
	midSetVoice = env->GetMethodID(TTSClass, "setVoice", "(Ljava/lang/String;)Z");
	midGetMaxSpeechInputLength = env->GetMethodID(TTSClass, "getMaxSpeechInputLength", "()I");
	midGetRate = env->GetMethodID(TTSClass, "getRate", "()F");
	midGetPitch = env->GetMethodID(TTSClass, "getPitch", "()F");
	midGetPan = env->GetMethodID(TTSClass, "getPan", "()F");
	midGetVolume = env->GetMethodID(TTSClass, "getVolume", "()F");
	midSpeakPcm = env->GetMethodID(TTSClass, "speakPcm", "(Ljava/lang/String;)[B");
	midGetPcmSampleRate = env->GetMethodID(TTSClass, "getPcmSampleRate", "()I");
	midGetPcmAudioFormat = env->GetMethodID(TTSClass, "getPcmAudioFormat", "()I");
	midGetPcmChannelCount = env->GetMethodID(TTSClass, "getPcmChannelCount", "()I");
	midGetVoiceCount = env->GetMethodID(TTSClass, "getVoiceCount", "()I");
	midGetVoiceName = env->GetMethodID(TTSClass, "getVoiceName", "(I)Ljava/lang/String;");
	midGetVoiceLanguage = env->GetMethodID(TTSClass, "getVoiceLanguage", "(I)Ljava/lang/String;");
	midSetVoiceByIndex = env->GetMethodID(TTSClass, "setVoiceByIndex", "(I)Z");
	midGetCurrentVoiceIndex = env->GetMethodID(TTSClass, "getCurrentVoiceIndex", "()I");
	midGetEngineLabel = env->GetMethodID(TTSClass, "getEngineLabel", "()Ljava/lang/String;");
	midResetRate = env->GetMethodID(TTSClass, "resetRate", "()Z");
	midResetPitch = env->GetMethodID(TTSClass, "resetPitch", "()Z");
	midResetVolume = env->GetMethodID(TTSClass, "resetVolume", "()Z");
	midResetVoice = env->GetMethodID(TTSClass, "resetVoice", "()Z");
	midRefreshVoices = env->GetMethodID(TTSClass, "refreshVoices", "()V");
	if (!midIsActive || !midIsSpeaking || !midSpeak || !midSilence || !midGetVoice || !midSetRate || !midSetPitch || !midSetPan || !midSetVolume || !midGetVoices || !midSetVoice || !midGetMaxSpeechInputLength || !midGetPitch || !midGetPan || !midGetRate || !midGetVolume || !midSpeakPcm || !midGetPcmSampleRate || !midGetPcmAudioFormat || !midGetPcmChannelCount || !midGetVoiceCount || !midGetVoiceName || !midGetVoiceLanguage || !midSetVoiceByIndex || !midGetCurrentVoiceIndex || !midGetEngineLabel || !midResetRate || !midResetPitch || !midResetVolume || !midResetVoice || !midRefreshVoices) throw std::runtime_error("One or more methods on the TTS class could not be retrieved from JNI!");
	if (!env->CallBooleanMethod(TTSObj, midIsActive)) { if (env->ExceptionCheck()) env->ExceptionClear(); throw std::runtime_error("TTS engine could not be initialized!"); }
	jstring jlabel = (jstring)env->CallObjectMethod(TTSObj, midGetEngineLabel);
	engine_label = from_jstring(env, jlabel);
	if (jlabel) env->DeleteLocalRef(jlabel);
	if (engine_label.empty()) engine_label = engine_package;
}

android_tts_engine::~android_tts_engine() {
	if (env && TTSObj) {
		env->DeleteLocalRef(TTSObj);
		TTSObj = nullptr;
	}
}

bool android_tts_engine::is_available() { return env && TTSObj && env->CallBooleanMethod(TTSObj, midIsActive); }
tts_pcm_generation_state android_tts_engine::get_pcm_generation_state() { return PCM_SUPPORTED; }

bool android_tts_engine::speak(const std::string &text, bool interrupt, bool blocking) {
	if (!env || !TTSObj || text.empty()) return false;
	jstring jtext = env->NewStringUTF(text.c_str());
	bool result = env->CallBooleanMethod(TTSObj, midSpeak, jtext, interrupt ? JNI_TRUE : JNI_FALSE);
	env->DeleteLocalRef(jtext);
	if (blocking) while (is_speaking()) wait(10);
	return result;
}

bool android_tts_engine::is_speaking() {
	if (!env || !TTSObj) return false;
	return env->CallBooleanMethod(TTSObj, midIsSpeaking) == JNI_TRUE;
}

bool android_tts_engine::stop() {
	if (!env || !TTSObj) return false;
	return env->CallBooleanMethod(TTSObj, midSilence);
}

float android_tts_engine::get_rate() {
	if (!env || !TTSObj) return 1;
	return env->CallFloatMethod(TTSObj, midGetRate);
}

float android_tts_engine::get_pitch() {
	if (!env || !TTSObj) return 1;
	return env->CallFloatMethod(TTSObj, midGetPitch);
}

float android_tts_engine::get_volume() {
	if (!env || !TTSObj) return 0;
	return env->CallFloatMethod(TTSObj, midGetVolume);
}

void android_tts_engine::set_rate(float rate) {
	if (env && TTSObj) env->CallBooleanMethod(TTSObj, midSetRate, rate);
}

void android_tts_engine::set_pitch(float pitch) {
	if (env && TTSObj) env->CallBooleanMethod(TTSObj, midSetPitch, pitch);
}

void android_tts_engine::set_volume(float volume) {
	if (env && TTSObj) env->CallVoidMethod(TTSObj, midSetVolume, volume); // TTS.setVolume returns void.
}

// The reset calls hand rate, pitch, volume and voice back to the user's TTS settings (see the TTS class).
bool android_tts_engine::reset_rate() { return env && TTSObj && env->CallBooleanMethod(TTSObj, midResetRate); }
bool android_tts_engine::reset_pitch() { return env && TTSObj && env->CallBooleanMethod(TTSObj, midResetPitch); }
bool android_tts_engine::reset_volume() { return env && TTSObj && env->CallBooleanMethod(TTSObj, midResetVolume); }
bool android_tts_engine::reset_voice() { return env && TTSObj && env->CallBooleanMethod(TTSObj, midResetVoice); }
void android_tts_engine::refresh_voices() { if (env && TTSObj) env->CallVoidMethod(TTSObj, midRefreshVoices); }

bool android_tts_engine::get_rate_range(float& minimum, float& midpoint, float& maximum) { minimum = 0.1; midpoint = 1; maximum = 6; return true; }
bool android_tts_engine::get_pitch_range(float& minimum, float& midpoint, float& maximum) { minimum = 0.25; midpoint = 1; maximum = 4; return true; }
bool android_tts_engine::get_volume_range(float& minimum, float& midpoint, float& maximum) { minimum = 0; midpoint = 0.5; maximum = 1; return true; }

int android_tts_engine::get_voice_count() {
	if (!env || !TTSObj) return 0;
	return env->CallIntMethod(TTSObj, midGetVoiceCount);
}

std::string android_tts_engine::get_voice_name(int index) {
	if (!env || !TTSObj) return "";
	jstring jvoiceName = (jstring)env->CallObjectMethod(TTSObj, midGetVoiceName, index);
	std::string result = from_jstring(env, jvoiceName);
	if (jvoiceName) env->DeleteLocalRef(jvoiceName);
	return engine_label + ": " + result;
}

std::string android_tts_engine::get_voice_language(int index) {
	if (!env || !TTSObj) return "";
	jstring jlang = (jstring)env->CallObjectMethod(TTSObj, midGetVoiceLanguage, index);
	std::string result = from_jstring(env, jlang);
	if (jlang) env->DeleteLocalRef(jlang);
	return result;
}

bool android_tts_engine::set_voice(int voice) {
	if (!env || !TTSObj) return false;
	bool result = env->CallBooleanMethod(TTSObj, midSetVoiceByIndex, voice);
	return result;
}

int android_tts_engine::get_current_voice() {
	if (!env || !TTSObj) return -1;
	return env->CallIntMethod(TTSObj, midGetCurrentVoiceIndex);
}

tts_audio_data* android_tts_engine::speak_to_pcm(const std::string &text) {
	if (!env || !TTSObj || text.empty()) return nullptr;

	jstring jtext = env->NewStringUTF(text.c_str());
	jbyteArray jpcmData = (jbyteArray)env->CallObjectMethod(TTSObj, midSpeakPcm, jtext);
	env->DeleteLocalRef(jtext);

	if (!jpcmData) return nullptr;

	// Get audio format information
	int pcmSampleRate = env->CallIntMethod(TTSObj, midGetPcmSampleRate);
	int pcmAudioFormat = env->CallIntMethod(TTSObj, midGetPcmAudioFormat);
	int pcmChannelCount = env->CallIntMethod(TTSObj, midGetPcmChannelCount);

	// Get PCM data
	jsize dataSize = env->GetArrayLength(jpcmData);
	jbyte* pcmBytes = env->GetByteArrayElements(jpcmData, NULL);

	if (!pcmBytes || dataSize <= 0) {
		env->DeleteLocalRef(jpcmData);
		return nullptr;
	}

	// Convert Android AudioFormat to bitsize
	// AudioFormat.ENCODING_PCM_8BIT = 3, AudioFormat.ENCODING_PCM_16BIT = 2, AudioFormat.ENCODING_PCM_FLOAT = 4
	unsigned int bitsize;
	switch (pcmAudioFormat) {
		case 3: bitsize = 8; break;
		case 2: bitsize = 16; break;
		case 4: bitsize = 32; break;
		default: bitsize = 16; break;
	}

	// Create audio data with context as global reference to JNI array
	jobject globalRef = env->NewGlobalRef(jpcmData);
	env->DeleteLocalRef(jpcmData);

	return new tts_audio_data(this, pcmBytes, dataSize, pcmSampleRate, pcmChannelCount, bitsize, globalRef);
}

void android_tts_engine::free_pcm(tts_audio_data* data) {
	if (!data || !data->context) return;
	env->ReleaseByteArrayElements((jbyteArray)data->context, (jbyte*)data->data, 0);
	data->data = nullptr;
	env->DeleteGlobalRef((jbyteArray)data->context);
	data->context = nullptr;
	tts_engine_impl::free_pcm(data);
}

bool screen_reader_load() { return true; }
void screen_reader_unload() {}
std::string screen_reader_detect() { return android_screen_reader_detect(); }
bool screen_reader_has_speech() { return android_is_screen_reader_active(); }
bool screen_reader_has_braille() { return false; }
bool screen_reader_is_speaking() { return false; }
bool screen_reader_output(const std::string& text, bool interrupt) { return android_screen_reader_speak(text, interrupt); }
bool screen_reader_speak(const std::string& text, bool interrupt) { return android_screen_reader_speak(text, interrupt); }
bool screen_reader_braille(const std::string& text) { return false; }
bool screen_reader_silence() { return android_screen_reader_silence(); }

unsigned long long system_running_milliseconds() {
	struct timespec ts;
	if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
	return (unsigned long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#endif // __ANDROID__
