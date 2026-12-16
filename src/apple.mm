/* apple.mm - code only compiled on all apple platforms
 * Thanks to Gruia Chiscop for the initial AVSpeechSynthesizer support!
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

#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>
#if TARGET_OS_IOS
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#else
#import <AppKit/AppKit.h>
#endif
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <thread>
#include <memory>
#include <mutex>
#include <vector>
#include <string>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <angelscript.h>
#include <scriptarray.h>
#include <TargetConditionals.h>
#include <Poco/Event.h>
#include <Poco/File.h>
#include <Poco/Mutex.h>
#include <Poco/Thread.h>
#include "apple.h"
#include "UI.h"
#include "xplatform.h"

bool init_sound(); // From sound.h, which brings miniaudio in.

std::string platform_get_font() {
	for (const char* path : {"/System/Library/Fonts/Supplemental/Arial.ttf", "/Library/Fonts/Arial.ttf", "/System/Library/Fonts/Supplemental/Verdana.ttf", "/System/Library/Fonts/Helvetica.ttc"}) if (Poco::File(path).exists()) return path;
	return "";
}
void register_native_tts() { tts_engine_register("avspeech", []() -> std::shared_ptr<tts_engine> { return std::make_shared<AVTTSVoice>(); }); }

// What a blocking speak waits for: the end of its own utterance. The synthesizer calls its delegate on a thread of its choosing, so the state is atomic.
struct nvgt_speech_wait_state {
	std::atomic<void*> utterance{nullptr};
	std::atomic<bool> ended{false};
	std::atomic<void*> queued{nullptr}; // The utterance last queued for speech until the synthesizer starts it.
	std::atomic<std::chrono::steady_clock::rep> queuedAt{0}; // When queued was set, in steady_clock ticks.
	void setQueued(void* utterance) {
		queuedAt = std::chrono::steady_clock::now().time_since_epoch().count();
		queued = utterance;
	}
};
@interface NVGTSpeechWaiter : NSObject <AVSpeechSynthesizerDelegate> {
@public
	nvgt_speech_wait_state* state;
}
@end
@implementation NVGTSpeechWaiter
- (void)speechSynthesizer:(AVSpeechSynthesizer *)synthesizer didStartSpeechUtterance:(AVSpeechUtterance *)utterance {
	void* expected = (void*)utterance;
	if (state) state->queued.compare_exchange_strong(expected, nullptr);
}
- (void)speechSynthesizer:(AVSpeechSynthesizer *)synthesizer didFinishSpeechUtterance:(AVSpeechUtterance *)utterance {
	if (state && state->utterance.load() == (void*)utterance) state->ended = true;
}
- (void)speechSynthesizer:(AVSpeechSynthesizer *)synthesizer didCancelSpeechUtterance:(AVSpeechUtterance *)utterance {
	if (state && state->utterance.load() == (void*)utterance) state->ended = true;
}
@end

// Voices can be downloaded or deleted while the program runs. Apple reports it from iOS 17 and macOS 14 on; before that the user could only do it in the system's settings, after which the app becomes active again, so that counts as a change instead.
static std::atomic<uint64_t> g_apple_voices_changes{0};
static void apple_watch_voices() {
	static std::once_flag once;
	std::call_once(once, [] {
		@autoreleasepool { // For the observer the center hands back, on a thread that may have no pool.
			void (^changed)(NSNotification*) = ^(NSNotification* notification) { g_apple_voices_changes++; };
			NSNotificationCenter* center = [NSNotificationCenter defaultCenter];
			if (@available(iOS 17.0, macOS 14.0, *)) [center addObserverForName:AVSpeechSynthesisAvailableVoicesDidChangeNotification object:nil queue:nil usingBlock:changed];
#if TARGET_OS_IOS
			else [center addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:nil usingBlock:changed];
#else
			else [center addObserverForName:NSApplicationDidBecomeActiveNotification object:nil queue:nil usingBlock:changed];
#endif
		}
	});
}
// AVTTSVoice::impl class created by Gruia Chiscop on 6/6/24.
class AVTTSVoice::Impl {
public:
	// Values a script set. Nothing is written to an utterance unless its flag is set, so an untouched utterance speaks with the system's own defaults; the default* fields hold what those defaults are, for the getters.
	float rate, volume, pitch;
	float defaultRate, defaultVolume, defaultPitch;
	bool rateSet = false, volumeSet = false, pitchSet = false;
	AVSpeechSynthesizer* synth;
	AVSpeechSynthesizer* pcmSynth = nil; // Made on first use, see pcmSynthesizer().
	AVSpeechSynthesisVoice* currentVoice; // Only non-nil once a voice was chosen; while nil, the system's default voice speaks. Retained, since the voice list it came from can be replaced (see refreshVoices()).
	NSArray<AVSpeechSynthesisVoice *> *voices;
	// The synthesizer's delegate, which it doesn't retain, and the state the delegate writes. Neither is freed with the engine: a delegate call already under way when the engine goes, which Apple doesn't rule out, would use them, and an engine is only destroyed as the program ends or when a tts_voice lets go of one it can't hand on.
	nvgt_speech_wait_state* waitState = new nvgt_speech_wait_state;
	NVGTSpeechWaiter* waiter;
	nvgt_speech_wait_state* pcmWaitState = new nvgt_speech_wait_state; // The same for synthesis to PCM, whose end the delegate reports.
	NVGTSpeechWaiter* pcmWaiter = nil;
	uint64_t listedChanges = 0; // g_apple_voices_changes when the voices were listed.
	Impl() : currentVoice(nil) {
		@autoreleasepool {
			apple_watch_voices();
			listedChanges = g_apple_voices_changes;
			voices = [[AVSpeechSynthesisVoice speechVoices] retain];
			readDefaults();
			synth = [[AVSpeechSynthesizer alloc] init];
			setDelegate();
		}
	}
	~Impl() {
		synth.delegate = nil;
		[synth release];
		pcmSynth.delegate = nil;
		[pcmSynth release];
		if (voices) [voices release];
		[currentVoice release];
	}
	// speak_wait() speaks with the object's lock released, so another thread can choose a voice while apply() reads it, and the voice it replaces can be held by currentVoice alone since the voices were listed again.
	mutable std::mutex currentVoiceLock;
	void chooseVoice(AVSpeechSynthesisVoice* voice) {
		[voice retain];
		AVSpeechSynthesisVoice* replaced;
		{
			std::lock_guard<std::mutex> lock(currentVoiceLock);
			replaced = currentVoice;
			currentVoice = voice;
		}
		[replaced release];
	}
	// Lists the installed voices again, as voices can be downloaded or removed while the program runs. Voices still installed keep the places, and so the numbers, they had, matched by identifier: speechVoices' order isn't documented, so that listed as it gives them, installing or removing one voice could renumber the others, and a number a script had read named another voice. New voices go after them.
	void refreshVoices() {
		@autoreleasepool {
			listedChanges = g_apple_voices_changes;
			NSArray<AVSpeechSynthesisVoice *> *fresh = [AVSpeechSynthesisVoice speechVoices];
			NSMutableArray<AVSpeechSynthesisVoice *> *ordered = [[NSMutableArray alloc] initWithCapacity:fresh.count];
			NSMutableDictionary<NSString *, AVSpeechSynthesisVoice *> *byIdentifier = [NSMutableDictionary dictionaryWithCapacity:fresh.count];
			for (AVSpeechSynthesisVoice *voice in fresh)
				if (voice.identifier) byIdentifier[voice.identifier] = voice;
			for (AVSpeechSynthesisVoice *voice in voices) {
				AVSpeechSynthesisVoice *now = voice.identifier ? byIdentifier[voice.identifier] : nil;
				if (!now) continue;
				[ordered addObject:now];
				[byIdentifier removeObjectForKey:voice.identifier];
			}
			for (AVSpeechSynthesisVoice *voice in fresh) {
				if (!voice.identifier) [ordered addObject:voice];
				else if (byIdentifier[voice.identifier]) {
					[ordered addObject:voice];
					[byIdentifier removeObjectForKey:voice.identifier];
				}
			}
			[voices release];
			voices = ordered; // Owned, as the retained list before.
		}
	}
	void setDelegate() {
		waiter = [[NVGTSpeechWaiter alloc] init];
		waiter->state = waitState;
		synth.delegate = waiter;
	}
	void readDefaults() {
		AVSpeechUtterance* utterance = [[AVSpeechUtterance alloc] initWithString:@""];
		defaultRate = rate = utterance.rate;
		defaultVolume = volume = utterance.volume;
		defaultPitch = pitch = utterance.pitchMultiplier;
		[utterance release];
	}
	// Writes only what a script set onto an utterance.
	// Synthesis to PCM leaves the volume out and scales the samples itself (see speak_to_pcm), since Apple documents no volume for written buffers.
	void apply(AVSpeechUtterance* utterance, bool withVolume = true) const {
		if (rateSet) utterance.rate = rate;
		if (volumeSet && withVolume) utterance.volume = volume;
		if (pitchSet) utterance.pitchMultiplier = std::clamp(pitch, 0.5f, 2.0f); // The range Apple documents, which it held the multiplier to itself; pitch keeps the value set, as read back.
		AVSpeechSynthesisVoice* voice;
		{
			std::lock_guard<std::mutex> lock(currentVoiceLock);
			voice = [currentVoice retain];
		}
		if (voice) utterance.voice = voice;
		[voice release];
	}
	// The voice that actually speaks: the chosen one, otherwise the system default, which Apple documents as the default voice for the system's language and region.
	AVSpeechSynthesisVoice* effectiveVoice() const { return currentVoice? currentVoice : [AVSpeechSynthesisVoice voiceWithLanguage:nil]; }
	int effectiveVoiceIndex() const {
		@autoreleasepool {
			AVSpeechSynthesisVoice* voice = effectiveVoice();
			if (!voice) return -1;
			for (NSUInteger i = 0; i < voices.count; i++) {
				if ([voices[i].identifier isEqualToString:voice.identifier]) return (int)i;
			}
			return -1;
		}
	}
	void resetRate() { rate = defaultRate; rateSet = false; }
	void resetVolume() { volume = defaultVolume; volumeSet = false; }
	void resetPitch() { pitch = defaultPitch; pitchSet = false; }
	void resetVoice() { chooseVoice(nil); }
	// Lists the voices again when Apple reported a change since they were listed, so that an engine, also one that waited in NVGT's pool meanwhile, never lists voices that were removed or leaves out new ones.
	void listVoicesIfChanged() { if (listedChanges != g_apple_voices_changes) refreshVoices(); }
	// Synthesis to PCM gets a synthesizer of its own, so that it doesn't wait behind speech queued on the other.
	AVSpeechSynthesizer* pcmSynthesizer() {
		if (!pcmSynth) {
			pcmSynth = [[AVSpeechSynthesizer alloc] init];
			pcmWaiter = [[NVGTSpeechWaiter alloc] init];
			pcmWaiter->state = pcmWaitState;
			pcmSynth.delegate = pcmWaiter;
		}
		return pcmSynth;
	}
	// Interrupting stops the synthesizer while it speaks, and also while an utterance queued here hasn't started yet, which the synthesizer doesn't count as speaking. Stopping an idle synthesizer is avoided: reports have it ignore what is spoken next after stops in quick succession.
	void interruptSpeech() {
		if (waitState->queued.exchange(nullptr) || synth.isSpeaking) [synth stopSpeakingAtBoundary:AVSpeechBoundaryImmediate];
	}
	// Speech starts asynchronously, so the synthesizer can still report that it isn't speaking when this returns.
	// Nothing drains autorelease pools around the script, so every Objective-C call made for it runs in a pool of its own.
	bool speak(const std::string& text, bool interrupt) {
		if (text.empty()) { // Speaks nothing; interrupting still silences the voice, as it always did here, which a script can use to stop its speech.
			if (!interrupt) return false;
			@autoreleasepool { interruptSpeech(); }
			return true;
		}
		@autoreleasepool {
			if (interrupt) interruptSpeech();
			NSString *nstext = [NSString stringWithUTF8String:text.c_str()];
			AVSpeechUtterance *utterance = [[AVSpeechUtterance alloc] initWithString:nstext];
			apply(utterance);
			waitState->setQueued((void*)utterance);
			[synth speakUtterance:utterance];
			[utterance release]; // The synthesizer keeps it while it is queued.
		}
		return true;
	}
	// Waits for the end of its own utterance, which the delegate reports. Speech can start seconds after it is queued, and some iOS versions report no cancellation, so the wait also ends once the synthesizer stops after it was seen speaking, or when it hasn't started in ten seconds.
	bool speakWait(const std::string& text, bool interrupt) {
		if (text.empty()) { // As speak().
			if (!interrupt) return false;
			@autoreleasepool { interruptSpeech(); }
			return true;
		}
		AVSpeechUtterance *utterance;
		@autoreleasepool {
			if (interrupt) interruptSpeech();
			NSString *nstext = [NSString stringWithUTF8String:text.c_str()];
			utterance = [[AVSpeechUtterance alloc] initWithString:nstext];
			apply(utterance);
			waitState->ended = false;
			waitState->utterance = (void*)utterance;
			waitState->setQueued((void*)utterance);
			[synth speakUtterance:utterance];
		}
		bool seenSpeaking = false;
		auto giveUp = std::chrono::steady_clock::now() + std::chrono::seconds(10);
		while (!waitState->ended) {
			@autoreleasepool {
				if (synth.isSpeaking) seenSpeaking = true;
				else if (seenSpeaking || std::chrono::steady_clock::now() >= giveUp) break;
				wait(5);
			}
		}
		waitState->utterance = nullptr;
		[utterance release]; // Held until here, so its address can't be reused by another utterance while it is compared.
		return true;
	}
	// Nothing to stop counts as stopped.
	bool stopSpeech() {
		@autoreleasepool {
			if (!waitState->queued.exchange(nullptr) && !synth.isSpeaking) return true;
			return [synth stopSpeakingAtBoundary:AVSpeechBoundaryImmediate] || !synth.isSpeaking;
		}
	}
	bool pauseSpeech() {
		@autoreleasepool {
			if (!synth.isPaused && synth.isSpeaking) return [synth pauseSpeakingAtBoundary:AVSpeechBoundaryImmediate];
			return false;
		}
	}
	bool isPaused() const { @autoreleasepool { return synth.isPaused; } }
	// The synthesizer reports speaking only once it has started an utterance, which can be seconds after speak() returns, so one queued here that hasn't started counts too, for ten seconds at most, after which speakWait() gives up on it as well.
	bool isSpeaking() const {
		@autoreleasepool {
			if (synth.isSpeaking) return true;
		}
		if (!waitState->queued.load()) return false;
		return std::chrono::steady_clock::now().time_since_epoch().count() - waitState->queuedAt.load() < std::chrono::duration_cast<std::chrono::steady_clock::duration>(std::chrono::seconds(10)).count();
	}
	std::string getCurrentVoice() const {
		@autoreleasepool {
			AVSpeechSynthesisVoice* voice = effectiveVoice();
			return voice && voice.name? std::string([voice.name UTF8String]) : std::string();
		}
	}
	CScriptArray* getAllVoices() const {
		asITypeInfo* arrayTipe = asGetActiveContext()->GetEngine()->GetTypeInfoByDecl("array<string>");
		CScriptArray* voiceNames = CScriptArray::Create(arrayTipe, (int)0);
		if (!voiceNames) return nullptr;
		@autoreleasepool {
			for (AVSpeechSynthesisVoice *voice in voices) {
				std::string voiceName([voice.name UTF8String]);
				voiceNames->Resize(voiceNames->GetSize() + 1);
				*(std::string*)voiceNames->At(voiceNames->GetSize() - 1) = voiceName;
			}
		}
		return voiceNames;
	}
	CScriptArray* getVoicesByLanguage(const std::string& language) const {
		asITypeInfo* arrayTipe = asGetActiveContext()->GetEngine()->GetTypeInfoByDecl("array<string>");
		CScriptArray* voiceNames = CScriptArray::Create(arrayTipe, (int)0);
		if (!voiceNames) return nullptr;
		@autoreleasepool {
			NSString *nslanguage = [NSString stringWithUTF8String:language.c_str()];
			for (AVSpeechSynthesisVoice *voice in voices) {
				if (![voice.language isEqualToString:nslanguage]) continue;
				std::string voiceName([voice.name UTF8String]);
				voiceNames->Resize(voiceNames->GetSize() + 1);
				*(std::string*)voiceNames->At(voiceNames->GetSize() - 1) = voiceName;
			}
		}
		return voiceNames;
	}
	void selectVoiceByName(const std::string& name) {
		@autoreleasepool {
			NSString *nsname = [NSString stringWithUTF8String:name.c_str()];
			for (AVSpeechSynthesisVoice *voice in voices) {
				if (![voice.name isEqualToString:nsname]) continue;
				chooseVoice(voice);
				break;
			}
		}
	}
	void selectVoiceByLanguage(const std::string& language) {
		@autoreleasepool {
			NSString *nslanguage = [NSString stringWithUTF8String:language.c_str()];
			for (AVSpeechSynthesisVoice *voice in voices) {
				if (![voice.language isEqualToString:nslanguage]) continue;
				chooseVoice(voice);
				break;
			}
		}
	}
	std::string getCurrentLanguage() const {
		@autoreleasepool {
			AVSpeechSynthesisVoice* voice = effectiveVoice();
			return voice && voice.language? std::string([voice.language UTF8String]) : std::string();
		}
	}
	NSUInteger getVoicesCount() const { return voices.count; }
	int getVoiceIndex(const std::string& name) {
		@autoreleasepool {
			AVSpeechSynthesisVoice *voice = getVoiceObject([NSString stringWithUTF8String:name.c_str()]);
			if (!voice) return -1;
			NSUInteger result = [voices indexOfObject:voice];
			return result == NSNotFound? -1 : result;
		}
	}
	bool setVoiceByIndex(NSUInteger index) {
		if (index >= voices.count) return false;
		chooseVoice([voices objectAtIndex:index]);
		return true;
	}
	std::string getVoiceName(NSUInteger index) {
		@autoreleasepool {
			@try { return [[voices objectAtIndex:index].name UTF8String]; }
			@catch (NSException *exception) { return ""; }
		}
	}
	std::string getVoiceLanguage(NSUInteger index) {
		@autoreleasepool {
			@try {
				AVSpeechSynthesisVoice *voice = [voices objectAtIndex:index];
				std::string lang([voice.language UTF8String]);
				std::transform(lang.begin(), lang.end(), lang.begin(), [](unsigned char c) { return (char)::tolower(c); }); // tolower takes an unsigned char's value; char is signed on Apple's targets.
				return lang;
			} @catch (NSException *exception) { return ""; }
		}
	}
private:
	AVSpeechSynthesisVoice *getVoiceObject(NSString *name) {
		for (AVSpeechSynthesisVoice *v in voices) {
			if ([v.name isEqualToString:name]) return v;
		}
		return nil;
	}
};

AVTTSVoice::AVTTSVoice() : tts_engine_impl("avspeech"), impl(new Impl()), RefCount(1) {
	#if TARGET_OS_IOS
	// The synthesizer speaks in the application's audio session, which the sound system sets up to mix with other audio and not to be silenced by the Ring/Silent switch; until it starts, speech plays in iOS's default session, which stops other audio and is silenced. A sound system that can't start leaves speech as it was.
	try { init_sound(); } catch (...) {}
	#endif
}
AVTTSVoice::~AVTTSVoice() { delete impl; }

bool AVTTSVoice::speak(const std::string& text, bool interrupt, bool blocking) {
	if (blocking) return impl->speakWait(text, interrupt);
	return impl->speak(text, interrupt);
}

bool AVTTSVoice::speakWait(const std::string& text, bool interrupt) {
	return impl->speakWait(text, interrupt);
}

bool AVTTSVoice::pauseSpeech() {
	return impl->pauseSpeech();
}

bool AVTTSVoice::stopSpeech() {
	return impl->stopSpeech();
}

std::string AVTTSVoice::getCurrentVoice() const {
	return impl->getCurrentVoice();
}
CScriptArray* AVTTSVoice::getAllVoices() const {
	return impl->getAllVoices();
}
CScriptArray* AVTTSVoice::getVoicesByLanguage(const std::string& language) const {
	return impl->getVoicesByLanguage(language);
}

void AVTTSVoice::setVoiceByLanguage(const std::string& language) {
	impl->selectVoiceByLanguage(language);
}
void AVTTSVoice::setVoiceByName(const std::string& name) {
	impl->selectVoiceByName(name);
}
float AVTTSVoice::get_rate() { return impl->rate; }
float AVTTSVoice::get_pitch() { return impl->pitch; }
float AVTTSVoice::get_volume() { return impl->volume; }
bool AVTTSVoice::isPaused() const { return impl->isPaused(); }
bool AVTTSVoice::is_speaking() { return impl->isSpeaking(); }
void AVTTSVoice::set_rate(float rate) { impl->rate = rate; impl->rateSet = true; }
void AVTTSVoice::set_pitch(float pitch) { impl->pitch = pitch; impl->pitchSet = true; }
void AVTTSVoice::set_volume(float volume) { impl->volume = volume; impl->volumeSet = true; }
bool AVTTSVoice::reset_rate() { if (!impl) return false; impl->resetRate(); return true; }
bool AVTTSVoice::reset_pitch() { if (!impl) return false; impl->resetPitch(); return true; }
bool AVTTSVoice::reset_volume() { if (!impl) return false; impl->resetVolume(); return true; }
bool AVTTSVoice::reset_voice() { if (!impl) return false; impl->resetVoice(); return true; }
void AVTTSVoice::refresh_voices() { if (impl) impl->refreshVoices(); }
uint64_t AVTTSVoice::voices_generation() {
	apple_watch_voices();
	return g_apple_voices_changes;
}
std::string AVTTSVoice::getCurrentLanguage() const {
	return impl->getCurrentLanguage();
}
uint64_t AVTTSVoice::getVoicesCount() const {
	return impl->getVoicesCount();
}

int AVTTSVoice::getVoiceIndex(const std::string& name) const {
	return impl->getVoiceIndex(name);
}

bool AVTTSVoice::setVoiceByIndex(uint64_t index) {
	return impl->setVoiceByIndex(index);
}
std::string AVTTSVoice::getVoiceName(uint64_t index) {
	return impl->getVoiceName(index);
}

bool AVTTSVoice::is_available() { return impl != nullptr; }
tts_pcm_generation_state AVTTSVoice::get_pcm_generation_state() { return !running_on_mobile()? PCM_PREFERRED : PCM_SUPPORTED; }
bool AVTTSVoice::stop() { return impl ? impl->stopSpeech() : false; }

bool AVTTSVoice::get_rate_range(float& minimum, float& midpoint, float& maximum) { minimum = AVSpeechUtteranceMinimumSpeechRate; midpoint = AVSpeechUtteranceDefaultSpeechRate; maximum = AVSpeechUtteranceMaximumSpeechRate; return true; }
bool AVTTSVoice::get_pitch_range(float& minimum, float& midpoint, float& maximum) { minimum = 0.2; midpoint = 1; maximum = 4; return true; } // As it always was, so that every pitch between keeps the sound it had; apply() keeps pitchMultiplier within the 0.5 to 2 Apple documents, as Apple itself held it.
bool AVTTSVoice::get_volume_range(float& minimum, float& midpoint, float& maximum) { minimum = 0; midpoint = 0.5; maximum = 1; return true; }

int AVTTSVoice::get_voice_count() {
	if (!impl) return 0;
	impl->listVoicesIfChanged();
	return static_cast<int>(impl->getVoicesCount());
}

std::string AVTTSVoice::get_voice_name(int index) {
	if (!impl || index < 0 || index >= get_voice_count()) return "";
	return impl->getVoiceName(static_cast<uint64_t>(index));
}
std::string AVTTSVoice::get_voice_language(int index) {
	if (!impl || index < 0 || index >= get_voice_count()) return "";
	return impl->getVoiceLanguage(static_cast<uint64_t>(index));
}

bool AVTTSVoice::set_voice(int voice_index) {
	if (!impl || voice_index < 0 || voice_index >= get_voice_count()) return false;
	return impl->setVoiceByIndex(static_cast<uint64_t>(voice_index));
}

int AVTTSVoice::get_current_voice() {
	if (!impl) return -1;
	impl->listVoicesIfChanged();
	return impl->effectiveVoiceIndex();
}

tts_audio_data* AVTTSVoice::speak_to_pcm(const std::string &text) {
	if (!impl || text.empty()) return nullptr;
	if (@available(iOS 13.0, macOS 10.15, *)) {} else return nullptr;
	@autoreleasepool {
		// The block runs on a thread of the synthesizer's choosing; everything it and the wait below share is used under lock, which the block keeps alive.
		NSObject *lock = [[NSObject alloc] init];
		__block NSMutableData *audioData = [[NSMutableData alloc] init];
		__block BOOL synthesisDone = NO; // Set by the wait below once the audio is complete; the block does nothing after it, as the success path releases what it uses.
		__block BOOL lastBufferEmpty = NO;
		__block AVAudioFormat *targetFormat = nil;
		__block AVAudioConverter *converter = nil;
		__block uint64_t buffersDelivered = 0;
		NSString *nstext = [NSString stringWithUTF8String:text.c_str()];
		AVSpeechUtterance *utterance = [[AVSpeechUtterance alloc] initWithString:nstext]; // Kept until the end of the wait, so the delegate's report about it can't be taken for another's at its address.
		impl->apply(utterance, false);
		AVSpeechSynthesizer *pcmSynth = impl->pcmSynthesizer();
		impl->pcmWaitState->utterance = (void*)utterance; // Before clearing ended, so a late report about an earlier utterance can't set it again.
		impl->pcmWaitState->ended = false;
		[pcmSynth writeUtterance:utterance toBufferCallback:^(AVAudioBuffer * _Nonnull buffer) {
			@autoreleasepool { @synchronized(lock) {
				if (synthesisDone) return;
				buffersDelivered++;
				if (![buffer isKindOfClass:[AVAudioPCMBuffer class]]) return;
				AVAudioPCMBuffer *pcmBuffer = (AVAudioPCMBuffer *)buffer;
				// An empty buffer closes the utterance, but voices also give them in the middle of long text, so it doesn't end the synthesis by itself; see the wait below.
				lastBufferEmpty = pcmBuffer.frameLength == 0;
				if (lastBufferEmpty) return;
				if (!converter) {
					AVAudioFormat *sourceFormat = pcmBuffer.format;
					if (!sourceFormat) return;
					targetFormat = [[AVAudioFormat alloc] initWithCommonFormat:AVAudioPCMFormatInt16 sampleRate:sourceFormat.sampleRate channels:sourceFormat.channelCount interleaved:YES];
					if (!targetFormat) return;
					converter = [[AVAudioConverter alloc] initFromFormat:sourceFormat toFormat:targetFormat];
					if (!converter) { [targetFormat release]; targetFormat = nil; return; }
				}
				AVAudioPCMBuffer *convertedBuffer = [[AVAudioPCMBuffer alloc] initWithPCMFormat:targetFormat frameCapacity:pcmBuffer.frameLength];
				if (!convertedBuffer) return;
				__block BOOL inputProvided = NO;
				AVAudioConverterInputBlock inputBlock = ^AVAudioBuffer *(AVAudioPacketCount inNumberOfPackets, AVAudioConverterInputStatus *outStatus) {
					if (inputProvided) { *outStatus = AVAudioConverterInputStatus_NoDataNow; return nil; }
					inputProvided = YES;
					*outStatus = AVAudioConverterInputStatus_HaveData;
					return pcmBuffer;
				};
				NSError *error = nil;
				AVAudioConverterOutputStatus status = [converter convertToBuffer:convertedBuffer error:&error withInputFromBlock:inputBlock];
				if (status == AVAudioConverterOutputStatus_HaveData && convertedBuffer.frameLength > 0) {
					NSUInteger bytesToAppend = convertedBuffer.frameLength * targetFormat.channelCount * sizeof(int16_t);
					[audioData appendBytes:convertedBuffer.int16ChannelData[0] length:bytesToAppend];
				}
				[convertedBuffer release];
			} }
		}];
		// The synthesis is complete once the delegate reports the utterance finished and its closing empty buffer came, or nothing more came for a moment after the report, as Apple doesn't document their order. Without a report, which the delegate might not give for written speech, an empty buffer followed by a second of nothing ends it.
		// Long text or a slow voice can take more than ten seconds to synthesize, so the ten seconds count from the last buffer
		// the synthesizer delivered. On a thread whose run loop has no sources, runMode returns at once, so the wait sleeps there.
		auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(10), lastChange = std::chrono::steady_clock::now();
		uint64_t delivered = 0;
		bool reported = false, complete = false;
		while (true) {
			bool ended = impl->pcmWaitState->ended;
			auto now = std::chrono::steady_clock::now();
			@synchronized(lock) {
				if (buffersDelivered != delivered) {
					delivered = buffersDelivered;
					lastChange = now;
					limit = now + std::chrono::seconds(10);
				}
				if (ended && !reported) {
					reported = true;
					lastChange = now;
				}
				auto quiet = now - lastChange;
				if ((lastBufferEmpty && (reported || quiet >= std::chrono::seconds(1))) || (reported && quiet >= std::chrono::milliseconds(200))) complete = synthesisDone = YES;
			}
			if (complete || now >= limit) break;
			@autoreleasepool {
				if (![[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]]) std::this_thread::sleep_for(std::chrono::milliseconds(10));
			}
		}
		[utterance release]; // The synthesizer keeps its own while it writes.
		[lock release]; // The block keeps its own.
		// A synthesis that timed out is cancelled, so it doesn't hold up the next, but it can still call the block, which uses these objects, so they are kept.
		if (!complete) {
			[pcmSynth stopSpeakingAtBoundary:AVSpeechBoundaryImmediate];
			return nullptr;
		}
		unsigned int sampleRate = targetFormat ? (unsigned int)targetFormat.sampleRate : 22050;
		unsigned int channelCount = targetFormat ? (unsigned int)targetFormat.channelCount : 1;
		if (converter) [converter release];
		if (targetFormat) [targetFormat release];
		NSUInteger audioLength = audioData.length;
		// Text with nothing to say synthesizes to no samples, which is empty audio rather than a failure, as with the other engines. A sample that isn't counted gives the data an address.
		if (audioLength == 0) [audioData setLength:sizeof(int16_t)];
		float gain = impl->volumeSet && impl->volume < 1? std::max(0.0f, impl->volume) : 1;
		if (gain < 1) { // The same linear gain an utterance's volume applies when spoken.
			int16_t *samples = (int16_t *)audioData.mutableBytes;
			for (NSUInteger i = 0, count = audioLength / sizeof(int16_t); i < count; i++) samples[i] = (int16_t)lrintf(samples[i] * gain);
		}
		tts_audio_data *block = new tts_audio_data(this, (void*)audioData.bytes, (unsigned int)audioLength, sampleRate, channelCount, 16, (void*)audioData); // free_pcm releases audioData.
		block->gain_db = gain > 0? 20 * log10f(gain) : -200; // So trimming is measured against the voice's normal level.
		return block;
	}
}

void AVTTSVoice::free_pcm(tts_audio_data* data) {
	if (data && data->context) {
		NSMutableData* audioData = (NSMutableData*)data->context;
		[audioData release];
		data->context = nullptr;
		data->data = nullptr; // audioData's own bytes, freed with it; the base would free() them again.
	}
	tts_engine_impl::free_pcm(data);
}

AVTTSVoice* init() {
	return new AVTTSVoice;
}

// On macOS the announcement comes from the window that was key when the text was given: AppKit's windows aren't to be used from this thread while the main thread may be using them, so that is read where the text is given.
#if TARGET_OS_IOS
// Text given without interrupting is queued behind what VoiceOver is saying, which a plain announcement cuts off.
static void voice_over_announce(const std::string& message, bool interrupt) {
	@autoreleasepool {
		NSString* text = [NSString stringWithUTF8String:message.c_str()];
		if (!text) return;
		if (interrupt) UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, text);
		else UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, [[[NSAttributedString alloc] initWithString:text attributes:@{UIAccessibilitySpeechAttributeQueueAnnouncement: @YES}] autorelease]);
	}
}
#else
static void voice_over_announce(const std::string& message, NSWindow* window) {
	@autoreleasepool {
		NSString* nsmsg = [NSString stringWithUTF8String:message.c_str()];
		NSAccessibilityPostNotificationWithUserInfo(window, NSAccessibilityAnnouncementRequestedNotification, @{NSAccessibilityAnnouncementKey: nsmsg, NSAccessibilityPriorityKey: @(NSAccessibilityPriorityHigh)});
	}
}
#endif

std::string speech_text = "";
static bool speech_pending = false; // Whether text was given that the announcement thread hasn't taken yet, which can be the empty text of a silence; under speech_text_mutex.
#if TARGET_OS_IOS
static bool speech_interrupts = true; // Whether the gathered text interrupts, which it does when its first part does; under speech_text_mutex.
#else
NSWindow* speech_window = nil; // The key window when the text was last given, retained, under speech_text_mutex.
#endif
Poco::FastMutex speech_text_mutex;
#if !TARGET_OS_IOS
// The game window, retained, and whether it is the key window, kept from the main thread, where AppKit's windows are used, for text given on another script thread, which asks neither AppKit nor g_window, which the main thread can let go of meanwhile. Under speech_text_mutex.
static NSWindow* g_vo_game_window = nil;
static bool g_vo_game_window_key = false;
#endif
Poco::Event speech_new_event;
Poco::Thread speech_thread;
std::atomic<bool> speech_shutdown{false};
bool speech_closed = false; // Set at shutdown, under speech_text_mutex, after which the thread isn't started again on statics about to be destroyed.
// So this really sucks, and if someone can come along and make this nonsense unneeded, it would be very very appreciated. So the apple documentation taunts us telling us that we can pass speech notification priorities to NSAccessibilityPostNotificationWithUserInfo to control speech interrupt, and quite simply it doesn't work. While this doesn't at all make non-interrupting speech events actually work, it does make it possible to queue multiple speak calls together with only the first being interrupting.
// The thread keeps running and announces whatever arrived, so text added while it announces is not left for a thread that already finished.
void vo_speech_thread(void* extra) {
	while (true) {
		speech_new_event.wait();
		if (speech_shutdown) {
			speech_shutdown = false;
			return;
		}
		// Text given within 10 ms of the last is gathered into one announcement, for at most 100 ms, so speech given without such a break is still announced. A signal taken here can be the shutdown's.
		auto gathering = std::chrono::steady_clock::now();
		while (!speech_shutdown && std::chrono::steady_clock::now() - gathering < std::chrono::milliseconds(100) && speech_new_event.tryWait(10)) continue;
		if (speech_shutdown) {
			speech_shutdown = false;
			return;
		}
		std::string text;
		#if TARGET_OS_IOS
			bool interrupts;
		#else
			NSWindow* window;
		#endif
		{
			Poco::FastMutex::ScopedLock exclusive(speech_text_mutex);
			text = speech_text;
			speech_text = "";
			speech_pending = false;
			#if TARGET_OS_IOS
				interrupts = speech_interrupts;
			#else
				window = speech_window; // Released below, on the main thread.
				speech_window = nil;
			#endif
		}
		#if TARGET_OS_IOS
			voice_over_announce(text, interrupts);
		#else
			voice_over_announce(text, window);
			if (window) dispatch_async(dispatch_get_main_queue(), ^{ [window release]; }); // On the main thread, as this can be the last reference once the window was destroyed meanwhile, and AppKit's windows are to be deallocated there. Without a window there is nothing to release, and a program without one may never run the main queue.
		#endif
	}
}

#if TARGET_OS_IOS
// UIAccessibilityTraitAllowsDirectInteraction only hands touches to us while VoiceOver's cursor is
// actually sitting on the element. Any time it sits elsewhere -- the status bar, a notification
// banner, or wherever it lands when the app returns to the foreground or dismisses the keyboard --
// VoiceOver swallows every swipe and tap, and a self voicing game looks frozen even though it is
// still speaking perfectly well. Posting a screen change with the view as its argument moves the
// cursor back onto us, which is what makes direct interaction actually unconditional.
// Cleared while the app deliberately hands the cursor away: the on screen keyboard needs it during
// text input, and taking it back there would make typing impossible.
static bool g_ios_direct_interaction = true;
static NSTimeInterval g_ios_last_focus_grab = 0;

// The setup direct interaction depends on lives on the view object, and the root view controller's
// view is not one fixed object: the first renderer created for the window makes SDL replace it with a
// Metal view. Renderers are only created on first draw, so for any game that draws this happens
// partway into the session, and the replacement starts out as a plain container VoiceOver cannot even
// focus -- every touch is swallowed again, and each attempt to put the cursor on it goes nowhere. So
// the setup is applied to whichever view is current every time the game view is about to be used,
// rather than once when the window is created.
static UIView* ios_configure_game_view(game_window* window) {
	if (!window) return nil;
	UIView* view = ((UIWindow*)window->get_native_window()).rootViewController.view;
	if (!view) return nil;
	view.isAccessibilityElement = YES;
	if (g_ios_direct_interaction)
		view.accessibilityTraits |= UIAccessibilityTraitAllowsDirectInteraction;
	else
		view.accessibilityTraits &= ~UIAccessibilityTraitAllowsDirectInteraction;
	// Direct interaction keeps VoiceOver silent on this element, so with no label there is nothing
	// at all to tell the player that the cursor has landed on the game.
	if (!view.accessibilityLabel) {
		NSString* name = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleDisplayName"];
		if (!name) name = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleName"];
		if (name) view.accessibilityLabel = name;
	}
	return view;
}

// Takes the window explicitly because g_window is still unset while its window is being constructed.
static void ios_focus_game_view(game_window* window) {
	UIView* view = ios_configure_game_view(window);
	if (view) UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, view);
}

// Whether the cursor is ours to take right now. It is not while we gave it up on purpose -- during
// text input the on screen keyboard needs it, and so does an alert (apple_input_box) while one is up
// -- nor while another app is in front.
static bool ios_may_take_cursor(game_window* window) {
	if (!g_ios_direct_interaction || !window) return false;
	if ([UIApplication sharedApplication].applicationState != UIApplicationStateActive) return false;
	UIWindow* win = (UIWindow*)window->get_native_window();
	return win && !win.rootViewController.presentedViewController;
}
#endif

void voice_over_window_created(game_window* window) {
	#if TARGET_OS_IOS
		ios_focus_game_view(window);
		// Coming back from the background drops the cursor wherever UIKit likes, so claim it again --
		// unless text input or an alert was up when the app left, in which case the keyboard or the
		// alert gets it back and taking it from them would leave the player unable to finish.
		static BOOL observing_activation = NO;
		if (!observing_activation) {
			observing_activation = YES;
			[[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification* notification) {
				if (ios_may_take_cursor(g_window.get())) ios_focus_game_view(g_window.get());
			}];
		}
		// The cursor can also drift off mid session -- a tap on the status bar, a notification banner,
		// anything the system focuses -- and direct interaction stops passing touches the instant it
		// does, so the game goes deaf while it is still speaking and looks frozen. Take it back
		// whenever it lands elsewhere, as long as it is ours to take (see ios_may_take_cursor).
		static BOOL observing_focus = NO;
		if (!observing_focus) {
			observing_focus = YES;
			[[NSNotificationCenter defaultCenter] addObserverForName:UIAccessibilityElementFocusedNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification* notification) {
				if (!ios_may_take_cursor(g_window.get())) return;
				UIView* focus_view = ((UIWindow*)g_window->get_native_window()).rootViewController.view;
				if (!focus_view || notification.userInfo[UIAccessibilityFocusedElementKey] == focus_view) return;
				// If something insists on stealing focus back, lose the fight quietly rather than spin.
				NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
				if (now - g_ios_last_focus_grab < 0.25) return;
				g_ios_last_focus_grab = now;
				ios_focus_game_view(g_window.get());
			}];
		}
	#else
		NSWindow* win = (NSWindow*)window->get_native_window();
		NSAccessibilityPostNotification(win, NSAccessibilityApplicationActivatedNotification);
		NSAccessibilityPostNotification(win, NSAccessibilityApplicationShownNotification);
		NSAccessibilityPostNotification(win, NSAccessibilityWindowCreatedNotification);
		NSAccessibilityPostNotification(win, NSAccessibilityFocusedWindowChangedNotification);
	#endif
}

// Called on the main thread as the game window (g_window, not other windows a script makes) is set, with null as it is let go of.
void voice_over_game_window(game_window* window) {
	#if !TARGET_OS_IOS
		NSWindow* win = window? (NSWindow*)window->get_native_window() : nil;
		NSWindow* old;
		{
			Poco::FastMutex::ScopedLock exclusive(speech_text_mutex);
			old = g_vo_game_window;
			g_vo_game_window = [win retain];
			g_vo_game_window_key = win && [NSApp keyWindow] == win;
		}
		[old release];
	#endif
}

// Called on the main thread for SDL's focus events of any window, so whether the game window is the key one is asked of AppKit there.
void voice_over_window_focus_changed() {
	#if !TARGET_OS_IOS
		Poco::FastMutex::ScopedLock exclusive(speech_text_mutex);
		g_vo_game_window_key = g_vo_game_window && [NSApp keyWindow] == g_vo_game_window;
	#endif
}

void voice_over_renderer_created(SDL_Window* window) {
	#if TARGET_OS_IOS
		if (!g_window || g_window->get_sdl_window() != window) return;
		// The window's view may just have been replaced (see ios_configure_game_view), taking VoiceOver's
		// cursor with it. Set the new view up, and put the cursor on it if the cursor is ours to take.
		if (ios_may_take_cursor(g_window.get()))
			ios_focus_game_view(g_window.get());
		else
			ios_configure_game_view(g_window.get());
	#endif
}

void ios_set_direct_interaction(bool enabled) {
	#if TARGET_OS_IOS
		g_ios_direct_interaction = enabled;
		if (!g_window) return;
		// The on screen keyboard has just gone away and took the cursor with it; take it back.
		if (enabled)
			ios_focus_game_view(g_window.get());
		else
			ios_configure_game_view(g_window.get());
	#endif
}

#if TARGET_OS_IOS
// VoiceOver lives in its own process and asks us about every touch and every keyboard key (what is
// under the finger, does it allow direct interaction, what is it called), one question at a time,
// and UIKit answers each of them on the main thread's run loop. The script owns the main thread, so
// that run loop only turns inside SDL_PumpEvents, for a couple of microseconds per wait(). Through
// the rest of every frame -- the sleep in wait() and, for a game that draws, the wait for the next
// display refresh inside the Metal present -- VoiceOver's questions sit in the queue, each one costs
// up to a frame, and with VoiceOver on every gesture, menu item and key arrives late. The two
// functions below do that same waiting inside the run loop instead, so questions are answered as
// they arrive.
static CADisplayLink* g_refresh_link = nil;
static bool g_refresh_ticked = false;
@interface NVGTRefreshTarget : NSObject
- (void)tick:(CADisplayLink*)link;
@end
@implementation NVGTRefreshTarget
- (void)tick:(CADisplayLink*)link { g_refresh_ticked = true; }
@end
#endif

void apple_run_loop_sleep(int ms) {
	#if TARGET_OS_IOS
		CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ms / 1000.0;
		CFTimeInterval left;
		while ((left = deadline - CFAbsoluteTimeGetCurrent()) > 0) {
			// Finished means the mode has nothing in it that could wake us; sleep the rest rather than spin.
			if (CFRunLoopRunInMode(kCFRunLoopDefaultMode, left, false) == kCFRunLoopRunFinished) {
				Poco::Thread::sleep((long)(left * 1000));
				return;
			}
		}
	#else
		Poco::Thread::sleep(ms);
	#endif
}

// A script thread's alert(), question(), message_box() or urlopen() runs on the main thread on macOS: SDL gives it to the main queue
// and waits. A main thread waiting meanwhile in join() or a thread_event's or an async's wait() never ran that queue, so both threads
// waited for ever. Those waits wait in slices on the main thread on Apple platforms (see event_wait_main() in threading.cpp), and run
// what the main run loop has ready between them with this. It waits for nothing itself, and does nothing on other threads.
void apple_run_main_loop_once() {
	if (![NSThread isMainThread]) return;
	@autoreleasepool {
		CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0, true);
	}
}

void apple_wait_for_display_refresh() {
	#if TARGET_OS_IOS
		// The display link is paused while we are in the background; keep the old behaviour there.
		if (![NSThread isMainThread] || [UIApplication sharedApplication].applicationState != UIApplicationStateActive) return;
		if (!g_refresh_link) {
			// The display link retains its target, so ours can be released straight away.
			NVGTRefreshTarget* target = [[NVGTRefreshTarget alloc] init];
			g_refresh_link = [[CADisplayLink displayLinkWithTarget:target selector:@selector(tick:)] retain];
			[target release];
			[g_refresh_link addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
		}
		// Presenting just after a refresh finds a drawable already free, so the present that follows no
		// longer blocks in nextDrawable. If a refresh went by while the script was busy, present at once.
		// Short slices notice the tick within a couple of milliseconds even where the run loop doesn't
		// count it as a handled source, and the deadline keeps a tick that never comes from hanging us.
		CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + 0.05;
		CFTimeInterval left;
		while (!g_refresh_ticked && (left = deadline - CFAbsoluteTimeGetCurrent()) > 0) {
			if (CFRunLoopRunInMode(kCFRunLoopDefaultMode, left < 0.002 ? left : 0.002, true) == kCFRunLoopRunFinished) break;
		}
		g_refresh_ticked = false;
	#endif
}

bool voice_over_is_running() {
	#if TARGET_OS_IOS
		return UIAccessibilityIsVoiceOverRunning();
	#else
		return [[NSWorkspace sharedWorkspace] isVoiceOverEnabled];
	#endif
}

bool voice_over_speak(const std::string& text, bool interrupt) {
	if (!voice_over_is_running()) return false;
	std::string message = tts_valid_utf8(text); // NSString makes nil of malformed UTF-8, which the announcement dictionary on macOS rejects with an exception.
	@autoreleasepool {
		#if !TARGET_OS_IOS
			// AppKit's windows, and g_window, which the main thread can let go of, are only used on the main thread; on another script thread the game window and its focus kept from the main thread stand in for them.
			bool on_main = [NSThread isMainThread];
			NSWindow* key = on_main? [NSApp keyWindow] : nil;
			NSWindow* win = on_main && g_window? (NSWindow*)g_window->get_native_window() : nil;
		#endif
		Poco::FastMutex::ScopedLock exclusive(speech_text_mutex); // Also around starting the thread, so two script threads can't both start it.
		if (speech_closed) return false;
		if (!speech_thread.isRunning()) speech_thread.start(vo_speech_thread);
		if (interrupt || !speech_pending) {
			speech_text = message;
			#if TARGET_OS_IOS
				speech_interrupts = interrupt;
			#endif
		} else if (speech_text == "") speech_text = message; // After a silence, which still interrupts.
		else {
			speech_text += " . ";
			speech_text += message;
		}
		speech_pending = true;
		#if !TARGET_OS_IOS
			if (!on_main) {
				win = g_vo_game_window;
				key = g_vo_game_window_key? win : nil;
			}
			NSWindow* previous = speech_window;
			speech_window = [key retain];
			// The previous window can have been destroyed meanwhile, which makes this the last reference, and AppKit's windows are to be deallocated on the main thread.
			if (on_main) [previous release];
			else if (previous) dispatch_async(dispatch_get_main_queue(), ^{ [previous release]; });
		#endif
		speech_new_event.set();
		#if TARGET_OS_IOS
			return UIAccessibilityIsVoiceOverRunning();
		#else
			// VoiceOver speaks announcements only from the focused application, so they reach it while our window is the key one; without a window, nothing does.
			return win && key == win;
		#endif
	}
}

void voice_over_speech_shutdown() {
	{
		Poco::FastMutex::ScopedLock exclusive(speech_text_mutex);
		speech_closed = true;
	}
	if (!speech_thread.isRunning()) return;
	speech_shutdown = true;
	speech_new_event.set();
	speech_thread.tryJoin(1000); // So the event isn't destroyed with the thread still waiting on it as the program ends.
}

std::string apple_get_identifier_for_vendor() {
#if TARGET_OS_IOS
	NSUUID* uuid = [UIDevice currentDevice].identifierForVendor;
	if (uuid) return [uuid.UUIDString UTF8String];
#endif
	return "";
}

#if TARGET_OS_IOS
bool screen_reader_load() { return true; }
void screen_reader_unload() { voice_over_speech_shutdown(); }
std::string screen_reader_detect() { return voice_over_is_running() ? "VoiceOver" : ""; }
bool screen_reader_has_speech() { return voice_over_is_running(); }
bool screen_reader_has_braille() { return false; }
bool screen_reader_is_speaking() { return false; }
bool screen_reader_output(const std::string& text, bool interrupt) { return voice_over_speak(text, interrupt); }
bool screen_reader_speak(const std::string& text, bool interrupt) { return voice_over_speak(text, interrupt); }
bool screen_reader_braille(const std::string& text) { return false; }
bool screen_reader_silence() { return voice_over_speak("", true); }
#endif
// The following code was originally taken from https://github.com/hammerspoon/hammerspoon under an MIT license, but has been heavily trimmed/modified for our simpler needs and basically consists of system API calls. It was then run through Claude to create the IOS version.
#if !TARGET_OS_IOS
// AppKit's windows are made and run on the main thread only (an NSAlert made on another thread stops the program with an exception), so
// input_box() and info_box() called on a script thread show the alert there, which the main thread runs while it waits (see
// apple_run_main_loop_once()), as SDL does for alert() and message_box(). The texts are made valid UTF-8 first: NSString makes nil of
// malformed UTF-8, and NSTextField refuses a nil value with an exception. The alert and the field are released once read: both leaked,
// with the alert's window, for each box shown.
std::string apple_input_box(const std::string& title, const std::string& message, const std::string& default_value, bool secure, bool readonly) {
	if (![NSThread isMainThread]) {
		__block std::string result;
		dispatch_sync(dispatch_get_main_queue(), ^{ result = apple_input_box(title, message, default_value, secure, readonly); });
		return result;
	}
	@autoreleasepool {
		NSAlert* alert = [[[NSAlert alloc] init] autorelease];
		[alert setMessageText:[NSString stringWithUTF8String:tts_valid_utf8(title).c_str()]];
		[alert setInformativeText:[NSString stringWithUTF8String:tts_valid_utf8(message).c_str()]];
		[alert addButtonWithTitle:@"OK"];
		[alert addButtonWithTitle:@"Cancel"];
		[[alert.buttons objectAtIndex:0] setKeyEquivalent:@"\r"]; // Return
		[[alert.buttons objectAtIndex:1] setKeyEquivalent:@"\033"]; // Escape
		NSTextField* input;
		if (secure) input = [[[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 200, 24)] autorelease];
		else input = [[[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 200, 24)] autorelease];
		[input setStringValue:[NSString stringWithUTF8String:tts_valid_utf8(default_value).c_str()]];
		input.editable = !readonly;
		[alert setAccessoryView:input];
		[[alert window] setInitialFirstResponder:input]; // Focus on text input.
		NSInteger result = [alert runModal];
		if (result == NSAlertFirstButtonReturn) {
			const char* text = [[input stringValue] UTF8String];
			return text? text : "";
		}
		else if (result == NSAlertSecondButtonReturn) return "\xff"; // nvgt value for cancel for the moment.
		return "\xff"; // Either an error or we can't determine what was pressed.
	}
}
#else
std::string apple_input_box(const std::string& title, const std::string& message, const std::string& default_value, bool secure, bool readonly) {
	__block std::string result = "\xff";
	__block bool done = false;
	__block UIWindow* alertWindow = nil;
	dispatch_async(dispatch_get_main_queue(), ^{
		UIWindow* sdlWindow = g_window ? (UIWindow*)g_window->get_native_window() : nil;
		UIAlertController* alert = [UIAlertController alertControllerWithTitle:[NSString stringWithUTF8String:title.c_str()] message:[NSString stringWithUTF8String:message.c_str()] preferredStyle:UIAlertControllerStyleAlert];
		[alert addTextFieldWithConfigurationHandler:^(UITextField* field) {
			field.text = [NSString stringWithUTF8String:default_value.c_str()];
			field.secureTextEntry = secure;
			field.enabled = !readonly;
			field.accessibilityLabel = [NSString stringWithUTF8String:message.c_str()]; // Attach caption so VoiceOver announces label+field as one element.
		}];
		void (^dismiss)(void) = ^{
			if (alertWindow) alertWindow.hidden = YES;
			alertWindow = nil;
			if (sdlWindow) sdlWindow.hidden = NO;
			done = true;
		};
		[alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:^(UIAlertAction* action) {
			NSString* text = alert.textFields.firstObject.text;
			result = text ? [text UTF8String] : "";
			dismiss();
		}]];
		[alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(UIAlertAction* action) {
			dismiss();
		}]];
		// Create a dedicated window isolated from SDL's view hierarchy. Hidden (not key) so SDL retains key status,
		// preventing orientation changes and touch disruption. SDL's window is hidden to stop VoiceOver forwarding touches to it.
		if (@available(iOS 13.0, *)) {
			for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
				if (scene.activationState == UISceneActivationStateForegroundActive && [scene isKindOfClass:[UIWindowScene class]]) {
					alertWindow = [[UIWindow alloc] initWithWindowScene:(UIWindowScene*)scene];
					break;
				}
			}
		}
		if (!alertWindow) alertWindow = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
		alertWindow.rootViewController = [[UIViewController alloc] init];
		alertWindow.windowLevel = UIWindowLevelAlert;
		if (sdlWindow) sdlWindow.hidden = YES;
		alertWindow.hidden = NO;
		[alertWindow.rootViewController presentViewController:alert animated:YES completion:nil];
	});
	while (!done) [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
	return result;
}
#endif

unsigned long long system_running_milliseconds() {
	struct timeval boottime, now;
	int mib[2] = {CTL_KERN, KERN_BOOTTIME};
	size_t size = sizeof(boottime);
	if (sysctl(mib, 2, &boottime, &size, NULL, 0) != 0) return 0;
	gettimeofday(&now, NULL);
	long long ms = ((long long)(now.tv_sec - boottime.tv_sec)) * 1000LL + (now.tv_usec - boottime.tv_usec) / 1000;
	return ms > 0 ? (unsigned long long)ms : 0;
}
