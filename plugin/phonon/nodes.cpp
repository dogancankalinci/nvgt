/* nodes.cpp - Steam Audio's HRTF panner and attenuator, and phonon_binaural_node
 *
 * NVGT - NonVisual Gaming Toolkit
 * Copyright (c) 2022-2025 Sam Tupy
 * https://nvgt.dev
 * This software is provided "as-is", without any express or implied warranty. In no event will the authors be held liable for any damages arising from the use of this software.
 * Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:
 * 1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
*/

#define NVGT_PLUGIN_INCLUDE
#include "../../src/nvgt_plugin.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <memory>
#include <mutex>
#include <stdexcept>
#include "../../src/sound_nodes.h"
#include "nvgt_phonon.h"

using namespace std;

int g_phonon_hrtf_panner = -1, g_phonon_attenuator = -1;

// The context and HRTF a node uses, with references of its own, which it keeps past phonon_shutdown(): called while the audio thread still processes nodes, as of a sound left playing as the program ends, it left that thread a null context and an HRTF let go of. After a successful phonon_init().
// Made for an engine, the HRTF and settings are at that engine's sample rate: the shared HRTF, made at the rate of the engine Steam Audio was started with, gave another engine's sounds an HRTF of the wrong rate, as environment_core makes one of its own for.
struct phonon_hold {
	ipl_ref<api::IContext> context;
	ipl_ref<api::IHRTF> hrtf;
	IPLAudioSettings settings; // The engine's sample rate, Steam Audio's frame size.
	explicit phonon_hold(audio_engine* engine = nullptr) {
		context.reset(phonon_context_retained());
		if (!context.get()) throw runtime_error("Steam Audio was shut down");
		settings = phonon_audio_settings();
		if (engine) settings.samplingRate = (IPLint32)engine->get_sample_rate();
		hrtf.reset(phonon_hrtf_retained_at(settings.samplingRate)); // One for each rate, shared (see phonon_hrtf_retained_at()).
		if (!hrtf.get()) { // A rate Steam Audio makes no HRTF at, as 22050 Hz: the shared HRTF and its settings, as every engine had before, rather than no node at all.
			settings = phonon_audio_settings();
			hrtf.reset(phonon_hrtf_retained());
		}
		if (!hrtf.get()) throw runtime_error("Steam Audio was shut down");
	}
};

// Steam Audio's binaural effect, spatializing a sound by the direction to it from the listener, blended to the unspatialized sound within 5 meters of the listener.
class phonon_panner : public audio_plugin_spatializer_component_interface {
	phonon_hold phonon;
	ipl_ref<api::IBinauralEffect> effect;
	IPLBinauralEffectParams effect_params{};
	ipl_buffer input, output;
public:
	phonon_panner(audio_engine* engine) : phonon(engine) {
		api::IContext* ctx = phonon.context.get();
		IPLAudioSettings settings = phonon.settings;
		IPLBinauralEffectSettings effect_settings{reinterpret_cast<IPLHRTF>(phonon.hrtf.get())};
		if (ctx->createBinauralEffect(&settings, &effect_settings, effect.put()) != IPL_STATUS_SUCCESS) throw runtime_error("Failed to create binaural effect");
		if (!input.allocate(ctx, engine->get_channels(), settings.frameSize) || !output.allocate(ctx, 2, settings.frameSize)) throw runtime_error("Failed to allocate audio buffers");
		effect_params.interpolation = IPL_HRTFINTERPOLATION_NEAREST;
		effect_params.hrtf = effect_settings.hrtf;
	}
	void process(const audio_spatialization_parameters& params, const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		const float fully_spatialized_distance = 5.0f;
		effect_params.direction = {params.listener_direction_x * params.directional_attenuation_factor, params.listener_direction_y * params.directional_attenuation_factor, params.listener_direction_z * params.directional_attenuation_factor};
		// Steam Audio given a NaN made the engine's whole mix NaN, kept until the sound closed, or for good through a reverb after it: clamp() passes a NaN blend through, as a distance too great for a float times a factor of 0 makes, and positions near the float's limit gave a NaN direction.
		const float blend = params.listener_distance * params.directional_attenuation_factor / fully_spatialized_distance;
		effect_params.spatialBlend = blend > 1 ? 1 : blend > 0 ? blend : 0;
		if (!isfinite(effect_params.direction.x) || !isfinite(effect_params.direction.y) || !isfinite(effect_params.direction.z)) {
			effect_params.direction = {0, 0, -1};
			effect_params.spatialBlend = 0;
		}
		api::IContext* ctx = phonon.context.get();
		const unsigned int frames = min(*frame_count_in, *frame_count_out), frame_size = phonon_audio_settings().frameSize, channels = input.b.numChannels;
		for (unsigned int offset = 0; offset < frames; offset += frame_size) {
			input.b.numSamples = output.b.numSamples = min(frame_size, frames - offset);
			ctx->deinterleaveAudioBuffer(const_cast<float*>(frames_in[0]) + offset * channels, &input.b);
			effect->apply(&effect_params, &input.b, &output.b);
			ctx->interleaveAudioBuffer(&output.b, frames_out[0] + offset * 2);
		}
	}
};
static spatializer_component_node* create_phonon_panner(audio_spatializer* spatializer, audio_engine* engine) {
	if (!phonon_init()) return nullptr;
	try {
		return nvgt_audio_spatializer_component_create(new phonon_panner(engine), spatializer, engine, 0, 2);
	} catch (exception&) {
		return nullptr;
	}
}

// NVGT's distance curve, which every attenuator shares, with Steam Audio's air absorption muffling distant sounds. Units of distance are taken to be about 0.3 meters for air absorption, as audio games rarely treat a unit as a meter.
static float phonon_attenuation(const audio_spatialization_parameters& params, float distance) { return nvgt_get_audio_attenuation(-1, &params, distance); } // NVGT's own curve for an attenuator it doesn't know.
static constexpr float METERS_PER_UNIT = 0.3f;
class phonon_attenuator : public audio_plugin_spatializer_component_interface {
	phonon_hold phonon;
	ipl_ref<api::IDirectEffect> effect;
	IPLDirectEffectParams effect_params{};
	ipl_buffer input, output;
public:
	phonon_attenuator(audio_engine* engine) {
		api::IContext* ctx = phonon.context.get();
		IPLAudioSettings settings = phonon_audio_settings();
		settings.samplingRate = (IPLint32)engine->get_sample_rate(); // The engine's, as for the panner: air absorption's filters are made for the rate.
		IPLDirectEffectSettings effect_settings{engine->get_channels()};
		if (ctx->createDirectEffect(&settings, &effect_settings, effect.put()) != IPL_STATUS_SUCCESS) throw runtime_error("Failed to create direct effect");
		if (!input.allocate(ctx, engine->get_channels(), settings.frameSize) || !output.allocate(ctx, engine->get_channels(), settings.frameSize)) throw runtime_error("Failed to allocate audio buffers");
		effect_params.flags = (IPLDirectEffectFlags)(IPL_DIRECTEFFECTFLAGS_APPLYDISTANCEATTENUATION | IPL_DIRECTEFFECTFLAGS_APPLYAIRABSORPTION);
		effect_params.directivity = 1.0f;
	}
	void process(const audio_spatialization_parameters& params, const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		api::IContext* ctx = phonon.context.get();
		const float scale = METERS_PER_UNIT;
		IPLAirAbsorptionModel air{};
		air.type = IPL_AIRABSORPTIONTYPE_DEFAULT;
		// The absorption depends only on the distance between the positions it is given, so the listener is put at the origin and the sound that far along one axis: the parameters' own positions are not in one space for a sound positioned relative to its listener. At no farther than max_distance, past which the distance attenuates no more, rather than darkening on for good where min_gain keeps the sound heard, or a distance too great for a float.
		const float farthest = params.max_distance > params.min_distance ? params.max_distance : params.min_distance;
		ctx->calculateAirAbsorption({(params.listener_distance < farthest ? params.listener_distance : farthest) * scale, 0, 0}, {0, 0, 0}, &air, effect_params.airAbsorption);
		effect_params.distanceAttenuation = phonon_attenuation(params, params.listener_distance);
		const unsigned int frames = min(*frame_count_in, *frame_count_out), frame_size = phonon_audio_settings().frameSize, channels = input.b.numChannels;
		for (unsigned int offset = 0; offset < frames; offset += frame_size) {
			input.b.numSamples = output.b.numSamples = min(frame_size, frames - offset);
			ctx->deinterleaveAudioBuffer(const_cast<float*>(frames_in[0]) + offset * channels, &input.b);
			effect->apply(&effect_params, &input.b, &output.b);
			ctx->interleaveAudioBuffer(&output.b, frames_out[0] + offset * channels);
		}
	}
};
static spatializer_component_node* create_phonon_attenuator(audio_spatializer* spatializer, audio_engine* engine) {
	if (!phonon_init()) return nullptr;
	try {
		return nvgt_audio_spatializer_component_create(new phonon_attenuator(engine), spatializer, engine, 0, 0);
	} catch (exception&) {
		return nullptr;
	}
}

// Steam Audio's binaural effect as an audio node a script points in a direction itself. The node owns this object, and scripts hold references to the node through it.
class phonon_binaural_node : public audio_plugin_node_interface {
	unique_ptr<phonon_hold> phonon; // Once Steam Audio is started.
	ipl_ref<api::IBinauralEffect> effect;
	IPLAudioSettings settings;
	ipl_buffer input, output;
	int input_channels; // The engine's channels are downmixed to this many before the effect.
	// The direction and blend the audio thread reads, written as one under a sequence count it checks around its read: as four atomics read one by one, a block could take a new direction with the old blend. A read that keeps meeting a write takes the last one it had whole.
	atomic<float> direction_x = 0.0f, direction_y = 0.0f, direction_z = 0.0f, spatial_blend = 0.0f;
	atomic<unsigned int> direction_sequence = 0;
	float read_x = 0.0f, read_y = 0.0f, read_z = 0.0f, read_blend = 0.0f; // The audio thread's last whole read.
	mutex direction_mutex; // Script threads' writes, one at a time.
	float spatial_blend_max_distance = 4.0f, last_distance = 0.0f; // Under direction_mutex.
	void publish_direction(float x, float y, float z) { // Under direction_mutex.
		direction_sequence.fetch_add(1, memory_order_acq_rel); // Odd: being written.
		direction_x.store(x, memory_order_relaxed);
		direction_y.store(y, memory_order_relaxed);
		direction_z.store(z, memory_order_relaxed);
		spatial_blend.store(spatial_blend_max_distance > 0 ? min(last_distance / spatial_blend_max_distance, 1.0f) : 1.0f, memory_order_relaxed);
		direction_sequence.fetch_add(1, memory_order_release);
	}
public:
	plugin_node* node = nullptr;
	phonon_binaural_node(audio_engine* engine, int channels, int sample_rate, int frame_size) : input_channels(channels) {
		if (channels < 1 || channels > 2) throw invalid_argument("phonon_binaural_node only supports mono and stereo input");
		if (!phonon_init()) throw runtime_error("Steam Audio could not be initialized");
		phonon = make_unique<phonon_hold>(engine);
		api::IContext* ctx = phonon->context.get();
		// The HRTF's own settings, whatever sample_rate and frame_size say: Steam Audio applied the HRTF, made for blocks of SOUNDSYSTEM_FRAMESIZE frames, at the frame size given, which past it made the output wrong, then garbage at many times full scale, and at 65536 crashed; the sample rate changed nothing.
		settings = phonon->settings; // At the engine's sample rate.
		IPLBinauralEffectSettings effect_settings{reinterpret_cast<IPLHRTF>(phonon->hrtf.get())};
		if (ctx->createBinauralEffect(&settings, &effect_settings, effect.put()) != IPL_STATUS_SUCCESS || !input.allocate(ctx, channels, settings.frameSize) || !output.allocate(ctx, 2, settings.frameSize)) throw runtime_error("phonon_binaural_node was not created");
		node = nvgt_audio_plugin_node_create(this, 1, 1, 0, engine);
		if (!node) throw runtime_error("phonon_binaural_node was not created");
	}
	void on_node_destroyed(plugin_node* destroyed) override { delete this; }
	void process(audio_plugin_node_interface* self, const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		IPLBinauralEffectParams params{};
		for (int attempt = 0; attempt < 4; attempt++) {
			const unsigned int before = direction_sequence.load(memory_order_acquire);
			if (before & 1) continue;
			const float x = direction_x.load(memory_order_relaxed), y = direction_y.load(memory_order_relaxed), z = direction_z.load(memory_order_relaxed), blend = spatial_blend.load(memory_order_relaxed);
			atomic_thread_fence(memory_order_acquire);
			if (direction_sequence.load(memory_order_relaxed) != before) continue;
			read_x = x; read_y = y; read_z = z; read_blend = blend;
			break;
		}
		params.direction = {read_x, read_y, read_z};
		params.interpolation = IPL_HRTFINTERPOLATION_NEAREST;
		params.spatialBlend = read_blend;
		params.hrtf = reinterpret_cast<IPLHRTF>(phonon->hrtf.get());
		const unsigned int engine_channels = node->get_engine()->get_channels(), frames = min(*frame_count_in, *frame_count_out);
		for (unsigned int offset = 0; offset < frames; offset += settings.frameSize) {
			const unsigned int n = min<unsigned int>(settings.frameSize, frames - offset);
			input.b.numSamples = output.b.numSamples = n;
			const float* in = frames_in[0] + offset * engine_channels;
			for (unsigned int i = 0; i < n; i++) {
				if (input_channels == 1) {
					float sum = 0.0f;
					for (unsigned int c = 0; c < engine_channels; c++) sum += in[i * engine_channels + c];
					input.b.data[0][i] = sum / engine_channels;
				} else for (int c = 0; c < 2; c++) input.b.data[c][i] = in[i * engine_channels + min<unsigned int>(c, engine_channels - 1)];
			}
			effect->apply(&params, &input.b, &output.b);
			float* out = frames_out[0] + offset * engine_channels;
			if (engine_channels == 1) for (unsigned int i = 0; i < n; i++) out[i] = (output.b.data[0][i] + output.b.data[1][i]) * 0.5f; // Both ears, as the input was downmixed: the left one alone lost half of what the node made.
			else for (unsigned int i = 0; i < n; i++) for (unsigned int c = 0; c < engine_channels; c++) out[i * engine_channels + c] = c < 2 ? output.b.data[c][i] : 0.0f;
		}
	}
	void set_direction(float x, float y, float z, float distance) {
		if (!isfinite(x) || !isfinite(y) || !isfinite(z) || !isfinite(distance)) return; // Steam Audio given a NaN makes all the node gives NaN, for good through what keeps its input.
		if (distance < 0) distance = 0; // Made a negative blend, which Steam Audio amplified exponentially, to infinity and NaN.
		lock_guard<mutex> lock(direction_mutex);
		last_distance = distance;
		publish_direction(x, y, z);
	}
	void set_direction_vector(const vector3& direction, float distance) { set_direction(direction.GetX(), direction.GetY(), direction.GetZ(), distance); }
	void set_spatial_blend_max_distance(float distance) { // Applied at once, to the distance last given, as its page says, rather than only from the next set_direction().
		if (!isfinite(distance)) return;
		lock_guard<mutex> lock(direction_mutex);
		spatial_blend_max_distance = distance;
		publish_direction(direction_x.load(memory_order_relaxed), direction_y.load(memory_order_relaxed), direction_z.load(memory_order_relaxed));
	}
	static phonon_binaural_node* create(audio_engine* engine, int channels, int sample_rate, int frame_size) {
		try {
			return new phonon_binaural_node(engine ? engine : phonon_default_engine(), channels, sample_rate, frame_size);
		} catch (exception& e) {
			if (asIScriptContext* ctx = asGetActiveContext()) ctx->SetException(e.what());
			return nullptr;
		}
	}
	// References from scripts are references to the node.
	void add_ref() { node->duplicate(); }
	void release() { node->release(); }
	audio_node* get_node() {
		node->duplicate();
		return node;
	}
};

void RegisterPhononNodes(asIScriptEngine* engine) {
	g_phonon_hrtf_panner = nvgt_register_audio_panner(create_phonon_panner, true);
	g_phonon_attenuator = nvgt_register_audio_attenuator(create_phonon_attenuator, true, phonon_attenuation);
	engine->RegisterGlobalProperty("const int audio_panner_phonon_hrtf", &g_phonon_hrtf_panner); // Values can't be added to NVGT's audio_panner and audio_attenuator enums from a plugin's configuration group, but the functions selecting them take ints.
	engine->RegisterGlobalProperty("const int audio_attenuator_phonon", &g_phonon_attenuator);
	engine->RegisterObjectType("phonon_binaural_node", 0, asOBJ_REF);
	engine->RegisterObjectBehaviour("phonon_binaural_node", asBEHAVE_FACTORY, "phonon_binaural_node@ n(audio_engine@+ engine, int channels, int sample_rate, int frame_size = 0)", asFUNCTION(phonon_binaural_node::create), asCALL_CDECL);
	engine->RegisterObjectBehaviour("phonon_binaural_node", asBEHAVE_ADDREF, "void f()", asMETHOD(phonon_binaural_node, add_ref), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("phonon_binaural_node", asBEHAVE_RELEASE, "void f()", asMETHOD(phonon_binaural_node, release), asCALL_THISCALL);
	engine->RegisterObjectMethod("phonon_binaural_node", "audio_node@ get_node() property", asMETHOD(phonon_binaural_node, get_node), asCALL_THISCALL);
	engine->RegisterObjectMethod("phonon_binaural_node", "audio_node@ opImplCast()", asMETHOD(phonon_binaural_node, get_node), asCALL_THISCALL);
	engine->RegisterObjectMethod("phonon_binaural_node", "void set_direction(float x, float y, float z, float distance)", asMETHOD(phonon_binaural_node, set_direction), asCALL_THISCALL);
	engine->RegisterObjectMethod("phonon_binaural_node", "void set_direction(const vector&in direction, float distance)", asMETHOD(phonon_binaural_node, set_direction_vector), asCALL_THISCALL);
	engine->RegisterObjectMethod("phonon_binaural_node", "void set_spatial_blend_max_distance(float max_distance)", asMETHOD(phonon_binaural_node, set_spatial_blend_max_distance), asCALL_THISCALL);
}
