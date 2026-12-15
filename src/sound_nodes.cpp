/* sound_nodes.cpp - audio nodes implementation
 * This contains code for hooking all effects and other nodes up to miniaudio, from hrtf to reverb to filters to tone synthesis and more.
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

#include <cstring>
#include <exception>
#include <memory>
#include <unordered_set>
#include <mutex>
#include <atomic>
#include <limits>
#include <Poco/NotificationQueue.h>
#include <Poco/Thread.h>
#include <ma_reverb_node.h>
#include "misc_functions.h" // range_convert
#include "sound_nodes.h"
#include "microsynthiser.hpp"

using namespace std;

// A volume clamped to the range a script set, as MiniAudio's ma_clamp() clamps a sound's gain, the floor winning over a ceiling set below it: std::clamp() with such a range is undefined.
static float clamp_volume(float volume, float floor, float ceiling) { return volume > ceiling? (ceiling < floor? floor : ceiling) : volume < floor? floor : volume; }
// A panning amount, or none for one that isn't a number, as an infinite distance times a directional factor of 0 makes, which MiniAudio's clamp turned into hard right.
static float pan_amount(float amount) { return amount == amount? amount : 0; }
// What an attenuator applies for its distance's volume: that and the cones' volume clamped together to min_volume and max_volume, once, as MiniAudio's spatializer clamps them when it attenuates.
static float volume_with_cones(float distance_volume, const audio_spatialization_parameters& params) { return clamp_volume(distance_volume * params.cone_volume, params.min_volume, params.max_volume); }

// This node allows easy creation of miniaudio nodes in C++.
static void ma_effect_node_process_pcm_frames(ma_node* pNode, const float** ppFramesIn, ma_uint32* pFrameCountIn, float** ppFramesOut, ma_uint32* pFrameCountOut) {
	ma_effect_node* node = (ma_effect_node*)pNode;
	if (!node->node) return;
	node->node->process(ppFramesIn, pFrameCountIn, ppFramesOut, pFrameCountOut);
}
static ma_result ma_effect_node_get_required_input_frame_count(ma_node* pNode, ma_uint32 outputFrameCount, ma_uint32* input_frame_count) {
	ma_effect_node* node = (ma_effect_node*)pNode;
	if (!node->node) return MA_ERROR;
	*input_frame_count = node->node->required_input_frame_count(outputFrameCount);
	return MA_SUCCESS;
}
effect_node_impl::effect_node_impl(audio_engine* e, ma_uint8 input_channel_count, ma_uint8 output_channel_count, ma_uint8 input_bus_count, ma_uint8 output_bus_count, unsigned int flags) : n(make_unique<ma_effect_node>()), audio_node_impl(nullptr, e), vtable({&ma_effect_node_process_pcm_frames, &ma_effect_node_get_required_input_frame_count, input_bus_count, output_bus_count, flags}) {
	if (!input_channel_count) input_channel_count = get_engine()->get_channels();
	if (!output_channel_count) output_channel_count = get_engine()->get_channels();
	ma_node_config cfg = ma_node_config_init();
	vector<ma_uint32> channels_in(input_bus_count, input_channel_count), channels_out(output_bus_count, output_channel_count);
	cfg.vtable          = &vtable;
	if (input_bus_count > 0) cfg.pInputChannels  = &channels_in[0];
	if (output_bus_count > 0) cfg.pOutputChannels = &channels_out[0];
	if ((g_soundsystem_last_error = ma_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, (ma_node_base*)&*n)) != MA_SUCCESS) throw std::runtime_error("failed to create effect node");
	n->node = this;
	node = (ma_node_base*)&*n;
}
effect_node_impl::~effect_node_impl() { destroy_node(); }
void effect_node_impl::destroy_node() {
	
	// ma_node_uninit detaches from every input bus it is attached to, editing the same lists a concurrent attach on another script thread is editing; keep it under the graph lock like the attach/detach wrappers.
	std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
	
	if (n) ma_node_uninit((ma_node_base*)&*n, nullptr);
	
	n.reset();
	node = nullptr; // Freed with n; a destroyed node attaches to nothing, rather than through what is left of it.
}
void effect_node_impl::process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) {} // override in subclasses.
unsigned int effect_node_impl::required_input_frame_count(unsigned int output_frame_count) const { return output_frame_count; }

// The following node acts as a simple passthrough, with a callback that does nothing. The purpose is for any object that exists between or in any way handles nodes to be able to exist in the node graph.
// For example a reverb3d node acts as a high level API to applying reverb to 3d sounds. We want the user to be able to swap underlying reverb effect nodes that all sounds attached to the reverb3d objects are using, but prefferably without keeping track of sounds to reattach. Therefor, reverb3d acts as a passthrough node which all connected sounds are attached to, allowing us to swap the underlying reverb effect in one place rather than for all connected sounds.
// Whether every value is a finite number, refusing with MA_INVALID_ARGS otherwise: a NaN or infinite filter, delay or reverb setting made every sample its node passed NaN, which the filters and the delay then kept in their state after a good value was set again.
static bool finite_node_values(std::initializer_list<double> values) {
	for (double value : values) {
		if (!std::isfinite(value)) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
	}
	return true;
}
// Gains a node applies to its samples: finite, and no louder than max_volume_gain, as volumes are (see playable_volumes() in sound.cpp), and, as they are, not negative, which inverted the signal, unless negative means something, as a reverb's width swapping its channels. MA_INVALID_ARGS otherwise.
static bool playable_node_gains(std::initializer_list<double> gains, bool negative_too = false) {
	if (!finite_node_values(gains)) return false;
	for (double gain : gains) {
		if (std::fabs(gain) > max_volume_gain || gain < 0 && !negative_too) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
	}
	return true;
}
// Settings MiniAudio's filters and verblib take without a word but can't work with: a cutoff or center frequency at or past half the sample rate, a q of 0 or less or a gain the filter can't take stably made a filter's output NaN, which its state kept after a good value came back, and a delay's decay or a reverb's room size or damping past 1 made the output grow without bound. A frequency, gain or such a value out of range is taken as the nearest usable one (see clamped_gain() and usable_frequency()); a q of 0 or less, a frequency of 0 or less and settings no frequency makes stable are refused with MA_INVALID_ARGS, the node keeping what it had.
static bool node_value_in_range(bool in_range) {
	if (!in_range) g_soundsystem_last_error = MA_INVALID_ARGS;
	return in_range;
}
// An infinite q of a notch or peak filter, or an infinite slope of a shelf at 0 dB, makes MiniAudio's coefficients b equal to a, so that the filter passes its input through unchanged at any frequency: taken, as it always was, where 9659ced6 refused it for its infinity and the checks below for its poles on the unit circle, which the zeros cancel exactly. Only NaN is refused of a q.
static bool q_number(double q) { return std::isnan(q)? node_value_in_range(false) : true; } // Also a pass filter's cutoff, which usable_frequency() then holds.
static bool q_in_range(double q) { return node_value_in_range(q > 0 || std::isinf(q)); }
// A delay's decay or a reverb's room size or damping out of the ranges below is taken as the nearest value in range, as NVGT takes a volume or pitch out of range, rather than refused, which kept the old setting or made a constructor throw.
// Gains are no longer held to 100 dB either way: past it, a peak or shelf filter is often still stable (a peak at +150 dB, a low shelf at -300 dB), merely loud or a deep cut, and the stability tests below refuse the ones that aren't, as the user's rule has it. The values below are held only to where verblib's and MiniAudio's feedback stays under 1: a delay's decay from -1 to 1 (a negative one alternates its echoes and dies away as a positive one does), a reverb's room size from -6 to 1.07 (comb feedback 0.7 + 0.28 * size) and its damping from 0 to 1.25 (0.8 * damping), where 0 to 1 cut stable settings (6922a739 and the clamps after it).
static double clamped_gain(double gain_db) { return gain_db; }
static float clamped_decay(float value) { return std::clamp(value, -1.0f, 1.0f); }
static float clamped_room_size(float value) { return std::clamp(value, -6.0f, 1.07f); }
static float clamped_damping(float value) { return std::clamp(value, 0.0f, std::nextafter(1.25f, 0.0f)); } // Just under 1.25, where verblib's damping of 0.8 * value reaches 1 and its combs keep what they hold for good.
// MiniAudio divides a biquad filter's coefficients by a0 and keeps them as floats, and one that wasn't finite there made the filter's output NaN for good, as above: a q so near 0 that sin(w) / 2q overflowed did that. At a frequency so low that w is tiny, the poles lie so close to 1 that rounding a1 and a2 to floats could put one outside the unit circle: below about 1.35 Hz at 48 kHz, about half the frequencies made the output grow from the first sample until it was infinite, then NaN for good. And a pole the rounding left just inside it, within a fraction of a hertz of 0 or of half the sample rate, no longer had its zeros cancel it, so the filter's own rounding was amplified to hundreds of times full scale. Settings are refused unless MiniAudio's coefficients, worked out as it does, all come out finite, and the float filter's poles, the roots of z^2 + a1 z + a2, both lie at least 1e-5 inside the unit circle.
static constexpr double filter_pi = 3.14159265358979323846264; // MiniAudio's MA_PI_D.
static bool biquad_in_range(double b0, double b1, double b2, double a0, double a1, double a2) {
	for (double coefficient : {b0, b1, b2, a1, a2}) {
		if (!std::isfinite((float)(coefficient / a0))) return node_value_in_range(false);
	}
	double a1f = (float)(a1 / a0), a2f = (float)(a2 / a0), discriminant = a1f * a1f - 4 * a2f; // Exact in double, as the coefficients are floats.
	double radius = discriminant < 0? std::sqrt(a2f) : (std::fabs(a1f) + std::sqrt(discriminant)) / 2; // Of the pole farthest out.
	return node_value_in_range(radius <= 1 - 1e-5);
}
// The second-order sections MiniAudio makes a low-, high- or band-pass filter of, a first-order one being stable at any frequency.
enum class pass_filter { low, high, band };
static bool sections_in_range(pass_filter kind, double frequency, int order, ma_uint32 sample_rate) {
	if (order < 1) return node_value_in_range(false); // MiniAudio makes a filter of no sections then, which filters nothing.
	if (order > MA_MAX_FILTER_ORDER) order = MA_MAX_FILTER_ORDER; // The order MiniAudio's config makes the filter of: taken as in range, a higher order skipped the check, its sections built at a cutoff past their limit and growing to infinity.
	double w = 2 * filter_pi * frequency / sample_rate, s = std::sin(w), c = std::cos(w);
	for (int i = 0; i < order / 2; i++) {
		double q = 0.707107;
		if (kind != pass_filter::band) q = 1 / (2 * std::cos(order % 2? (1 + i * 1) * (filter_pi / (order * 1)) : (1 + i * 2) * (filter_pi / (order * 2)))); // Butterworth, as MiniAudio has it.
		double a = s / (2 * q);
		bool in_range = kind == pass_filter::low? biquad_in_range((1 - c) / 2, 1 - c, (1 - c) / 2, 1 + a, -2 * c, 1 - a) : kind == pass_filter::high? biquad_in_range((1 + c) / 2, -(1 + c), (1 + c) / 2, 1 + a, -2 * c, 1 - a) : biquad_in_range(q * a, 0, -q * a, 1 + a, -2 * c, 1 - a);
		if (!in_range) return false;
	}
	return true;
}
// A biquad given b0 = a0 = 1 and nothing else, which passes its input through and lets go of what its state held within two samples: the passthrough an infinite q or slope makes (see q_number()) has its poles on the unit circle, cancelled by its zeros only for new input, so that what a filter running before held went on ringing for good when switched to one.
static void pass_through(ma_biquad& bq, ma_uint32 channels) {
	ma_biquad_config config = ma_biquad_config_init(ma_format_f32, channels, 1, 0, 0, 1, 0, 0);
	ma_biquad_reinit(&config, &bq);
}
static bool notch_in_range(double q, double frequency, ma_uint32 sample_rate) {
	if (std::isinf(q)) return true; // Passes through (see q_number()).
	double w = 2 * filter_pi * frequency / sample_rate, c = std::cos(w), a = std::sin(w) / (2 * q);
	return biquad_in_range(1, -2 * c, 1, 1 + a, -2 * c, 1 - a);
}
static bool peak_in_range(double gain_db, double q, double frequency, ma_uint32 sample_rate) {
	if (std::isinf(q)) return true; // Passes through at any finite gain (see q_number()).
	double w = 2 * filter_pi * frequency / sample_rate, c = std::cos(w), a = std::sin(w) / (2 * q), A = std::pow(10.0, gain_db / 40);
	return biquad_in_range(1 + (a * A), -2 * c, 1 - (a * A), 1 + (a / A), -2 * c, 1 - (a / A));
}
// A shelf filter's q is its slope S, which MiniAudio puts under a square root, sqrt((A + 1/A) * (1/S - 1) + 2) with A = 10^(gain/40): a slope above 1 makes that negative once the gain is far enough from 0, and the filter's output NaN for good, as above. The pair is refused while the root's argument isn't clearly above 0, so rounding can't take MiniAudio's below it, and the coefficients are then checked as the other filters' are.
static bool shelf_in_range(bool high, double gain_db, double slope, double frequency, ma_uint32 sample_rate) {
	if (std::isinf(slope)) return node_value_in_range(gain_db == 0); // Passes through at 0 dB (see q_number()); at any other gain its coefficients are NaN.
	double A = std::pow(10.0, gain_db / 40), spread = (A + 1 / A) * (1 / slope - 1);
	if (!node_value_in_range(spread + 2 > 1e-12 * (std::fabs(spread) + 2))) return false;
	double w = 2 * filter_pi * frequency / sample_rate, s = std::sin(w), c = std::cos(w), a = s / 2 * std::sqrt(spread + 2), sqrtA = 2 * std::sqrt(A) * a;
	if (high) return biquad_in_range(A * ((A + 1) + (A - 1) * c + sqrtA), -2 * A * ((A - 1) + (A + 1) * c), A * ((A + 1) + (A - 1) * c - sqrtA), (A + 1) - (A - 1) * c + sqrtA, 2 * ((A - 1) - (A + 1) * c), (A + 1) - (A - 1) * c - sqrtA);
	return biquad_in_range(A * ((A + 1) - (A - 1) * c + sqrtA), 2 * A * ((A - 1) - (A + 1) * c), A * ((A + 1) - (A - 1) * c - sqrtA), (A + 1) + (A - 1) * c + sqrtA, -2 * ((A - 1) + (A + 1) * c), (A + 1) + (A - 1) * c - sqrtA);
}
// A cutoff or center frequency at or past half the sample rate, or so near it or 0 that rounding the filter's coefficients to floats would put a pole on or past the unit circle, is taken as a frequency near it at which the filter stays stable, rather than refused (found by halving from the middle of the band towards it, so below a few hertz, where rounding makes stability erratic, not always the nearest one): half the sample rate is the engine's, which is the output device's unless a script chose one, so a frequency that worked on one machine was refused on another, the filter keeping its old setting or not being made at all. 0 when there is none: the frequency was 0 or less, or the filter's other settings leave it unstable at any.
template <class stable_at> static double usable_frequency(double frequency, ma_uint32 sample_rate, stable_at stable, bool any_above_0 = false) {
	if (!node_value_in_range(frequency > 0)) return 0;
	if (any_above_0) return frequency; // A first-order low-pass filter, whose one pole, exp(-2 pi f / rate), stays inside the unit circle at any cutoff: taken as it is at or past half the sample rate too, as it always was (c422e4f9 moved it below).
	double nyquist = sample_rate / 2.0, wanted = std::min(frequency, std::nextafter(nyquist, 0.0));
	if (stable(wanted)) return wanted;
	double good = nyquist / 2, bad = wanted; // Stable in the middle of the band if anywhere: rounding unsettles a filter near its edges.
	if (!stable(good)) return 0;
	for (int i = 0; i < 64; i++) {
		double middle = (good + bad) / 2;
		(stable(middle)? good : bad) = middle;
	}
	return good;
}

class passthrough_node_impl : public effect_node_impl, public virtual passthrough_node {
	public:
	passthrough_node_impl(audio_engine* e) : effect_node_impl(e, 0, 0, 1, 1, MA_NODE_FLAG_PASSTHROUGH | MA_NODE_FLAG_CONTINUOUS_PROCESSING | MA_NODE_FLAG_ALLOW_NULL_INPUT) {}
};
passthrough_node* passthrough_node::create(audio_engine* engine) { return new passthrough_node_impl(engine); }

// What rewiring lets go of on this thread, released once its outermost release_scope ends, after every lock taken within it: a reference let go of can be the last, as to a reverb3d's mixer, whose spatializer lets go of reverb3ds that take a reverb node's send lock, which a reverb3d's set_reverb() holds while it takes a chain's lock. Per thread rather than per chain, so that a chain rewired within another chain's rewiring, or under a send lock, releases only after those locks too.
static thread_local int t_release_depth = 0;
static thread_local std::vector<audio_node*> t_deferred_releases;
// Where a release is deferred to when the list can't grow, as on running out of memory: let go of at once instead, a reference released under the very locks the deferral keeps it from, as a reverb3d's destructor under a chain's lock taking a send lock another thread holds while it waits for that chain, deadlocked.
static constexpr int deferred_release_spares = 64;
static thread_local audio_node* t_deferred_spares[deferred_release_spares];
static thread_local int t_deferred_spare_count = 0;
struct release_scope {
	release_scope() { t_release_depth++; }
	~release_scope() {
		if (--t_release_depth > 0) return;
		std::vector<audio_node*> releasing;
		releasing.swap(t_deferred_releases);
		audio_node* spares[deferred_release_spares];
		int spare_count = t_deferred_spare_count;
		for (int i = 0; i < spare_count; i++) spares[i] = t_deferred_spares[i];
		t_deferred_spare_count = 0;
		for (audio_node* n : releasing) n->release(); // Any a release lets go of in turn go through scopes of their own.
		for (int i = 0; i < spare_count; i++) spares[i]->release();
	}
	release_scope(const release_scope&) = delete;
	release_scope& operator=(const release_scope&) = delete;
};
static void release_later(audio_node* n) {
	if (!n) return;
	if (t_release_depth > 0) {
		try {
			t_deferred_releases.push_back(n);
		} catch (...) { // Out of memory: deferred to a spare slot, never thrown out of a rewiring that already made its change; with none left, kept for good rather than released under the locks (see t_deferred_spares).
			if (t_deferred_spare_count < deferred_release_spares) t_deferred_spares[t_deferred_spare_count++] = n;
		}
		return;
	}
	n->release();
}
// A hold claimed (see claim_node_hold()), dropped again when the change it was claimed for doesn't go through, a throw included, as on running out of memory: left, the record outlived the node, which a later loop check stepped into once it was freed.
struct hold_claim {
	const audio_node* holder;
	const audio_node* held;
	bool kept = false;
	~hold_claim() { if (!kept) drop_node_hold(holder, held); }
};
// The holds of claim_node_hold(), a leaf lock: nothing else is taken under it.
static std::mutex g_node_holds_mutex;
static std::unordered_map<const audio_node*, std::vector<const audio_node*>> g_node_holds;
bool claim_node_hold(const audio_node* holder, const audio_node* held) {
	if (!holder || !held) return true;
	// Under the graph lock, as the graph's own loop check, which follows these holds too: holds and attachments are each checked and made one at a time, so two that close a loop between them can't both pass.
	std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
	if (audio_node_impl::reaches_node(const_cast<audio_node*>(held), holder)) return false;
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	g_node_holds[holder].push_back(held);
	return true;
}
std::unique_lock<std::mutex> node_holds_lock() { return std::unique_lock<std::mutex>(g_node_holds_mutex); }
void append_node_holds(const audio_node* n, std::vector<audio_node*>& out) {
	auto it = g_node_holds.find(n);
	if (it == g_node_holds.end()) return;
	for (const audio_node* held : it->second) out.push_back(const_cast<audio_node*>(held));
}
void record_node_hold(const audio_node* holder, const audio_node* held) {
	if (!holder || !held) return;
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	g_node_holds[holder].push_back(held);
}
void drop_node_hold(const audio_node* holder, const audio_node* held) {
	if (!holder || !held) return;
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	auto it = g_node_holds.find(holder);
	if (it == g_node_holds.end()) return;
	auto at = find(it->second.begin(), it->second.end(), held);
	if (at != it->second.end()) it->second.erase(at);
	if (it->second.empty()) g_node_holds.erase(it);
}
void drop_node_holds(const audio_node* holder) {
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	g_node_holds.erase(holder);
}
// Who a node's output belongs to, under g_node_holds_mutex: the chain the node is in, which wires its output to the next node, the reverb3ds using it as their reverb, which send it on together (see reverb_free_for()), or what wires it itself, as a mixer its group's output and its chain's, and a reverb3d its own (see own_output()). A node one already rewires is refused to another with MA_ALREADY_IN_USE: a node in two chains, or in a chain and a reverb3d's reverb, had its single output fought over, each rewiring of one taking it from the other, so that a sound went silent for good or played where another was placed.
struct output_owner {
	const audio_node* chain = nullptr; // Null for a reverb.
	int reverb_uses = 0;
};
static std::unordered_map<const audio_node*, output_owner> g_output_owners;
static bool claim_output_for_chain(const audio_node* node, const audio_node* chain) {
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	if (g_output_owners.count(node)) return false;
	g_output_owners[node].chain = chain;
	return true;
}
static void drop_output_for_chain(const audio_node* node, const audio_node* chain) {
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	auto it = g_output_owners.find(node);
	if (it != g_output_owners.end() && it->second.chain == chain) g_output_owners.erase(it);
}
void own_output(const audio_node* node, const audio_node* owner) {
	if (!node) return;
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	output_owner& entry = g_output_owners[node];
	entry.chain = owner;
	entry.reverb_uses = 0;
}
void disown_output(const audio_node* node, const audio_node* owner) {
	if (node) drop_output_for_chain(node, owner);
}
static bool claim_output_for_reverb(const audio_node* node) {
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	auto it = g_output_owners.find(node);
	if (it != g_output_owners.end() && it->second.chain) return false;
	g_output_owners[node].reverb_uses++;
	return true;
}
static void drop_output_for_reverb(const audio_node* node) {
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	auto it = g_output_owners.find(node);
	if (it == g_output_owners.end() || it->second.chain) return;
	if (--it->second.reverb_uses <= 0) g_output_owners.erase(it);
}
// Refuses with MA_ALREADY_IN_USE a node whose output a chain, reverb3ds or the node itself rewires (see g_output_owners), for what attaches that output once to its own input, a chain's source and a reverb3d attachment's dry input: taken, a sound or mixer skipped its effects, spatializer and parent, and the owner's next rewiring took the output back, leaving the taker without input for good. A chain that is no other's node is not refused, as attaching its output sets its endpoint, which it keeps.
static bool refuse_owned_output(const audio_node* node) {
	std::lock_guard<std::mutex> lock(g_node_holds_mutex);
	if (!g_output_owners.count(node)) return false;
	g_soundsystem_last_error = MA_ALREADY_IN_USE;
	return true;
}
// Drops a claim of a node's output unless the change it was made for goes through (see hold_claim).
struct output_claim {
	const audio_node* node;
	const audio_node* chain; // Null for a reverb's.
	bool kept = false;
	~output_claim() {
		if (kept || !node) return;
		if (chain) drop_output_for_chain(node, chain);
		else drop_output_for_reverb(node);
	}
};
class audio_node_chain_impl : public passthrough_node_impl, public virtual audio_node_chain {
	std::vector<audio_node*> nodes;
	std::vector<unsigned int> input_buses; // For each node, the input bus the node before it feeds, which every rewiring attaches to again.
	// Each node and the endpoint are claimed (see claim_node_hold()) before the chain calls into them and dropped only after its last call: a chain is never added to one it is already in at any depth, which the graph's loop check can't tell once a script detaches a node of the outer chain by hand, and which looped every rewiring of either chain through the other forever. A chain so takes a nested chain's lock under its own only while it holds it, which keeps every chain lock taken outer first.
	audio_node* endpoint;
	unsigned int endpoint_input_bus_index = 0; // The endpoint's input bus the chain feeds, which every rewiring attaches to again.
	// The input bus the node at index takes the chain on, index being nodes.size() for the endpoint.
	unsigned int bus_at(size_t index) const { return index < nodes.size()? input_buses[index] : endpoint_input_bus_index; }
protected:
	// Every change and read of the chain's nodes and endpoint takes this, as one script thread can change a sound's chain while another changes it too, such as a global panner change rewiring every spatializer. Recursive because the changes call one another. On the audio thread, its processing only tries it and a script getter waits for it at most 2 ms (see lock_for_audio()).
	mutable std::recursive_mutex chain_mutex; // Script getters on an audio thread wait for it at most 2 ms (see lock_for_audio()); the audio thread's own processing only tries it.
	// A chain's rewiring runs under its lock, and what it lets go of is released once the thread's outermost release_scope ends, after every lock it took (see release_scope).
	struct rewire_scope {
		audio_node_chain_impl &chain;
		release_scope releases; // Ends after the destructor's unlock.
		rewire_scope(audio_node_chain_impl &c) : chain(c) { chain.chain_mutex.lock(); }
		~rewire_scope() { chain.chain_mutex.unlock(); }
	};
	// Holds what a node's output goes into until the rewiring ends, as attaching or detaching that output lets go of it, which a node the script attached elsewhere by hand could hold the last reference to.
	void hold_destination(audio_node *n) {
		if (!n) return;
		if (n == static_cast<audio_node*>(this)) release_later(audio_node_impl::acquire_output_destination(0));
		else if (dynamic_cast<audio_node_chain_impl*>(n)) return; // A chain's output changes only through its own put_endpoint(), which holds what it lets go of until this thread's outermost release_scope ends; taking its lock here as well only added a nested chain lock.
		else if (auto impl = dynamic_cast<audio_node_impl*>(n)) release_later(impl->acquire_output_destination(0));
	}
public:
	audio_node_chain_impl(audio_node* source, audio_node* to, audio_engine* e) : passthrough_node_impl(e), endpoint(nullptr) {
		bool fed = source && !refuse_owned_output(source) && source->attach_output_bus(0, this, 0); // One refused leaves the chain unfed, as one whose attach fails.
		const ma_result unfed = g_soundsystem_last_error; // Why, when it is: the endpoint's attach that succeeds read as success after it.
		bool ended = true;
		// A throw attaching the endpoint, as on running out of memory, runs no destructor and frees this chain, which the source's attachment holds: taken off it first, and what the endpoint took let go of.
		try {
			if (to) ended = attach_output_bus(0, to, 0);
		} catch (...) {
			last_error_kept kept;
			if (fed) source->detach_output_bus(0);
			drop_node_holds(static_cast<audio_node*>(this));
			if (endpoint) endpoint->release();
			endpoint = nullptr;
			throw;
		}
		if (source && !fed && ended) g_soundsystem_last_error = unfed;
	}
	~audio_node_chain_impl() {
		drop_node_holds(static_cast<audio_node*>(this));
		for (audio_node* node : nodes) drop_output_for_chain(node, static_cast<audio_node*>(this));
		// We only release references, all attachments are kept in tact. Call clear(true) to detach all known nodes instead.
		for (audio_node* node: nodes) node->release();
		if (endpoint) endpoint->release();
	}
	// A chain has one output bus, 0, its endpoint: another is refused, with MiniAudio's errors for other nodes, rather than taken for it.
	bool attach_output_bus(unsigned int bus_index, audio_node* node, unsigned int input_bus_index) override {
		if (bus_index != 0) {
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return false;
		}
		if (!node) { // As every other node refuses it, rather than taken for set_endpoint(null), which detached the chain and gave true for a handle that happened to be null; set_endpoint(null) and detach_output_bus() detach it.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		return put_endpoint(node, input_bus_index); // Whether it attached: one refused keeps the endpoint, which can be that same node.
	}
	bool detach_output_bus(unsigned int bus_index) override {
		if (bus_index != 0) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		set_endpoint(nullptr, 0);
		if (get_endpoint()) return false;
		return (g_soundsystem_last_error = MA_SUCCESS) == MA_SUCCESS; // Detached, or with nothing to detach, as a call that succeeded reads.
	}
	bool detach_all_output_buses() override { return detach_output_bus(0); }
	bool add_node(audio_node* node, audio_node* after, unsigned int input_bus_index) override {
		rewire_scope scope(*this);
		if (!node) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As every refusal here says why; these said nothing.
		if (node == static_cast<audio_node*>(this) || node == endpoint || index_of(node) != -1) { // The chain itself, its endpoint or a node already in it, which would loop the chain.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		unsigned int new_idx = 0;
		if (after) {
			new_idx = index_of(after);
			if (new_idx == -1) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
			else new_idx += 1; // Be sure to insert after this position rather than before.
		}
		audio_node* prev = new_idx? nodes[new_idx -1] : nullptr;
		audio_node* next = new_idx? (new_idx < nodes.size()? nodes[new_idx] : endpoint) : (!nodes.empty()? first() : endpoint);
		if (!claim_node_hold(static_cast<audio_node*>(this), node)) { // Checked and recorded together, before any call into the node, so that two threads nesting two chains into each other at once can't both pass.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		hold_claim claim{static_cast<audio_node*>(this), node}; // Dropped unless the node goes in.
		if (!claim_output_for_chain(node, static_cast<audio_node*>(this))) { // Its output another chain or a reverb3d rewires (see g_output_owners).
			g_soundsystem_last_error = MA_ALREADY_IN_USE;
			return false;
		}
		output_claim owning{node, static_cast<audio_node*>(this)};
		// The node before is attached to the new one first, on the new node's input_bus_index, which a node that takes no input, as a sound or data source, refuses with nothing changed; the new node is then attached to the next one on the bus the next one was fed on, and when the new node can't feed it, as with another channel count, the node before goes back to it.
		unsigned int next_bus = bus_at(new_idx);
		// Room for the node first, so that recording it once wired can't throw, as on running out of memory, leaving it wired but not in the chain, or in nodes but not input_buses.
		nodes.reserve(nodes.size() + 1);
		input_buses.reserve(input_buses.size() + 1);
		hold_destination(prev? prev : this);
		if ((prev && !prev->attach_output_bus(0, node, input_bus_index)) || (!prev && !audio_node_impl::attach_output_bus(0, node, input_bus_index))) return false;
		hold_destination(node); // Once the node was taken, as its output is changed only from here on.
		bool fed = true;
		try {
			fed = !next || node->attach_output_bus(0, next, next_bus);
		} catch (...) { // As refused: the node before goes back to the next one.
			last_error_kept kept;
			if (prev) prev->attach_output_bus(0, next, next_bus);
			else audio_node_impl::attach_output_bus(0, next, next_bus);
			throw;
		}
		if (!fed) {
			ma_result error = g_soundsystem_last_error;
			if (prev) prev->attach_output_bus(0, next, next_bus);
			else audio_node_impl::attach_output_bus(0, next, next_bus);
			g_soundsystem_last_error = error;
			return false;
		}
		claim.kept = true;
		owning.kept = true;
		nodes.insert(nodes.begin() + new_idx, node);
		input_buses.insert(input_buses.begin() + new_idx, input_bus_index);
		node->duplicate();
		return true;
	}
	bool add_node_at(audio_node* node, int after, unsigned int input_bus_index) override {
		rewire_scope scope(*this);
		if (after < -1 || after >= int(nodes.size())) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		audio_node* insert_after = after > -1? nodes[after] : nullptr;
		return add_node(node, insert_after, input_bus_index);
	}
	bool append_node(audio_node* node, unsigned int input_bus_index) override {
		rewire_scope scope(*this);
		return add_node(node, nodes.empty()? nullptr : nodes.back(), input_bus_index);
	}
	// The removed nodes are let go of once the chain's lock is: the last reference to a node, such as a reverb3d's mixer, can take the send lock of the reverb node its sends go to, which a reverb3d's set_reverb() holds while it takes that node's chain lock, should the reverb node be this chain.
	bool remove_node(audio_node* node) override {
		rewire_scope scope(*this);
		audio_node* removed = nullptr;
		bool success = take_out(node, removed);
		release_later(removed);
		return success;
	}
	// Takes a node out of the chain under its lock, handing its reference back to let go of after (see remove_node()).
	bool take_out(audio_node* node, audio_node*& removed) {
		if (!node) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		auto it = find(nodes.begin(), nodes.end(), node);
		if (it == nodes.end()) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		audio_node* prev = (*it) != nodes.front()? *(it -1) : nullptr;
		audio_node* next = (*it) != nodes.back()? *(it + 1) : endpoint;
		size_t index = it - nodes.begin();
		unsigned int next_bus = bus_at(index + 1);
		hold_destination(prev? prev : this);
		hold_destination(node);
		if (prev && next && !prev->attach_output_bus(0, next, next_bus)) return false;
		else if (!prev && next && !audio_node_impl::attach_output_bus(0, next, next_bus)) return false;
		else if (!next) { // The last node of a chain without an endpoint: what fed it no longer leads anywhere, nor holds it.
			if (prev) prev->detach_output_bus(0);
			else audio_node_impl::detach_output_bus(0);
		}
		nodes.erase(it);
		input_buses.erase(input_buses.begin() + index);
		removed = node;
		bool detached = !node->get_output_bus_count() || node->detach_output_bus(0); // A node with no output, as a plugin's can be, which MiniAudio refuses to detach, has nothing to detach: refused, the removal it had made read as failed.
		drop_node_hold(static_cast<audio_node*>(this), node); // After the last call into it (see nodes).
		drop_output_for_chain(node, static_cast<audio_node*>(this));
		return detached;
	}
	bool remove_node_at(unsigned int index) override {
		rewire_scope scope(*this);
		if (index >= nodes.size()) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS;
		audio_node* removed = nullptr;
		bool success = take_out(nodes[index], removed);
		release_later(removed); // As remove_node().
		return success;
	}
	bool clear(bool detach_nodes) override {
		rewire_scope scope(*this);
		hold_destination(this);
		bool success = audio_node_impl::detach_output_bus(0);
		for (audio_node* node : nodes) {
			if (success && detach_nodes && node->get_output_bus_count()) { // As in take_out(), a node with no output is already detached.
				hold_destination(node);
				success = node->detach_output_bus(0);
			}
		}
		if (success && endpoint) success = audio_node_impl::attach_output_bus(0, endpoint, endpoint_input_bus_index);
		for (audio_node* node : nodes) {
			drop_node_hold(static_cast<audio_node*>(this), node);
			drop_output_for_chain(node, static_cast<audio_node*>(this));
			release_later(node); // As remove_node().
		}
		nodes.clear();
		input_buses.clear();
		return success;
	}
	// The chain holds a reference of its own to the endpoint. The attachment to it, whichever node it is from, holds another, but every insert, removal or clear rewires that attachment, which let go of the endpoint's only reference before the endpoint was attached to again, and a script can detach a node of the chain through the audio_node API.
	// Under the chain's lock only, which keeps the detach and attach together. The graph lock is taken by each of them, after the lock of any chain they go into, such as a spatializer at the end of this one: taking it here first, as before, was the opposite order to a global panner change, which locks a spatializer and then the graph, and the two deadlocked.
	// A new endpoint is attached in place of the old one, so an attach MiniAudio refuses, as to another channel count or a missing input bus, leaves the old one attached, as it leaves any other node's attachment: detaching the old one first left the chain, and any chain it is the last node of, leading nowhere.
	void set_endpoint(audio_node* node, unsigned int input_bus_index) override { put_endpoint(node, input_bus_index); }
	// set_endpoint(), telling whether it attached the node or detached the chain.
	bool put_endpoint(audio_node* node, unsigned int input_bus_index) {
		rewire_scope scope(*this);
		audio_node *old = endpoint;
		// Not the chain itself, one of its nodes, nor one that holds it at any depth, which loop it: the graph's check refuses them only while the chain's attachments are as it made them (see nodes).
		if (node && (index_of(node) != -1 || !claim_node_hold(static_cast<audio_node*>(this), node))) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		hold_claim claim{static_cast<audio_node*>(this), node}; // Dropped unless it becomes the endpoint.
		{
			hold_destination(!nodes.empty()? last() : this);
			if (node) {
				bool attached = !nodes.empty()? last()->attach_output_bus(0, node, input_bus_index) : audio_node_impl::attach_output_bus(0, node, input_bus_index);
				if (!attached) return false; // get_endpoint() tells the attach failed.
				claim.kept = true;
				endpoint = node;
				endpoint->duplicate();
				endpoint_input_bus_index = input_bus_index;
			} else if (old) {
				if (!nodes.empty()) last()->detach_output_bus(0);
				else audio_node_impl::detach_output_bus(0);
				endpoint = nullptr;
			}
		}
		drop_node_hold(static_cast<audio_node*>(this), old); // One record of it: the node attached again was claimed once more above.
		release_later(old); // After the chain's lock, as remove_node() lets go of a node, and after the reference just taken, as it can be the node just attached again.
		return true;
	}
	audio_node* get_endpoint() const override {
		std::lock_guard<std::recursive_mutex> chain_lock(chain_mutex);
		return endpoint;
	}
	// The endpoint, with a reference the caller lets go of, or null.
	audio_node* acquire_endpoint() const {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		if (endpoint) endpoint->duplicate();
		return endpoint;
	}
	audio_node* first() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		if (nodes.empty()) return nullptr;
		return nodes[0];
	}
	audio_node* last() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		if (nodes.empty()) return nullptr;
		return nodes[nodes.size() -1];
	}
	audio_node* operator[](unsigned int index) const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		if (nodes.size() <= index) return nullptr;
		return nodes[index];
	}
	audio_node* acquire_node(chain_node_which which, unsigned int index) const {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		audio_node* found = which == chain_node_endpoint? endpoint : nodes.empty()? nullptr : which == chain_node_first? nodes[0] : which == chain_node_last? nodes.back() : index < nodes.size()? nodes[index] : nullptr;
		if (found) found->duplicate();
		return found;
	}
	int index_of(audio_node* node) const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return -1;
		auto it = find(nodes.begin(), nodes.end(), node);
		if (it == nodes.end()) return -1;
		return distance(nodes.begin(), it);
	}
	unsigned int get_node_count() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return 0;
		return nodes.size();
	}
};
audio_node_chain* audio_node_chain::create(audio_node* source, audio_node* endpoint, audio_engine* engine) { return new audio_node_chain_impl(source, endpoint, engine); }
audio_node* audio_node_chain_acquire(audio_node_chain* chain, chain_node_which which, unsigned int index) {
	if (!chain) return nullptr;
	if (auto impl = dynamic_cast<audio_node_chain_impl*>(chain)) return impl->acquire_node(which, index);
	audio_node* found = which == chain_node_endpoint? chain->get_endpoint() : which == chain_node_first? chain->first() : which == chain_node_last? chain->last() : (*chain)[index];
	if (found) found->duplicate();
	return found;
}

static void follow_default_components(); // After audio_spatializer_impl.
// set_sound_global_hrtf() and sound_set_spatialization(), one thread at a time: each enables and sets the panner, then the attenuator, so that two threads switching HRTF on and off at once could leave one of each as the defaults, and the sounds following them mixed.
static std::recursive_mutex g_spatialization_change_mutex;
bool set_global_hrtf(bool enabled) {
	std::lock_guard<std::recursive_mutex> changing(g_spatialization_change_mutex);
	// The defaults and the enabled components each time, whatever get_global_hrtf() read before: with one of the defaults changed by hand, or a component disabled, it reads false while the other still positions with HRTF.
	return sound_set_spatialization(enabled ? g_audio_hrtf_panner : g_audio_basic_panner, enabled ? g_audio_hrtf_attenuator : g_audio_basic_attenuator); // Which has those positioned already follow (see there).
}
// Whether sounds are positioned with HRTF: its panner and attenuator enabled, and the defaults new sounds take.
bool get_global_hrtf() { return get_audio_panner_enabled(g_audio_hrtf_panner) && get_audio_attenuator_enabled(g_audio_hrtf_attenuator) && sound_get_default_3d_panner() == g_audio_hrtf_panner && sound_get_default_3d_attenuator() == g_audio_hrtf_attenuator; }


class splitter_node_impl : public audio_node_impl, public virtual splitter_node {
	unique_ptr<ma_splitter_node> sn;
	public:
	splitter_node_impl(audio_engine* e, int channels) : sn(make_unique<ma_splitter_node>()), audio_node_impl(nullptr, e) {
		if (channels < 1) channels = get_engine()->get_channels(); // The engine's, for 0 or less.
		if (channels > MA_MAX_CHANNELS) { // A node's channel count is kept in 8 bits.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			throw std::runtime_error("invalid channel count");
		}
		ma_splitter_node_config cfg = ma_splitter_node_config_init(channels);
		if ((g_soundsystem_last_error = ma_splitter_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*sn)) != MA_SUCCESS) throw std::runtime_error("ma_splitter_node was not initialized");
		node = (ma_node_base*)&*sn;
	}
	~splitter_node_impl() {
		if (sn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_splitter_node_uninit(&*sn, nullptr);
		}
	}
};
splitter_node* splitter_node::create(audio_engine* e, int channels) { return new splitter_node_impl(e, channels); }

class low_pass_filter_node_impl : public audio_node_impl, public virtual low_pass_filter_node {
	unique_ptr<ma_lpf_node> fn;
	ma_lpf_node_config cfg;
	public:
	low_pass_filter_node_impl(double cutoff_frequency, unsigned int order, audio_engine* e) : fn(make_unique<ma_lpf_node>()), audio_node_impl(nullptr, e) {
		if (order > MA_MAX_FILTER_ORDER) order = MA_MAX_FILTER_ORDER; // As MiniAudio's config takes it, before the checks: as an int, an order of 2^31 or more was negative and refused.
		if (!q_number(cutoff_frequency) || !(cutoff_frequency = usable_frequency(cutoff_frequency, get_engine()->get_sample_rate(), [&](double f) { return sections_in_range(pass_filter::low, f, order, get_engine()->get_sample_rate()); }, order == 1))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_lpf_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), cutoff_frequency, order);
		if ((g_soundsystem_last_error = ma_lpf_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*fn)) != MA_SUCCESS) throw std::runtime_error("ma_low_pass_filter_node was not initialized");
		node = (ma_node_base*)&*fn;
	}
	~low_pass_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_lpf_node_uninit(&*fn, nullptr);
		}
	}
	void set_cutoff_frequency(double freq) override {
		if (!q_number(freq)) return; // Only NaN: an infinite cutoff is taken as the highest usable one, as a huge finite one is, or as it is by a first-order low-pass filter (see usable_frequency()); 9659ced6 refused it, where a first-order section never made NaN from it.
		if (!(freq = usable_frequency(freq, cfg.lpf.sampleRate, [&](double f) { return sections_in_range(pass_filter::low, f, cfg.lpf.order, cfg.lpf.sampleRate); }, cfg.lpf.order == 1))) return;
		auto previous = cfg.lpf.cutoffFrequency;
		cfg.lpf.cutoffFrequency = freq;
		if ((g_soundsystem_last_error = ma_lpf_node_reinit(&cfg.lpf, &*fn)) != MA_SUCCESS) cfg.lpf.cutoffFrequency = previous; // MiniAudio refuses some changes, as of a filter's order, which is fixed when it is made; the filter then keeps what it had, and so does this.
	}
	double get_cutoff_frequency() const override { return cfg.lpf.cutoffFrequency; }
	void set_order(unsigned int order) override {
		auto previous = cfg.lpf.order;
		cfg.lpf.order = order;
		if ((g_soundsystem_last_error = ma_lpf_node_reinit(&cfg.lpf, &*fn)) != MA_SUCCESS) cfg.lpf.order = previous;
	}
	unsigned int get_order() const override { return cfg.lpf.order; }
};
low_pass_filter_node* low_pass_filter_node::create(double cutoff_frequency, unsigned int order, audio_engine* engine) { return new low_pass_filter_node_impl(cutoff_frequency, order, engine); }

// MiniAudio's first-order high-pass section has its pole on the wrong side, so that it passes DC: an odd order took 2 dB rather than 20 off 100 Hz at a 1 kHz cutoff, order 3 18 dB too little, and dipped in its pass band. Its section is skipped, and a Butterworth one, from the bilinear transform as the rest are, runs after the others.
struct held_hpf_node {
	ma_hpf_node hpf; // First, as MiniAudio takes this for one.
	std::atomic<float> gain{1}, pole{0};
	std::vector<float> last_in, last_out; // A frame each.
};
static void held_hpf_process(ma_node* node, const float** frames_in, ma_uint32* frame_count_in, float** frames_out, ma_uint32* frame_count_out) {
	held_hpf_node* held = (held_hpf_node*)node;
	// MiniAudio's second-order sections, as ma_hpf_process_pcm_frames() runs them, but not its first-order one: made to pass everything, its coefficient set to 1 here, it read that coefficient as a retune on the script's thread wrote MiniAudio's own value before putting 1 back, and a block run in between passed DC. Passing everything, it gave each sample back but for float rounding.
	ma_hpf& hpf = held->hpf.hpf;
	if (frames_out[0] != frames_in[0]) memcpy(frames_out[0], frames_in[0], (size_t)*frame_count_out * hpf.channels * sizeof(float));
	for (ma_uint32 section = 0; section < hpf.hpf2Count; section++) ma_hpf2_process_pcm_frames(&hpf.pHPF2[section], frames_out[0], frames_out[0], *frame_count_out);
	if (!hpf.hpf1Count) return;
	const float gain = held->gain.load(std::memory_order_relaxed), pole = held->pole.load(std::memory_order_relaxed);
	const ma_uint32 channels = held->hpf.hpf.channels;
	float* sample = frames_out[0];
	for (ma_uint32 frame = 0; frame < *frame_count_out; frame++) {
		for (ma_uint32 channel = 0; channel < channels; channel++, sample++) {
			const float in = *sample;
			*sample = gain * (in - held->last_in[channel]) + pole * held->last_out[channel];
			held->last_in[channel] = in;
			held->last_out[channel] = *sample;
		}
	}
}
class high_pass_filter_node_impl : public audio_node_impl, public virtual high_pass_filter_node {
	unique_ptr<held_hpf_node> fn;
	ma_hpf_node_config cfg;
	// Once MiniAudio set the filter up: the first-order section that runs in place of its own (see held_hpf_node).
	void tune_first_order() {
		const double tangent = std::tan(3.14159265358979323846 * cfg.hpf.cutoffFrequency / cfg.hpf.sampleRate);
		fn->pole.store((float)((1 - tangent) / (1 + tangent)), std::memory_order_relaxed);
		fn->gain.store((float)(1 / (1 + tangent)), std::memory_order_relaxed);
	}
	public:
	high_pass_filter_node_impl(double cutoff_frequency, unsigned int order, audio_engine* e) : fn(make_unique<held_hpf_node>()), audio_node_impl(nullptr, e) {
		if (order > MA_MAX_FILTER_ORDER) order = MA_MAX_FILTER_ORDER; // As MiniAudio's config takes it, before the checks: as an int, an order of 2^31 or more was negative and refused.
		if (!q_number(cutoff_frequency) || !(cutoff_frequency = usable_frequency(cutoff_frequency, get_engine()->get_sample_rate(), [&](double f) { return sections_in_range(pass_filter::high, f, order, get_engine()->get_sample_rate()); }))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_hpf_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), cutoff_frequency, order);
		fn->last_in.assign(cfg.hpf.channels, 0);
		fn->last_out.assign(cfg.hpf.channels, 0);
		if ((g_soundsystem_last_error = ma_hpf_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &fn->hpf)) != MA_SUCCESS) throw std::runtime_error("ma_high_pass_filter_node was not initialized");
		static ma_node_vtable held_vtable = *((ma_node_base*)&fn->hpf)->vtable;
		held_vtable.onProcess = held_hpf_process;
		((ma_node_base*)&fn->hpf)->vtable = &held_vtable;
		tune_first_order();
		node = (ma_node_base*)&fn->hpf;
	}
	~high_pass_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_hpf_node_uninit(&fn->hpf, nullptr);
		}
	}
	void set_cutoff_frequency(double freq) override {
		if (!q_number(freq)) return; // Only NaN: an infinite cutoff is taken as the highest usable one, as a huge finite one is, or as it is by a first-order low-pass filter (see usable_frequency()); 9659ced6 refused it, where a first-order section never made NaN from it.
		if (!(freq = usable_frequency(freq, cfg.hpf.sampleRate, [&](double f) { return sections_in_range(pass_filter::high, f, cfg.hpf.order, cfg.hpf.sampleRate); }))) return;
		auto previous = cfg.hpf.cutoffFrequency;
		cfg.hpf.cutoffFrequency = freq;
		if ((g_soundsystem_last_error = ma_hpf_node_reinit(&cfg.hpf, &fn->hpf)) != MA_SUCCESS) cfg.hpf.cutoffFrequency = previous;
		tune_first_order();
	}
	double get_cutoff_frequency() const override { return cfg.hpf.cutoffFrequency; }
	void set_order(unsigned int order) override {
		auto previous = cfg.hpf.order;
		cfg.hpf.order = order;
		if ((g_soundsystem_last_error = ma_hpf_node_reinit(&cfg.hpf, &fn->hpf)) != MA_SUCCESS) cfg.hpf.order = previous;
		tune_first_order();
	}
	unsigned int get_order() const override { return cfg.hpf.order; }
};
high_pass_filter_node* high_pass_filter_node::create(double cutoff_frequency, unsigned int order, audio_engine* engine) { return new high_pass_filter_node_impl(cutoff_frequency, order, engine); }

class band_pass_filter_node_impl : public audio_node_impl, public virtual band_pass_filter_node {
	unique_ptr<ma_bpf_node> fn;
	ma_bpf_node_config cfg;
	public:
	band_pass_filter_node_impl(double cutoff_frequency, unsigned int order, audio_engine* e) : fn(make_unique<ma_bpf_node>()), audio_node_impl(nullptr, e) {
		if (order > MA_MAX_FILTER_ORDER) order = MA_MAX_FILTER_ORDER; // As MiniAudio's config takes it, before the checks: as an int, an order of 2^31 or more was negative and refused.
		if (!q_number(cutoff_frequency) || !(cutoff_frequency = usable_frequency(cutoff_frequency, get_engine()->get_sample_rate(), [&](double f) { return sections_in_range(pass_filter::band, f, order, get_engine()->get_sample_rate()); }))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_bpf_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), cutoff_frequency, order);
		if ((g_soundsystem_last_error = ma_bpf_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*fn)) != MA_SUCCESS) throw std::runtime_error("ma_band_pass_filter_node was not initialized");
		node = (ma_node_base*)&*fn;
	}
	~band_pass_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_bpf_node_uninit(&*fn, nullptr);
		}
	}
	void set_cutoff_frequency(double freq) override {
		if (!q_number(freq)) return; // Only NaN: an infinite cutoff is taken as the highest usable one, as a huge finite one is, or as it is by a first-order low-pass filter (see usable_frequency()); 9659ced6 refused it, where a first-order section never made NaN from it.
		if (!(freq = usable_frequency(freq, cfg.bpf.sampleRate, [&](double f) { return sections_in_range(pass_filter::band, f, cfg.bpf.order, cfg.bpf.sampleRate); }))) return;
		auto previous = cfg.bpf.cutoffFrequency;
		cfg.bpf.cutoffFrequency = freq;
		if ((g_soundsystem_last_error = ma_bpf_node_reinit(&cfg.bpf, &*fn)) != MA_SUCCESS) cfg.bpf.cutoffFrequency = previous;
	}
	double get_cutoff_frequency() const override { return cfg.bpf.cutoffFrequency; }
	void set_order(unsigned int order) override {
		auto previous = cfg.bpf.order;
		cfg.bpf.order = order;
		if ((g_soundsystem_last_error = ma_bpf_node_reinit(&cfg.bpf, &*fn)) != MA_SUCCESS) cfg.bpf.order = previous;
	}
	unsigned int get_order() const override { return cfg.bpf.order; }
};
band_pass_filter_node* band_pass_filter_node::create(double cutoff_frequency, unsigned int order, audio_engine* engine) { return new band_pass_filter_node_impl(cutoff_frequency, order, engine); }

class notch_filter_node_impl : public audio_node_impl, public virtual notch_filter_node {
	unique_ptr<ma_notch_node> fn;
	ma_notch_node_config cfg;
	public:
	notch_filter_node_impl(double q, double frequency, audio_engine* e) : fn(make_unique<ma_notch_node>()), audio_node_impl(nullptr, e) {
		if (!finite_node_values({frequency}) || !q_number(q) || !q_in_range(q) || !(frequency = usable_frequency(frequency, get_engine()->get_sample_rate(), [&](double f) { return notch_in_range(q, f, get_engine()->get_sample_rate()); }, std::isinf(q)))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_notch_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), q, frequency);
		if ((g_soundsystem_last_error = ma_notch_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*fn)) != MA_SUCCESS) throw std::runtime_error("ma_notch_filter_node was not initialized");
		if (std::isinf(cfg.notch.q)) pass_through(fn->notch.bq, get_engine()->get_channels());
		node = (ma_node_base*)&*fn;
	}
	~notch_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_notch_node_uninit(&*fn, nullptr);
		}
	}
	void set_q(double q) override {
		if (!q_number(q)) return;
		if (!q_in_range(q) || !notch_in_range(q, cfg.notch.frequency, cfg.notch.sampleRate)) return;
		auto previous = cfg.notch.q;
		cfg.notch.q = q;
		if (std::isinf(cfg.notch.q)) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->notch.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_notch_node_reinit(&cfg.notch, &*fn)) != MA_SUCCESS) cfg.notch.q = previous;
	}
	double get_q() const override { return cfg.notch.q; }
	void set_frequency(double freq) override {
		if (!finite_node_values({freq})) return;
		if (!(freq = usable_frequency(freq, cfg.notch.sampleRate, [&](double f) { return notch_in_range(cfg.notch.q, f, cfg.notch.sampleRate); }, std::isinf(cfg.notch.q)))) return;
		auto previous = cfg.notch.frequency;
		cfg.notch.frequency = freq;
		if (std::isinf(cfg.notch.q)) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->notch.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_notch_node_reinit(&cfg.notch, &*fn)) != MA_SUCCESS) cfg.notch.frequency = previous;
	}
	double get_frequency() const override { return cfg.notch.frequency; }
};
notch_filter_node* notch_filter_node::create(double frequency, double q, audio_engine* engine) { return new notch_filter_node_impl(q, frequency, engine); }

class peak_filter_node_impl : public audio_node_impl, public virtual peak_filter_node {
	unique_ptr<ma_peak_node> fn;
	ma_peak_node_config cfg;
	public:
	peak_filter_node_impl(double gain_db, double q, double frequency, audio_engine* e) : fn(make_unique<ma_peak_node>()), audio_node_impl(nullptr, e) {
		if (std::isfinite(gain_db)) gain_db = clamped_gain(gain_db);
		if (!finite_node_values({gain_db, frequency}) || !q_number(q) || !q_in_range(q) || !(frequency = usable_frequency(frequency, get_engine()->get_sample_rate(), [&](double f) { return peak_in_range(gain_db, q, f, get_engine()->get_sample_rate()); }, std::isinf(q)))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_peak_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), gain_db, q, frequency);
		if ((g_soundsystem_last_error = ma_peak_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*fn)) != MA_SUCCESS) throw std::runtime_error("ma_peak_filter_node was not initialized");
		if (std::isinf(cfg.peak.q)) pass_through(fn->peak.bq, get_engine()->get_channels());
		node = (ma_node_base*)&*fn;
	}
	~peak_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_peak_node_uninit(&*fn, nullptr);
		}
	}
	void set_gain(double gain) override {
		if (!finite_node_values({gain})) return;
		gain = clamped_gain(gain);
		if (!peak_in_range(gain, cfg.peak.q, cfg.peak.frequency, cfg.peak.sampleRate)) return;
		auto previous = cfg.peak.gainDB;
		cfg.peak.gainDB = gain;
		if (std::isinf(cfg.peak.q)) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->peak.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_peak_node_reinit(&cfg.peak, &*fn)) != MA_SUCCESS) cfg.peak.gainDB = previous;
	}
	double get_gain() const override { return cfg.peak.gainDB; }
	void set_q(double q) override {
		if (!q_number(q)) return;
		if (!q_in_range(q) || !peak_in_range(cfg.peak.gainDB, q, cfg.peak.frequency, cfg.peak.sampleRate)) return;
		auto previous = cfg.peak.q;
		cfg.peak.q = q;
		if (std::isinf(cfg.peak.q)) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->peak.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_peak_node_reinit(&cfg.peak, &*fn)) != MA_SUCCESS) cfg.peak.q = previous;
	}
	double get_q() const override { return cfg.peak.q; }
	void set_frequency(double freq) override {
		if (!finite_node_values({freq})) return;
		if (!(freq = usable_frequency(freq, cfg.peak.sampleRate, [&](double f) { return peak_in_range(cfg.peak.gainDB, cfg.peak.q, f, cfg.peak.sampleRate); }, std::isinf(cfg.peak.q)))) return;
		auto previous = cfg.peak.frequency;
		cfg.peak.frequency = freq;
		if (std::isinf(cfg.peak.q)) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->peak.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_peak_node_reinit(&cfg.peak, &*fn)) != MA_SUCCESS) cfg.peak.frequency = previous;
	}
	double get_frequency() const override { return cfg.peak.frequency; }
};
peak_filter_node* peak_filter_node::create(double frequency, double gain_db, double q, audio_engine* engine) { return new peak_filter_node_impl(gain_db, q, frequency, engine); }

class low_shelf_filter_node_impl : public audio_node_impl, public virtual low_shelf_filter_node {
	unique_ptr<ma_loshelf_node> fn;
	ma_loshelf_node_config cfg;
	public:
	low_shelf_filter_node_impl(double gain_db, double q, double frequency, audio_engine* e) : fn(make_unique<ma_loshelf_node>()), audio_node_impl(nullptr, e) {
		if (std::isfinite(gain_db)) gain_db = clamped_gain(gain_db);
		if (!finite_node_values({gain_db, frequency}) || !q_number(q) || !q_in_range(q) || !(frequency = usable_frequency(frequency, get_engine()->get_sample_rate(), [&](double f) { return shelf_in_range(false, gain_db, q, f, get_engine()->get_sample_rate()); }, std::isinf(q) && gain_db == 0))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_loshelf_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), gain_db, q, frequency);
		if ((g_soundsystem_last_error = ma_loshelf_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*fn)) != MA_SUCCESS) throw std::runtime_error("ma_low_shelf_filter_node was not initialized");
		if (std::isinf(cfg.loshelf.shelfSlope) && cfg.loshelf.gainDB == 0) pass_through(fn->loshelf.bq, get_engine()->get_channels());
		node = (ma_node_base*)&*fn;
	}
	~low_shelf_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_loshelf_node_uninit(&*fn, nullptr);
		}
	}
	void set_gain(double gain) override {
		if (!finite_node_values({gain})) return;
		gain = clamped_gain(gain);
		if (!shelf_in_range(false, gain, cfg.loshelf.shelfSlope, cfg.loshelf.frequency, cfg.loshelf.sampleRate)) return;
		auto previous = cfg.loshelf.gainDB;
		cfg.loshelf.gainDB = gain;
		if (std::isinf(cfg.loshelf.shelfSlope) && cfg.loshelf.gainDB == 0) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->loshelf.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_loshelf_node_reinit(&cfg.loshelf, &*fn)) != MA_SUCCESS) cfg.loshelf.gainDB = previous;
	}
	double get_gain() const override { return cfg.loshelf.gainDB; }
	void set_q(double q) override {
		if (!q_number(q)) return;
		if (!q_in_range(q) || !shelf_in_range(false, cfg.loshelf.gainDB, q, cfg.loshelf.frequency, cfg.loshelf.sampleRate)) return;
		auto previous = cfg.loshelf.shelfSlope;
		cfg.loshelf.shelfSlope = q;
		if (std::isinf(cfg.loshelf.shelfSlope) && cfg.loshelf.gainDB == 0) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->loshelf.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_loshelf_node_reinit(&cfg.loshelf, &*fn)) != MA_SUCCESS) cfg.loshelf.shelfSlope = previous;
	}
	double get_q() const override { return cfg.loshelf.shelfSlope; }
	void set_frequency(double freq) override {
		if (!finite_node_values({freq})) return;
		if (!(freq = usable_frequency(freq, cfg.loshelf.sampleRate, [&](double f) { return shelf_in_range(false, cfg.loshelf.gainDB, cfg.loshelf.shelfSlope, f, cfg.loshelf.sampleRate); }, std::isinf(cfg.loshelf.shelfSlope) && cfg.loshelf.gainDB == 0))) return;
		auto previous = cfg.loshelf.frequency;
		cfg.loshelf.frequency = freq;
		if (std::isinf(cfg.loshelf.shelfSlope) && cfg.loshelf.gainDB == 0) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->loshelf.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_loshelf_node_reinit(&cfg.loshelf, &*fn)) != MA_SUCCESS) cfg.loshelf.frequency = previous;
	}
	double get_frequency() const override { return cfg.loshelf.frequency; }
};
low_shelf_filter_node* low_shelf_filter_node::create(double frequency, double gain_db, double q, audio_engine* engine) { return new low_shelf_filter_node_impl(gain_db, q, frequency, engine); }

class high_shelf_filter_node_impl : public audio_node_impl, public virtual high_shelf_filter_node {
	unique_ptr<ma_hishelf_node> fn;
	ma_hishelf_node_config cfg;
	public:
	high_shelf_filter_node_impl(double gain_db, double q, double frequency, audio_engine* e) : fn(make_unique<ma_hishelf_node>()), audio_node_impl(nullptr, e) {
		if (std::isfinite(gain_db)) gain_db = clamped_gain(gain_db);
		if (!finite_node_values({gain_db, frequency}) || !q_number(q) || !q_in_range(q) || !(frequency = usable_frequency(frequency, get_engine()->get_sample_rate(), [&](double f) { return shelf_in_range(true, gain_db, q, f, get_engine()->get_sample_rate()); }, std::isinf(q) && gain_db == 0))) throw std::invalid_argument("filter setting out of range");
		cfg = ma_hishelf_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), gain_db, q, frequency);
		if ((g_soundsystem_last_error = ma_hishelf_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*fn)) != MA_SUCCESS) throw std::runtime_error("ma_high_shelf_filter_node was not initialized");
		if (std::isinf(cfg.hishelf.shelfSlope) && cfg.hishelf.gainDB == 0) pass_through(fn->hishelf.bq, get_engine()->get_channels());
		node = (ma_node_base*)&*fn;
	}
	~high_shelf_filter_node_impl() {
		if (fn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_hishelf_node_uninit(&*fn, nullptr);
		}
	}
	void set_gain(double gain) override {
		if (!finite_node_values({gain})) return;
		gain = clamped_gain(gain);
		if (!shelf_in_range(true, gain, cfg.hishelf.shelfSlope, cfg.hishelf.frequency, cfg.hishelf.sampleRate)) return;
		auto previous = cfg.hishelf.gainDB;
		cfg.hishelf.gainDB = gain;
		if (std::isinf(cfg.hishelf.shelfSlope) && cfg.hishelf.gainDB == 0) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->hishelf.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_hishelf_node_reinit(&cfg.hishelf, &*fn)) != MA_SUCCESS) cfg.hishelf.gainDB = previous;
	}
	double get_gain() const override { return cfg.hishelf.gainDB; }
	void set_q(double q) override {
		if (!q_number(q)) return;
		if (!q_in_range(q) || !shelf_in_range(true, cfg.hishelf.gainDB, q, cfg.hishelf.frequency, cfg.hishelf.sampleRate)) return;
		auto previous = cfg.hishelf.shelfSlope;
		cfg.hishelf.shelfSlope = q;
		if (std::isinf(cfg.hishelf.shelfSlope) && cfg.hishelf.gainDB == 0) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->hishelf.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_hishelf_node_reinit(&cfg.hishelf, &*fn)) != MA_SUCCESS) cfg.hishelf.shelfSlope = previous;
	}
	double get_q() const override { return cfg.hishelf.shelfSlope; }
	void set_frequency(double freq) override {
		if (!finite_node_values({freq})) return;
		if (!(freq = usable_frequency(freq, cfg.hishelf.sampleRate, [&](double f) { return shelf_in_range(true, cfg.hishelf.gainDB, cfg.hishelf.shelfSlope, f, cfg.hishelf.sampleRate); }, std::isinf(cfg.hishelf.shelfSlope) && cfg.hishelf.gainDB == 0))) return;
		auto previous = cfg.hishelf.frequency;
		cfg.hishelf.frequency = freq;
		if (std::isinf(cfg.hishelf.shelfSlope) && cfg.hishelf.gainDB == 0) { // Passing through: MiniAudio isn't given it, whose coefficients for it could be NaN for a moment (a huge peak gain times a q of infinity), which a block read then kept in the filter for good.
			g_soundsystem_last_error = MA_SUCCESS;
			pass_through(fn->hishelf.bq, get_engine()->get_channels());
		} else if ((g_soundsystem_last_error = ma_hishelf_node_reinit(&cfg.hishelf, &*fn)) != MA_SUCCESS) cfg.hishelf.frequency = previous;
	}
	double get_frequency() const override { return cfg.hishelf.frequency; }
};
high_shelf_filter_node* high_shelf_filter_node::create(double frequency, double gain_db, double q, audio_engine* engine) { return new high_shelf_filter_node_impl(gain_db, q, frequency, engine); }

class delay_node_impl : public audio_node_impl, public virtual delay_node {
	unique_ptr<ma_delay_node> dn;
	public:
	delay_node_impl(unsigned int delay_in_frames, float decay, audio_engine* e) : dn(make_unique<ma_delay_node>()), audio_node_impl(nullptr, e) {
		// MiniAudio takes neither a delay of 0, by which it divides while processing, nor one whose buffer size overflows 32 bits, which it then allocates too small and overruns.
		if (delay_in_frames == 0 || uint64_t(delay_in_frames) * get_engine()->get_channels() * sizeof(float) > UINT32_MAX) {
			g_soundsystem_last_error = MA_INVALID_ARGS; // As the filters' constructors say it.
			throw std::invalid_argument("delay out of range");
		}
		if (!finite_node_values({decay})) throw std::invalid_argument("decay out of range");
		decay = clamped_decay(decay);
		// Made with no negative decay, which MiniAudio's init refuses though its setter takes one, then given it, as decay can be set after.
		ma_delay_node_config cfg = ma_delay_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate(), delay_in_frames, decay < 0? 0 : decay);
		if ((g_soundsystem_last_error = ma_delay_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*dn)) != MA_SUCCESS) throw std::runtime_error("ma_delay_node was not initialized");
		if (decay < 0) ma_delay_node_set_decay(&*dn, decay);
		node = (ma_node_base*)&*dn;
	}
	~delay_node_impl() {
		if (dn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_delay_node_uninit(&*dn, nullptr);
		}
	}
	void set_wet(float wet) override { if (playable_node_gains({wet})) ma_delay_node_set_wet(&*dn, wet); }
	float get_wet() const override { return ma_delay_node_get_wet(&*dn); }
	void set_dry(float dry) override { if (playable_node_gains({dry})) ma_delay_node_set_dry(&*dn, dry); }
	float get_dry() const override { return ma_delay_node_get_dry(&*dn); }
	void set_decay(float decay) override { if (finite_node_values({decay})) ma_delay_node_set_decay(&*dn, clamped_decay(decay)); }
	float get_decay() const override { return ma_delay_node_get_decay(&*dn); }
};
delay_node* delay_node::create(unsigned int delay_in_frames, float decay, audio_engine* engine) { return new delay_node_impl(delay_in_frames, decay, engine); }

class fdn_reverb_node_impl : public effect_node_impl, public virtual fdn_reverb_node {
	microsynthiser::fdn_reverb_effect verb;
	vector<float> silence; // Input while nothing is attached, so that the tail continues, made here rather than by the audio thread, where running out of memory ended the program.
public:
	fdn_reverb_node_impl(audio_engine* e) : effect_node_impl(e, 0, 0, 1, 1, MA_NODE_FLAG_CONTINUOUS_PROCESSING | MA_NODE_FLAG_ALLOW_NULL_INPUT), verb(get_engine()->get_sample_rate(), get_engine()->get_channels()), silence((size_t)SOUNDSYSTEM_FRAMESIZE * get_engine()->get_channels()) {}
	~fdn_reverb_node_impl() { destroy_node(); }
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		const unsigned int frames = *frame_count_out, channels = get_engine()->get_channels(), given = frames_in && frames_in[0]? min(*frame_count_in, frames) : 0;
		if (given) verb.process(frames_in[0], frames_out[0], given);
		for (unsigned int done = given; done < frames;) {
			const unsigned int block = min<unsigned int>(frames - done, SOUNDSYSTEM_FRAMESIZE);
			verb.process(silence.data(), frames_out[0] + (size_t)done * channels, block);
			done += block;
		}
		// What its input holds that isn't finite goes on through its dry path, which the reverb keeps out of its tail.
		for (size_t i = 0; i < (size_t)frames * channels; i++) if (!std::isfinite(frames_out[0][i])) frames_out[0][i] = 0;
	}
	void reset() override { verb.reset(); }
	float get_tail_length() const override { return verb.get_tail_length(); }
	#define FDN_REVERB_PROPERTY(type, name, setter, getter) void set_##name(type value) override { if (finite_node_values({(double)value})) verb.setter(value); } type get_##name() const override { return verb.getter(); }
	FDN_REVERB_PROPERTY(float, wet, set_wet, get_wet)
	FDN_REVERB_PROPERTY(float, dry, set_dry, get_dry)
	FDN_REVERB_PROPERTY(float, width, set_width, get_width)
	FDN_REVERB_PROPERTY(bool, frozen, set_freeze, get_freeze)
	FDN_REVERB_PROPERTY(float, input_lowpass, set_input_lowpass, get_input_lowpass)
	FDN_REVERB_PROPERTY(float, input_highpass, set_input_highpass, get_input_highpass)
	FDN_REVERB_PROPERTY(float, mean_free_path, set_mean_free_path, get_mean_free_path)
	FDN_REVERB_PROPERTY(float, t60, set_t60, get_t60)
	FDN_REVERB_PROPERTY(float, lf_rolloff, set_lf_rolloff, get_lf_rolloff)
	FDN_REVERB_PROPERTY(float, lf_reference, set_lf_reference, get_lf_reference)
	FDN_REVERB_PROPERTY(float, hf_rolloff, set_hf_rolloff, get_hf_rolloff)
	FDN_REVERB_PROPERTY(float, hf_reference, set_hf_reference, get_hf_reference)
	FDN_REVERB_PROPERTY(float, diffusion, set_diffusion, get_diffusion)
	FDN_REVERB_PROPERTY(float, modulation_depth, set_modulation_depth, get_modulation_depth)
	FDN_REVERB_PROPERTY(float, modulation_frequency, set_modulation_frequency, get_modulation_frequency)
	FDN_REVERB_PROPERTY(float, late_reflections_delay, set_late_reflections_delay, get_late_reflections_delay)
	#undef FDN_REVERB_PROPERTY
};
fdn_reverb_node* fdn_reverb_node::create(audio_engine* e) { return new fdn_reverb_node_impl(e); }

class freeverb_node_impl : public audio_node_impl, public virtual freeverb_node {
	unique_ptr<ma_reverb_node> rn;
	public:
	freeverb_node_impl(audio_engine* e) : rn(make_unique<ma_reverb_node>()), audio_node_impl(nullptr, e) {
		ma_reverb_node_config cfg = ma_reverb_node_config_init(get_engine()->get_channels(), get_engine()->get_sample_rate());
		if (cfg.channels < 1 || cfg.channels > 2 || cfg.sampleRate < 22050 || cfg.sampleRate > 44100 * verblib_max_sample_rate_multiplier) { // What verblib reverbs, which failed with nothing said of why.
			g_soundsystem_last_error = MA_FORMAT_NOT_SUPPORTED;
			throw std::runtime_error("a freeverb works on engines of 1 or 2 channels at 22050 to 396900 Hz");
		}
		if ((g_soundsystem_last_error = ma_reverb_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, &*rn)) != MA_SUCCESS) throw std::runtime_error("ma_reverb_node was not initialized");
		node = (ma_node_base*)&*rn;
	}
	~freeverb_node_impl() {
		if (rn) {
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Uninitializing detaches it from the nodes it is attached to, the same lists other threads attach to and detach from under this lock.
			ma_reverb_node_uninit(&*rn, nullptr);
		}
	}
	void set_room_size(float size) override { if (rn && finite_node_values({size})) verblib_set_room_size(&rn->reverb, clamped_room_size(size)); }
	float get_room_size() const override { return rn? clamped_room_size(verblib_get_room_size(&rn->reverb)) : -1; } // verblib's scale can read just past the value set.
	void set_damping(float damping) override { if (rn && finite_node_values({damping})) verblib_set_damping(&rn->reverb, clamped_damping(damping)); }
	float get_damping() const override { return rn? verblib_get_damping(&rn->reverb) : -1; }
	// The gain the wet level and width make together as verblib multiplies them, which each alone kept to the limit passed by far.
	static bool wet_gain_fits(float wet, float width) {
		if (std::fabs((double)wet * verblib_scalewet * (std::fabs((double)width) + 1) / 2) <= max_volume_gain) return true;
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	void set_width(float width) override { if (rn && playable_node_gains({width}, true) && wet_gain_fits(verblib_get_wet(&rn->reverb), width)) verblib_set_width(&rn->reverb, width); } // Each a gain on the samples, as the wet and dry levels are.
	float get_width() const override { return rn? verblib_get_width(&rn->reverb) : -1; }
	void set_wet(float wet) override { if (rn && playable_node_gains({wet}) && wet_gain_fits(wet, verblib_get_width(&rn->reverb))) verblib_set_wet(&rn->reverb, wet); }
	float get_wet() const override { return rn? verblib_get_wet(&rn->reverb) : -1; }
	void set_dry(float dry) override { if (rn && playable_node_gains({(double)dry * verblib_scaledry})) verblib_set_dry(&rn->reverb, dry); }
	float get_dry() const override { return rn? verblib_get_dry(&rn->reverb) : -1; }
	void set_input_width(float width) override { if (rn && playable_node_gains({width}, true)) verblib_set_input_width(&rn->reverb, width < 0? 0 : width); } // 0 for a negative one, which verblib takes as 0 while it read back as set.
	float get_input_width() const override { return rn? verblib_get_input_width(&rn->reverb) : -1; }
	void set_frozen(bool frozen) override { if (rn) verblib_set_mode(&rn->reverb, frozen? 1 : 0); }
	bool get_frozen() const override { return rn? verblib_get_mode(&rn->reverb) >= 0.5 : false; }
};
freeverb_node* freeverb_node::create(audio_engine* e) { return new freeverb_node_impl(e); }

// How many reverb3ds use each reverb node, and the lock under which one that isn't a mixer is sent on and taken off: a node shared by several is taken from its destination only once the last of them lets go of it, as one replacing its reverb cut the others' off before. g_reverb_users_mutex is a leaf, nothing taken inside it. A node's send lock is taken on its own or under the topology lock, and only what sending or detaching that node takes, as a chain's lock and the graph lock, is taken inside it, nothing being let go of there: a chain lets go of its nodes under its own lock, which can destroy a reverb3d and take these locks.
struct reverb_use {
	int users = 0;
	std::shared_ptr<std::recursive_mutex> send = std::make_shared<std::recursive_mutex>();
};
static std::mutex g_reverb_users_mutex;
static std::unordered_map<audio_node*, reverb_use> g_reverb_users;
// A reverb3d counts itself among a node's users, before it sends the node on, under the lock returned for one that isn't a mixer.
static std::shared_ptr<std::recursive_mutex> reverb_used(audio_node* verb) {
	std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
	reverb_use& use = g_reverb_users[verb];
	use.users++;
	return use.send;
}
// Takes back a count reverb_used() made for a reverb3d that then couldn't send the node on, which left the node where it went: unlike reverb_let_go(), nothing is taken off. Its entry stays, read as unused at 0.
static void reverb_uncount(audio_node* verb) {
	std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
	auto it = g_reverb_users.find(verb);
	if (it != g_reverb_users.end() && it->second.users > 0) it->second.users--;
}
// Makes a node's users entry ahead of counting a reverb3d into it, so that the count, made once the reverb3d has changed over to the node, can't throw, as on running out of memory, leaving it a reverb it never counted, whose let-go later took another user's count to 0. An entry left without users reads as none.
static bool reverb_entry_made(audio_node* verb) {
	std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
	return g_reverb_users.try_emplace(verb).second;
}
// Forgets an entry a refused reverb3d left without users, which was kept for good, unless something still holds its send lock, as another reverb3d's let-go in progress does.
static void reverb_entry_forget(audio_node* verb) {
	std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
	auto it = g_reverb_users.find(verb);
	if (it != g_reverb_users.end() && it->second.users == 0 && it->second.send.use_count() == 1) g_reverb_users.erase(it);
}
// What a reverb node that isn't a mixer goes into now, with a reference the caller lets go of after the node's send lock: sending the node elsewhere or detaching it lets go of the one it held, whose destructor, as a mixer's letting go of a reverb3d of its own, takes the reverb locks.
static audio_node* reverb_destination(audio_node* verb) {
	if (auto chain = dynamic_cast<audio_node_chain_impl*>(verb)) return chain->acquire_endpoint();
	if (auto impl = dynamic_cast<audio_node_impl*>(verb)) return impl->acquire_output_destination(0);
	return nullptr;
}
// How many reverb3ds use a node as their reverb.
static int reverb_users_of(audio_node* verb) {
	std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
	auto it = g_reverb_users.find(verb);
	return it == g_reverb_users.end()? 0 : it->second.users;
}
// Where a reverb node goes now: the mixer a mixer goes into or the engine's endpoint, or what a node is attached to. For comparing only: no reference is kept.
static audio_node* reverb_goes_into(audio_node* verb) {
	if (mixer* m = dynamic_cast<mixer*>(verb)) {
		mixer* parent = m->get_mixer();
		return parent? static_cast<audio_node*>(parent) : m->get_engine()->get_endpoint();
	}
	audio_node* into = reverb_destination(verb);
	if (into) into->release();
	return into;
}
// A node has one output: one other reverb3ds use goes into their destination, which a reverb3d sending it elsewhere took from them, their mixers reading none of it, nor getting it back once that reverb3d went. Whether a reverb3d going into target, counted own_uses times among the node's users, can send verb there.
static bool reverb_free_for(audio_node* verb, audio_node* target, int own_uses) {
	return reverb_users_of(verb) <= own_uses || reverb_goes_into(verb) == target;
}
// A reverb3d lets go of its reverb. The last of them takes a node that isn't a mixer off its destination under the node's send lock, the count's entry kept until then, so that a reverb3d taking the node up meanwhile counts itself into that entry and sends under the same lock, after, rather than being cut off. A let-go finding the entry gone or made anew has nothing to take off: the one before took the node off, or a new user sends it now. A mixer keeps its parent, as a mixer of the script's.
static void reverb_let_go(audio_node* verb) {
	release_scope releases; // What a chain taken off its destination lets go of, after the send lock.
	std::shared_ptr<std::recursive_mutex> send;
	{
		std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
		auto it = g_reverb_users.find(verb);
		if (it == g_reverb_users.end() || --it->second.users > 0) return;
		if (dynamic_cast<mixer*>(verb)) {
			g_reverb_users.erase(it);
			return;
		}
		send = it->second.send;
	}
	struct holding { audio_node* node = nullptr; ~holding() { if (node) node->release(); } } destination; // Let go of after the send lock, and should taking the node off throw, as on running out of memory, too: kept, a mixer a reverb3d made stayed alive and mixed for good.
	{
		std::lock_guard<std::recursive_mutex> send_lock(*send);
		auto unused = [&]() {
			auto it = g_reverb_users.find(verb);
			return it != g_reverb_users.end() && it->second.users == 0 && it->second.send == send? it : g_reverb_users.end();
		};
		bool take_off;
		{
			std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
			take_off = unused() != g_reverb_users.end();
		}
		if (take_off) {
			destination.node = reverb_destination(verb);
			verb->detach_output_bus(0);
			std::lock_guard<std::mutex> lock(g_reverb_users_mutex);
			auto it = unused();
			if (it != g_reverb_users.end()) g_reverb_users.erase(it);
		}
	}
}
class reverb3d_impl : public passthrough_node_impl, public virtual reverb3d {
	audio_node* reverb;
	mixer* output_mixer;
	unique_ptr<reverb3d_attachment_handler> handler;
	std::atomic<float> min_volume, max_volume, max_volume_distance, max_audible_distance, volume_curve; // Set by the script, read on the audio thread (see get_volume_at()).
public:
	reverb3d_impl(audio_engine* e, audio_node* verb, mixer* destination, unique_ptr<reverb3d_attachment_handler> attachment_handler = nullptr) : passthrough_node_impl(e), output_mixer(destination), reverb(nullptr), handler(std::move(attachment_handler)), min_volume(-7), max_volume(-5), max_volume_distance(7), max_audible_distance(60), volume_curve(0.4) {
		if (output_mixer) output_mixer->duplicate(); // reverb owns its own reference to output_mixer via attach_output_bus below; this is reverb3d_impl's separate reference for get_mixer().
		bool counted = false;
		try {
			own_output(static_cast<audio_node*>(this), static_cast<audio_node*>(this)); // Its output goes into its reverb, which no chain or other reverb3d may take: taken, the sends skipped the reverb, and once let go of went nowhere for good.
			record_node_hold(static_cast<audio_node*>(this), output_mixer); // Nothing holds a reverb3d being made.
			if (verb) wire_reverb(verb, counted);
		} catch (...) { // As on running out of memory. The destructor doesn't run, so what it lets go of is let go of here: a hold left behind was taken by a node made later at the same address for its own, and the mixer a reverb3d made for itself, attached to the engine, and the reverb, counted among its users for good, stayed alive.
			last_error_kept kept;
			drop_node_holds(static_cast<audio_node*>(this));
			disown_output(static_cast<audio_node*>(this), static_cast<audio_node*>(this));
			if (counted) reverb_let_go(reverb);
			if (reverb) {
				drop_output_for_reverb(reverb);
				reverb->release();
			}
			if (output_mixer) output_mixer->release();
			throw;
		}
	}
	// Attaches this node to the reverb and the reverb to the destination, keeping the reverb only when it took this node's output, as for one of another channel count it wouldn't. The reverb3d holds a reference of its own to the reverb, as a script can detach this node, which is an audio_node, from it.
	// counted tells, should it throw, whether it counted itself among the reverb's users.
	void wire_reverb(audio_node* verb, bool& counted) {
		reverb = nullptr;
		const bool verb_mixer = dynamic_cast<mixer*>(verb) != nullptr; // Sent on through its set_mixer(), which its own output stays with: not claimed.
		if (!verb_mixer && !claim_output_for_reverb(verb)) throw_refusal(MA_ALREADY_IN_USE, "the reverb's output belongs to a chain or another node"); // Whose output a chain or the node itself rewires (see g_output_owners).
		output_claim owning{verb_mixer? nullptr : verb, nullptr};
		if (!attach_output_bus(0, verb, 0)) throw_refusal(g_soundsystem_last_error, "the reverb can't be attached"); // As where the graph is too deep for it: made, the reverb3d sent nowhere.
		reverb = verb;
		reverb->duplicate();
		owning.kept = true; // Dropped by the destructor, or the constructor's catch, from here.
		record_node_hold(static_cast<audio_node*>(this), reverb);
		std::shared_ptr<std::recursive_mutex> send = reverb_used(reverb);
		counted = true;
		// Refused when it can't be sent on, as reverb3d.reverb refuses it: made, the sends went wherever the node already went, with an error left behind the reverb3d made.
		if (!(verb_mixer? send_onward(reverb, output_mixer) : send_counted(reverb, send))) {
			const ma_result error = g_soundsystem_last_error;
			send.reset();
			reverb_uncount(reverb);
			reverb_entry_forget(reverb);
			counted = false;
			throw_refusal(error != MA_SUCCESS? error : MA_INVALID_OPERATION, "the reverb can't be sent on to the destination");
		}
	}
	// Sends a reverb that isn't a mixer, counted, on under its send lock (see reverb_let_go()), letting go of what it went into before after that lock (see reverb_destination()).
	// Whether it was sent on: one that wasn't, as the engine's endpoint or a node whose attach there would loop, stays where it went.
	bool send_counted(audio_node* verb, const std::shared_ptr<std::recursive_mutex>& send) {
		release_scope releases; // What a chain sent on lets go of, after the send lock.
		struct holding { audio_node* node = nullptr; ~holding() { if (node) node->release(); } } previous; // Let go of after the send lock, and should sending the reverb on throw, as on running out of memory, too: what the reverb went into, as a mixer a reverb3d made, stayed alive for good.
		bool sent;
		{
			std::lock_guard<std::recursive_mutex> send_lock(*send);
			previous.node = reverb_destination(verb);
			sent = send_onward(verb, output_mixer);
		}
		return sent;
	}
	// The reverb into the destination, the engine's output without one. A mixer given as the reverb goes there as a mixer, through its chain, effects and spatializer, and with the link a parent the loop check follows, rather than having its group's output taken from its chain, which skipped them and, once the reverb was replaced, left the mixer silent for good.
	bool send_onward(audio_node* verb, mixer* destination) {
		if (mixer* mix = dynamic_cast<mixer*>(verb)) return mix->set_mixer(destination);
		return verb->attach_output_bus(0, destination? static_cast<audio_node*>(destination) : get_engine()->get_endpoint(), 0);
	}
	~reverb3d_impl() {
		last_error_kept kept;
		drop_node_holds(static_cast<audio_node*>(this));
		if (reverb) {
			try {
				reverb_let_go(reverb); // A node the script keeps no longer goes on into the destination, which kept a reverb3d's own mixer alive and processed with it.
			} catch (...) {} // Out of memory taking it off: left where it goes rather than ending the program from a destructor.
			drop_output_for_reverb(reverb);
			reverb->release();
		}
		disown_output(static_cast<audio_node*>(this), static_cast<audio_node*>(this));
		if (output_mixer) output_mixer->release();
	}
	void set_reverb(audio_node* verb) override {
		if (verb == reverb) return;
		if (verb && verb->get_engine() != get_engine()) { // As for its mixer: another engine's audio thread reads that node.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		if (verb && !reverb_fits(verb, output_mixer? static_cast<audio_node*>(output_mixer) : get_engine()->get_endpoint(), ma_node_get_output_channels(get_ma_node(), 0))) { // Refused, the old reverb kept, rather than kept going nowhere.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return;
		}
		std::lock_guard<std::recursive_mutex> topology(g_audio_topology_mutex);
		if (verb && !reverb_free_for(verb, output_mixer? static_cast<audio_node*>(output_mixer) : get_engine()->get_endpoint(), 0)) { // Used by other reverb3ds going elsewhere (see reverb_free_for()).
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return;
		}
		mixer* verb_mixer = verb? dynamic_cast<mixer*>(verb) : nullptr;
		// Not a mixer that sends to this reverb3d, or goes into one that does (see mixer_reaches()): this feeds the mixer, which would feed it back.
		if (verb_mixer && mixer_reaches(verb_mixer, [this](mixer* m) { return m->get_reverb3d_sent_to() == static_cast<reverb3d*>(this); })) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		// Nor a node that holds this reverb3d at any depth, as a chain it is in, whose loop the graph refuses only while the chain's attachments are as it made them (see claim_node_hold()).
		if (!claim_node_hold(static_cast<audio_node*>(this), verb)) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		hold_claim claim{static_cast<audio_node*>(this), verb}; // Dropped unless it becomes the reverb.
		if (verb && !verb_mixer && !claim_output_for_reverb(verb)) { // A node whose output a chain or the node itself rewires (see g_output_owners); a mixer is sent on through its set_mixer(), its own output staying with it.
			g_soundsystem_last_error = MA_ALREADY_IN_USE;
			return;
		}
		output_claim owning{verb_mixer? nullptr : verb, nullptr};
		struct entry_kept { audio_node* node; bool made; bool kept = false; ~entry_kept() { if (!kept && made) reverb_entry_forget(node); } } entry{verb, verb && reverb_entry_made(verb)}; // Before anything changes (see reverb_entry_made()); one made here is forgotten again on a refusal, rather than kept for good.
		// A mixer goes into the destination first, which refuses a loop, and then this node into the new reverb, which replaces the link to the old one: either refused leaves the old reverb as it was, rather than let go of before the new one was refused.
		// A mixer given as the reverb is moved to the destination before this node is attached to it: should the attach or the count then be refused or throw, as on running out of memory, it goes back to the parent it had, rather than left moved with that parent let go of.
		struct parent_kept {
			mixer* mix;
			mixer* parent;
			bool kept = false;
			parent_kept(mixer* m) : mix(m), parent(m? m->get_mixer() : nullptr) { if (parent) parent->duplicate(); }
			~parent_kept() {
				last_error_kept error; // The refusal's: putting back a mixer that never left its parent, or one moved, succeeds, which read as success after the refused set_reverb(), a property with no other way to tell.
				if (mix && !kept) {
					try {
						mix->set_mixer(parent);
					} catch (...) {}
				}
				if (parent) parent->release();
			}
		} moved{verb_mixer};
		if ((verb_mixer && !send_onward(verb, output_mixer)) || (verb? !attach_output_bus(0, verb, 0) : !detach_output_bus(0))) return;
		// Counted and, for a node that isn't a mixer, sent on before the old one is let go of: one that can't be sent on, as the engine's endpoint or a node whose attach there loops, is refused with this node back on the old reverb, rather than taken with the sends going wherever it already went and success read from the old one's let-go.
		std::shared_ptr<std::recursive_mutex> send;
		if (verb) {
			bool sent = true, counted = false;
			try {
				send = reverb_used(verb); // Its entry is made, but another reverb3d's let-go can take it out meanwhile, outside the topology lock, after which counting makes it anew and can run out of memory: within the try, which puts this node back on the old reverb.
				counted = true;
				if (!verb_mixer) sent = send_counted(verb, send);
			} catch (...) {
				last_error_kept kept;
				if (counted) reverb_uncount(verb); // Only a count this made: one that threw counted nothing, and taking one back took another reverb3d's.
				if (reverb) attach_output_bus(0, reverb, 0);
				else detach_output_bus(0);
				throw;
			}
			if (!sent) {
				const ma_result error = g_soundsystem_last_error;
				send.reset(); // So that the entry, with nothing else holding its send lock, can be forgotten.
				reverb_uncount(verb);
				if (reverb) attach_output_bus(0, reverb, 0);
				else detach_output_bus(0);
				g_soundsystem_last_error = error != MA_SUCCESS? error : MA_INVALID_OPERATION;
				return;
			}
		}
		claim.kept = true;
		owning.kept = true;
		entry.kept = true;
		moved.kept = true;
		// The old one is let go of once the new one is in, should counting or sending the new one throw, as on running out of memory, too: left, it stayed counted, attached and mixing for good.
		struct letting_go {
			reverb3d_impl* self;
			audio_node* node;
			~letting_go() {
				if (!node) return;
				drop_node_hold(static_cast<audio_node*>(self), node);
				try {
					reverb_let_go(node); // Still sent on for the reverb3ds that use it too.
				} catch (...) {} // Left where it goes rather than thrown from a destructor.
				drop_output_for_reverb(node);
				node->release();
			}
		} old{this, reverb};
		reverb = verb;
		if (reverb) reverb->duplicate();
	}
	audio_node* get_reverb() const override { return reverb; }
	void set_mixer(mixer* mix) override {
		if (mix && mix->get_engine() != get_engine()) { // As for a sound's mixer: another engine's mixer is read by that engine's audio thread too.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		mixer* old;
		{
			std::lock_guard<std::recursive_mutex> topology(g_audio_topology_mutex);
			if (mix && mixer_reaches(mix, [this](mixer* m) { return m->get_reverb3d_sent_to() == static_cast<reverb3d*>(this); })) { // Not into a mixer that sends to this reverb3d, nor one that goes into such a mixer (see mixer_reaches()).
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return;
			}
			// Attached to the new destination before the old one goes, which attaching replaces: one the reverb can't go into, or without an input, as a sound, for a reverb3d that has no reverb yet, is refused, staying where it was, rather than left going nowhere while mixer read the sound.
			audio_node* target = mix? static_cast<audio_node*>(mix) : get_engine()->get_endpoint();
			if (reverb? !reverb_fits(reverb, target, ma_node_get_output_channels(get_ma_node(), 0)) : !node_takes_input(target)) {
				g_soundsystem_last_error = MA_INVALID_OPERATION;
				return;
			}
			if (reverb && !reverb_free_for(reverb, target, 1)) { // Its reverb, which other reverb3ds use too, goes into theirs (see reverb_free_for()).
				g_soundsystem_last_error = MA_INVALID_OPERATION;
				return;
			}
			if (!claim_node_hold(static_cast<audio_node*>(this), mix)) { // A mixer that holds this reverb3d at any depth (see claim_node_hold()).
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return;
			}
			hold_claim claim{static_cast<audio_node*>(this), mix}; // Dropped unless it becomes the mixer, a throw sending the reverb on included.
			if (reverb && !send_onward(reverb, mix)) return;
			claim.kept = true;
			old = output_mixer;
			output_mixer = mix;
			if (output_mixer) output_mixer->duplicate();
			drop_node_hold(static_cast<audio_node*>(this), old);
		}
		if (old) old->release();
	}
	mixer* get_mixer() const override { return output_mixer; }
	// Not a value that isn't finite, as for other nodes: the volume read NaN or infinite, and the send, which refuses such a volume, stopped following the distance.
	// Any finite value: min_volume only sets where the ramp inside max_volume_distance starts, which get_volume_at() holds to max_volume, so that a loud one plays as max_volume there, as it always did (a30d41ba and the gain check after it refused one past about 770 dB, then past 100 dB).
	void set_min_volume(float value) override { if (finite_node_values({value})) min_volume = value; } // Nor one louder than +100 dB, whose send the reverb's attachment refuses, as other volumes.
	float get_min_volume() const override { return min_volume; }
	void set_max_volume(float value) override { if (finite_node_values({value}) && playable_node_gains({ma_volume_db_to_linear(value)})) max_volume = value; }
	float get_max_volume() const override { return max_volume; }
	// NaN refused; infinite distances and curves give finite volumes in get_volume_at(), as they always did (4f4f7f80 refused them).
	void set_max_volume_distance(float value) override { if (q_number(value)) max_volume_distance = value; }
	float get_max_volume_distance() const override { return max_volume_distance; }
	void set_max_audible_distance(float value) override { if (q_number(value)) max_audible_distance = value; }
	float get_max_audible_distance() const override { return max_audible_distance; }
	void set_volume_curve(float value) override { if (q_number(value)) volume_curve = value; }
	float get_volume_curve() const override { return volume_curve; }
	float get_volume_at(float distance) const override {
		const float min_volume = this->min_volume, max_volume = this->max_volume, max_volume_distance = this->max_volume_distance, max_audible_distance = this->max_audible_distance, volume_curve = this->volume_curve; // Read once each: another thread's set changed them between the reads below.
		float v;
		// Past the audible distance, the quietest send, told from the distance as given: clamped to the audible distance first, a sound past it took the loudest range whenever that reached so far, as with max_volume_distance at or past the audible distance, sent the loudest at every distance.
		if (!(distance <= max_audible_distance)) v = -60;
		else if (distance <= max_volume_distance) v = max_volume_distance != 0? (float)range_convert((double)distance, 0.0, (double)max_volume_distance, (double)min_volume, (double)max_volume) : max_volume; // In double, which no pair of float volumes overflows to NaN; past a float's range it is infinite, which the clamp below holds. // A negative one extrapolates as it always did (f53a46c1 gave max_volume for it). A range of no width would divide by zero; its one point is max_volume_distance itself.
		else {
			v = range_convert(distance, max_volume_distance, max_audible_distance, 1, 0);
			// A curve of 0 or less, or 1 or more, takes the curve's own limit there, which the formula would reach dividing by zero: the loudest short of the audible distance, or the quietest past the loudest's distance. They gave max_volume or min_volume at every distance past max_volume_distance instead, the audible distance's -60 dB never reached, so that a sound far beyond it was still sent at about full level.
			if (volume_curve <= 0) v = v > 0? 1 : 0;
			else if (volume_curve >= 1) v = v >= 1? 1 : 0;
			else v = (1.0 - volume_curve) * ((v <= volume_curve? v : volume_curve) / volume_curve) + volume_curve * ((v > volume_curve? v - volume_curve : 0) / (1 - volume_curve));
			v = range_convert(v, 0, 1, -60, max_volume);
		}
		return ma_volume_db_to_linear(clamp_volume(v, max_volume < -70.0f? max_volume : -70.0f, max_volume)); // Not below -70 dB, unless the script set the loudest lower.
	}
	bool handles_attachments() const override { return handler != nullptr; }
	audio_node* create_source_attachment(mixer* source) override {
		if (!handler) return create_attachment(nullptr, nullptr);
		audio_node* attachment = handler->create_attachment(this, source);
		if (!attachment) {
			if (g_soundsystem_last_error == MA_SUCCESS) g_soundsystem_last_error = MA_ERROR; // A property set with nothing else to tell by.
			return nullptr;
		}
		try { // A throw attaching it, as on running out of memory, lets go of it too, as create_attachment() does.
			if (attachment->attach_output_bus(1, this, 0)) return attachment;
		} catch (...) {
			last_error_kept kept;
			attachment->release();
			throw;
		}
		attachment->release();
		return nullptr;
	}
	void update_attachment(audio_node* attachment, const audio_spatialization_parameters& params) override {
		if (handler) handler->update_attachment(this, attachment, params);
		else attachment->set_output_bus_volume(1, get_volume_at(params.listener_distance));
	}
	splitter_node* create_attachment(audio_node* dry_input, audio_node* dry_output) override {
		if (dry_input && dry_input->get_engine() != get_engine() || dry_output && dry_output->get_engine() != get_engine()) { // Both engines' audio threads would read the splitter.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return nullptr;
		}
		if (dry_input && refuse_owned_output(dry_input)) return nullptr;
		splitter_node* splitter = splitter_node::create(get_engine(), get_output_channels(0));
		try { // A throw attaching it, as on running out of memory, lets go of it too: kept, it held this reverb3d and the dry output, mixing for good.
			if (dry_output && !splitter->attach_output_bus(0, dry_output, 0)) {
				splitter->release();
				return nullptr;
			}
			if (!splitter->attach_output_bus(1, this, 0)) {
				splitter->release();
				return nullptr;
			}
			if (dry_input && !dry_input->attach_output_bus(0, splitter, 0)) {
				splitter->release();
				return nullptr;
			}
		} catch (...) {
			last_error_kept kept;
			splitter->release();
			throw;
		}
		return splitter;
	}
};
// Without a destination, a new mixer of the reverb3d's own engine, as a reverb3d of the default engine always got one; a mixer of another engine is refused, as both engines' audio threads would read the reverb3d then.
std::recursive_mutex g_audio_topology_mutex;
thread_local bool g_refusable_audio_read = false;
// The longest run of nodes feeding n, n included, through MiniAudio's attachments: each input bus lists the output buses attached to it. An engine's node mixed into another, its graph's base node, is fed through that graph, from its endpoint: counted as one node, an engine of 60 effects mixed into another's chain of 60 passed. Stopped past max_graph_depth, which a loop would otherwise never leave.
static unsigned int feeding_depth(ma_node* n, std::unordered_map<ma_node*, unsigned int>& known, unsigned int level) {
	if (!n) return 0;
	if (level > max_graph_depth) return level;
	auto it = known.find(n);
	if (it != known.end()) return it->second;
	ma_node_base* base = (ma_node_base*)n;
	unsigned int deepest = 0;
	if (base->pNodeGraph && n == &base->pNodeGraph->base) deepest = feeding_depth(&base->pNodeGraph->endpoint, known, level + 1);
	else {
		for (ma_uint32 bus = 0; bus < base->inputBusCount; bus++) {
			for (ma_node_output_bus* in = base->pInputBuses[bus].head.pNext; in; in = in->pNext) {
				const unsigned int depth = feeding_depth(in->pNode, known, level + 1);
				if (depth > deepest) deepest = depth;
			}
		}
	}
	return known[n] = deepest + 1;
}
// The longest run of nodes n's output goes through, n included, to where it ends: from an engine's endpoint, on through its base node into the engine it is mixed into, as the outer engine reads it. Remembered for each node, as a node's depth below doesn't depend on the path to it: followed down every path, outputs that met again, as splitters' into one another, doubled the work at each, 29 of them holding the graph lock for seconds.
static unsigned int fed_depth(ma_node* n, std::unordered_map<ma_node*, unsigned int>& known, unsigned int level) {
	if (!n) return 0;
	if (level > max_graph_depth) return level;
	auto it = known.find(n);
	if (it != known.end()) return it->second;
	ma_node_base* base = (ma_node_base*)n;
	unsigned int deepest = 0;
	if (base->pNodeGraph && n == &base->pNodeGraph->endpoint) {
		ma_node_base* outer = &base->pNodeGraph->base;
		if (outer->outputBusCount && outer->pOutputBuses[0].pInputNode) deepest = fed_depth(outer, known, level + 1); // Only for an engine mixed into another: nothing reads the base node of one that isn't, which counted made the bound 63.
	}
	else {
		for (ma_uint32 bus = 0; bus < base->outputBusCount; bus++) {
			const unsigned int depth = fed_depth(base->pOutputBuses[bus].pInputNode, known, level + 1);
			if (depth > deepest) deepest = depth;
		}
	}
	return known[n] = deepest + 1;
}
unsigned int graph_depth_through(ma_node* source, ma_node* destination) {
	try {
		std::unordered_map<ma_node*, unsigned int> feeding, fed;
		return feeding_depth(source, feeding, 1) + fed_depth(destination, fed, 1);
	} catch (const std::bad_alloc&) {
		return max_graph_depth + 1; // Not measured, so refused, as unchecked the graph could grow past the bound; MA_TOO_BIG, as for a graph too deep.
	}
}
// Whether a reverb can sit between a reverb3d giving the given channels and a destination: MiniAudio attaches a node's output only to an input of the same channel count, so a reverb of other channels, or a destination without an input, as a sound given as a mixer, left the reverb going nowhere.
bool node_takes_input(audio_node* n) {
	std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // As close() lets a sound's node go under it.
	ma_node* m = n? n->get_ma_node() : nullptr;
	return m && ma_node_get_input_bus_count(m) > 0;
}
bool reverb_fits(audio_node* verb, audio_node* destination, ma_uint32 channels_in) {
	std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // As close() lets a sound's node go under it.
	ma_node* v = verb->get_ma_node();
	ma_node* d = destination->get_ma_node();
	return v && d && ma_node_get_input_bus_count(v) > 0 && ma_node_get_output_bus_count(v) > 0 && ma_node_get_input_bus_count(d) > 0 && ma_node_get_input_channels(v, 0) == channels_in && ma_node_get_output_channels(v, 0) == ma_node_get_input_channels(d, 0);
}
bool mixer_reaches(mixer* from, const std::function<bool(mixer*)>& is_target) {
	std::vector<mixer*> pending{from};
	std::unordered_set<mixer*> seen;
	while (!pending.empty() && seen.size() < 100000) {
		mixer* m = pending.back();
		pending.pop_back();
		if (!m || !seen.insert(m).second) continue;
		if (is_target(m)) return true;
		pending.push_back(m->get_mixer());
		if (reverb3d* verb = m->get_reverb3d_sent_to()) {
			pending.push_back(verb->get_mixer());
			if (audio_node* through = verb->get_reverb()) pending.push_back(dynamic_cast<mixer*>(through)); // A mixer used as its reverb, which it feeds.
		}
	}
	return false;
}
bool reverb3d_reaches(reverb3d* verb, const std::function<bool(mixer*)>& is_target) {
	mixer* into = verb->get_mixer();
	audio_node* through = verb->get_reverb();
	mixer* through_mixer = through? dynamic_cast<mixer*>(through) : nullptr;
	return (into && mixer_reaches(into, is_target)) || (through_mixer && mixer_reaches(through_mixer, is_target));
}
// handler, which the reverb3d owns, is freed when none is made, refused or thrown.
static reverb3d* make_reverb3d(unique_ptr<reverb3d_attachment_handler> handler, audio_node* reverb, mixer* destination, audio_engine* e) {
	if (!e) throw_refusal(MA_INVALID_ARGS, "no audio engine available");
	if (destination && destination->get_engine() != e) throw_refusal(MA_INVALID_ARGS, "the destination mixer belongs to another audio engine");
	if (reverb && reverb->get_engine() != e) throw_refusal(MA_INVALID_ARGS, "the reverb belongs to another audio engine");
	audio_node* target = destination? static_cast<audio_node*>(destination) : e->get_endpoint();
	if (reverb? !reverb_fits(reverb, target, e->get_channels()) : !node_takes_input(target)) throw_refusal(MA_INVALID_OPERATION, "the destination takes no input from the reverb"); // A sound given as a mixer, or a reverb of another channel count: the reverb would go nowhere, as reverb3d.mixer and reverb3d.reverb refuse them.
	std::lock_guard<std::recursive_mutex> topology(g_audio_topology_mutex);
	// A mixer given as the reverb goes into the destination as a mixer, which a destination going into that mixer would loop: refused, as reverb3d.reverb refuses it, rather than made with the reverb going where the mixer went before.
	if (mixer* verb_mixer = reverb? dynamic_cast<mixer*>(reverb) : nullptr) {
		if (destination && mixer_reaches(destination, [verb_mixer](mixer* m) { return m == verb_mixer; })) throw_refusal(MA_INVALID_ARGS, "the destination goes into the reverb mixer");
	}
	if (destination && reverb && !reverb_free_for(reverb, destination, 0)) throw_refusal(MA_INVALID_OPERATION, "the reverb goes into another destination for another reverb3d already");
	if (destination) return new reverb3d_impl(e, reverb, destination, std::move(handler));
	// Without a destination, a reverb other reverb3ds use goes on where they send it, rather than into a mixer of this one's own that took it from them (see reverb_free_for()).
	if (reverb && reverb_users_of(reverb) > 0) {
		// A reverb that isn't a mixer goes where its attachment does, which the last other reverb3d sharing it can let go of on another thread meanwhile, outside the topology lock: held until the new reverb3d holds its own.
		struct holding { audio_node* node; ~holding() { if (node) node->release(); } } destination_held{dynamic_cast<mixer*>(reverb)? nullptr : reverb_destination(reverb)};
		audio_node* into = destination_held.node? destination_held.node : reverb_goes_into(reverb);
		if (mixer* theirs = dynamic_cast<mixer*>(into)) return new reverb3d_impl(e, reverb, theirs, std::move(handler));
		if (into == e->get_endpoint()) return new reverb3d_impl(e, reverb, nullptr, std::move(handler));
		// Gone elsewhere by hand, or nowhere: taken into a mixer of this one's own, it was taken from the reverb3ds using it without the check a destination gets above.
		throw_refusal(MA_INVALID_OPERATION, "the reverb goes into another destination for another reverb3d already");
	}
	mixer *own = new_mixer(e);
	try {
		reverb3d *result = new reverb3d_impl(e, reverb, own, std::move(handler));
		own->release(); // The reverb3d holds its own reference.
		return result;
	} catch (...) {
		own->release();
		throw;
	}
}
reverb3d* reverb3d::create(audio_node* reverb, mixer* destination, audio_engine* e) { return make_reverb3d(nullptr, reverb, destination, e); }
reverb3d* reverb3d::create_with_handler(reverb3d_attachment_handler* handler, audio_node* reverb, mixer* destination, audio_engine* e) { return make_reverb3d(unique_ptr<reverb3d_attachment_handler>(handler), reverb, destination, e); }

typedef struct {
	ma_node_base base;
	plugin_node* impl;
} ma_plugin_node;
static void ma_plugin_node_process_pcm_frames(ma_node* pNode, const float** ppFramesIn, ma_uint32* pFrameCountIn, float** ppFramesOut, ma_uint32* pFrameCountOut) {
	ma_plugin_node* n = (ma_plugin_node*)pNode;
	if (n->impl) n->impl->process(ppFramesIn, pFrameCountIn, ppFramesOut, pFrameCountOut);
}
class plugin_node_impl : public audio_node_impl, public virtual plugin_node {
	unique_ptr<ma_plugin_node> pn;
	audio_plugin_node_interface* impl;
	bool release_impl; // The plugin asked for release() (see NVGT_AUDIO_PLUGIN_NODE_RELEASE): an implementation built before it existed has no such function to call.
	std::atomic<int> script_type_id{0};
	ma_node_vtable vtable; // The user should be able to configure custom settings.
	vector<ma_uint32> input_channels, output_channels; // One per bus, as miniaudio reads a channel count for each.
	public:
	plugin_node_impl(audio_plugin_node_interface* impl, unsigned char input_bus_count, unsigned char output_bus_count, unsigned int flags, audio_engine* engine) : pn(make_unique<ma_plugin_node>()), audio_node_impl(nullptr, engine), impl(impl), release_impl((flags & NVGT_AUDIO_PLUGIN_NODE_RELEASE) != 0) {
		vtable = { ma_plugin_node_process_pcm_frames, nullptr, input_bus_count, output_bus_count, flags & ~NVGT_AUDIO_PLUGIN_NODE_RELEASE };
		ma_node_config cfg = ma_node_config_init();
		input_channels.assign(max<int>(input_bus_count, 1), get_engine()->get_channels());
		output_channels.assign(max<int>(output_bus_count, 1), get_engine()->get_channels());
		cfg.vtable          = &vtable;
		cfg.pInputChannels  = input_channels.data();
		cfg.pOutputChannels = output_channels.data();
		if ((g_soundsystem_last_error = ma_node_init(ma_engine_get_node_graph(get_engine()->get_ma_engine()), &cfg, nullptr, (ma_node_base*)&*pn)) != MA_SUCCESS) throw std::runtime_error("failed to create plugin_node");
		node = (ma_node_base*)&*pn;
		pn->impl = this;
	}
	~plugin_node_impl() {
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
			if (pn) ma_node_uninit(&*pn, nullptr);
		}
		if (impl) impl->on_node_destroyed(this);
		if (impl && release_impl) impl->release(); // Uninitialized, the node is read no more, so the plugin may free its implementation, which it otherwise had no way to know.
	}
	audio_plugin_node_interface* get_plugin_interface() const override { return impl; }
	int get_script_type_id() const override { return script_type_id; }
	void set_script_type_id(int type_id) override { script_type_id = type_id; }
	virtual void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		if (impl) impl->process(impl, frames_in, frame_count_in, frames_out, frame_count_out);
	}
};
plugin_node* plugin_node::create(audio_plugin_node_interface* impl, unsigned char input_bus_count, unsigned char output_bus_count, unsigned int flags,audio_engine* engine) { return new plugin_node_impl(impl, input_bus_count, output_bus_count, flags, engine); }

static std::map<int, spatializer_component> g_audio_panners; // In the order of their ids, the basic one first, which a spatializer falls back to ahead of the others.
static std::map<int, spatializer_component> g_audio_attenuators;
static int g_next_panner_id = 0;
static int g_next_attenuator_id = 0;
static std::atomic<int> g_default_3d_panner{-1}; // Set by one script thread, read by spatializers made on any.
static std::atomic<int> g_default_3d_attenuator{-1};
std::recursive_mutex g_node_graph_mutex;
void forget_former_components(const audio_spatializer* s);
static void keep_former_component(spatializer_component_node* component);
class audio_spatializer_impl;
static std::unordered_set<audio_spatializer_impl*> g_tracked_spatializers;
static std::mutex g_tracked_spatializers_mutex; // a mixer or sound makes its spatializer, when first needed, on whatever script thread that is, while sound_set_spatialization iterates the set from another
static std::mutex g_spatializer_sweep_mutex; // One panner or attenuator change at a time rewires the spatializers, so that two don't reach each in different orders.
// The spatializers a panner or attenuator change took a reference to, let go of as it goes out of scope. Declared before the change's lock, so after that lock, as letting go of a last reference can run a teardown ending in script code that makes such a change again; and on an exception, as a component that can't be made throws, rather than kept for good with their engines.
struct swept_spatializers {
	std::vector<audio_spatializer_impl*> taken;
	~swept_spatializers(); // After audio_spatializer_impl.
};
static void sweep_tracked_spatializers(swept_spatializers &swept, bool panner, int id, bool enabled, std::atomic<bool> &flag); // After audio_spatializer_impl.

int register_audio_panner(spatializer_component_node_factory factory, bool default_enabled) {
	int id = g_next_panner_id++;
	spatializer_component& component = g_audio_panners[id];
	component.factory = factory;
	component.enabled = default_enabled;
	return id;
}

int register_audio_attenuator(spatializer_component_node_factory factory, bool default_enabled, spatializer_attenuation_function attenuation) {
	int id = g_next_attenuator_id++;
	spatializer_component& component = g_audio_attenuators[id];
	component.factory = factory;
	component.enabled = default_enabled;
	component.attenuation = attenuation;
	return id;
}
float get_audio_attenuation(int attenuator_id, const audio_spatialization_parameters& params, float distance) {
	auto it = g_audio_attenuators.find(attenuator_id);
	return it != g_audio_attenuators.end() && it->second.attenuation ? it->second.attenuation(params, distance) : basic_attenuator::attenuation(params, distance);
}

spatializer_component_node* create_audio_panner(int id, audio_spatializer* spatializer, audio_engine* engine) {
	auto it = g_audio_panners.find(id);
	if (it == g_audio_panners.end() || !it->second.enabled) return nullptr;
	// A component that can't be made, as a plugin's when its library can't start, gives none, as a disabled one does, so that the spatializer falls back to another (see set_fallback_panner()) rather than every positioning call throwing.
	try {
		return it->second.factory(spatializer, engine);
	} catch (const std::exception&) {
		return nullptr;
	}
}

spatializer_component_node* create_audio_attenuator(int id, audio_spatializer* spatializer, audio_engine* engine) {
	auto it = g_audio_attenuators.find(id);
	if (it == g_audio_attenuators.end() || !it->second.enabled) return nullptr;
	try { // As create_audio_panner().
		spatializer_component_node* component = it->second.factory(spatializer, engine);
		if (component) component->apply_cones();
		return component;
	} catch (const std::exception&) {
		return nullptr;
	}
}

void set_audio_panner_enabled(int id, bool enabled) {
	swept_spatializers swept;
	std::lock_guard<std::mutex> sweep(g_spatializer_sweep_mutex);
	auto it = g_audio_panners.find(id);
	if (it == g_audio_panners.end()) g_soundsystem_last_error = MA_INVALID_ARGS; // As set_sound_default_3d_panner() refuses it, which said nothing here.
	if (it != g_audio_panners.end()) {
		bool was_enabled = it->second.enabled;
		it->second.enabled = enabled;
		if (was_enabled != enabled) sweep_tracked_spatializers(swept, true, id, enabled, it->second.enabled);
	}
}

void set_audio_attenuator_enabled(int id, bool enabled) {
	swept_spatializers swept;
	std::lock_guard<std::mutex> sweep(g_spatializer_sweep_mutex);
	auto it = g_audio_attenuators.find(id);
	if (it == g_audio_attenuators.end()) g_soundsystem_last_error = MA_INVALID_ARGS;
	if (it != g_audio_attenuators.end()) {
		bool was_enabled = it->second.enabled;
		it->second.enabled = enabled;
		if (was_enabled != enabled) sweep_tracked_spatializers(swept, false, id, enabled, it->second.enabled);
	}
}

bool audio_panner_exists(int id) { return g_audio_panners.find(id) != g_audio_panners.end(); }
bool audio_attenuator_exists(int id) { return g_audio_attenuators.find(id) != g_audio_attenuators.end(); }
bool get_audio_panner_enabled(int id) {
	auto it = g_audio_panners.find(id);
	return it != g_audio_panners.end() && it->second.enabled;
}

bool get_audio_attenuator_enabled(int id) {
	auto it = g_audio_attenuators.find(id);
	return it != g_audio_attenuators.end() && it->second.enabled;
}

// An id no panner or attenuator has is refused with MA_INVALID_ARGS: it was kept and read back, while every positioned sound fell back to another.
void sound_set_default_3d_panner(int panner_id) {
	if (g_audio_panners.find(panner_id) == g_audio_panners.end()) {
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return;
	}
	g_default_3d_panner = panner_id;
}

int sound_get_default_3d_panner() {
	return g_default_3d_panner;
}

void sound_set_default_3d_attenuator(int attenuator_id) {
	if (g_audio_attenuators.find(attenuator_id) == g_audio_attenuators.end()) {
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return;
	}
	g_default_3d_attenuator = attenuator_id;
}

int sound_get_default_3d_attenuator() {
	return g_default_3d_attenuator;
}

// Global  spatializer component registrations
int g_audio_basic_panner = g_default_3d_panner = register_audio_panner(basic_panner::create, true);
int g_audio_basic_attenuator = g_default_3d_attenuator = register_audio_attenuator(basic_attenuator::create, true, basic_attenuator::attenuation);
int g_audio_hrtf_panner = register_audio_panner(hrtf_panner::create, true); // Always available, the global HRTF setting chooses whether sounds use them by default.
int g_audio_hrtf_attenuator = register_audio_attenuator(hrtf_attenuator::create, true, hrtf_attenuator::attenuation);

bool sound_set_spatialization(int panner, int attenuator, bool disable_previous, bool set_default) {
	std::lock_guard<std::recursive_mutex> changing(g_spatialization_change_mutex);
	bool panner_success = false, attenuator_success = false;
	int prev_panner = g_default_3d_panner, prev_attenuator = g_default_3d_attenuator;
	auto panner_it = g_audio_panners.find(panner);
	if (panner_it == g_audio_panners.end() || g_audio_attenuators.find(attenuator) == g_audio_attenuators.end()) { // Both checked before either is applied: an unknown attenuator left the panner applied while this returned false.
		g_soundsystem_last_error = MA_INVALID_ARGS;
		return false;
	}
	if (panner_it != g_audio_panners.end()) {
		if (!panner_it->second.enabled) set_audio_panner_enabled(panner, true);
		if (panner != prev_panner && disable_previous && set_default) set_audio_panner_enabled(prev_panner, false); // Only one this replaced as the default: kept the default, a disabled one left newly positioned sounds on whichever enabled component came first. Before the default changes, which nothing it rewires reads: should it throw, as on running out of memory, the call asked again disables it, rather than finding the default already the new one and disabling nothing.
		if (set_default) sound_set_default_3d_panner(panner);
		panner_success = true;
	}
	auto attenuator_it = g_audio_attenuators.find(attenuator);
	if (attenuator_it != g_audio_attenuators.end()) {
		if (!attenuator_it->second.enabled) set_audio_attenuator_enabled(attenuator, true);
		if (attenuator != prev_attenuator && disable_previous && set_default) set_audio_attenuator_enabled(prev_attenuator, false); // As above.
		if (set_default) sound_set_default_3d_attenuator(attenuator);
		attenuator_success = true;
	}
	// Sounds and mixers positioned already follow new defaults, unless given a panner or attenuator of their own, as set_sound_global_hrtf() has them: with disable_previous, those on the old ones went to whichever enabled component came first, NVGT's HRTF ones rather than a plugin's made the default.
	if (set_default && panner_success && attenuator_success) follow_default_components();
	if (panner_success && attenuator_success) g_soundsystem_last_error = MA_SUCCESS; // As a call that succeeded reads.
	return panner_success && attenuator_success;
}

// A spatializer's components and their ids, to put back after a change that added some and was refused for others (see audio_spatializer_impl::restore()).
struct spatializer_state {
	void* panner = nullptr;
	void* attenuator = nullptr;
	int current_panner = -1, current_attenuator = -1, preferred_panner = -1, preferred_attenuator = -1;
	bool default_panner = false, default_attenuator = false;
};
class audio_spatializer_impl : public audio_node_chain_impl, public virtual audio_spatializer {
private:
	spatializer_component_node* panner;
	spatializer_component_node* attenuator;
	reverb3d* reverb;
	audio_node* reverb_attachment;
	audio_spatializer_reverb3d_placement reverb_placement;
	mixer* attached_mixer;
	audio_spatialization_parameters spatialization_params; // Written by the audio thread, in process(), once made.
	// What the script set, copied into spatialization_params by process(): written there by the script too, a rolloff set while the audio thread wrote the parameters back, as the mixer filling them in does, was overwritten with the one before, for good.
	std::atomic<float> rolloff_set{default_spatializer_rolloff}, directional_attenuation_factor_set{1.0f};
	bool parameters_valid, parameters_given = false; // The second once they were valid, the listener's position given from then on even while they aren't.
	std::atomic<int> preferred_panner_id, preferred_attenuator_id; // Read by the mixer's getters under its own lock, while the sweeps set them under the chain's.
	std::atomic<int> current_panner_id, current_attenuator_id; // Read on the audio thread, as the mixer gives its parameters, while the sweeps set them.
	std::atomic<bool> default_panner{false}, default_attenuator{false}; // Whether the preferred ones are the defaults it was given, which set_global_hrtf() changes, rather than its own.
	// Its rewiring runs in the chain's rewire_scope, what it lets go of released once the thread's outermost release_scope ends (see release_scope).
	// Whether the attachment went into the chain, which refuses it where the graph is too deep for one more node.
	bool position_reverb() {
		rewire_scope scope(*this);
		if (!reverb_attachment) return true;
		remove_node(reverb_attachment);
		switch (reverb_placement) {
			case prepan:
				return add_node(reverb_attachment, nullptr, 0);
			case postpan:
				if (panner) return add_node(reverb_attachment, panner, 0);
				return add_node(reverb_attachment, nullptr, 0);
			case postattenuate:
				if (attenuator) return add_node(reverb_attachment, attenuator, 0);
				if (panner) return add_node(reverb_attachment, panner, 0);
				return add_node(reverb_attachment, nullptr, 0);
		}
		return true;
	}
	// A reverb3d whose attachment the chain refused, let go of: kept, it read as set while nothing was sent to it, and components anchored on it were refused in turn.
	void drop_unplaced_reverb() {
		last_error_kept kept;
		drop_node_hold(static_cast<audio_node*>(this), reverb);
		release_later(reverb);
		release_later(reverb_attachment);
		reverb = nullptr;
		reverb_attachment = nullptr;
	}
	// The reverb's send for the current parameters. Placed before the attenuator, which applies the cones and the gain range, it takes those too, as when MiniAudio's spatializer applied them ahead of the whole chain, so a sound turned away or silenced by max_gain sends none; after it, it has them from the attenuator, and with no attenuator there are none.
	float reverb_send_volume(reverb3d* verb) const {
		float volume = verb->get_volume_at(spatialization_params.listener_distance);
		if (attenuator && reverb_placement != postattenuate) volume *= clamp_volume(spatialization_params.cone_volume, spatialization_params.min_volume, spatialization_params.max_volume);
		return std::min(volume, max_volume_gain); // As the attachment's bus volume takes it, which refused a louder send, so that the send stopped following the distance.
	}
	// The reverb's send for the current parameters, with a reverb set, which a reverb3d's attachment handler works out itself.
	void update_reverb_send(reverb3d* verb) {
		if (verb->handles_attachments()) {
			if (!parameters_given) return; // Never positioned: a handler is told of nothing.
			audio_spatialization_parameters params = spatialization_params;
			if (!parameters_valid) { // As below.
				params.listener_distance = 0;
				params.listener_direction_x = params.listener_direction_y = params.listener_direction_z = 0;
				params.sound_x = params.listener_x;
				params.sound_y = params.listener_y;
				params.sound_z = params.listener_z;
				params.cone_volume = 1;
			}
			verb->update_attachment(reverb_attachment, params);
		} else reverb_attachment->set_output_bus_volume(1, parameters_valid? reverb_send_volume(verb) : std::min(verb->get_volume_at(0), max_volume_gain)); // Spatialization off, the mixer plays unattenuated, as at the listener: its send is the reverb's there too, rather than kept at what it was when spatialization went off, loud or nearly silent.
	}
	// Puts a component made for an id in, taking the id as current only once the chain took it: refused, as where the graph is too deep for one more node, the old component and its id stay.
	bool install_panner(spatializer_component_node* p, int id) {
		set_panner(p);
		if (panner != p) return false;
		current_panner_id = id;
		return true;
	}
	bool install_attenuator(spatializer_component_node* a, int id) {
		set_attenuator(a);
		if (attenuator != a) return false;
		current_attenuator_id = id;
		return true;
	}
	// What a fallback came to: none could be made, or the first that could was refused, as where the graph is too deep for one more node, another, refused the same way, not tried after it, or installed. Told apart, as a refused one read as installed left the component asked for preferred, which the sweep installed once it was enabled again though the call was refused.
	enum class fallback_outcome { none, refused, installed };
	fallback_outcome set_fallback_panner() {
		rewire_scope scope(*this);
		for (const auto& pair : g_audio_panners) {
			if (!pair.second.enabled) continue;
			spatializer_component_node* fallback_panner = create_audio_panner(pair.first, this, get_engine());
			if (!fallback_panner) continue;
			return install_panner(fallback_panner, pair.first)? fallback_outcome::installed : fallback_outcome::refused;
		}
		return fallback_outcome::none;
	}
	fallback_outcome set_fallback_attenuator() {
		rewire_scope scope(*this);
		for (const auto& pair : g_audio_attenuators) {
			if (!pair.second.enabled) continue;
			spatializer_component_node* fallback_attenuator = create_audio_attenuator(pair.first, this, get_engine());
			if (!fallback_attenuator) continue;
			return install_attenuator(fallback_attenuator, pair.first)? fallback_outcome::installed : fallback_outcome::refused;
		}
		return fallback_outcome::none;
	}
public:
	audio_spatializer_impl(mixer* mixer, audio_engine* engine) : audio_node_chain_impl(nullptr, nullptr, engine), panner(nullptr), attenuator(nullptr), reverb(nullptr), reverb_attachment(nullptr), reverb_placement(postpan), attached_mixer(mixer), spatialization_params{}, parameters_valid(false), preferred_panner_id(-1), preferred_attenuator_id(-1), current_panner_id(-1), current_attenuator_id(-1) {
		if (!mixer) throw std::invalid_argument("mixer cannot be null");
		spatialization_params.rolloff = default_spatializer_rolloff;
		spatialization_params.directional_attenuation_factor = 1.0f;
		spatialization_params.cone_volume = 1.0f;
		spatialization_params.max_volume = 1.0f; // MiniAudio's maximum gain.
		spatialization_params.attenuator = -1;
		{ std::lock_guard<std::mutex> lock(g_tracked_spatializers_mutex); g_tracked_spatializers.insert(this); }
	}
	~audio_spatializer_impl() {
		last_error_kept kept;
		forget_former_components(this); // Components it let go of that a script kept, first, while all of this is still there to be read by a block they are processing.
		drop_node_holds(static_cast<audio_node*>(this));
		// Out of the set first, which a global panner or attenuator change takes its references from: it takes none once the last one went (see duplicate_if_alive()), so none is rewiring this one as its node goes, nor reaches it once it is out.
		{ std::lock_guard<std::mutex> lock(g_tracked_spatializers_mutex); g_tracked_spatializers.erase(this); }
		// A component the script kept goes on without this spatializer: off the graph first, which waits for the audio thread to stop processing it, then without its pointer back here, so it passes audio through if used again.
		for (spatializer_component_node *component : {panner, attenuator}) {
			if (!component) continue;
			try {
				component->detach_all_output_buses();
			} catch (...) {} // Out of memory taking it off, which a destructor can't throw: left on the graph, where it passes audio through once it forgets this spatializer.
			component->forget_spatializer();
		}
		destroy_node();
		if (panner) panner->release();
		if (attenuator) attenuator->release();
		if (reverb_attachment) reverb_attachment->release();
		if (reverb) reverb->release();
	}
	// Where the panner goes, as set_panner() places it.
	bool place_panner(spatializer_component_node* p) {
		if (reverb_attachment && reverb_placement == prepan) return add_node(p, reverb_attachment, 0);
		return add_node(p, nullptr, 0);
	}
	void set_panner(spatializer_component_node* new_panner) override {
		rewire_scope scope(*this);
		spatializer_component_node* old = panner;
		if (old) remove_node(old); // Which takes it off the graph; a replaced component the script kept goes on by this spatializer while it lives (see keep_former_component()).
		panner = new_panner;
		if (panner) {
			// Held by this spatializer as well as by its chain, which a script can take a component out of by hand, the spatializer being reachable through internal_node_chain: with only the chain's hold recorded, a loop closed through the component passed the loop check (see claim_node_hold()), keeping every node on it, and their engine with its device and job threads, for good. As a mixer records its spatializer.
			record_node_hold(static_cast<audio_node*>(this), panner);
			if (!place_panner(panner)) { // Refused, as where the graph is too deep for one more node: the old one kept, rather than a panner outside the chain read as in use while nothing panned.
				last_error_kept kept;
				drop_node_hold(static_cast<audio_node*>(this), panner);
				keep_former_component(panner);
				release_later(panner); // Given to this spatializer, which doesn't keep it.
				panner = old;
				if (old && !place_panner(old)) { // Where it was, taking no more depth than it did, unless another thread took the room it left meanwhile: then let go of, as a reverb3d that can't be placed, rather than read as in use outside the chain.
					keep_former_component(old);
					drop_node_hold(static_cast<audio_node*>(this), old);
					release_later(old);
					panner = nullptr;
					current_panner_id = -1;
				}
				return;
			}
		}
		if (old) {
			keep_former_component(old);
			drop_node_hold(static_cast<audio_node*>(this), old); // This spatializer's own, as above.
			release_later(old);
		}
	}
	// Where the attenuator goes, as set_attenuator() places it.
	bool place_attenuator(spatializer_component_node* a) {
		if (panner && (!reverb_attachment || reverb_placement != postpan)) return add_node(a, panner, 0);
		if (reverb_attachment && reverb_placement == postpan) return add_node(a, reverb_attachment, 0);
		if (!panner && reverb_attachment && reverb_placement == prepan) return add_node(a, reverb_attachment, 0);
		return add_node(a, nullptr, 0);
	}
	void set_attenuator(spatializer_component_node* new_attenuator) override {
		rewire_scope scope(*this);
		spatializer_component_node* old = attenuator;
		if (old) remove_node(old);
		attenuator = new_attenuator;
		if (attenuator) {
			record_node_hold(static_cast<audio_node*>(this), attenuator); // As for the panner.
			if (!place_attenuator(attenuator)) { // Refused: the old one kept, as for the panner.
				last_error_kept kept;
				drop_node_hold(static_cast<audio_node*>(this), attenuator);
				keep_former_component(attenuator);
				release_later(attenuator);
				attenuator = old;
				if (old && !place_attenuator(old)) { // As for the panner.
					keep_former_component(old);
					drop_node_hold(static_cast<audio_node*>(this), old);
					release_later(old);
					attenuator = nullptr;
					current_attenuator_id = -1;
				}
				return;
			}
		}
		if (old) {
			keep_former_component(old);
			drop_node_hold(static_cast<audio_node*>(this), old); // As for the panner.
			release_later(old);
		}
	}
	void set_reverb3d(reverb3d* new_reverb, audio_spatializer_reverb3d_placement placement = postpan) override {
		if (placement != prepan && placement != postpan && placement != postattenuate) { // Another took the attachment out of the chain and never put it back, keeping the reverb3d silent.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		if (new_reverb && new_reverb->get_engine() != get_engine()) { // Another engine's audio thread reads that reverb3d, which two threads can't read at once.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		// Not a reverb3d whose mixer is this one, or goes into it (see mixer_reaches()). Asked before this spatializer's chain lock is taken: mixer_reaches() takes other spatializers' chain locks, one at a time, so a thread holding this one while another, holding one of those, set a reverb3d sending back here deadlocked with it. The topology lock is held through the change.
		std::lock_guard<std::recursive_mutex> topology(g_audio_topology_mutex);
		mixer* owner = get_mixer();
		if (new_reverb && owner && new_reverb != get_reverb3d() && reverb3d_reaches(new_reverb, [owner](mixer* m) { return m == owner; })) {
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		rewire_scope scope(*this);
		if (new_reverb == reverb) {
			if (reverb && placement != reverb_placement) { // Only moved: the same attachment goes to its new place in the chain.
				const audio_spatializer_reverb3d_placement was = reverb_placement;
				reverb_placement = placement;
				if (!position_reverb()) { // Refused, as where the components it would go below take more depth than its old place did: back where it was, rather than the reverb3d dropped with the refused placement read back.
					last_error_kept kept;
					reverb_placement = was;
					if (!position_reverb()) drop_unplaced_reverb();
				}
			}
			return;
		}
		if (!claim_node_hold(static_cast<audio_node*>(this), new_reverb)) { // One whose reverb holds this spatializer at any depth, as a chain it is in (see claim_node_hold()).
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		hold_claim claim{static_cast<audio_node*>(this), new_reverb}; // Dropped unless it becomes the reverb3d.
		audio_node* attachment = new_reverb? new_reverb->create_source_attachment(owner) : nullptr; // First: one that can't be made, or throws, leaves the sound its old reverb, which was let go of before it.
		if (new_reverb && !attachment) return;
		// The old attachment out of the chain before anything else changes, so that a throw there, as on running out of memory, leaves the old reverb as it was, the new attachment let go of.
		if (reverb_attachment) {
			try {
				remove_node(reverb_attachment);
			} catch (...) {
				if (attachment) attachment->release();
				throw;
			}
		}
		// The old one is let go of only once the new one is placed: the depth check follows an attachment's send through its reverb and mixer, so a new one can be refused where the old one fitted, which then lost the old one too.
		reverb3d* old_reverb = reverb;
		audio_node* old_attachment = reverb_attachment;
		const audio_spatializer_reverb3d_placement old_placement = reverb_placement;
		auto let_go_of_old = [&]() {
			if (old_reverb) {
				drop_node_hold(static_cast<audio_node*>(this), old_reverb);
				release_later(old_reverb);
			}
			if (old_attachment) release_later(old_attachment);
		};
		reverb = nullptr;
		reverb_attachment = nullptr;
		reverb_placement = placement; // Also with none, as the placement then reads what the setter gave.
		if (new_reverb) {
			// Kept before it is placed, so that a throw placing it leaves it this spatializer's, let go of as any other, rather than held by nothing.
			new_reverb->duplicate();
			reverb = new_reverb;
			reverb_attachment = attachment;
			claim.kept = true;
			if (attached_mixer) update_reverb_send(new_reverb); // The first send, as at the listener before the mixer gives its parameters, rather than at full volume until the audio thread gets to it.
			bool placed;
			try {
				placed = position_reverb();
			} catch (...) {
				let_go_of_old();
				throw;
			}
			if (!placed) { // Refused: the old one put back where it was, taking the depth it took before.
				last_error_kept kept;
				drop_node_hold(static_cast<audio_node*>(this), new_reverb);
				release_later(new_reverb);
				release_later(attachment);
				reverb = old_reverb;
				reverb_attachment = old_attachment;
				reverb_placement = old_placement;
				if (reverb && !position_reverb()) drop_unplaced_reverb();
				else if (reverb && attached_mixer) update_reverb_send(reverb);
				return;
			}
		}
		let_go_of_old();
	}
	spatializer_component_node* get_panner() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		return panner;
	}
	spatializer_component_node* get_attenuator() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		return attenuator;
	}
	reverb3d* get_reverb3d() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		return reverb;
	}
	audio_node* get_reverb3d_attachment() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		return reverb_attachment;
	}
	audio_spatializer_reverb3d_placement get_reverb3d_placement() const override { return reverb_placement; }
	mixer* get_mixer() const override {
		auto chain_lock = lock_for_audio(chain_mutex);
		if (!chain_lock) return nullptr;
		return attached_mixer;
	}
	// The update on the audio thread reads attached_mixer under the chain lock, which it only tries, so after this it reads no mixer, as for a spatializer the script kept past its mixer.
	void forget_mixer() override {
		rewire_scope scope(*this);
		attached_mixer = nullptr;
		parameters_valid = false;
	}
	void set_panner_by_id(int panner_id) override {
		if (g_audio_panners.find(panner_id) == g_audio_panners.end()) { // An id no panner has, refused as set_sound_default_3d_panner() refuses it: it was kept as the one preferred, read back, while another played.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		rewire_scope scope(*this);
		const int was_preferred = preferred_panner_id;
		const bool was_default = default_panner;
		preferred_panner_id = panner_id;
		default_panner = false;
		spatializer_component_node* new_panner = create_audio_panner(panner_id, this, get_engine());
		const fallback_outcome outcome = new_panner? (install_panner(new_panner, panner_id)? fallback_outcome::installed : fallback_outcome::refused) : set_fallback_panner();
		if (outcome == fallback_outcome::refused) { // As it was, the panner asked for not read back as preferred, nor installed by the sweep once it can be: for a fallback refused too, as for the panner asked for.
			preferred_panner_id = was_preferred;
			default_panner = was_default;
		} else if (outcome == fallback_outcome::none) {
			current_panner_id = -1;
			set_panner(nullptr);
		}
	}
	void set_attenuator_by_id(int attenuator_id) override {
		if (g_audio_attenuators.find(attenuator_id) == g_audio_attenuators.end()) { // As set_panner_by_id().
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return;
		}
		rewire_scope scope(*this);
		const int was_preferred = preferred_attenuator_id;
		const bool was_default = default_attenuator;
		preferred_attenuator_id = attenuator_id;
		default_attenuator = false;
		spatializer_component_node* new_attenuator = create_audio_attenuator(attenuator_id, this, get_engine());
		const fallback_outcome outcome = new_attenuator? (install_attenuator(new_attenuator, attenuator_id)? fallback_outcome::installed : fallback_outcome::refused) : set_fallback_attenuator();
		if (outcome == fallback_outcome::refused) { // As for the panner.
			preferred_attenuator_id = was_preferred;
			default_attenuator = was_default;
		} else if (outcome == fallback_outcome::none) {
			current_attenuator_id = -1;
			set_attenuator(nullptr);
		}
	}
	// What its components are, to put back after a change that added some and was refused for others, as where the graph is too deep for the attenuator after the panner went in: only a component that wasn't there is taken out again, as one replaced in place takes no more depth.
	spatializer_state snapshot() const {
		std::lock_guard<std::recursive_mutex> chain_lock(chain_mutex); // As the components change under it.
		return {panner, attenuator, current_panner_id.load(), current_attenuator_id.load(), preferred_panner_id.load(), preferred_attenuator_id.load(), default_panner.load(), default_attenuator.load()};
	}
	// All or nothing: a component the change added is taken out, and one it replaced in place is put back as one of the old id, which takes no more depth, each with its ids. Put back by id alone, a replaced one kept the new component under the old ids, which the sweeps then compared against. One that can't be made again, as a plugin's out of memory or one another thread disabled meanwhile, or that is refused, as where another thread took the room, leaves the change's component under its own ids, rather than under the old one's. The preference of a component the change didn't replace is put back too, as a step that found none to make, as set_panner_by_id() for a disabled panner, sets only that: kept, the sweep installed the component once enabled, though the change was refused. Run under the chain lock change() holds from the snapshot on, so that no sweep sets ids meanwhile.
	void restore(const spatializer_state& state) {
		rewire_scope scope(*this);
		if (panner != state.panner) {
			spatializer_component_node* p = state.panner && state.current_panner >= 0? create_audio_panner(state.current_panner, this, get_engine()) : nullptr;
			if (p || !state.panner) set_panner(p);
			if (panner == p) {
				current_panner_id = p? state.current_panner : -1;
				preferred_panner_id = state.preferred_panner;
				default_panner = state.default_panner;
			}
		} else {
			preferred_panner_id = state.preferred_panner;
			default_panner = state.default_panner;
		}
		if (attenuator != state.attenuator) {
			spatializer_component_node* a = state.attenuator && state.current_attenuator >= 0? create_audio_attenuator(state.current_attenuator, this, get_engine()) : nullptr;
			if (a || !state.attenuator) set_attenuator(a);
			if (attenuator == a) {
				current_attenuator_id = a? state.current_attenuator : -1;
				preferred_attenuator_id = state.preferred_attenuator;
				default_attenuator = state.default_attenuator;
			}
		} else {
			preferred_attenuator_id = state.preferred_attenuator;
			default_attenuator = state.default_attenuator;
		}
	}
	// A change of components in steps, under the chain lock throughout, so that a sweep on another thread rewires this spatializer neither between the steps nor between the snapshot and the restore: refused where the graph is too deep, it is undone (see restore()).
	void change(const std::function<void(audio_spatializer*)>& f) {
		rewire_scope scope(*this);
		const spatializer_state before = snapshot();
		f(this);
		if (g_soundsystem_last_error != MA_TOO_BIG) return;
		last_error_kept kept;
		restore(before);
	}
	void use_default_components() override {
		rewire_scope scope(*this);
		const int panner_id = sound_get_default_3d_panner(), attenuator_id = sound_get_default_3d_attenuator();
		ma_result refused = MA_SUCCESS; // The first refusal, kept over a later success: the attenuator's attach wrote success over the panner's refusal, reading as positioned with no panner.
		if (panner_id >= 0 && preferred_panner_id < 0) {
			set_panner_by_id(panner_id);
			if (preferred_panner_id == panner_id) default_panner = true; // Only for one that took: set_panner_by_id() puts the old preference back when refused.
			else refused = g_soundsystem_last_error;
		}
		if (attenuator_id >= 0 && preferred_attenuator_id < 0) {
			set_attenuator_by_id(attenuator_id);
			if (preferred_attenuator_id == attenuator_id) default_attenuator = true;
			else if (refused == MA_SUCCESS) refused = g_soundsystem_last_error;
		}
		if (refused != MA_SUCCESS) g_soundsystem_last_error = refused;
	}
	// After set_global_hrtf() changed the defaults.
	void follow_defaults() {
		rewire_scope scope(*this);
		const int panner_id = sound_get_default_3d_panner(), attenuator_id = sound_get_default_3d_attenuator();
		if (default_panner && preferred_panner_id != panner_id) {
			set_panner_by_id(panner_id);
			default_panner = true;
		}
		if (default_attenuator && preferred_attenuator_id != attenuator_id) {
			set_attenuator_by_id(attenuator_id);
			default_attenuator = true;
		}
	}
	int get_current_panner_id() const override { return current_panner_id; }
	int get_current_attenuator_id() const override { return current_attenuator_id; }
	int get_preferred_panner_id() const override { return preferred_panner_id; }
	int get_preferred_attenuator_id() const override { return preferred_attenuator_id; }
	void set_rolloff(float rolloff) override { if (!std::isnan(rolloff)) rolloff_set.store(clamp(rolloff, 0.0f, 100.0f)); } // clamp() passes NaN through, which made every sample NaN.
	float get_rolloff() const override { return rolloff_set.load(); }
	void set_directional_attenuation_factor(float factor) override { if (!std::isnan(factor)) directional_attenuation_factor_set.store(clamp(factor, 0.0f, 100.0f)); } // As set_rolloff().
	float get_directional_attenuation_factor() const override { return directional_attenuation_factor_set.load(); }
	bool get_parameters(audio_spatialization_parameters& params) override {
		if (!parameters_valid) return false;
		params = spatialization_params;
		return true;
	}
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		// On the audio thread, which mustn't wait: while a script thread rewires this spatializer, freeing the reverb or its attachment read below, the parameters keep their last values for this block.
		std::unique_lock<std::recursive_mutex> chain_lock(chain_mutex, std::try_to_lock);
		if (!chain_lock.owns_lock()) return;
		if (attached_mixer && (panner || attenuator || reverb)) {
			parameters_valid = attached_mixer->get_spatialization_parameters(spatialization_params);
			if (parameters_valid) parameters_given = true;
			spatialization_params.rolloff = rolloff_set.load(std::memory_order_relaxed);
			spatialization_params.directional_attenuation_factor = directional_attenuation_factor_set.load(std::memory_order_relaxed);
			if (reverb) update_reverb_send(reverb);
		} else parameters_valid = false;
	}
	void on_panner_enabled_changed(int panner_id, bool enabled) override {
		rewire_scope scope(*this);
		if (enabled) {
			// The preferred panner replaces a fallback; and one asked for while none was enabled takes this one, as set_fallback_panner() would have given it, rather than staying without one.
			if (preferred_panner_id == panner_id && preferred_panner_id != current_panner_id || current_panner_id == -1 && preferred_panner_id >= 0) {
				spatializer_component_node* new_panner = create_audio_panner(panner_id, this, get_engine());
				if (new_panner) install_panner(new_panner, panner_id);
			}
		} else {
			if (current_panner_id == panner_id && set_fallback_panner() == fallback_outcome::none) {
				current_panner_id = -1;
				set_panner(nullptr);
			}
		}
	}
	void on_attenuator_enabled_changed(int attenuator_id, bool enabled) override {
		rewire_scope scope(*this);
		if (enabled) {
			// As for panners.
			if (preferred_attenuator_id == attenuator_id && preferred_attenuator_id != current_attenuator_id || current_attenuator_id == -1 && preferred_attenuator_id >= 0) {
				spatializer_component_node* new_attenuator = create_audio_attenuator(attenuator_id, this, get_engine());
				if (new_attenuator) install_attenuator(new_attenuator, attenuator_id);
			}
		} else {
			if (current_attenuator_id == attenuator_id && set_fallback_attenuator() == fallback_outcome::none) {
				current_attenuator_id = -1;
				set_attenuator(nullptr);
			}
		}
	}
	// A reference unless the last one already went, its destructor then waiting to take it out of g_tracked_spatializers (see sweep_tracked_spatializers()).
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
};
void spatializer_change(audio_spatializer* s, const std::function<void(audio_spatializer*)>& change) {
	if (auto impl = dynamic_cast<audio_spatializer_impl*>(s)) impl->change(change);
	else change(s);
}
audio_spatializer* audio_spatializer::create(mixer* mixer, audio_engine* engine) { return new audio_spatializer_impl(mixer, engine); }
// Rewires each spatializer for a panner or attenuator turned on or off, with a reference taken to each under g_tracked_spatializers_mutex and the rewiring done after it: done under it, a spatializer made or destroyed meanwhile, as by a processing callback placing a sound or letting one go, waited for the whole sweep, 60 ms for 700 spatializers. One whose last reference already went is passed over, its destructor taking it out. The references are let go of by swept.
// flag is the component's enabled flag, already set to enabled: a sweep that throws, as on running out of memory taking the references or rewiring a spatializer, puts it back and then the spatializers, rather than leaving them half swept with the flag changed, which a call asking for it again found unchanged and swept no further.
static void sweep_tracked_spatializers(swept_spatializers &swept, bool panner, int id, bool enabled, std::atomic<bool> &flag) {
	try {
		{
			std::lock_guard<std::mutex> lock(g_tracked_spatializers_mutex);
			swept.taken.reserve(g_tracked_spatializers.size());
			for (audio_spatializer_impl* spatializer : g_tracked_spatializers)
				if (spatializer->duplicate_if_alive()) swept.taken.push_back(spatializer);
		}
		for (audio_spatializer_impl* spatializer : swept.taken) {
			if (panner) spatializer->on_panner_enabled_changed(id, enabled);
			else spatializer->on_attenuator_enabled_changed(id, enabled);
		}
	} catch (...) {
		last_error_kept kept;
		flag = !enabled; // First: a spatializer put back on the component makes it only while it is enabled.
		for (audio_spatializer_impl* spatializer : swept.taken) { // Each one not yet swept already is as it was.
			try {
				if (panner) spatializer->on_panner_enabled_changed(id, !enabled);
				else spatializer->on_attenuator_enabled_changed(id, !enabled);
			} catch (...) {}
		}
		throw;
	}
}
// As the sweeps above, with references to the spatializers taken first. One that can't be rewired, as on running out of memory, is left as it was, and the others still follow.
static void follow_default_components() {
	swept_spatializers swept;
	std::lock_guard<std::mutex> sweep(g_spatializer_sweep_mutex);
	{
		std::lock_guard<std::mutex> lock(g_tracked_spatializers_mutex);
		swept.taken.reserve(g_tracked_spatializers.size());
		for (audio_spatializer_impl* spatializer : g_tracked_spatializers)
			if (spatializer->duplicate_if_alive()) swept.taken.push_back(spatializer);
	}
	std::exception_ptr failed;
	for (audio_spatializer_impl* spatializer : swept.taken) {
		try {
			spatializer->follow_defaults();
		} catch (...) {
			if (!failed) failed = std::current_exception();
		}
	}
	if (failed) std::rethrow_exception(failed);
}
swept_spatializers::~swept_spatializers() {
	for (audio_spatializer_impl* spatializer : taken) spatializer->release();
}

// Components a spatializer let go of while a script may still hold them, by the spatializer they were made for. Such a component goes on panning or attenuating by that spatializer's sound while the spatializer lives, as it always did (ff098a6e made it pass audio through at once), and forgets it when the spatializer goes (see forget_former_components()), rather than reading it freed.
class spatializer_component_node_impl;
static std::mutex g_former_components_mutex;
static std::unordered_map<const audio_spatializer*, std::vector<spatializer_component_node_impl*>> g_former_components;
class spatializer_component_node_impl : public effect_node_impl, public virtual spatializer_component_node {
	audio_spatializer* spatializer;
	mutable std::mutex spatializer_mutex; // Over the pointer and its use: the audio thread only tries it, passing the block through while the spatializer is being forgotten.
protected:
	// The parameters to process a block by, false to pass it through: no spatializer, or one with no sound.
	bool spatial_parameters(audio_spatialization_parameters &params) {
		std::unique_lock<std::mutex> lock(spatializer_mutex, std::try_to_lock);
		return lock && spatializer && spatializer->get_parameters(params);
	}
public:
	spatializer_component_node_impl(audio_spatializer* spatializer, audio_engine* e, unsigned int input_channels = 0, unsigned int output_channels = 0, unsigned int input_bus_count = 1, unsigned int output_bus_count = 1, unsigned int flags = MA_NODE_FLAG_CONTINUOUS_PROCESSING) : effect_node_impl(e, input_channels, output_channels, input_bus_count, output_bus_count, flags), spatializer(spatializer) {
		if (!spatializer) throw std::invalid_argument("spatializer cannot be null");
	}
	~spatializer_component_node_impl() {
		std::lock_guard<std::mutex> lock(g_former_components_mutex);
		auto it = g_former_components.find(spatializer); // Under that lock, the spatializer can't forget this meanwhile; one that went already forgot it and left no entry.
		if (it == g_former_components.end()) return;
		it->second.erase(std::remove(it->second.begin(), it->second.end(), this), it->second.end());
		if (it->second.empty()) g_former_components.erase(it);
	}
	audio_spatializer* get_spatializer() const override {
		std::lock_guard<std::mutex> lock(spatializer_mutex);
		return spatializer;
	}
	void forget_spatializer() override {
		std::lock_guard<std::mutex> lock(spatializer_mutex);
		spatializer = nullptr;
	}
	// Let go of by its spatializer while a script may hold it: it keeps working by that spatializer until the spatializer goes. Out of memory recording it, it forgets the spatializer at once instead, as it did since ff098a6e.
	void keep_working_after_release() {
		std::lock_guard<std::mutex> lock(g_former_components_mutex);
		const audio_spatializer* s = get_spatializer();
		if (!s) return;
		try {
			std::vector<spatializer_component_node_impl*> &formers = g_former_components[s];
			if (std::find(formers.begin(), formers.end(), this) == formers.end()) formers.push_back(this);
		} catch (...) {
			forget_spatializer();
		}
	}
};
// Called as a spatializer goes: each component it let go of forgets it, waiting for a block being processed with it to finish.
void forget_former_components(const audio_spatializer* s) {
	std::lock_guard<std::mutex> lock(g_former_components_mutex);
	auto it = g_former_components.find(s);
	if (it == g_former_components.end()) return;
	for (spatializer_component_node_impl* component : it->second) component->forget_spatializer();
	g_former_components.erase(it);
}
static void keep_former_component(spatializer_component_node* component) {
	if (auto impl = dynamic_cast<spatializer_component_node_impl*>(component)) impl->keep_working_after_release();
	else component->forget_spatializer();
}

// The volume applied, ramped to each new one over the frames MiniAudio's spatializer smooths its gain over, as MiniAudio did the cones' when it applied them, rather than stepping at each block. Not with ma_gainer, whose stereo path in MiniAudio 0.11.25 advances its ramp once every two frames while counting each, so a block covered half its ramp and the next began with a step. Only the audio thread uses these.
struct gain_ramp {
	ma_uint32 channels, frames, position = 0;
	float from = 0, to = 0;
	bool started = false;
	gain_ramp(audio_engine* e) : channels(e->get_channels()), frames(e->get_ma_engine()->gainSmoothTimeInFrames) {}
	float volume() const { return position >= frames? to : from + (to - from) * ((float)position / frames); }
	bool at(float volume) const { return started && to == volume && position >= frames; }
	void apply(const float* in, float* out, ma_uint32 count, float new_volume) {
		if (!started) { // The first volume at once, as for a sound starting.
			from = to = new_volume;
			position = frames;
			started = true;
		} else if (new_volume != to) {
			from = volume();
			to = new_volume;
			position = 0;
		}
		for (ma_uint32 frame = 0; frame < count; frame++) {
			const float gain = volume();
			if (position < frames) position++;
			for (ma_uint32 channel = 0; channel < channels; channel++) out[frame * channels + channel] = in[frame * channels + channel] * gain;
		}
	}
};
class plugin_spatializer_component_impl : public spatializer_component_node_impl {
	unique_ptr<audio_plugin_spatializer_component_interface> impl;
	gain_ramp cones;
	bool attenuates = false; // Set before the component is attached.
public:
	plugin_spatializer_component_impl(audio_plugin_spatializer_component_interface* impl, audio_spatializer* spatializer, audio_engine* e, unsigned int input_channels, unsigned int output_channels) : spatializer_component_node_impl(spatializer, e, input_channels, output_channels), impl(impl), cones(e) {}
	~plugin_spatializer_component_impl() { destroy_node(); }
	void apply_cones() override { attenuates = true; }
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		audio_spatialization_parameters params;
		if (impl && spatial_parameters(params)) {
			impl->process(params, frames_in, frame_count_in, frames_out, frame_count_out);
			if (attenuates) {
				// The cones' gain as the built-in attenuators combine it (see volume_with_cones()): with the distance's volume, clamped to min_volume and max_volume once. The plugin applied its attenuation function's volume, which is clamped alone, so the gain given here is what turns that into the combined one: multiplied after the clamp, a cone took the volume below min_volume, and past max_volume it wasn't held under it, unlike the built-in attenuators the plugin's stands in for.
				audio_spatialization_parameters unclamped = params;
				unclamped.min_volume = 0;
				unclamped.max_volume = INFINITY;
				const float applied = get_audio_attenuation(params.attenuator, params, params.listener_distance);
				const float combined = clamp_volume(get_audio_attenuation(params.attenuator, unclamped, params.listener_distance) * params.cone_volume, params.min_volume, params.max_volume);
				const float factor = applied > 0 && std::isfinite(combined / applied)? combined / applied : params.cone_volume;
				if (!(cones.at(1) && factor == 1)) cones.apply(frames_out[0], frames_out[0], min(*frame_count_in, *frame_count_out), factor);
			}
		} else ma_copy_pcm_frames(frames_out[0], frames_in[0], min(*frame_count_in, *frame_count_out), ma_format_f32, get_engine()->get_channels());
	}
};
spatializer_component_node* create_plugin_spatializer_component(audio_plugin_spatializer_component_interface* impl, audio_spatializer* spatializer, audio_engine* engine, unsigned int input_channels, unsigned int output_channels) {
	if (!impl) return nullptr;
	const unsigned int channels = engine? engine->get_channels() : 0;
	if (!channels || input_channels && input_channels != channels || output_channels && output_channels != channels) { // As HRTF's two ears on an engine that isn't stereo: the next node couldn't take its output, so that the sound was attached to nothing, rather than positioned by another panner.
		delete impl;
		return nullptr;
	}
	try {
		return new plugin_spatializer_component_impl(impl, spatializer, engine, input_channels, output_channels);
	} catch (std::exception&) {
		delete impl;
		return nullptr;
	}
}

class basic_panner_impl : public spatializer_component_node_impl, public virtual basic_panner {
	ma_panner panner;
public:
	// In and out at the engine's channel count, which the next node takes: MiniAudio's panner pans stereo and passes other channel counts through, where a fixed stereo output left the sound attached to nothing on any other engine.
	basic_panner_impl(audio_spatializer* spatializer, audio_engine* e) : spatializer_component_node_impl(spatializer, e, 0, 0) {
		ma_panner_config panner_config = ma_panner_config_init(ma_format_f32, get_engine()->get_channels());
		if (ma_panner_init(&panner_config, &panner) != MA_SUCCESS) throw std::runtime_error("Failed to initialize panner");
	}
	~basic_panner_impl() { destroy_node(); }
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		ma_uint32 frameCount = *frame_count_out;
		audio_spatialization_parameters params;
		if (!spatial_parameters(params)) goto fail;
		ma_panner_set_pan(&panner, pan_db_to_linear(pan_amount((params.listener_direction_x * params.listener_distance) * params.directional_attenuation_factor * 1.75)));
		if (frameCount > *frame_count_in) frameCount = *frame_count_in;
		ma_panner_process_pcm_frames(&panner, frames_out[0], frames_in[0], frameCount);
		return;
		fail:
			ma_copy_pcm_frames(frames_out[0], frames_in[0], *frame_count_in, ma_format_f32, get_engine()->get_channels());
	}
};
spatializer_component_node* basic_panner::create(audio_spatializer* spatializer, audio_engine* engine) { return new basic_panner_impl(spatializer, engine); }

// Whether a component processing every block, as spatializer components do so that their tails play out (see spatializer_component_node_impl), can rest: its input silent for longer than its tail, after which it writes silence instead of working on it. A stopped sound positioned with HRTF otherwise cost its convolution, its delay lines and its filters every block, a few hundred of them a whole core. The effect is reset as it starts resting, its state then silence as processing it would have left it.
class silent_input_rest {
	unsigned long long silent_frames = 0;
	const unsigned long long tail_frames;
	bool resting = false;
public:
	explicit silent_input_rest(unsigned int sample_rate) : tail_frames(sample_rate / 10) {} // A tenth of a second, far past the HRTF's few milliseconds of impulse, delay and crossfade and the air absorption's filters, and their parameter fades, which the reset then lets take the next parameters at once, as they would have reached them.
	// True if this block of input is silence and the component rests through it, its output silenced here; reset is called as it starts resting.
	template <class F> bool rest(const float* in, float* out, unsigned int frames, unsigned int channels, F reset) {
		const size_t samples = (size_t)frames * channels;
		for (size_t i = 0; i < samples; i++) {
			if (in[i] != 0.0f) {
				silent_frames = 0;
				resting = false;
				return false;
			}
		}
		if (!resting) {
			silent_frames += frames;
			if (silent_frames < tail_frames) return false;
			reset();
			resting = true;
		}
		memset(out, 0, samples * sizeof(float));
		return true;
	}
};
class hrtf_panner_impl : public spatializer_component_node_impl, public virtual hrtf_panner {
	microsynthiser::hrtf_effect hrtf;
	silent_input_rest silence;
public:
	hrtf_panner_impl(audio_spatializer* spatializer, audio_engine* e) : spatializer_component_node_impl(spatializer, e, 0, 2), hrtf(e->get_sample_rate()), silence(e->get_sample_rate()) {
		microsynthiser::distance_params no_attenuation; // The attenuator attenuates.
		no_attenuation.model = microsynthiser::distance_model::none;
		hrtf.set_distance_params(no_attenuation);
	}
	~hrtf_panner_impl() { destroy_node(); }
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		const unsigned int frames = min(*frame_count_in, *frame_count_out), channels = get_engine()->get_channels();
		if (silence.rest(frames_in[0], frames_out[0], frames, channels, [this] { hrtf.reset(); })) return;
		audio_spatialization_parameters params;
		if (!spatial_parameters(params)) {
			ma_copy_pcm_frames(frames_out[0], frames_in[0], frames, ma_format_f32, channels);
			return;
		}
		// The direction is listener relative with x right, y up and z behind, microsynthiser's has y ahead and z up. One that isn't finite, as positions near the float's limit made, is kept from it, whose impulses, and all it plays, were NaN from it.
		if (std::isfinite(params.listener_direction_x) && std::isfinite(params.listener_direction_y) && std::isfinite(params.listener_direction_z)) hrtf.set_position({params.listener_direction_x, -params.listener_direction_z, params.listener_direction_y});
		const float fully_spatialized_distance = 5.0f; // Within this distance a sound is increasingly unpositioned, so that sounds at the listener's position aren't snapped to one direction. Like Steam Audio this narrows the difference between the ears rather than mixing in the unpositioned sound, which would make nearby sounds seem centered.
		hrtf.set_spatial_blend(clamp(params.listener_distance * params.directional_attenuation_factor / fully_spatialized_distance, 0.0f, 1.0f)); // A NaN, as an infinite distance times a factor of 0, is unpositioned.
		hrtf.process_stereo(frames_in[0], frames_out[0], frames); // Stereo only, as create() makes the panner for a stereo engine alone: the other channel counts' downmix, never reached, allocated on the audio thread.
	}
};
// HRTF renders two ears, so an engine of another channel count, which couldn't take its output, gets none, and the spatializer falls back to another panner.
spatializer_component_node* hrtf_panner::create(audio_spatializer* spatializer, audio_engine* engine) {
	if (!engine || engine->get_channels() != 2) return nullptr;
	return new hrtf_panner_impl(spatializer, engine);
}

// NVGT's distance curve, shared by its attenuators so that a sound sounds about as loud at a distance whichever is in use: 1.75 decibels per unit of distance beyond the minimum distance for a rolloff of 1, faded smoothly to silence at the maximum distance. Audio games rarely treat a unit of distance as a meter, as a step is often a whole unit, so the default rolloff of 0.375 and maximum distance of 50 keep a sound at just under half volume 10 units away and a fifth 20 units away, almost inaudible beyond 40.
// The distance's volume, before the clamping that the attenuators make with the cones' (see volume_with_cones()), once. Within the minimum distance a sound is at full volume, the fade starting there too. A negative min_distance counts as 0, which it added to every distance. A max_distance at or below min_distance counts as it, the floor winning as for volumes, so that a sound within it plays rather than no distance being within the range.
static float distance_volume(const audio_spatialization_parameters& params, float distance) {
	const float nearest = params.min_distance > 0 ? params.min_distance : 0.0f;
	if (params.max_distance <= nearest) return distance <= nearest ? 1.0f : 0.0f;
	if (!(distance < params.max_distance)) return 0.0f;
	const float beyond = distance > nearest ? distance - nearest : 0.0f, fade = beyond / (params.max_distance - nearest);
	return ma_volume_db_to_linear(-beyond * params.rolloff * 1.75f) * (1.0f - fade * fade);
}
// An attenuator applying a distance curve, which is also registered so that others can attenuate a sound over other distances the same way.
template <class base, spatializer_attenuation_function curve> class curve_attenuator_impl : public spatializer_component_node_impl, public virtual base {
protected:
	gain_ramp ramp;
public:
	curve_attenuator_impl(audio_spatializer* spatializer, audio_engine* e) : spatializer_component_node_impl(spatializer, e), ramp(e) {}
	~curve_attenuator_impl() {
		destroy_node();
	}
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		const ma_uint32 frames = min(*frame_count_out, *frame_count_in);
		audio_spatialization_parameters params;
		if (spatial_parameters(params)) ramp.apply(frames_in[0], frames_out[0], frames, volume_with_cones(curve(params, params.listener_distance), params));
		else ma_copy_pcm_frames(frames_out[0], frames_in[0], frames, ma_format_f32, get_engine()->get_channels());
	}
};
float basic_attenuator::attenuation(const audio_spatialization_parameters& params, float distance) { return clamp_volume(distance_volume(params, distance), params.min_volume, params.max_volume); }
spatializer_component_node* basic_attenuator::create(audio_spatializer* spatializer, audio_engine* engine) { return new curve_attenuator_impl<basic_attenuator, distance_volume>(spatializer, engine); }
float hrtf_attenuator::attenuation(const audio_spatialization_parameters& params, float distance) { return basic_attenuator::attenuation(params, distance); } // NVGT's distance curve, as physical models such as Synthizer's inverse distance fall off far too quickly for audio games.
// NVGT's distance curve followed by Steam Audio's air absorption, which dulls distant sounds so that they sound far away rather than only quiet. As with the nvgt_phonon plugin's attenuator, a unit of distance is taken to be about 0.3 meters for air absorption, as audio games rarely treat a unit as a meter.
class hrtf_attenuator_impl : public curve_attenuator_impl<hrtf_attenuator, distance_volume> {
	microsynthiser::air_absorption_effect air;
	static constexpr float meters_per_unit = 0.3f;
	silent_input_rest silence;
	float air_distance = -1; // The distance last given to the air, which designs its filters again and crossfades to them on every change: given on every block, as it was, it did so on every block for a distance that hadn't moved.
public:
	hrtf_attenuator_impl(audio_spatializer* spatializer, audio_engine* e) : curve_attenuator_impl(spatializer, e), air(e->get_sample_rate(), e->get_channels()), silence(e->get_sample_rate()) {
		air.set_keep_level(true); // The distance curve makes the sound quieter, the air only duller: with the air's own overall loss on top, a sound fell below its min_gain far away, to silence past about 1.7 million units of distance.
	}
	~hrtf_attenuator_impl() { destroy_node(); } // Before air is destroyed, so the audio thread can't be using it.
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override {
		if (silence.rest(frames_in[0], frames_out[0], min(*frame_count_in, *frame_count_out), get_engine()->get_channels(), [this] {
			air.reset();
			air_distance = -1;
			ramp.started = false; // The volume taken at once when audio comes again, as for a sound starting: ramped from the one it rested at, a sound that moved away meanwhile began a few milliseconds at its old volume.
		})) return;
		curve_attenuator_impl::process(frames_in, frame_count_in, frames_out, frame_count_out);
		audio_spatialization_parameters params;
		if (!spatial_parameters(params)) return;
		const float farthest = params.max_distance > params.min_distance ? params.max_distance : params.min_distance; // Past which the distance attenuates no more, rather than darkening on for good where min_gain keeps the sound heard.
		const float distance = (params.listener_distance < farthest ? params.listener_distance : farthest) * meters_per_unit;
		if (distance != air_distance) {
			air_distance = distance;
			air.set_distance(distance);
		}
		air.process(frames_out[0], frames_out[0], min(*frame_count_in, *frame_count_out));
	}
};
spatializer_component_node* hrtf_attenuator::create(audio_spatializer* spatializer, audio_engine* engine) { return new hrtf_attenuator_impl(spatializer, engine); }


