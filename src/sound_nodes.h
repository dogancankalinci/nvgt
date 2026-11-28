/* sound_nodes.h - audio nodes header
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

#include <functional>
#include <map>
#include <cmath>
#include <exception>
#include <angelscript.h> // asAtomic
#include <unordered_map>
#include <unordered_set>
#include <atomic>
#include <vector>
#include <mutex>
#include <thread> // std::this_thread::yield in lock_for_audio; MSVC brought it in through another header, gcc and clang don't
#include "sound.h"

// The loudest gain a volume sets, +100 dB: louder, a few gains in a row took samples past what a float holds, to infinity and then NaN, which a filter after them kept for good, as with a volume that isn't finite.
constexpr float max_volume_gain = 100000.0f;

// miniaudio's node graph is lock-free for the audio thread that reads it, but its attach/detach mutations assume a single writer. Script threads create and destroy sounds and mixers concurrently, each of which attaches to and detaches from the engine endpoint, so the mutations are serialised here. Recursive because a chain's set_endpoint attaches through its last node.
extern std::recursive_mutex g_node_graph_mutex;
// A group of an engine through which a node of another sample rate goes into one of its nodes, resampled from that rate to the engine's (see audio_node_impl::attach_output_bus()). Made unattached, of the given channels in and out, under the graph lock, as it is let go of.
ma_sound* rate_bridge_create(audio_engine* engine, unsigned int channels, unsigned int sample_rate);
void rate_bridge_destroy(ma_sound* bridge);
bool engine_read_by_script(const audio_engine* e); // Under the graph lock: whether a script thread is reading this no-device engine (see audio_engine_impl::read_script()).
// A chain's endpoint, first or last node, or the node at an index, with a reference the caller lets go of, taken under the chain's lock, which the nodes are let go of after: a script's `@+` handle took its reference once the call had returned, after another thread's remove_node() could free the node.
enum chain_node_which { chain_node_endpoint, chain_node_first, chain_node_last, chain_node_at };
audio_node* audio_node_chain_acquire(audio_node_chain* chain, chain_node_which which, unsigned int index);
// The references nodes hold to one another outside the graph (see claim_node_hold()), which audio_node_impl::reaches_node() follows with the attachments: appended to out under node_holds_lock(), which is taken after the graph lock and with nothing taken under it.
std::unique_lock<std::mutex> node_holds_lock();
void append_node_holds(const audio_node* n, std::vector<audio_node*>& out);
// The most MiniAudio nodes a path from a sound to the end of the graph may run through: the graph is read recursively, a few kilobytes of stack for each, so that nesting mixers or effects without a bound overflowed the stack of the thread reading it, the device's or a script thread's, and ended the process, at about 120 nested mixers or 250 effects on Windows' 1 megabyte stacks and half that on the 512 kilobytes of Apple's audio threads.
constexpr unsigned int max_graph_depth = 64;
// How long the longest path through an attachment from source into destination would be, in MiniAudio nodes; more than max_graph_depth once it is too long, under g_node_graph_mutex, as attachments change.
unsigned int graph_depth_through(ma_node* source, ma_node* destination);
class audio_node_impl : public virtual audio_node {
public:
	// The script's calls on this node, one thread at a time (see api_call() in sound.cpp): a sound's close(), loads and open() free and replace the MiniAudio sound and what every other call reads of it, its first spatializer, effects chain and data source wrapper are made on first use, a filter's setters reinitialise it, and an encoder's pull session is opened and read, so that two threads using one node at once crashed it, or gave it two of what it makes. MiniAudio's audio thread doesn't take it.
	std::recursive_mutex api_mutex; // Polled on an audio thread (see lock_node_api()), not a timed mutex, whose try_lock() MSVC makes take an internal mutex a script thread can hold.
protected:
	ma_node_base* node; // Must be set by subclasses
	audio_engine *engine;
	int refcount;
	std::vector<audio_node*> output_connections; // Owns a reference to whatever each output bus is currently attached to, so an attached node can't be freed out from under the graph.
	// For each output bus going into a node of another sample rate, the group of the destination's engine it goes through (see attach_output_bus()), under the graph lock.
	std::vector<ma_sound*> rate_bridges;
	// The sample rate this node's output runs at, 0 for its engine's: an engine's own, mixed into another, and a data source's, whose node gives the source's frames as they are.
	virtual unsigned int output_sample_rate() const { return is_engine()? (unsigned int)engine->get_sample_rate() : 0; }
	// Lets go of the group an output bus went through, under the graph lock.
	void drop_rate_bridge(unsigned int bus) {
		if (bus >= rate_bridges.size() || !rate_bridges[bus]) return;
		rate_bridge_destroy(rate_bridges[bus]);
		rate_bridges[bus] = nullptr;
	}
	// Each of a destination's engine, which may go once that destination is let go of, so before.
	void drop_rate_bridges() {
		for (unsigned int bus = 0; bus < rate_bridges.size(); bus++) drop_rate_bridge(bus);
	}
public:
	audio_node_impl(ma_node_base *node, audio_engine *engine) : audio_node(), node(node), engine(engine), refcount(1) {
		// A node of a given engine, such as one of the script's engines without a device, needs only what every engine needs; one without an engine goes on the default engine, which init_sound() builds.
		if (!(engine? init_sound_context() : init_sound())) throw std::runtime_error("sound system was not initialized");
		if (!engine) this->engine = acquire_default_engine(); // With the reference this node keeps already taken.
		// Defense in depth: without an engine there is nothing to attach to, and the duplicate() below would dereference null. uninit_sound() can also leave g_audio_engine cleared behind us.
		if (!this->engine) throw std::runtime_error("no audio engine available");
		if (engine && !is_engine()) this->engine->duplicate();
	}
	~audio_node_impl() {
		last_error_kept kept;
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex);
			drop_rate_bridges();
		}
		for (audio_node *n : output_connections) if (n) n->release();
		if (engine && !is_engine()) engine->release();
	}
	// Whether this node is its engine, which holds no reference on itself. Compared through audio_node, the base both share: a dynamic_cast of the engine to this class gives null while the engine's own constructor is still running this one, so every engine took a reference on itself and was never destroyed.
	bool is_engine() const { return static_cast<const audio_node*>(engine) == static_cast<const audio_node*>(this); }
	void duplicate() { asAtomicInc(refcount); }
	void release() {
		if (asAtomicDec(refcount) < 1)
			delete this;
	}
	audio_engine *get_engine() const { return engine; }
	ma_node_base *get_ma_node() { return node; }
	// What an output bus goes into, with a reference the caller lets go of, or null.
	audio_node* acquire_output_destination(unsigned int bus) const {
		std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Which output_connections change under.
		audio_node* destination = bus < output_connections.size()? output_connections[bus] : nullptr;
		if (destination) destination->duplicate();
		return destination;
	}
	unsigned int get_input_bus_count() { return node ? ma_node_get_input_bus_count(node) : 0; }
	unsigned int get_output_bus_count() { return node ? ma_node_get_output_bus_count(node) : 0; }
	unsigned int get_input_channels(unsigned int bus) { return node ? ma_node_get_input_channels(node, bus) : 0; }
	unsigned int get_output_channels(unsigned int bus) { return node ? ma_node_get_output_channels(node, bus) : 0; }
	// Whether this node's output goes anywhere, which then reads it on that engine's audio thread.
	bool output_attached() const {
		std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Which output_connections change under.
		for (audio_node *n : output_connections) if (n) return true;
		return false;
	}
	// Whether an engine is this node's engine, or is mixed into it through engines attached into one another.
	bool feeds_engine(audio_engine *target) const {
		std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); // Which output_connections change under.
		for (int depth = 0; target && depth < 64; depth++) {
			if (target == engine) return true;
			auto target_node = dynamic_cast<const audio_node_impl*>(target);
			audio_node *next = target_node && !target_node->output_connections.empty()? target_node->output_connections[0] : nullptr;
			target = next? next->get_engine() : nullptr;
		}
		return false;
	}
	// The node this one was attached to is let go of after the graph lock: letting go can destroy it, and a destructor, such as a spatializer's, takes locks that are taken before the graph lock elsewhere.
	// Whether from is to, or reaches to through attachments or the references nodes hold to one another outside the graph (see claim_node_hold()): a chain's endpoint attached back into the chain by hand, once a node of it was detached, closed a loop of references neither check saw alone. Under g_node_graph_mutex, which attachments change under; the holds are followed under their own lock throughout, so that a node reached through one, which its holder lets go of only after dropping the hold, stays alive meanwhile.
	static bool reaches_node(audio_node* from, const audio_node* to) {
		std::unique_lock<std::mutex> holds = node_holds_lock();
		std::vector<audio_node*> todo{from};
		std::unordered_set<audio_node*> seen;
		while (!todo.empty()) {
			audio_node* n = todo.back();
			todo.pop_back();
			if (n == to) return true;
			if (!n || !seen.insert(n).second) continue;
			append_node_holds(n, todo);
			if (audio_node_impl* impl = dynamic_cast<audio_node_impl*>(n)) todo.insert(todo.end(), impl->output_connections.begin(), impl->output_connections.end());
		}
		return false;
	}
	bool attach_output_bus(unsigned int output_bus, audio_node *destination, unsigned int destination_input_bus) {
		if (!node) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // A node gone, as a closed sound's, which said nothing.
		if (!destination) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As a chain's refusal says, which said nothing here.
		unsigned int from = output_sample_rate(), to = destination->get_engine()? (unsigned int)destination->get_engine()->get_sample_rate() : 0; // Before the graph lock, so that no lock a subclass may read its rate under is taken inside it.
		audio_node *previous = nullptr;
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); 
			// Checked under the graph lock the attach is made under, which feeds_engine() takes too, so that two threads mixing two no-device engines into each other at once can't both pass it before either attached. Only into this node's own engine, whose audio thread alone reads its graph: a node read by two engines' threads at once crashes. An engine itself is the exception, as a no-device engine is mixed into another through its own node, which only that other engine's thread then reads; an engine with a device would be read by its own device thread too, and one fed back into itself, directly or through other engines, would read itself without end.
			if (is_engine()? !(engine->get_flags() & audio_engine::NO_DEVICE) || feeds_engine(destination->get_engine()) : destination->get_engine() != engine) {
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return false;
			}
			if (is_engine() && engine_read_by_script(engine)) { // A script thread reads it now, which mixed into another engine its audio thread would read too.
				g_soundsystem_last_error = MA_BUSY;
				return false;
			}
			// Nor into itself, or into a node whose output reaches this one, as a chain's endpoint set to the chain or one of its own nodes: each attachment holds the node it goes into, so the loop kept every node on it, and their engine with its device, alive for good.
			if (reaches_node(destination, this)) {
				g_soundsystem_last_error = MA_INVALID_ARGS;
				return false;
			}
			// Nor into a graph it would make too deep to read, a rate bridge counted too (see max_graph_depth).
			if (graph_depth_through(node, destination->get_ma_node()) + (from && to && from != to ? 1 : 0) > max_graph_depth) {
				g_soundsystem_last_error = MA_TOO_BIG;
				return false;
			}
			// A node's output is read at the rate of the graph it goes into, which doesn't resample, so one of another rate, as a no-device engine of its own rate mixed into another or a decoder's node at its file's rate, played at the ratio of the two rates, too fast or slow and out of tune. It goes through a group of the destination's engine instead, which resamples it from its rate.
			ma_node* target = destination->get_ma_node();
			unsigned int target_bus = destination_input_bus;
			// Room for the bus's records before MiniAudio attaches it, for a bus the node has, which MiniAudio refuses otherwise: made after, running out of memory left the node attached with no reference held on its destination and its records saying it wasn't, a data source then sought while the audio thread read it.
			if (output_bus < ma_node_get_output_bus_count(node)) {
				if (output_bus >= output_connections.size()) output_connections.resize(output_bus + 1, nullptr);
				if (output_bus >= rate_bridges.size()) rate_bridges.resize(output_bus + 1, nullptr);
			}
			ma_sound* bridge = nullptr;
			if (from && to && from != to) {
				// Of the node's own channels in and out, so that one whose channels differ from the destination's is still refused, as straight into it.
				if (!(bridge = rate_bridge_create(destination->get_engine(), ma_node_get_output_channels(node, output_bus), from))) return false;
				if ((g_soundsystem_last_error = ma_node_attach_output_bus(bridge, 0, target, target_bus)) != MA_SUCCESS) {
					rate_bridge_destroy(bridge);
					return false;
				}
				target = bridge;
				target_bus = 0;
			}
			if ((g_soundsystem_last_error = ma_node_attach_output_bus(node, output_bus, target, target_bus)) != MA_SUCCESS) {
				if (bridge) rate_bridge_destroy(bridge);
				return false;
			}
			drop_rate_bridge(output_bus); // The one this bus went through before, left without input by the attach.
			rate_bridges[output_bus] = bridge;
			previous = output_connections[output_bus];
			output_connections[output_bus] = destination;
			destination->duplicate();
		}
		if (previous) previous->release();
		return true;
	}
	bool detach_output_bus(unsigned int bus) {
		if (!node) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		audio_node *previous = nullptr;
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); 
			if ((g_soundsystem_last_error = ma_node_detach_output_bus(node, bus)) != MA_SUCCESS) return false;
			drop_rate_bridge(bus);
			if (bus < output_connections.size()) {
				previous = output_connections[bus];
				output_connections[bus] = nullptr;
			}
		}
		if (previous) previous->release();
		return true;
	}
	bool detach_all_output_buses() {
		if (!node) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		std::vector<audio_node*> previous;
		{
			std::lock_guard<std::recursive_mutex> graph_lock(g_node_graph_mutex); 
			if ((g_soundsystem_last_error = ma_node_detach_all_output_buses(node)) != MA_SUCCESS) return false;
			drop_rate_bridges();
			for (audio_node *&n : output_connections) {
				if (n) previous.push_back(n);
				n = nullptr;
			}
		}
		for (audio_node *n : previous) n->release();
		return true;
	}
	bool set_output_bus_volume(unsigned int bus, float volume) {
		if (!node) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; // A node gone, which said nothing, as attach_output_bus() says.
		if (!std::isfinite(volume) || std::fabs(volume) > max_volume_gain || volume < 0) { // A NaN or infinite volume made every sample the bus fed NaN, as one past max_volume_gain could; MiniAudio takes a negative one as 0, which then read back as 0 though it was set.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return false;
		}
		return (g_soundsystem_last_error = ma_node_set_output_bus_volume(node, bus, volume)) == MA_SUCCESS;
	}
	float get_output_bus_volume(unsigned int bus) {
		if (!node) { // Nothing loaded: as the setter refuses it, rather than reading as a silenced bus.
			g_soundsystem_last_error = MA_INVALID_OPERATION;
			return std::numeric_limits<float>::quiet_NaN();
		}
		if (bus >= ma_node_get_output_bus_count(node)) { // MiniAudio's 0 for a bus the node lacks, which the setter refuses, read as a silenced bus.
			g_soundsystem_last_error = MA_INVALID_ARGS;
			return std::numeric_limits<float>::quiet_NaN();
		}
		return ma_node_get_output_bus_volume(node, bus);
	}
	bool set_state(ma_node_state state) {
		if (!node) return (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS;
		if (state != ma_node_state_started && state != ma_node_state_stopped) return (g_soundsystem_last_error = MA_INVALID_ARGS) == MA_SUCCESS; // As set_state_time() refuses it: MiniAudio kept any value, which it then took as started.
		return (g_soundsystem_last_error = ma_node_set_state(node, state)) == MA_SUCCESS;
	}
	ma_node_state get_state() { return node ? ma_node_get_state(node) : ma_node_state_stopped; }
	bool set_state_time(ma_node_state state, unsigned long long time) { return node ? (g_soundsystem_last_error = ma_node_set_state_time(node, state, time)) == MA_SUCCESS : (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; }
	unsigned long long get_state_time(ma_node_state state) { return node ? ma_node_get_state_time(node, state) : 0; } // As MiniAudio gives for no node, rather than a state, which read as frame 1.
	ma_node_state get_state_by_time(unsigned long long global_time) { return node ? ma_node_get_state_by_time(node, global_time) : ma_node_state_stopped; }
	ma_node_state get_state_by_time_range(unsigned long long global_time_begin, unsigned long long global_time_end) { return node ? ma_node_get_state_by_time_range(node, global_time_begin, global_time_end) : ma_node_state_stopped; }
	unsigned long long get_time() const { return node ? ma_node_get_time(node) : 0; }
	bool set_time(unsigned long long local_time) { return node ? (g_soundsystem_last_error = ma_node_set_time(node, local_time)) == MA_SUCCESS : (g_soundsystem_last_error = MA_INVALID_OPERATION) == MA_SUCCESS; }
};
typedef struct {
	ma_node_base base;
	effect_node* node;
} ma_effect_node;
class effect_node_impl : public audio_node_impl, public virtual effect_node {
	ma_node_vtable vtable;
	public:
	std::unique_ptr<ma_effect_node> n;
	effect_node_impl(audio_engine* e, ma_uint8 input_channel_count, ma_uint8 output_channel_count, ma_uint8 input_bus_count, ma_uint8 output_bus_count, unsigned int flags);
	~effect_node_impl();
	void destroy_node();
	void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) override;
	unsigned int required_input_frame_count(unsigned int output_frame_count) const override;
};

class passthrough_node : public virtual audio_node {
	public:
	static passthrough_node* create(audio_engine* engine);
};

// When nodes are added or removed from a node_chain, they are automatically reattached as needed.
class audio_node_chain : public virtual passthrough_node {
public:
	virtual bool attach_output_bus(unsigned int bus_index, audio_node* node, unsigned int input_bus_index) override = 0;
	virtual bool detach_output_bus(unsigned int bus_index) override = 0;
	virtual bool detach_all_output_buses() override = 0;
	virtual bool add_node(audio_node* node, audio_node* after = nullptr, unsigned int input_bus_index = 0) = 0; // input_bus_index is the new node's input bus that the node before it feeds; the chain keeps it through later changes.
	virtual bool add_node_at(audio_node* node, int after = -1, unsigned int input_bus_index = 0) = 0;
	virtual bool remove_node(audio_node* node) = 0;
	virtual bool remove_node_at(unsigned int index) = 0;
	virtual bool clear(bool detach_nodes = true) = 0;
	virtual void set_endpoint(audio_node* endpoint, unsigned int input_bus_index = 0) = 0;
	virtual audio_node* get_endpoint() const = 0;
	virtual audio_node* first() const = 0;
	virtual audio_node* last() const = 0;
	virtual audio_node* operator[](unsigned int index) const = 0;
	virtual int index_of(audio_node* node) const = 0;
	virtual unsigned int get_node_count() const = 0;
	virtual bool append_node(audio_node* node, unsigned int input_bus_index = 0) = 0; // After the last node, found and added to in one step, where first asking for last() left room for another thread to change the chain between.
	static audio_node_chain* create(audio_node* source = nullptr, audio_node* endpoint = nullptr, audio_engine* engine = nullptr);
};

bool set_global_hrtf(bool enabled);
bool get_global_hrtf();
class splitter_node : public virtual audio_node {
	public:
	static splitter_node* create(audio_engine* engine, int channels);
};
class low_pass_filter_node : public virtual audio_node {
public:
	virtual void set_cutoff_frequency(double freq) = 0;
	virtual double get_cutoff_frequency() const = 0;
	virtual void set_order(unsigned int order) = 0;
	virtual unsigned int get_order() const = 0;
	static low_pass_filter_node* create(double cutoff_frequency, unsigned int order, audio_engine* engine);
};
class high_pass_filter_node : public virtual audio_node {
public:
	virtual void set_cutoff_frequency(double freq) = 0;
	virtual double get_cutoff_frequency() const = 0;
	virtual void set_order(unsigned int order) = 0;
	virtual unsigned int get_order() const = 0;
	static high_pass_filter_node* create(double cutoff_frequency, unsigned int order, audio_engine* engine);
};
class band_pass_filter_node : public virtual audio_node {
public:
	virtual void set_cutoff_frequency(double freq) = 0;
	virtual double get_cutoff_frequency() const = 0;
	virtual void set_order(unsigned int order) = 0;
	virtual unsigned int get_order() const = 0;
	static band_pass_filter_node* create(double cutoff_frequency, unsigned int order, audio_engine* engine);
};
class notch_filter_node : public virtual audio_node {
public:
	virtual void set_q(double q) = 0;
	virtual double get_q() const = 0;
	virtual void set_frequency(double freq) = 0;
	virtual double get_frequency() const = 0;
	static notch_filter_node* create(double frequency, double q, audio_engine* engine);
};
class peak_filter_node : public virtual audio_node {
public:
	virtual void set_gain(double gain) = 0;
	virtual double get_gain() const = 0;
	virtual void set_q(double q) = 0;
	virtual double get_q() const = 0;
	virtual void set_frequency(double freq) = 0;
	virtual double get_frequency() const = 0;
	static peak_filter_node* create(double frequency, double gain_db, double q, audio_engine* engine);
};
class low_shelf_filter_node : public virtual audio_node {
public:
	virtual void set_gain(double gain) = 0;
	virtual double get_gain() const = 0;
	virtual void set_q(double q) = 0;
	virtual double get_q() const = 0;
	virtual void set_frequency(double freq) = 0;
	virtual double get_frequency() const = 0;
	static low_shelf_filter_node* create(double frequency, double gain_db, double q, audio_engine* engine);
};
class high_shelf_filter_node : public virtual audio_node {
public:
	virtual void set_gain(double gain) = 0;
	virtual double get_gain() const = 0;
	virtual void set_q(double q) = 0;
	virtual double get_q() const = 0;
	virtual void set_frequency(double freq) = 0;
	virtual double get_frequency() const = 0;
	static high_shelf_filter_node* create(double frequency, double gain_db, double q, audio_engine* engine);
};
class delay_node : public virtual audio_node {
public:
	virtual void set_wet(float wet) = 0;
	virtual float get_wet() const = 0;
	virtual void set_dry(float dry) = 0;
	virtual float get_dry() const = 0;
	virtual void set_decay(float decay) = 0;
	virtual float get_decay() const = 0;
	static delay_node* create(unsigned int delay_in_frames, float decay, audio_engine* engine);
};
// A feedback delay network reverb from microsynthiser (Synthizer's reverb), with a smooth tail and a 3 band decay.
class fdn_reverb_node : public virtual audio_node {
	public:
	static fdn_reverb_node* create(audio_engine* engine);
	virtual void reset() = 0;
	virtual float get_tail_length() const = 0;
	#define FDN_REVERB_PROPERTY(type, name) virtual void set_##name(type value) = 0; virtual type get_##name() const = 0;
	FDN_REVERB_PROPERTY(float, wet)
	FDN_REVERB_PROPERTY(float, dry)
	FDN_REVERB_PROPERTY(float, width)
	FDN_REVERB_PROPERTY(bool, frozen)
	FDN_REVERB_PROPERTY(float, input_lowpass)
	FDN_REVERB_PROPERTY(float, input_highpass)
	FDN_REVERB_PROPERTY(float, mean_free_path)
	FDN_REVERB_PROPERTY(float, t60)
	FDN_REVERB_PROPERTY(float, lf_rolloff)
	FDN_REVERB_PROPERTY(float, lf_reference)
	FDN_REVERB_PROPERTY(float, hf_rolloff)
	FDN_REVERB_PROPERTY(float, hf_reference)
	FDN_REVERB_PROPERTY(float, diffusion)
	FDN_REVERB_PROPERTY(float, modulation_depth)
	FDN_REVERB_PROPERTY(float, modulation_frequency)
	FDN_REVERB_PROPERTY(float, late_reflections_delay)
	#undef FDN_REVERB_PROPERTY
};
class freeverb_node : public virtual audio_node {
	public:
	virtual void set_room_size(float size) = 0;
	virtual float get_room_size() const = 0;
	virtual void set_damping(float damping) = 0;
	virtual float get_damping() const = 0;
	virtual void set_width(float width) = 0;
	virtual float get_width() const = 0;
	virtual void set_wet(float wet) = 0;
	virtual float get_wet() const = 0;
	virtual void set_dry(float dry) = 0;
	virtual float get_dry() const = 0;
	virtual void set_input_width(float width) = 0;
	virtual float get_input_width() const = 0;
	virtual void set_frozen(bool frozen) = 0;
	virtual bool get_frozen() const = 0;
	static freeverb_node* create(audio_engine* engine);
};
struct audio_spatialization_parameters;
class reverb3d;
// Lets a subsystem such as sound_environment supply the node through which each source is sent to a reverb3d, for reverbs that need to process every source individually. The handler is owned by the reverb3d it is created with.
class reverb3d_attachment_handler {
public:
	virtual ~reverb3d_attachment_handler() = default;
	virtual audio_node* create_attachment(reverb3d* verb, mixer* source) = 0; // Must return a node with one input and two output buses, bus 0 continuing the source's dry signal and bus 1 being the send that will be connected to verb, such as a plugin_node.
	virtual void update_attachment(reverb3d* verb, audio_node* attachment, const audio_spatialization_parameters& params) = 0; // Called with the source's current spatialization parameters, in place of reverb3d's distance based send volume: from the audio thread, and from the script's thread when the source is first given the reverb3d.
};
class reverb3d : public virtual passthrough_node {
public:
	virtual void set_reverb(audio_node* verb) = 0;
	virtual audio_node* get_reverb() const = 0;
	virtual void set_mixer(mixer* mix) = 0;
	virtual mixer* get_mixer() const = 0;
	virtual void set_min_volume(float min_volume) = 0;
	virtual float get_min_volume() const = 0;
	virtual void set_max_volume(float max_volume) = 0;
	virtual float get_max_volume() const = 0;
	virtual void set_max_volume_distance(float distance) = 0;
	virtual float get_max_volume_distance() const = 0;
	virtual void set_max_audible_distance(float distance) = 0;
	virtual float get_max_audible_distance() const = 0;
	virtual void set_volume_curve(float volume_curve) = 0;
	virtual float get_volume_curve() const = 0;
	virtual float get_volume_at(float distance) const = 0;
	virtual splitter_node* create_attachment(audio_node* dry_input = nullptr, audio_node* dry_output = nullptr) = 0;
	virtual audio_node* create_source_attachment(mixer* source) = 0; // Used by audio_spatializer, creating the attachment through the handler if there is one.
	virtual void update_attachment(audio_node* attachment, const audio_spatialization_parameters& params) = 0;
	virtual bool handles_attachments() const = 0; // Whether a handler makes and updates the attachments, rather than a send by the distance.
	static reverb3d* create(audio_node* reverb, mixer* destination = nullptr, audio_engine* e = g_audio_engine);
	static reverb3d* create_with_handler(reverb3d_attachment_handler* handler, audio_node* reverb, mixer* destination = nullptr, audio_engine* e = g_audio_engine);
};
class plugin_node : public virtual audio_node {
public:
	virtual audio_plugin_node_interface* get_plugin_interface() const = 0;
	virtual void process(const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) = 0;
	// The script type of the plugin's node type this node was made as, 0 when unknown: every plugin's node types are this one class, which a cast tells apart only by this.
	virtual int get_script_type_id() const = 0;
	virtual void set_script_type_id(int type_id) = 0;
	static plugin_node* create(audio_plugin_node_interface* impl, unsigned char input_bus_count, unsigned char output_bus_count, unsigned int flags, audio_engine* engine);
};

enum audio_spatializer_distance_model {
	linear,
	inverse,
	exponential
};
constexpr float default_spatializer_rolloff = 0.375f; // See basic_attenuator::attenuation.
struct audio_spatialization_parameters {
	float listener_x;
	float listener_y;
	float listener_z;
	float listener_direction_x;
	float listener_direction_y;
	float listener_direction_z;
	float listener_distance;
	float sound_x;
	float sound_y;
	float sound_z;
	float min_distance;
	float max_distance;
	float min_volume;
	float max_volume;
	float rolloff;
	float directional_attenuation_factor;
	audio_spatializer_distance_model distance_model;
	int attenuator; // The id of the attenuator in use, -1 if none.
	float cone_volume; // The volume the sound's cone and its listener's give it, which the attenuators clamp to min_volume and max_volume with the distance's (see mixer_impl::get_cone_volume()). Last, so that a plugin built without it reads the rest where they are.
};

class spatializer_component_node;

class audio_spatializer : public virtual audio_node_chain {
public:
	virtual void set_panner(spatializer_component_node* new_panner) = 0;
	virtual spatializer_component_node* get_panner() const = 0;
	virtual void set_attenuator(spatializer_component_node* new_attenuator) = 0;
	virtual spatializer_component_node* get_attenuator() const = 0;
	virtual void set_panner_by_id(int panner_id) = 0;
	virtual void set_attenuator_by_id(int attenuator_id) = 0;
	virtual int get_current_panner_id() const = 0;
	virtual int get_current_attenuator_id() const = 0;
	virtual int get_preferred_panner_id() const = 0;
	virtual int get_preferred_attenuator_id() const = 0;
	virtual void set_rolloff(float rolloff) = 0;
	virtual float get_rolloff() const = 0;
	virtual void set_directional_attenuation_factor(float factor) = 0;
	virtual float get_directional_attenuation_factor() const = 0;
	virtual void set_reverb3d(reverb3d* new_reverb, audio_spatializer_reverb3d_placement placement = postpan) = 0;
	virtual reverb3d* get_reverb3d() const = 0;
	virtual audio_node* get_reverb3d_attachment() const = 0;
	virtual audio_spatializer_reverb3d_placement get_reverb3d_placement() const = 0;
	virtual mixer* get_mixer() const = 0;
	virtual bool get_parameters(audio_spatialization_parameters& params) = 0;
	virtual void on_panner_enabled_changed(int panner_id, bool enabled) = 0;
	virtual void on_attenuator_enabled_changed(int attenuator_id, bool enabled) = 0;
	virtual void forget_mixer() = 0; // Its mixer is letting go of it; one the script kept no longer reads that mixer.
	virtual void use_default_components() = 0; // The default panner and attenuator, unless it has its own, following set_global_hrtf() from then on.
	static audio_spatializer* create(mixer* mixer, audio_engine* engine = nullptr);
};

class spatializer_component_node : public virtual effect_node {
public:
	virtual audio_spatializer* get_spatializer() const = 0;
	virtual void forget_spatializer() {} // Its spatializer is going; after this the component passes audio through.
	virtual void apply_cones() {} // Made as an attenuator: a plugin's, which knows nothing of the cones' volume (see audio_spatialization_parameters::cone_volume), has NVGT apply it.
};

class basic_panner : public virtual spatializer_component_node {
public:
	static spatializer_component_node* create(audio_spatializer* spatializer, audio_engine* engine);
};

class basic_attenuator : public virtual spatializer_component_node {
public:
	static spatializer_component_node* create(audio_spatializer* spatializer, audio_engine* engine);
	static float attenuation(const audio_spatialization_parameters& params, float distance);
};

// Synthizer's HRTF panner from microsynthiser, and an attenuator of NVGT's own distance curve with air absorption: NVGT's built in HRTF.
class hrtf_panner : public virtual spatializer_component_node {
public:
	static spatializer_component_node* create(audio_spatializer* spatializer, audio_engine* engine);
};
class hrtf_attenuator : public virtual spatializer_component_node {
public:
	static spatializer_component_node* create(audio_spatializer* spatializer, audio_engine* engine);
	static float attenuation(const audio_spatialization_parameters& params, float distance);
};

typedef spatializer_component_node* (*spatializer_component_node_factory)(audio_spatializer*, audio_engine*);
typedef float (*spatializer_attenuation_function)(const audio_spatialization_parameters& params, float distance); // The gain an attenuator applies to a sound with the given parameters at a distance, for subsystems such as sound_environment's pathing that need to attenuate a sound over a distance other than the listener's.

struct spatializer_component {
	spatializer_component_node_factory factory = nullptr;
	std::atomic<bool> enabled{false}; // Written under the sweep's lock, read by spatializers made on any thread.
	spatializer_attenuation_function attenuation = nullptr;
};

// Implemented by plugins to provide a 3d panner or attenuator through create_plugin_spatializer_component (nvgt_audio_spatializer_component_create). NVGT calls process on the audio thread with the sound's current spatialization parameters, passing the audio through unchanged while there are none, and deletes the implementation with its node.
class audio_plugin_spatializer_component_interface {
public:
	virtual ~audio_plugin_spatializer_component_interface() = default;
	virtual void process(const audio_spatialization_parameters& params, const float** frames_in, unsigned int* frame_count_in, float** frames_out, unsigned int* frame_count_out) = 0;
};
spatializer_component_node* create_plugin_spatializer_component(audio_plugin_spatializer_component_interface* impl, audio_spatializer* spatializer, audio_engine* engine, unsigned int input_channels, unsigned int output_channels);
int register_audio_panner(spatializer_component_node_factory factory, bool default_enabled = true);
int register_audio_attenuator(spatializer_component_node_factory factory, bool default_enabled = true, spatializer_attenuation_function attenuation = nullptr);
float get_audio_attenuation(int attenuator_id, const audio_spatialization_parameters& params, float distance); // Uses the basic attenuator's curve for attenuators without one.
spatializer_component_node* create_audio_panner(int id, audio_spatializer* spatializer, audio_engine* engine);
spatializer_component_node* create_audio_attenuator(int id, audio_spatializer* spatializer, audio_engine* engine);
void sound_set_default_3d_panner(int panner_id);
int sound_get_default_3d_panner();
void sound_set_default_3d_attenuator(int attenuator_id);
int sound_get_default_3d_attenuator();
void set_audio_panner_enabled(int id, bool enabled);
void set_audio_attenuator_enabled(int id, bool enabled);
bool audio_panner_exists(int id);
bool audio_attenuator_exists(int id);
bool get_audio_panner_enabled(int id);
bool get_audio_attenuator_enabled(int id);
bool sound_set_spatialization(int panner, int attenuator, bool disable_previous = false, bool set_default = true);
// Whether audio from the given mixer reaches a mixer the test is true for, through mixers' parents and the reverb3d each sends to, which goes into its own mixer: a link that would close such a loop is refused, as the loop never reaches the engine, its reverb hears only silence, and the references around it keep it all alive, running on the audio thread for good.
bool mixer_reaches(mixer* from, const std::function<bool(mixer*)>& is_target);
// As mixer_reaches(), from where a reverb3d sends: its mixer and a mixer used as its reverb, which it feeds.
bool reverb3d_reaches(reverb3d* verb, const std::function<bool(mixer*)>& is_target);
// Held by whatever changes the links mixer_reaches() follows (a mixer's parent, its spatializer and the reverb3d that sends to, a reverb3d's mixer) and by the checks that follow them, and taken before any chain, spatialization or graph lock: each link holds a reference to what it points to, so under this nothing a check reaches can be freed, as it was when another thread let go of a mixer the check had just stepped to.
extern std::recursive_mutex g_audio_topology_mutex;
bool on_sound_audio_thread(); // Whether this thread runs a device's data callback, as a processing callback does; see sound.cpp.
extern thread_local bool g_refusable_audio_read; // See refusable_audio_read.
// Set by a script getter around its read: only such a read gives up a lock after 2 ms on an audio thread (see lock_for_audio()); NVGT's own reads, plugins' and those a setter makes wait as before, so that none takes a timeout for an answer, a mixer read as having no reverb3d or a reverb as going nowhere.
struct refusable_audio_read {
	const bool was = g_refusable_audio_read;
	refusable_audio_read() { g_refusable_audio_read = true; }
	~refusable_audio_read() { g_refusable_audio_read = was; }
};
// Locks m, but in a script getter on an audio thread tries it for at most 2 ms, as a node's script calls wait for its api_mutex (see lock_node_api()), and refuses with MA_BUSY when it isn't had: a processing callback reading a chain's nodes or a mixer's parent waited for as long as a script thread's change to the chain or the graph took, a chain of thousands of nodes cleared holding the device up over 100 ms. Polled with try_lock(), as MSVC's timed mutexes take an internal mutex of their own even in try_lock(), on which the audio thread could wait.
template <class M> std::unique_lock<M> lock_for_audio(M& m) {
	if (!g_refusable_audio_read || !on_sound_audio_thread()) return std::unique_lock<M>(m);
	std::unique_lock<M> lock(m, std::try_to_lock);
	const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(2);
	while (!lock && std::chrono::steady_clock::now() < until) {
		std::this_thread::yield();
		if (lock.try_lock()) break; // Its result read, as MSVC marks try_lock() nodiscard.
	}
	if (!lock) g_soundsystem_last_error = MA_BUSY;
	return lock;
}

bool reverb_fits(audio_node* verb, audio_node* destination, ma_uint32 channels_in);
bool node_takes_input(audio_node* n); // Under the graph lock, as close() lets a sound's node go under it.
// A spatializer's components and their ids, to put back after a change that added some and was refused for others (see audio_spatializer_impl::restore()).
struct spatializer_state {
	void* panner = nullptr;
	void* attenuator = nullptr;
	int current_panner = -1, current_attenuator = -1, preferred_panner = -1, preferred_attenuator = -1;
	bool default_panner = false, default_attenuator = false;
};
spatializer_state spatializer_snapshot(audio_spatializer* s);
void spatializer_restore(audio_spatializer* s, const spatializer_state& state);
// The references nodes hold to one another outside the graph: a chain's nodes and endpoint, a mixer's chains, spatializer and parent, a reverb3d's reverb and mixer, a spatializer's reverb3d. The graph's loop check followed attachments only, which a script can detach by hand, after which a chain could come to hold one that holds it, the two never freed: it follows these too now, and a hold is checked through both. Recorded by pointer, under a leaf lock. A holder records a hold before it calls into the node and drops it after its last call, before letting the node go, and drops all of its own as it is destroyed, so that a node reached through a hold under that lock is alive.
// Records holder holding held unless held is holder or already reaches it, through holds or attachments (see audio_node_impl::reaches_node()): false, recording nothing, for one that would loop.
bool claim_node_hold(const audio_node* holder, const audio_node* held);
// As claim_node_hold(), unchecked, for a hold that can't loop, as one on a node just made.
void record_node_hold(const audio_node* holder, const audio_node* held);
// Drops one record of holder holding held, if any.
void drop_node_hold(const audio_node* holder, const audio_node* held);
// Drops every hold of a holder, which is being destroyed.
void drop_node_holds(const audio_node* holder);
// Records owner as what rewires node's output, which no chain or reverb3d may then take (see g_output_owners), as a mixer owns its own output and its chain's; and drops that record, as the owner goes.
void own_output(const audio_node* node, const audio_node* owner);
void disown_output(const audio_node* node, const audio_node* owner);

extern int g_audio_basic_panner;
extern int g_audio_basic_attenuator;
extern int g_audio_hrtf_panner;
extern int g_audio_hrtf_attenuator;
