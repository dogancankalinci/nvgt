/* environment_script.cpp - the script facing sound_environment and sound_environment_source, see environment.h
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
#include <scripthandle.h>
#include <string>
#include "environment.h"
#include <cmath>
static bool finite_vector(const vector3& v) { return std::isfinite(v.GetX()) && std::isfinite(v.GetY()) && std::isfinite(v.GetZ()); }

class environment_attachment_handler : public reverb3d_attachment_handler {
	environment_core* core;
public:
	environment_attachment_handler(environment_core* core) : core(core) { core->retain(); }
	~environment_attachment_handler() { core->release(); }
	audio_node* create_attachment(reverb3d* verb, mixer* source) override {
		environment_source* s = new environment_source(core);
		if (s->node) return s->node; // The node owns the source.
		s->release();
		return nullptr;
	}
	void update_attachment(reverb3d* verb, audio_node* attachment, const audio_spatialization_parameters& params) override { if (environment_source* s = environment_source::from_node(attachment)) s->update_position(params); }
};

static asITypeInfo* g_script_sound_type = nullptr, *g_script_mixer_type = nullptr, *g_script_reverb3d_type = nullptr; // Set once sound_environment is registered (see RegisterSoundEnvironment()).
// A sound's or mixer's method called as a script calls it, through NVGT's registration of it, which holds the node's lock for scripts' calls (api_call() in NVGT's sound.cpp) and, on an audio thread, refuses when it can't have it in time: called directly, it ran beside another thread's close() or load() of the same sound, which free and replace what it reads, and blocked a processing callback behind them. -1 where it can't be called so, outside a script call or where the method isn't found, for the caller to call it directly as before; 0 where the call failed; 1 once take() had its result.
template <class set_args, class take_result> static int call_on_type(void* object, asITypeInfo* type, const char* name, set_args args, take_result take);
template <class set_args, class take_result> static int call_as_script(mixer* m, const char* name, set_args args, take_result take) {
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return -1;
	sound* snd = dynamic_cast<sound*>(m);
	asITypeInfo* type = snd ? g_script_sound_type : g_script_mixer_type; // The types attach() was registered with: looked up by name, the default namespace's could be legacy_sound's, or none, under #pragma namespace.
	if (!type) type = ctx->GetEngine()->GetTypeInfoByName(snd ? "sound" : "mixer");
	return call_on_type(snd ? static_cast<void*>(snd) : static_cast<void*>(m), type, name, args, take);
}
// A method of a registered type called on object as a script calls it; -1 if it can't be called.
template <class set_args, class take_result> static int call_on_type(void* object, asITypeInfo* type, const char* name, set_args args, take_result take) {
	asIScriptContext* ctx = asGetActiveContext();
	if (!ctx) return -1;
	asIScriptFunction* method = type ? type->GetMethodByName(name) : nullptr;
	if (!method || ctx->PushState() < 0) return -1;
	const int r = ctx->Prepare(method) >= 0 && ctx->SetObject(object) >= 0 && args(ctx) ? ctx->Execute() : -1;
	const bool done = r == asEXECUTION_FINISHED;
	if (done) take(ctx);
	// An exception of the method (it ran out of memory) and an abort that came with one are passed on to the script that called, as
	// NVGT's pop_nested_state() and AngelScript's own nested calls pass them on: the nested execution's end consumed them, so the
	// script never saw the exception it saw when the method was called directly, and went on running after exit() (or the end of
	// the program) aborted it. The text is taken before PopState(), which clears it; nothing here may throw while the state is pushed.
	std::string exception;
	bool exception_kept = false;
	if (r == asEXECUTION_EXCEPTION) {
		try {
			const char* text = ctx->GetExceptionString();
			exception = text ? text : "";
			exception_kept = true;
		} catch (...) {}
	}
	ctx->PopState();
	if (r == asEXECUTION_EXCEPTION) ctx->SetException(exception_kept ? exception.c_str() : "Out of memory");
	else if (r == asEXECUTION_ABORTED) ctx->Abort();
	return done ? 1 : 0;
}

// The script facing environment, sound_environment to scripts. Its C++ name isn't that because legacy_sound has a class of that name: linked together the two collide, and loaded together one can run the other's methods.
class phonon_environment {
	atomic<int> refcount = 1;
	environment_core* core;
	reverb3d* verb;
	CScriptHandle raycaster;
public:
	// The script's calls that change the scene, simulators, probes, baked data, raycaster and the settings they are rebuilt for, one thread at a time (see environment_core::script_mutex).
	std::unique_lock<std::recursive_mutex> script_lock() const { return std::unique_lock<std::recursive_mutex>(core->script_mutex); }
	phonon_environment(audio_engine* engine) {
		if (!engine) engine = phonon_default_engine();
		if (!engine || !phonon_init()) throw runtime_error("Steam Audio could not be initialized");
		core = new environment_core(engine);
		audio_node* ret = create_environment_return(core);
		verb = ret ? nvgt_reverb3d_create_with_handler(new environment_attachment_handler(core), ret, nullptr, engine) : nullptr;
		if (ret) ret->release(); // The reverb3d owns it through its output connection.
		if (!verb) {
			core->release();
			throw runtime_error("the environment's reverb3d could not be created");
		}
	}
	~phonon_environment() {
		core->shutdown(); // Join the simulation thread here rather than wherever the last source happens to release the core.
		verb->release();
		core->release();
	}
	void add_ref() { refcount++; }
	void release() { if (--refcount < 1) delete this; }
	static phonon_environment* create(audio_engine* engine) {
		try {
			return new phonon_environment(engine);
		} catch (exception& e) {
			if (asIScriptContext* ctx = asGetActiveContext()) ctx->SetException(e.what());
			return nullptr;
		}
	}
	bool set_raycaster(CScriptHandle h) {
		auto l = script_lock();
		if (!h.GetRef()) {
			raycaster = CScriptHandle();
			core->set_provider(nullptr);
			return true;
		}
		nvgt_raycast_provider* p = nvgt_get_raycast_provider(h.GetRef(), h.GetTypeId());
		if (!p) return false;
		raycaster = h;
		core->set_provider(p);
		return true;
	}
	CScriptHandle get_raycaster() const { auto l = script_lock(); return raycaster; }
	// Whether a sound's or mixer's reverb3d is this environment's, read as a script reads it (see call_as_script()).
	bool uses_this(mixer* m) const {
		reverb3d* current = nullptr;
		if (call_as_script(m, "get_reverb3d", [](asIScriptContext*) { return true; }, [&](asIScriptContext* c) { current = static_cast<reverb3d*>(c->GetReturnObject()); }) < 0) return m->get_reverb3d() == verb;
		return current == verb; // Only compared, which the context's reference covers until it is popped.
	}
	bool attach(mixer* m) {
		if (!m) return false;
		// Before panning so that the sound reaching the source node is the sound itself.
		if (call_as_script(m, "set_reverb3d_at", [&](asIScriptContext* c) { return c->SetArgObject(0, verb) >= 0 && c->SetArgDWord(1, prepan) >= 0; }, [](asIScriptContext*) {}) < 0) m->set_reverb3d_at(verb, prepan);
		return uses_this(m);
	}
	void detach(mixer* m) {
		if (!m || !uses_this(m)) return;
		if (call_as_script(m, "set_reverb3d", [](asIScriptContext* c) { return c->SetArgObject(0, nullptr) >= 0; }, [](asIScriptContext*) {}) < 0) m->set_reverb3d(nullptr);
	}
	sound* new_sound() {
		sound* s = core->engine->new_sound();
		if (s) attach(s);
		return s;
	}
	mixer* new_mixer() {
		mixer* m = core->engine->new_mixer();
		if (m) attach(m);
		return m;
	}
	environment_source* get_source(mixer* m) const {
		if (!m || !uses_this(m)) return nullptr;
		// With a reference, taken under the node's lock: taken bare, another thread's set_reverb3d() or close() could free the attachment before its source was referenced.
		audio_node* attachment = nullptr;
		const int called = call_as_script(m, "get_reverb3d_attachment", [](asIScriptContext*) { return true; }, [&](asIScriptContext* c) {
			attachment = static_cast<audio_node*>(c->GetReturnObject());
			if (attachment) attachment->duplicate();
		});
		if (called < 0 && (attachment = m->get_reverb3d_attachment())) attachment->duplicate();
		environment_source* s = environment_source::from_node(attachment);
		if (s) s->duplicate();
		if (attachment) attachment->release();
		return s;
	}
	// Probes and baking. Probes mark places the listener can be, and baking simulates ahead of time the reverb at each of them and the paths sound can take between them, so that the listener's reverb is looked up rather than simulated and sounds can be heard around obstacles. Changing the probes discards baked data.
	unsigned int generate_probes(const vector3& minimum, const vector3& maximum, float spacing, float height) {
		auto l = script_lock(); // Places probes height meters above every floor within a box, spacing meters apart, returning how many were placed.
		if (!core->provider || !(spacing > 0.0f) || !std::isfinite(spacing) || !std::isfinite(height) || !finite_vector(minimum) || !finite_vector(maximum)) return 0; // NaN passed the check before, and put every probe at NaN.
		core->wait_until_idle();
		if (!core->ensure_scene()) return 0;
		ipl_ref<api::IProbeArray> array;
		if (core->context->createProbeArray(array.put()) != IPL_STATUS_SUCCESS) return 0;
		vector3 size = maximum - minimum, center = (minimum + maximum) * 0.5f;
		IPLProbeGenerationParams params{};
		params.type = IPL_PROBEGENERATIONTYPE_UNIFORMFLOOR;
		params.spacing = spacing;
		params.height = height;
		// Steam Audio generates probes in a unit cube centered on the origin transformed by this row major matrix, looking for floors along the cube's negative y axis. NVGT's up is z, so the cube's y axis is mapped to z and its z axis to y.
		params.transform = {{{size.GetX(), 0, 0, center.GetX()}, {0, 0, size.GetY(), center.GetY()}, {0, size.GetZ(), 0, center.GetZ()}, {0, 0, 0, 1}}};
		array->generateProbes(core->scene.get(), &params);
		const int count = array->getNumProbes();
		for (int i = 0; i < count; i++) core->probe_spheres.push_back(array->getProbe(i));
		core->rebuild_probes();
		return count;
	}
	void add_probe(const vector3& position, float radius) {
		if (!finite_vector(position) || std::isnan(radius)) return; // A probe nowhere, which was baked and saved with the rest, or of no radius, as generate_probes() refuses them; an infinite radius, a probe whose influence reaches everywhere, is taken.
		auto l = script_lock();
		core->wait_until_idle();
		core->probe_spheres.push_back({{position.GetX(), position.GetY(), position.GetZ()}, max(0.01f, radius)});
		core->rebuild_probes();
	}
	void clear_probes() {
		auto l = script_lock();
		core->wait_until_idle();
		core->probe_spheres.clear();
		core->rebuild_probes();
	}
	unsigned int get_probe_count() const { auto l = script_lock(); return (unsigned int)core->probe_spheres.size(); }
	bool get_has_baked_reverb() const { auto l = script_lock(); return core->baked_reverb; }
	bool get_has_baked_paths() const { auto l = script_lock(); return core->baked_paths; }
	struct bake_progress {
		asIScriptFunction* callback;
		float start, span, last;
		api::IContext* context;
		bool stopped; // exit() was called in the callback, see report_progress()
	};
	// Steam Audio reports progress on the thread that called the bake, the script's, also for the parts its worker threads do.
	static void IPLCALL report_progress(IPLfloat32 fraction, void* user) {
		bake_progress* p = static_cast<bake_progress*>(user);
		float progress = p->start + p->span * clamp(fraction, 0.0f, 1.0f);
		if (!p->callback || p->stopped || progress < p->last + 0.01f) return;
		p->last = progress;
		asIScriptContext* ctx = asGetActiveContext();
		bool nested = ctx && ctx->PushState() >= 0;
		if (!nested) ctx = p->callback->GetEngine()->RequestContext();
		if (!ctx) return;
		bool aborted = false;
		if (ctx->Prepare(p->callback) >= 0 && ctx->SetArgFloat(0, progress) >= 0) {
			// A nested execution can't be left suspended (a sleep() or yield() of the context manager in the callback): popped while
			// suspended, the callback's frames stayed where PopState() expects the nested call's marker. It is resumed until it ends, as
			// NVGT's own callbacks do (execute_nested()).
			int r;
			while ((r = ctx->Execute()) == asEXECUTION_SUSPENDED) {}
			aborted = r == asEXECUTION_ABORTED;
		}
		if (nested) {
			// exit() in the callback aborts the nested execution, which consumes the abort: it is passed on to the script that called
			// bake(), which went on running after exit() (NVGT's pop_nested_state()).
			ctx->PopState();
			if (aborted) ctx->Abort();
		} else p->callback->GetEngine()->ReturnContext(ctx);
		if (aborted) {
			// The callback was called again for the rest of the bake, and the script ended only once the whole bake was done, which can
			// take minutes. The bake running stops at its next cancel check (the reverb bake checks after each report); the other one
			// ignores its cancel, as Steam Audio only takes one while that bake runs.
			p->stopped = true;
			p->context->cancelBakeReflections();
			p->context->cancelBakePaths();
		}
	}
	bool bake(asIScriptFunction* callback, int rays, int bounces) { // Bakes the reverb at every probe and the paths between them, reporting progress from 0 to 1 to the callback if given. This blocks until baking is done. Baking is done once, so it traces the given numbers of rays and bounces, many more than real time simulation can afford, and otherwise uses the environment's reflection settings, which baked data must match.
		auto l = script_lock(); // Held through the bake, which update() on another thread skips its frames for rather than waiting the bake out (see update()).
		core->baking = true;
		struct baking_end { environment_core* core; ~baking_end() { core->baking = false; } } ending{core};
		bake_progress progress{callback, 0.0f, 0.75f, -1.0f, core->context, false};
		bool ok = core->provider && !core->probe_spheres.empty();
		if (ok) {
			core->wait_until_idle();
			ok = core->ensure_scene() && (core->probes || core->rebuild_probes()) && core->probes;
		}
		if (ok) {
			const int threads = max(1, (int)thread::hardware_concurrency());
			IPLReflectionsBakeParams reflections{};
			reflections.scene = reinterpret_cast<IPLScene>(core->scene.get());
			reflections.probeBatch = reinterpret_cast<IPLProbeBatch>(core->probes.get());
			reflections.sceneType = IPL_SCENETYPE_CUSTOM;
			reflections.identifier = {IPL_BAKEDDATATYPE_REFLECTIONS, IPL_BAKEDDATAVARIATION_REVERB, {}};
			reflections.bakeFlags = (IPLReflectionsBakeFlags)(IPL_REFLECTIONSBAKEFLAGS_BAKECONVOLUTION | IPL_REFLECTIONSBAKEFLAGS_BAKEPARAMETRIC);
			reflections.numRays = clamp(rays, 1, 1 << 20);
			reflections.numDiffuseSamples = core->diffuse_samples;
			reflections.numBounces = clamp(bounces, 1, 1024);
			reflections.simulatedDuration = reflections.savedDuration = core->duration;
			reflections.order = core->order;
			reflections.numThreads = threads;
			reflections.rayBatchSize = 64;
			reflections.irradianceMinDistance = core->irradiance_min_distance;
			reflections.bakeBatchSize = 1;
			core->context->bakeReflections(&reflections, report_progress, &progress);
			IPLPathBakeParams paths{};
			paths.scene = reflections.scene;
			paths.probeBatch = reflections.probeBatch;
			paths.identifier = {IPL_BAKEDDATATYPE_PATHING, IPL_BAKEDDATAVARIATION_DYNAMIC, {}};
			paths.numSamples = 1;
			paths.radius = 0.5f;
			paths.threshold = 0.1f;
			paths.visRange = 1000.0f;
			paths.pathRange = 1000.0f;
			paths.numThreads = threads;
			progress.start = 0.75f;
			progress.span = 0.25f;
			if (!progress.stopped) core->context->bakePaths(&paths, report_progress, &progress);
			if (!progress.stopped) { // Cancelled by exit() in the callback (see report_progress()): nothing is taken as baked.
				core->baked_reverb = core->baked_paths = true;
				core->rebuild_needed = true;
				progress.last = -1.0f;
				report_progress(1.0f, &progress);
			}
		}
		if (callback) callback->Release();
		return ok;
	}
	// Baked data is saved as the probes followed by Steam Audio's serialized probe batch.
	static constexpr char BAKED_DATA_MAGIC[8] = {'N', 'V', 'G', 'T', 'S', 'E', 'N', 'V'};
	static constexpr unsigned int BAKED_DATA_VERSION = 1;
	string save_baked_data() const {
		auto l = script_lock();
		string data(BAKED_DATA_MAGIC, sizeof(BAKED_DATA_MAGIC));
		auto put = [&data](const void* p, size_t size) { data.append(static_cast<const char*>(p), size); };
		unsigned int header[3] = {BAKED_DATA_VERSION, (core->baked_reverb ? 1u : 0u) | (core->baked_paths ? 2u : 0u), (unsigned int)core->probe_spheres.size()};
		put(header, sizeof(header));
		if (!core->probe_spheres.empty()) put(core->probe_spheres.data(), core->probe_spheres.size() * sizeof(IPLSphere));
		ipl_ref<api::ISerializedObject> serialized;
		IPLSerializedObjectSettings settings{};
		unsigned long long size = 0;
		if (core->probes && core->context->createSerializedObject(&settings, serialized.put()) == IPL_STATUS_SUCCESS) {
			core->probes->save(serialized.get());
			size = serialized->getSize();
		}
		put(&size, sizeof(size));
		if (size) put(serialized->getData(), size);
		return data;
	}
	bool load_baked_data(const string& data) {
		auto l = script_lock();
		size_t offset = 0;
		auto get = [&](void* p, size_t size) {
			if (offset + size > data.size()) return false;
			memcpy(p, data.data() + offset, size);
			offset += size;
			return true;
		};
		char magic[sizeof(BAKED_DATA_MAGIC)];
		unsigned int header[3];
		if (!get(magic, sizeof(magic)) || memcmp(magic, BAKED_DATA_MAGIC, sizeof(magic)) || !get(header, sizeof(header)) || header[0] != BAKED_DATA_VERSION) return false;
		if (header[2] > (data.size() - offset) / sizeof(IPLSphere)) return false; // More spheres than the data holds, as a damaged file's count: refused as other bad data is, rather than a vector of up to 64 GB asked for first, which threw.
		vector<IPLSphere> spheres(header[2]);
		unsigned long long size = 0;
		if ((header[2] && !get(spheres.data(), spheres.size() * sizeof(IPLSphere))) || !get(&size, sizeof(size)) || offset + size != data.size()) return false;
		ipl_ref<api::IProbeBatch> batch;
		if (size) {
			IPLSerializedObjectSettings settings{reinterpret_cast<IPLbyte*>(const_cast<char*>(data.data() + offset)), (IPLsize)size};
			ipl_ref<api::ISerializedObject> serialized;
			if (core->context->createSerializedObject(&settings, serialized.put()) != IPL_STATUS_SUCCESS || core->context->loadProbeBatch(serialized.get(), batch.put()) != IPL_STATUS_SUCCESS) return false;
			batch->commit();
		}
		core->wait_until_idle();
		core->probe_spheres = move(spheres);
		core->probes.reset(batch.get() ? batch.get()->retain() : nullptr);
		core->baked_reverb = batch && (header[1] & 1);
		core->baked_paths = batch && (header[1] & 2);
		core->rebuild_needed = true;
		return true;
	}
	bool get_use_baked_reverb() const { return core->use_baked_reverb; }
	void set_use_baked_reverb(bool v) { core->use_baked_reverb = v; }
	bool get_pathing() const { return core->pathing; }
	void set_pathing(bool v) { auto l = script_lock(); if (v != core->pathing) { core->pathing = v; core->rebuild_needed = true; } }
	float get_pathing_level() const { return core->pathing_level; }
	void set_pathing_level(float v) { if (v != INFINITY) core->pathing_level = max(0.0f, v); } // An infinite level, which made the output NaN where a sound was fully occluded (0 times infinity), is refused; NaN is taken as 0, as max() always did.
	float get_pathing_simulation_time() const { return core->pathing_time; }
	void update() {
		std::unique_lock<std::recursive_mutex> l(core->script_mutex, std::defer_lock);
		if (core->baking) { // A bake on another thread holds the lock for as long as it takes: the frame is skipped rather than holding the updating thread up, as reading what the bake changes raced it.
			if (!l.try_lock()) return;
		} else l.lock();
		core->update();
	}
	reverb3d* get_reverb3d() const { return verb; }
	audio_engine* get_engine() const { return core->engine; }
	// With a reference of its own, taken as a script reads reverb3d.mixer, under the lock the mixer is changed under: read bare, another thread's set_output_mixer() could let it go before AngelScript added its reference.
	mixer* get_output_mixer() const {
		mixer* m = nullptr;
		if (call_on_type(verb, g_script_reverb3d_type, "get_mixer", [](asIScriptContext*) { return true; }, [&](asIScriptContext* c) { if ((m = static_cast<mixer*>(c->GetReturnObject()))) m->duplicate(); }) < 0 && (m = verb->get_mixer())) m->duplicate();
		return m;
	}
	void set_output_mixer(mixer* m) { verb->set_mixer(m); }
	unsigned int get_reflection_simulations() const { return core->reflection_runs; }
	bool get_simulating_reflections() const { return core->worker_busy; }
	float get_reflection_simulation_time() const { return core->reflection_time; }
	float get_direct_simulation_time() const { return core->direct_time; }
	unsigned int get_source_count() const {
		lock_guard<mutex> l(core->sources_mutex);
		return (unsigned int)core->sources.size();
	}
	// Settings. Those the simulator and audio effects are created with rebuild them at the next update.
	int get_reflection_type() const { return core->reflection_type; }
	void set_reflection_type(int v) { auto l = script_lock(); if (v != core->reflection_type && (v == reflections_convolution || v == reflections_parametric || v == reflections_hybrid)) { core->reflection_type = v; core->rebuild_needed = true; } }
	int get_reflection_rays() const { return core->rays; }
	void set_reflection_rays(int v) { auto l = script_lock(); v = clamp(v, 1, 1 << 16); if (v != core->rays) { core->rays = v; core->rebuild_needed = true; } }
	float get_reflection_duration() const { return core->duration; }
	void set_reflection_duration(float v) { auto l = script_lock(); if (v != v) return; v = clamp(v, 0.1f, 10.0f); if (v != core->duration) { core->duration = v; core->rebuild_needed = true; } } // NaN, which clamp() passes and the simulator was then made with, crashed it; refused.
	int get_reflection_order() const { return core->order; }
	void set_reflection_order(int v) { auto l = script_lock(); v = clamp(v, 0, 3); if (v != core->order) { core->order = v; core->rebuild_needed = true; } }
	int get_reflection_bounces() const { return core->bounces; }
	void set_reflection_bounces(int v) { core->bounces = clamp(v, 1, 64); }
	int get_max_sources() const { return core->max_sources; }
	void set_max_sources(int v) { auto l = script_lock(); v = clamp(v, 0, MAX_REFLECTION_GROUPS); if (v != core->max_sources) { core->max_sources = v; core->rebuild_needed = true; } }
	int get_simulation_threads() const { return core->threads; }
	void set_simulation_threads(int v) { auto l = script_lock(); v = clamp(v, 1, 64); if (v != core->threads) { core->threads = v; core->rebuild_needed = true; } }
	int get_diffuse_samples() const { return core->diffuse_samples; }
	void set_diffuse_samples(int v) { auto l = script_lock(); v = clamp(v, 1, 4096); if (v != core->diffuse_samples) { core->diffuse_samples = v; core->rebuild_needed = true; } }
	float get_irradiance_min_distance() const { return core->irradiance_min_distance; }
	void set_irradiance_min_distance(float v) { core->irradiance_min_distance = max(0.01f, v); }
	float get_simulation_interval() const { return core->interval; }
	void set_simulation_interval(float v) { core->interval = max(0.0f, v); }
	float get_hybrid_transition_time() const { return core->hybrid_transition_time; }
	void set_hybrid_transition_time(float v) { if (v == v) core->hybrid_transition_time = clamp(v, 0.0f, 10.0f); } // Held at the longest reflection_duration, past which the whole response is convolved anyway: Steam Audio counts it in 32-bit samples, which an infinite or huge time overflowed, crashing the simulation. NaN refused.
	float get_hybrid_overlap() const { return core->hybrid_overlap; }
	void set_hybrid_overlap(float v) { if (v == v) core->hybrid_overlap = clamp(v, 0.0f, 1.0f); } // NaN, which clamp() passes, refused here and below.
	bool get_use_listener_reverb() const { return core->use_listener_reverb; }
	void set_use_listener_reverb(bool v) { core->use_listener_reverb = v; }
	unsigned int get_active_reflection_groups() const { return core->active_groups; }
	float get_reflection_group_size() const { return core->reflection_group_size; }
	void set_reflection_group_size(float v) { if (v == v) core->reflection_group_size = clamp(v, 0.0f, 1000.0f); }
	bool get_use_reflection_mixer() const { return core->use_reflection_mixer; }
	void set_use_reflection_mixer(bool v) { core->use_reflection_mixer = v; }
	bool get_binaural() const { return core->binaural; }
	void set_binaural(bool v) { core->binaural = v; }
	float get_reflections_width() const { return core->reflections_width; }
	void set_reflections_width(float v) { if (v == v) core->reflections_width = clamp(v, 0.0f, 8.0f); }
	float get_reflections_highpass() const { return core->reflections_highpass; }
	void set_reflections_highpass(float v) { if (v == v) core->reflections_highpass = clamp(v, 0.0f, core->audio_settings.samplingRate * 0.45f); }
	float get_reflections_level() const { return core->reflections_level; }
	void set_reflections_level(float v) { if (v != INFINITY) core->reflections_level = max(0.0f, v); } // As the pathing level: infinity made every reflection NaN, which the reflection state then kept for good.
};

// Scripts can't implicitly convert a sound handle to a mixer handle, so the functions taking either are also registered for sounds.
static bool environment_attach_sound(phonon_environment* env, sound* s) { return env->attach(s); }
static void environment_detach_sound(phonon_environment* env, sound* s) { env->detach(s); }
static environment_source* environment_get_sound_source(const phonon_environment* env, sound* s) { return env->get_source(s); }
template <class T, float (T::*getter)(int) const, int band> static float band_getter(const T* obj) { return (obj->*getter)(band); }
// environment_source has virtual bases, and Angelscript can't call through pointers to members of such classes on every compiler, so its methods are registered through these.
template <auto method, typename R, typename... Args> static R source_call(environment_source* s, Args... args) { return (s->*method)(args...); }
static void source_add_ref(environment_source* s) { s->duplicate(); }
static void source_release(environment_source* s) { s->release(); }

void RegisterSoundEnvironment(asIScriptEngine* engine) {
	engine->RegisterEnum("sound_environment_reflection_type");
	engine->RegisterEnumValue("sound_environment_reflection_type", "SOUND_ENVIRONMENT_REFLECTIONS_CONVOLUTION", reflections_convolution);
	engine->RegisterEnumValue("sound_environment_reflection_type", "SOUND_ENVIRONMENT_REFLECTIONS_PARAMETRIC", reflections_parametric);
	engine->RegisterEnumValue("sound_environment_reflection_type", "SOUND_ENVIRONMENT_REFLECTIONS_HYBRID", reflections_hybrid);
	engine->RegisterEnum("sound_environment_occlusion_type");
	engine->RegisterEnumValue("sound_environment_occlusion_type", "SOUND_ENVIRONMENT_OCCLUSION_RAYCAST", occlusion_raycast);
	engine->RegisterEnumValue("sound_environment_occlusion_type", "SOUND_ENVIRONMENT_OCCLUSION_VOLUMETRIC", occlusion_volumetric);
	// sound_environment_source is only obtained from an environment, so it has no factory.
	engine->RegisterObjectType("sound_environment_source", 0, asOBJ_REF);
	engine->RegisterObjectBehaviour("sound_environment_source", asBEHAVE_ADDREF, "void f()", asFUNCTION(source_add_ref), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("sound_environment_source", asBEHAVE_RELEASE, "void f()", asFUNCTION(source_release), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "bool get_apply_occlusion() const property", asFUNCTION((source_call<&environment_source::get_apply_occlusion, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_apply_occlusion(bool enabled) property", asFUNCTION((source_call<&environment_source::set_apply_occlusion, void, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "bool get_apply_transmission() const property", asFUNCTION((source_call<&environment_source::get_apply_transmission, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_apply_transmission(bool enabled) property", asFUNCTION((source_call<&environment_source::set_apply_transmission, void, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "bool get_apply_reflections() const property", asFUNCTION((source_call<&environment_source::get_apply_reflections, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_apply_reflections(bool enabled) property", asFUNCTION((source_call<&environment_source::set_apply_reflections, void, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_reflections_level() const property", asFUNCTION((source_call<&environment_source::get_reflections_level, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_reflections_level(float level) property", asFUNCTION((source_call<&environment_source::set_reflections_level, void, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "sound_environment_occlusion_type get_occlusion_type() const property", asFUNCTION((source_call<&environment_source::get_occlusion_type, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_occlusion_type(sound_environment_occlusion_type type) property", asFUNCTION((source_call<&environment_source::set_occlusion_type, void, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_occlusion_radius() const property", asFUNCTION((source_call<&environment_source::get_occlusion_radius, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_occlusion_radius(float radius) property", asFUNCTION((source_call<&environment_source::set_occlusion_radius, void, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "int get_occlusion_samples() const property", asFUNCTION((source_call<&environment_source::get_occlusion_samples, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_occlusion_samples(int samples) property", asFUNCTION((source_call<&environment_source::set_occlusion_samples, void, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "int get_transmission_rays() const property", asFUNCTION((source_call<&environment_source::get_transmission_rays, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_transmission_rays(int rays) property", asFUNCTION((source_call<&environment_source::set_transmission_rays, void, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "bool get_simulated() const property", asFUNCTION((source_call<&environment_source::get_simulated, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "bool get_reflections_simulated() const property", asFUNCTION((source_call<&environment_source::get_reflections_simulated, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "int get_reflection_group() const property", asFUNCTION((source_call<&environment_source::get_reflection_group, int>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_occlusion() const property", asFUNCTION((source_call<&environment_source::get_occlusion, float>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_transmission_low() const property", asFUNCTION((band_getter<environment_source, &environment_source::get_transmission, 0>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_transmission_mid() const property", asFUNCTION((band_getter<environment_source, &environment_source::get_transmission, 1>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_transmission_high() const property", asFUNCTION((band_getter<environment_source, &environment_source::get_transmission, 2>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_reverb_time_low() const property", asFUNCTION((band_getter<environment_source, &environment_source::get_reverb_time, 0>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_reverb_time_mid() const property", asFUNCTION((band_getter<environment_source, &environment_source::get_reverb_time, 1>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "float get_reverb_time_high() const property", asFUNCTION((band_getter<environment_source, &environment_source::get_reverb_time, 2>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "bool get_apply_pathing() const property", asFUNCTION((source_call<&environment_source::get_apply_pathing, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment_source", "void set_apply_pathing(bool enabled) property", asFUNCTION((source_call<&environment_source::set_apply_pathing, void, bool>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectType("sound_environment", 0, asOBJ_REF);
	engine->RegisterFuncdef("void sound_environment_bake_callback(float progress)");
	engine->RegisterObjectBehaviour("sound_environment", asBEHAVE_FACTORY, "sound_environment@ f(audio_engine@+ engine = sound_default_engine)", asFUNCTION(phonon_environment::create), asCALL_CDECL);
	engine->RegisterObjectBehaviour("sound_environment", asBEHAVE_ADDREF, "void f()", asMETHOD(phonon_environment, add_ref), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("sound_environment", asBEHAVE_RELEASE, "void f()", asMETHOD(phonon_environment, release), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool set_raycaster(ref@ raycaster)", asMETHOD(phonon_environment, set_raycaster), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "ref@ get_raycaster() const property", asMETHOD(phonon_environment, get_raycaster), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "sound@ new_sound()", asMETHOD(phonon_environment, new_sound), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "mixer@ new_mixer()", asMETHOD(phonon_environment, new_mixer), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool attach(mixer@+ sound_or_mixer)", asMETHOD(phonon_environment, attach), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "void detach(mixer@+ sound_or_mixer)", asMETHOD(phonon_environment, detach), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "sound_environment_source@ get_source(mixer@+ sound_or_mixer) const", asMETHOD(phonon_environment, get_source), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool attach(sound@+ snd)", asFUNCTION(environment_attach_sound), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment", "void detach(sound@+ snd)", asFUNCTION(environment_detach_sound), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment", "sound_environment_source@ get_source(sound@+ snd) const", asFUNCTION(environment_get_sound_source), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("sound_environment", "void update()", asMETHOD(phonon_environment, update), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "uint generate_probes(const vector&in minimum, const vector&in maximum, float spacing = 2, float height = 1.5)", asMETHOD(phonon_environment, generate_probes), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "void add_probe(const vector&in position, float radius = 2)", asMETHOD(phonon_environment, add_probe), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "void clear_probes()", asMETHOD(phonon_environment, clear_probes), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "uint get_probe_count() const property", asMETHOD(phonon_environment, get_probe_count), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool bake(sound_environment_bake_callback@ progress = null, int rays = 16384, int bounces = 64)", asMETHOD(phonon_environment, bake), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool get_has_baked_reverb() const property", asMETHOD(phonon_environment, get_has_baked_reverb), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool get_has_baked_paths() const property", asMETHOD(phonon_environment, get_has_baked_paths), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "string save_baked_data() const", asMETHOD(phonon_environment, save_baked_data), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool load_baked_data(const string&in data)", asMETHOD(phonon_environment, load_baked_data), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "float get_pathing_simulation_time() const property", asMETHOD(phonon_environment, get_pathing_simulation_time), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "reverb3d@+ get_reverb3d() const property", asMETHOD(phonon_environment, get_reverb3d), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "audio_engine@+ get_engine() const property", asMETHOD(phonon_environment, get_engine), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "mixer@ get_output_mixer() const property", asMETHOD(phonon_environment, get_output_mixer), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "void set_output_mixer(mixer@+ mix) property", asMETHOD(phonon_environment, set_output_mixer), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "uint get_reflection_simulations() const property", asMETHOD(phonon_environment, get_reflection_simulations), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "bool get_simulating_reflections() const property", asMETHOD(phonon_environment, get_simulating_reflections), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "float get_reflection_simulation_time() const property", asMETHOD(phonon_environment, get_reflection_simulation_time), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "float get_direct_simulation_time() const property", asMETHOD(phonon_environment, get_direct_simulation_time), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "uint get_source_count() const property", asMETHOD(phonon_environment, get_source_count), asCALL_THISCALL);
	engine->RegisterObjectMethod("sound_environment", "uint get_active_reflection_groups() const property", asMETHOD(phonon_environment, get_active_reflection_groups), asCALL_THISCALL);
	#define ENV_PROPERTY(type, name) \
		engine->RegisterObjectMethod("sound_environment", #type " get_" #name "() const property", asMETHOD(phonon_environment, get_##name), asCALL_THISCALL); \
		engine->RegisterObjectMethod("sound_environment", "void set_" #name "(" #type " value) property", asMETHOD(phonon_environment, set_##name), asCALL_THISCALL);
	ENV_PROPERTY(sound_environment_reflection_type, reflection_type)
	ENV_PROPERTY(int, reflection_rays)
	ENV_PROPERTY(float, reflection_duration)
	ENV_PROPERTY(int, reflection_order)
	ENV_PROPERTY(int, reflection_bounces)
	ENV_PROPERTY(int, max_sources)
	ENV_PROPERTY(float, reflection_group_size)
	ENV_PROPERTY(int, simulation_threads)
	ENV_PROPERTY(int, diffuse_samples)
	ENV_PROPERTY(float, irradiance_min_distance)
	ENV_PROPERTY(float, simulation_interval)
	ENV_PROPERTY(float, hybrid_transition_time)
	ENV_PROPERTY(float, hybrid_overlap)
	ENV_PROPERTY(bool, use_reflection_mixer)
	ENV_PROPERTY(bool, use_listener_reverb)
	ENV_PROPERTY(bool, binaural)
	ENV_PROPERTY(float, reflections_level)
	ENV_PROPERTY(float, reflections_width)
	ENV_PROPERTY(float, reflections_highpass)
	ENV_PROPERTY(bool, use_baked_reverb)
	ENV_PROPERTY(bool, pathing)
	ENV_PROPERTY(float, pathing_level)
	#undef ENV_PROPERTY
	// The script types of sounds and mixers, as attach() took them where it was registered.
	if (asITypeInfo* environment = engine->GetTypeInfoByName("sound_environment")) {
		for (asUINT i = 0; i < environment->GetMethodCount(); i++) {
			asIScriptFunction* method = environment->GetMethodByIndex(i);
			int type_id = 0;
			if (method && std::string(method->GetName()) == "get_reverb3d") g_script_reverb3d_type = engine->GetTypeInfoById(method->GetReturnTypeId() & ~(asTYPEID_OBJHANDLE | asTYPEID_HANDLETOCONST)); // As registered, in whichever namespace.
			if (!method || std::string(method->GetName()) != "attach" || method->GetParamCount() != 1 || method->GetParam(0, &type_id) < 0) continue;
			asITypeInfo* type = engine->GetTypeInfoById(type_id & ~(asTYPEID_OBJHANDLE | asTYPEID_HANDLETOCONST));
			if (!type) continue;
			if (std::string(type->GetName()) == "sound") g_script_sound_type = type;
			else if (std::string(type->GetName()) == "mixer") g_script_mixer_type = type;
		}
	}
}
