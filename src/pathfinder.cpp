/* pathfinder.cpp - pathfinder implementation code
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
#include <algorithm>
#include "scriptstuff.h"
#include "nvgt_angelscript.h" // get_array_type()
#include <cmath>
#include "jolt.h"
#include "pathfinder.h"

using namespace std;

static asITypeInfo* VectorArrayType = NULL;
static asITypeInfo* StringType = nullptr;
#define NODE_BIT_SIZE 20 // Each axis gets 20 bits (range +/-524288, offset so it's never negative) and the desperation factor (0-10) gets the remaining 4 bits, filling a 64-bit state key exactly.
#define NODE_OFFSET (int64_t(1) << (NODE_BIT_SIZE - 1))
// MicroPather knows a state only as a void*. A 64-bit pointer carries the packed key itself; a 32-bit one cannot, so there the key is interned and the pointer carries its index in state_keys instead.
constexpr bool states_fit_in_pointer = sizeof(void*) >= sizeof(uint64_t);
void* pathfinder::encode_state(int64_t x, int64_t y, int64_t z, int64_t d) {
	int64_t mc = (int64_t(1) << NODE_BIT_SIZE) - 1;
	x += NODE_OFFSET;
	y += NODE_OFFSET;
	z += NODE_OFFSET;
	if (x < 0 || x > mc || y < 0 || y > mc || z < 0 || z > mc)
		return NULL;
	uint64_t s = x + (y << NODE_BIT_SIZE) + (z << (NODE_BIT_SIZE * 2)) + (d << (NODE_BIT_SIZE * 3));
	if constexpr (states_fit_in_pointer) return (void*)(uintptr_t)s;
	else {
		auto [it, inserted] = state_indices.try_emplace(s, uint32_t(state_keys.size()));
		if (inserted) state_keys.push_back(s);
		return (void*)(uintptr_t)it->second;
	}
}
void pathfinder::decode_state(void* st, int* x, int* y, int* z) const {
	int64_t mc = (int64_t(1) << NODE_BIT_SIZE) - 1;
	uint64_t s;
	if constexpr (states_fit_in_pointer) s = (uint64_t)(uintptr_t)st;
	else s = state_keys[(uintptr_t)st];
	*x = (s & mc) - NODE_OFFSET;
	*y = (s >> NODE_BIT_SIZE & mc) - NODE_OFFSET;
	*z = (s >> NODE_BIT_SIZE * 2 & mc) - NODE_OFFSET;
}

pathfinder::pathfinder(int size, bool cache) : gc_flag(false) {
	pf = new micropather::MicroPather(this, size, 18, cache);
	callback = NULL;
	callback_data = NULL;
	RefCount = 1;
	desperation_factor = 0;
	solve_desperation = 0;
	allow_diagonals = false;
	must_reset = false;
	search_range = 0;
	abort = false;
	solving = false;
	total_cost = 0;
	automatic_reset = false;
	this->cache = cache;
	if constexpr (!states_fit_in_pointer) state_keys.push_back(0); // index 0 stays unused, a null state means none to MicroPather
	asIScriptContext* ctx = asGetActiveContext();
	if (ctx)
		ctx->GetEngine()->NotifyGarbageCollectorOfNewObject(this, ctx->GetEngine()->GetTypeInfoByName("pathfinder"));
	callback_mode = CALLBACK_SIMPLE;
}
int pathfinder::AddRef() {
	gc_flag.store(false, std::memory_order_relaxed);
	return asAtomicInc(RefCount);
}
int pathfinder::Release() {
	gc_flag.store(false, std::memory_order_relaxed);
	if (asAtomicDec(RefCount) == 0) {
		release_all_handles(nullptr);
		reset();
		delete pf;
		delete this;
		return 0;
	}
	return RefCount;
}
int pathfinder::get_ref_count() {
	return RefCount;
}
void pathfinder::enum_references(asIScriptEngine* engine) {
	if (callback)
		engine->GCEnumCallback(callback);
	if (callback_data)
		engine->GCEnumCallback(callback_data);
}
void pathfinder::release_all_handles(asIScriptEngine* engine) {
	if (callback)
		callback->Release();
	if (callback_data)
		callback_data->Release();
	callback = nullptr;
	callback_data = nullptr;
}
void pathfinder::set_gc_flag() {
	gc_flag.store(true, std::memory_order_relaxed);
}
bool pathfinder::get_gc_flag() {
	return gc_flag.load(std::memory_order_relaxed);
}
void pathfinder::set_callback_function(asIScriptFunction* func) {
	if (callback) callback->Release();
	callback = func;
	callback_mode = CALLBACK_SIMPLE;
}
void pathfinder::set_callback_function_ex(asIScriptFunction* func) {
	// This callback type is fundamentally incompatible with path caching.
	if (cache) {
		if (func) func->Release();
		asGetActiveContext()->SetException("A callback with parent state support cannot be used with path caching enabled.");
		return;
	}
	set_callback_function(func);
	callback_mode = CALLBACK_ADVANCED;
}
void pathfinder::set_callback_function_legacy(asIScriptFunction* func) {
	// This callback type is also fundamentally incompatible with path caching.
	if (cache) {
		if (func) func->Release();
		asGetActiveContext()->SetException("A legacy callback cannot be used with path caching enabled.");
		return;
	}
	set_callback_function(func);
	callback_mode = CALLBACK_LEGACY;
}

float pathfinder::get_difficulty(void* state, void* parent_state) {
	if (!callback)
		return FLT_MAX;
	int x, y, z;
	int parent_x, parent_y, parent_z;
	decode_state(state, &x, &y, &z);
	decode_state(parent_state, &parent_x, &parent_y, &parent_z);
	return get_difficulty(x, y, z, parent_x, parent_y, parent_z);
}
float pathfinder::get_difficulty(int x, int y, int z, int parent_x, int parent_y, int parent_z) {
	int _ds = solve_desperation; // see pathfinder::solve_desperation
	if (_ds < 0 || _ds > 10) _ds = 0;
	hashpoint pt(x, y, z);
	// A callback that is given the parent (pathfinder_callback_ex, or the legacy one) can answer differently for each parent, so its answers
	// aren't kept by point: the one for whichever parent asked first was given for every other, so a cell that can't be entered from one
	// side was closed from every side, and find() found no path where there was one.
	bool by_point = callback_mode == CALLBACK_SIMPLE;
	if (by_point) {
		hashpoint_float_map::iterator n = difficulty_cache[_ds].find(pt);
		if (n != difficulty_cache[_ds].end())
			return n->second;
	}
	if (abort)
		return FLT_MAX;
	asIScriptContext* ACtx = asGetActiveContext();
	// exit() was called since the script called find(), by an earlier callback (the abort it passes on to the script only takes effect once find() returns) or by another thread: the search is cancelled, as cancel() does, rather than run the callback for the nodes left.
	if (script_callbacks_stopped(ACtx)) {
		cancel();
		return FLT_MAX;
	}
	// Made before the nested state is pushed, as is everything that can throw std::bad_alloc (the legacy callback's string, the cache's entry
	// once the state is popped): thrown with the state pushed on the script's context, the exception left find() with that context running
	// the callback's frames for the script's own (the clean up of find()'s arguments went by them, a crash), past the script's try/catch.
	string ud;
	if (callback_mode == CALLBACK_LEGACY) {
		if (StringType == nullptr)
			StringType = get_array_type("string");
		if (callback_data != nullptr)
			callback_data->Retrieve((void*)&ud, StringType->GetTypeId());
	}
	bool new_context = ACtx == NULL || ACtx->PushState() < 0;
	asIScriptContext* ctx = (new_context ? g_ScriptEngine->RequestContext() : ACtx);
	if (!ctx)
		return FLT_MAX;
	if (ctx->Prepare(callback) < 0) {
		if (new_context)
			g_ScriptEngine->ReturnContext(ctx);
		else
			ctx->PopState();
		return FLT_MAX;
	}
	switch (callback_mode) {
		case CALLBACK_SIMPLE:
			ctx->SetArgDWord(0, x);
			ctx->SetArgDWord(1, y);
			ctx->SetArgDWord(2, z);
			ctx->SetArgObject(3, callback_data);
			break;
		case CALLBACK_ADVANCED:
			ctx->SetArgDWord(0, x);
			ctx->SetArgDWord(1, y);
			ctx->SetArgDWord(2, z);
			ctx->SetArgDWord(3, parent_x);
			ctx->SetArgDWord(4, parent_y);
			ctx->SetArgDWord(5, parent_z);
			ctx->SetArgObject(6, callback_data);
			break;
		case CALLBACK_LEGACY:
			ctx->SetArgDWord(0, x);
			ctx->SetArgDWord(1, y);
			ctx->SetArgDWord(2, parent_x);
			ctx->SetArgDWord(3, parent_y);
			ctx->SetArgObject(4, (void*)&ud); // see above
	}
	if (execute_nested(ctx) != asEXECUTION_FINISHED) {
		if (new_context)
			g_ScriptEngine->ReturnContext(ctx);
		else
			pop_nested_state(ctx);
		return FLT_MAX;
	}
	int v = ctx->GetReturnDWord();
	if (v < 10)
		v -= _ds;
	if (v < 0)
		v = 0;
	float val = (v < 10 ? v : FLT_MAX);
	if (new_context)
		g_ScriptEngine->ReturnContext(ctx);
	else
		pop_nested_state(ctx);
	if (by_point) difficulty_cache[_ds][pt] = val; // see above
	return val;
}
void pathfinder::cancel() {
	if (solving) {
		abort = true;
		must_reset = true;
	}
}
void pathfinder::reset() {
	if (solving) {
		abort = true;
		must_reset = true;
		return;
	}
	for (int i = 0; i < 11; i++)
		difficulty_cache[i].clear();
	pf->Reset();
	// Only after MicroPather has forgotten every state it cached, since those are indices into this table.
	if constexpr (!states_fit_in_pointer) {
		state_keys.resize(1);
		state_indices.clear();
	}
}
CScriptArray* pathfinder::find(int start_x, int start_y, int start_z, int end_x, int end_y, int end_z, CScriptAny* data) {
	// A callback can let go of the last handle to this pathfinder (a script replacing it), and the garbage collector run as that callback's execution ended deleted it while find() was still searching with it. AngelScript doesn't hold the object of a registered method for the call, so find() holds itself.
	struct holder {
		pathfinder* p;
		holder(pathfinder* p) : p(p) { p->AddRef(); }
		~holder() { p->Release(); }
	} hold(this);
	if (!VectorArrayType) VectorArrayType = get_array_type("array<vector>");
	CScriptArray* array = CScriptArray::Create(VectorArrayType);
	if (!array || solving) return array;
	solve_desperation = desperation_factor; // for the whole search, see solve_desperation
	abort = false;
	must_reset = false;
	total_cost = 0;
	if (!callback) return array;
	// The differences in 64 bits: as ints they overflowed for coordinates far apart (undefined behaviour), as did the range test in AdjacentCost for a search_range near the int limit.
	if (search_range > 0 && allow_diagonals && hypot(double(end_x) - start_x, double(end_y) - start_y, double(end_z) - start_z) > search_range || search_range > 0 && !allow_diagonals && (std::abs(int64_t(end_x) - start_x) + std::abs(int64_t(end_y) - start_y) + std::abs(int64_t(end_z) - start_z)) > search_range) return array;
	if (automatic_reset || !cache) reset();
	callback_data = data;
	if (data) data->AddRef();
	// The search starts here: the check below runs the callback for the start and the end. Marked as solving only once MicroPather was called, a find() that callback ran was a whole search of its own, which ended by clearing callback_data, so every later callback of this search got a null callback_data; and a reset() or cancel() there didn't stop this search, as it does from any later callback.
	solving = true;
	// A C++ exception during the search (std::bad_alloc from MicroPather's node pool, the state table or the difficulty cache, with no memory
	// left) left solving set for good, after which every find() returned an empty array at once and reset() and cancel() only marked a search
	// that would never end, and the search's data and array were never let go of. They are let go of then, what MicroPather and the caches
	// kept of the search is cleared, and AngelScript raises the exception in the script.
	struct search_end {
		pathfinder* p;
		CScriptAny* data;
		CScriptArray* array;
		bool armed;
		~search_end() {
			if (!armed) return;
			p->solving = false;
			if (data) data->Release();
			p->callback_data = NULL;
			p->abort = false;
			p->must_reset = false;
			p->total_cost = 0;
			array->Release();
			p->reset();
		}
	} unwind{this, data, array, true};
	// Only perform this fast-fail optimization if callback is "simple", otherwise it will just produce false positives.
	if (callback_mode == CALLBACK_SIMPLE && (get_difficulty(start_x, start_y, start_z, start_x, start_y, start_z) > 9 || get_difficulty(end_x, end_y, end_z, end_x, end_y, end_z) > 9)) {
		unwind.armed = false;
		solving = false;
		if (data) data->Release();
		callback_data = NULL;
		abort = false;
		if (must_reset) reset();
		return array;
	}
	void* start = encode_state(start_x, start_y, start_z, solve_desperation);
	this->start_x = start_x;
	this->start_y = start_y;
	this->start_z = start_z;
	void* end = encode_state(end_x, end_y, end_z, solve_desperation);
	if (!start || !end) {
		unwind.armed = false;
		solving = false;
		if (data) data->Release();
		callback_data = NULL;
		abort = false;
		if (must_reset) reset();
		return array;
	}
	micropather::MPVector<void*> path;
	int result = pf->Solve(start, end, &path, &total_cost);
	unwind.armed = false;
	solving = false;
	if (data) data->Release();
	callback_data = NULL;
	// must_reset alone comes from a search that met the edge of search_range (AdjacentCost): the path it found stays within the range and is kept, and only what MicroPather cached is let go of. A reset() or cancel() from a callback sets abort as well, and that search is dropped.
	if (abort || result != micropather::MicroPather::SOLVED) {
		abort = false;
		total_cost = 0;
		if (must_reset) reset();
		return array;
	}
	array->Reserve(path.size() - 1);
	int x, y, z;
	// BGT did not include the starting location here. Changing to match for now; discussion welcome.
	for (int i = 1; i < path.size(); i++) {
		decode_state(path[i], &x, &y, &z);
		vector3 v((float)x, (float)y, (float)z);
		array->InsertLast(&v);
	}
	if (must_reset) reset(); // After the states were read back: on 32-bit targets they are indices into the table reset() clears.
	return array;
}
CScriptArray* pathfinder::find_legacy(int start_x, int start_y, int parent_x, int parent_y, string user_data) {
	// No path without a legacy callback (none set, or another kind), as find() gives for no callback: an empty array, as documented. It was
	// null, which the script's path.length() then raised a null pointer exception on.
	if (callback_mode != CALLBACK_LEGACY) {
		if (!solving) total_cost = 0; // as find() leaves it when no path is found (but not under a search going on)
		if (!VectorArrayType) VectorArrayType = get_array_type("array<vector>");
		return CScriptArray::Create(VectorArrayType);
	}
	if (StringType == nullptr)
		StringType = get_array_type("string");
	CScriptAny* ud = new CScriptAny(g_ScriptEngine);
	ud->Store((void*)&user_data, StringType->GetTypeId());
	CScriptArray* result = find(start_x, start_y, 0, parent_x, parent_y, 0, ud);
	ud->Release();
	return result;
}
float pathfinder::LeastCostEstimate(void* nodeStart, void* nodeEnd) {
	// This must be a pure geometric lower bound on the true cost, and must never call back into the terrain callback: doing so previously queried the callback with the destination as its own parent, a degenerate query many callbacks (especially BGT compatible ones) weren't written to expect, which could make them answer "impossible" and in turn make MicroPather push a node with an infinite cost into its open list, hanging forever (see https://github.com/samtupy/nvgt/issues/293).
	int start_x, start_y, start_z, end_x, end_y, end_z;
	decode_state(nodeStart, &start_x, &start_y, &start_z);
	decode_state(nodeEnd, &end_x, &end_y, &end_z);
	float x = end_x - start_x;
	float y = end_y - start_y;
	float z = end_z - start_z;
	if (allow_diagonals) return hypot(x, y, z);
	else return (abs(x) + abs(y) + abs(z));
}
void pathfinder::AdjacentCost(void* node, micropather::MPVector<micropather::StateCost>* neighbors) {
	int x, y, z;
	decode_state(node, &x, &y, &z);
	const int dx[18] = {1, 1, 0, -1, -1, -1, 0, 1, 0, 0, 1, -1, 0, 0, 1, -1, 0, 0};
	const int dy[18] = {0, 1, 1, 1, 0, -1, -1, -1, 0, 0, 0, 0, 1, -1, 0, 0, 1, -1};
	// Every "diagonal" entry above displaces exactly sqrt(2) map units; using that precise
	// value (rather than the previous 1.41f approximation) keeps LeastCostEstimate's
	// Euclidean-distance heuristic from ever overestimating the true minimum path cost.
	const float diag = 1.4142135f;
	const float cost[18] = {1.0f, diag, 1.0f, diag, 1.0f, diag, 1.0f, diag, 1.0f, 1.0f, diag, diag, diag, diag, diag, diag, diag, diag};
	for (int i = 0; i < 18; ++i) {
		int nx = x + dx[i];
		int ny = y + dy[i];
		int nz = i >= 8 && i != 9 && i < 14 ? z + 1 : (i == 9 || i >= 14 ? z - 1 : z);
		void* st = encode_state(nx, ny, nz, solve_desperation);
		if (!st)
			continue;
		if (search_range > 0 && (std::abs(int64_t(nx) - start_x) > search_range || std::abs(int64_t(ny) - start_y) > search_range || std::abs(int64_t(nz) - start_z) > search_range)) {
			/*
			micropather::StateCost cost={st, FLT_MAX};
			neighbors->push_back(cost);
			*/
			must_reset = true;
			continue;
		}
		// If we're not allowing diagonals, then diagonals are not neighbours.
		if (!allow_diagonals && abs(((abs(nx) + abs(ny) + abs(nz)) - (abs(x) + abs(y) + abs(z)))) != 1)
			continue;
		// If we're in legacy (2D) mode, save some unnecessary calls into script by rejecting nonzero Z right here.
		if (callback_mode == CALLBACK_LEGACY && (z != 0 || nz != 0))
			continue;
		float c = get_difficulty(nx, ny, nz, x, y, z);
		if (c != FLT_MAX)
			c++;
		if (c > 10)
			c = FLT_MAX;
		else
			c *= cost[i];
		if (c != FLT_MAX) {
			micropather::StateCost cost = {st, c};
			neighbors->push_back(cost);
		}
	}
}

pathfinder* new_pathfinder(int size, bool cache) {
	if (size < 1 || size > (1 << 24)) {
		if (asIScriptContext* ctx = asGetActiveContext()) ctx->SetException("pathfinder size must be between 1 and 16777216");
		return nullptr;
	}
	return new pathfinder(size, cache);
}
void RegisterScriptPathfinder(asIScriptEngine* engine) {
	engine->RegisterObjectType("pathfinder", 0, asOBJ_REF | asOBJ_GC);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_FACTORY, "pathfinder @p(int size = 1024, bool cache = true)", asFUNCTION(new_pathfinder), asCALL_CDECL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_ADDREF, "void f()", asMETHOD(pathfinder, AddRef), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_RELEASE, "void f()", asMETHOD(pathfinder, Release), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_GETREFCOUNT, "int f()", asMETHOD(pathfinder, get_ref_count), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_SETGCFLAG, "void f()", asMETHOD(pathfinder, set_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_GETGCFLAG, "bool f()", asMETHOD(pathfinder, get_gc_flag), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_ENUMREFS, "void f(int&in)", asMETHOD(pathfinder, enum_references), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("pathfinder", asBEHAVE_RELEASEREFS, "void f(int&in)", asMETHOD(pathfinder, release_all_handles), asCALL_THISCALL);
	engine->RegisterObjectProperty("pathfinder", "const bool solving", asOFFSET(pathfinder, solving));
	engine->RegisterObjectProperty("pathfinder", "const float total_cost", asOFFSET(pathfinder, total_cost));
	engine->RegisterObjectProperty("pathfinder", "bool allow_diagonals", asOFFSET(pathfinder, allow_diagonals));
	engine->RegisterObjectProperty("pathfinder", "bool automatic_reset", asOFFSET(pathfinder, automatic_reset));
	engine->RegisterObjectProperty("pathfinder", "int search_range", asOFFSET(pathfinder, search_range));
	engine->RegisterFuncdef("int pathfinder_callback(int x, int y, int z, any@ callback_data = null)");
	engine->RegisterFuncdef("int pathfinder_callback_ex(int x, int y, int z, int parent_x, int parent_y, int parent_z, any@ callback_data = null)");
	engine->RegisterFuncdef("int pathfinder_callback_legacy(int x, int y, int parent_x, int parent_y, string user_data)");
	engine->RegisterObjectMethod("pathfinder", "void set_callback_function(pathfinder_callback@ callback)", asMETHOD(pathfinder, set_callback_function), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "void set_callback_function(pathfinder_callback_ex@ callback)", asMETHOD(pathfinder, set_callback_function_ex), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "int get_desperation_factor() const property", asMETHOD(pathfinder, get_desperation_factor), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "void set_desperation_factor(int factor) property", asMETHOD(pathfinder, set_desperation_factor), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "void cancel()", asMETHOD(pathfinder, cancel), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "void set_callback_function(pathfinder_callback_legacy@ callback)", asMETHOD(pathfinder, set_callback_function_legacy), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "void reset()", asMETHOD(pathfinder, reset), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "vector[]@ find(int start_x, int start_y, int start_z, int end_x, int end_y, int end_z, any@+ callback_data = null)", asMETHOD(pathfinder, find), asCALL_THISCALL);
	engine->RegisterObjectMethod("pathfinder", "vector[]@ find(int start_x, int start_y, int end_x, int end_y, string user_data = \"\")", asMETHOD(pathfinder, find_legacy), asCALL_THISCALL);
}
