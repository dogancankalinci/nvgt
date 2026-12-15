#include <new>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdio.h> // snprintf
#include <string>
#include <algorithm> // std::sort
#include <atomic>
#include <mutex>
#include <vector>

#include "scriptarray.h"

#ifndef NVGT_PLUGIN_INCLUDE
// ALTERED: nvgt_angelscript.cpp, see ArrayCallbacksStopped below. A plugin's copy of this add-on can't reach it.
bool script_callbacks_stopped(asIScriptContext* ctx);
#endif

using namespace std;

BEGIN_AS_NAMESPACE

// ALTERED: whether the comparison or sort callbacks must stop because the script is ending: the last one was aborted
// (exit() in it, when it runs as a nested call of the script's context), or exit() was called since the script that asked
// for them began (NVGT's script_callbacks_stopped). Only the first was looked at, which is never true in a context of the
// add-on's own, used when the script's context can't take a nested call (PushState() fails at asEP_MAX_CALL_STACK_SIZE):
// exit() doesn't abort that context, so every remaining callback ran, each calling exit() again.
static bool ArrayCallbacksStopped(asIScriptContext *callerCtx, asIScriptContext *cmpCtx)
{
	if( cmpCtx && cmpCtx->GetState() == asEXECUTION_ABORTED )
		return true;
#ifndef NVGT_PLUGIN_INCLUDE
	if( script_callbacks_stopped(callerCtx) )
		return true;
#else
	(void)callerCtx;
#endif
	return false;
}

// ALTERED: whether a search or a sort with opEquals or opCmp makes no more comparisons: the script is ending, as exit() was
// called since the script that asked for them began (NVGT's script_callbacks_stopped). Any other abort of a comparison (the
// debugger's, a plugin's, a script_function.call() statement limit) ends only that comparison, as it always did, and the
// remaining ones are still made; it is passed on to the script once the search or the sort is over, where it was lost unless
// the last comparison was the aborted one. A plugin's copy of this add-on can't tell exit() from another abort, so it stops
// at an aborted comparison.
static bool ArrayScriptEnding(asIScriptContext *callerCtx, asIScriptContext *cmpCtx)
{
#ifndef NVGT_PLUGIN_INCLUDE
	(void)cmpCtx;
	return script_callbacks_stopped(callerCtx);
#else
	(void)callerCtx;
	return cmpCtx && cmpCtx->GetState() == asEXECUTION_ABORTED;
#endif
}

// ALTERED: holds an array while script callbacks run for it (comparisons, sort callbacks). A callback can let go of the last
// handle to the array, which was then freed while the comparisons, the sort or the search went on using it: AngelScript
// doesn't hold the object of a registered method for the call (only when the method returns a reference).
struct SArrayHold
{
	const CScriptArray *arr;
	SArrayHold(const CScriptArray *arr) : arr(arr) { arr->AddRef(); }
	~SArrayHold() { arr->Release(); }
};

// ALTERED: holds the object of an element (or of a value being stored in one) while script code runs for it: an opAssign or
// opHndlAssign, or the constructor or destructor of another element, can take it out of its array, which freed it in the
// middle of its own assignment. Only an object whose type counts references is held: a scoped type (asOBJ_SCOPED) has a
// release behaviour that destroys it, and a value type is not reference counted.
struct SElementHold
{
	asIScriptEngine *engine;
	asITypeInfo *type;
	void *obj;
	SElementHold(asIScriptEngine *engine, asITypeInfo *type, void *obj) : engine(engine), type(type), obj(0)
	{
		if( obj && (type->GetFlags() & asOBJ_REF) && !(type->GetFlags() & (asOBJ_NOCOUNT | asOBJ_SCOPED)) )
		{
			this->obj = obj;
			engine->AddRefScriptObject(obj, type);
		}
	}
	~SElementHold() { if( obj ) engine->ReleaseScriptObject(obj, type); }
};

// ALTERED: an element given to a sort callback as an argument, kept valid while the callback runs. The callback was given the
// element where it was in the array: one that took it out (or emptied the array, or grew it into a new buffer) freed the
// object, or the memory of the handle or value, that its argument still referred to, which it then read. A handle or a
// primitive is copied (the handle's object held), an object of a reference type held, and a value type's object copied, as a
// script passing an array element to a function's &in parameter gets.
struct SCallbackArg
{
	asIScriptEngine *engine;
	asITypeInfo *type;
	void *held;
	asQWORD local;
	void *address;
	SCallbackArg(asIScriptEngine *engine, asITypeInfo *subType, int subTypeId, int elementSize, void *element) : engine(engine), type(subType), held(0), local(0), address(element)
	{
		if( element == 0 )
			return;
		asQWORD flags = subType ? subType->GetFlags() : 0;
		bool counted = (flags & asOBJ_REF) && !(flags & (asOBJ_NOCOUNT | asOBJ_SCOPED));
		if( (subTypeId & asTYPEID_OBJHANDLE) || !(subTypeId & asTYPEID_MASK_OBJECT) )
		{
			memcpy(&local, element, elementSize <= (int)sizeof(local) ? elementSize : sizeof(local));
			address = &local;
			if( (subTypeId & asTYPEID_OBJHANDLE) && counted && *(void**)&local )
			{
				held = *(void**)&local;
				engine->AddRefScriptObject(held, subType);
			}
		}
		else if( counted )
		{
			held = element;
			engine->AddRefScriptObject(held, subType);
		}
		else if( flags & asOBJ_VALUE )
		{
			held = engine->CreateScriptObjectCopy(element, subType);
			if( held )
				address = held;
		}
	}
	~SCallbackArg() { if( held ) engine->ReleaseScriptObject(held, type); }
};

// This macro is used to avoid warnings about unused variables.
// Usually where the variables are only used in debug mode.
#define UNUSED_VAR(x) (void)(x)

// ALTERED: an enum is stored in the size of its underlying type (enum E : int8 takes one byte, enum E : int64 eight) and
// compares as that type. Every enum was written and compared as a 32-bit int: an element of an 8-byte enum was stored
// with its upper half left as it was (insertLast(E64::big) read back as its low 32 bits), and elements of a 1 or 2-byte
// enum were sorted and found by reading the bytes of the elements that follow too, so sort() mixed them up and find()
// failed. Returns -1, 0 or 1.
static int CompareEnum(const void *a, const void *b, asITypeInfo *enumType)
{
	int underlying = enumType ? enumType->GetUnderlyingTypeId() : asTYPEID_INT32;
	switch( underlying )
	{
		#define COMPARE(T) (*((T*)a) < *((T*)b) ? -1 : *((T*)b) < *((T*)a) ? 1 : 0)
		case asTYPEID_INT8:   return COMPARE(asINT8);
		case asTYPEID_INT16:  return COMPARE(asINT16);
		case asTYPEID_INT64:  return COMPARE(asINT64);
		case asTYPEID_UINT8:  return COMPARE(asBYTE);
		case asTYPEID_UINT16: return COMPARE(asWORD);
		case asTYPEID_UINT32: return COMPARE(asDWORD);
		case asTYPEID_UINT64: return COMPARE(asQWORD);
		default:              return COMPARE(signed int);
		#undef COMPARE
	}
}

// Set the default memory routines
// Use the angelscript engine's memory routines by default. They are called through these two functions rather than stored directly:
// a shared plugin compiles this file with NVGT_PLUGIN_INCLUDE, where asAllocMem and asFreeMem are function pointers that
// prepare_plugin() fills in when the plugin is loaded, after this file's statics were initialized. Stored here, they were null, so a
// plugin that didn't call SetMemoryFunctions() first crashed creating or resizing an array, or letting go of the last reference to one.
static void *DefaultAlloc(size_t size) { return asAllocMem(size); }
static void  DefaultFree(void *mem) { asFreeMem(mem); }
static asALLOCFUNC_t userAlloc = DefaultAlloc;
static asFREEFUNC_t  userFree  = DefaultFree;

// The garbage collector runs on whichever thread is executing script code when it is due, or on a thread of its own,
// so EnumReferences can walk an array that another thread is growing. Installing a reallocated buffer and walking the
// buffer therefore share this lock, and the old buffer is only freed once it is no longer installed. Everything else a
// resize does stays inside memory the array still owns. The lock is never destroyed, as a collection can still run
// while static objects are being torn down.
// A shared plugin compiles its own copy of this file (ASAddon/plugin/scriptarray.cpp), and with it had a lock of its own: a
// plugin growing an array the collector could reach swapped the buffer under its lock while the collector walked the array
// in the engine's copy under the engine's. RegisterScriptArray() puts the engine's lock in the engine's user data, and every
// copy uses that one.
const asPWORD ARRAY_BUFFER_LOCK = 1100;
static std::mutex &OwnBufferSwapLock()
{
	static std::mutex *lock = new std::mutex;
	return *lock;
}
static std::mutex &BufferSwapLock(asIScriptEngine *engine)
{
	static std::atomic<std::mutex*> found(nullptr);
	std::mutex *lock = found.load(std::memory_order_acquire);
	if( !lock )
	{
		lock = engine ? reinterpret_cast<std::mutex*>(engine->GetUserData(ARRAY_BUFFER_LOCK)) : nullptr;
		if( !lock ) return OwnBufferSwapLock(); // not registered yet (no array can exist then): looked up again next time
		found.store(lock, std::memory_order_release);
	}
	return *lock;
}

// ALTERED: the collector's walk goes into the elements of an array of a value type with garbage collector behaviours (ref,
// dictionaryValue): it reads each element object, not just its address. Such an array's elements are therefore also moved
// (removed, inserted, reversed, swapped or written back sorted), and its count changed, under BufferSwapLock: a removed
// element is freed once it is out of the array, and a walk on another thread went on into it (a use after free). No script
// code runs under the lock. The collector only looks up the addresses of handles and reference type elements among the
// objects it holds, so their arrays move elements without the lock.
static bool CollectorReadsElements(asITypeInfo *objType, int subTypeId)
{
	// The type id first: an array of primitives or of handles is answered without a call
	if( !(subTypeId & asTYPEID_MASK_OBJECT) || (subTypeId & asTYPEID_OBJHANDLE) || !(objType->GetFlags() & asOBJ_GC) )
		return false;
	asITypeInfo *subType = objType->GetSubType();
	return subType && (subType->GetFlags() & asOBJ_VALUE) && (subType->GetFlags() & asOBJ_GC);
}

// Allows the application to set which memory routines should be used by the array object
void CScriptArray::SetMemoryFunctions(asALLOCFUNC_t allocFunc, asFREEFUNC_t freeFunc)
{
	userAlloc = allocFunc;
	userFree = freeFunc;
}

static void RegisterScriptArray_Native(asIScriptEngine *engine);
static void RegisterScriptArray_Generic(asIScriptEngine *engine);

struct SArrayBuffer
{
	asDWORD maxElements;
	asDWORD numElements;
	asBYTE  data[1];
};

struct SArrayCache
{
	asIScriptFunction *cmpFunc;
	asIScriptFunction *eqFunc;
	int cmpFuncReturnCode; // To allow better error message in case of multiple matches
	int eqFuncReturnCode;
};

// We just define a number here that we assume nobody else is using for
// object type user data. The add-ons have reserved the numbers 1000
// through 1999 for this purpose, so we should be fine.
const asPWORD ARRAY_CACHE = 1000;

static void CleanupTypeInfoArrayCache(asITypeInfo *type)
{
	SArrayCache *cache = reinterpret_cast<SArrayCache*>(type->GetUserData(ARRAY_CACHE));
	if( cache )
	{
		cache->~SArrayCache();
		userFree(cache);
	}
}

// ALTERED: an array whose buffer couldn't be made ("Out of memory" or "Too large array size", the context has the exception) is
// released here instead of handed out: every method but the destructor reads the buffer, and the application callers that
// check for null were never told of the failure. With no active context the caller only sees the null.
static CScriptArray *ArrayOrNull(CScriptArray *a, bool made)
{
	if( made ) return a;
	a->Release();
	return 0;
}

CScriptArray* CScriptArray::Create(asITypeInfo *ti, asUINT length)
{
	// Allocate the memory
	void *mem = userAlloc(sizeof(CScriptArray));
	if( mem == 0 )
	{
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Out of memory");

		return 0;
	}

	// Initialize the object
	CScriptArray *a = new(mem) CScriptArray(length, ti);

	return ArrayOrNull(a, a->buffer != 0);
}

CScriptArray* CScriptArray::Create(asITypeInfo *ti, void *initList)
{
	// Allocate the memory
	void *mem = userAlloc(sizeof(CScriptArray));
	if( mem == 0 )
	{
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Out of memory");

		return 0;
	}

	// Initialize the object
	CScriptArray *a = new(mem) CScriptArray(ti, initList);

	return ArrayOrNull(a, a->buffer != 0);
}

CScriptArray* CScriptArray::Create(asITypeInfo *ti, asUINT length, void *defVal)
{
	// Allocate the memory
	void *mem = userAlloc(sizeof(CScriptArray));
	if( mem == 0 )
	{
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Out of memory");

		return 0;
	}

	// Initialize the object
	CScriptArray *a = new(mem) CScriptArray(length, defVal, ti);

	return ArrayOrNull(a, a->buffer != 0);
}

CScriptArray* CScriptArray::Create(asITypeInfo *ti)
{
	return CScriptArray::Create(ti, asUINT(0));
}

// This optional callback is called when the template type is first used by the compiler.
// It allows the application to validate if the template can be instantiated for the requested
// subtype at compile time, instead of at runtime. The output argument dontGarbageCollect
// allow the callback to tell the engine if the template instance type shouldn't be garbage collected,
// i.e. no asOBJ_GC flag.
static bool ScriptArrayTemplateCallback(asITypeInfo *ti, bool &dontGarbageCollect)
{
	// Make sure the subtype can be instantiated with a default factory/constructor,
	// otherwise we won't be able to instantiate the elements.
	int typeId = ti->GetSubTypeId();
	if( typeId == asTYPEID_VOID )
		return false;
	if( (typeId & asTYPEID_MASK_OBJECT) && !(typeId & asTYPEID_OBJHANDLE) )
	{
		asITypeInfo *subtype = ti->GetEngine()->GetTypeInfoById(typeId);
		asQWORD flags = subtype->GetFlags();
		if( (flags & asOBJ_VALUE) && !(flags & asOBJ_POD) )
		{
			// Verify that there is a default constructor
			bool found = false;
			for( asUINT n = 0; n < subtype->GetBehaviourCount(); n++ )
			{
				asEBehaviours beh;
				asIScriptFunction *func = subtype->GetBehaviourByIndex(n, &beh);
				if( beh != asBEHAVE_CONSTRUCT ) continue;

				if( func->GetParamCount() == 0 )
				{
					// Found the default constructor
					found = true;
					break;
				}
			}

			if( !found )
			{
				// There is no default constructor
				// TODO: Should format the message to give the name of the subtype for better understanding
				ti->GetEngine()->WriteMessage("array", 0, 0, asMSGTYPE_ERROR, "The subtype has no default constructor");
				return false;
			}
		}
		else if( (flags & asOBJ_REF) )
		{
			bool found = false;

			// If value assignment for ref type has been disabled then the array
			// can be created if the type has a default factory function
			if( !ti->GetEngine()->GetEngineProperty(asEP_DISALLOW_VALUE_ASSIGN_FOR_REF_TYPE) )
			{
				// Verify that there is a default factory
				for( asUINT n = 0; n < subtype->GetFactoryCount(); n++ )
				{
					asIScriptFunction *func = subtype->GetFactoryByIndex(n);
					if( func->GetParamCount() == 0 )
					{
						// Found the default factory
						found = true;
						break;
					}
				}
			}

			if( !found )
			{
				// No default factory
				char buffer[1024];
				snprintf(buffer, sizeof(buffer), "The subtype '%s' has no default factory", subtype ? subtype->GetEngine()->GetTypeDeclaration(subtype->GetTypeId()) : "UNKNOWN");
				ti->GetEngine()->WriteMessage("array", 0, 0, asMSGTYPE_ERROR, buffer);
				return false;
			}
		}

		// If the object type is not garbage collected then the array also doesn't need to be
		if( !(flags & asOBJ_GC) )
			dontGarbageCollect = true;
	}
	else if( !(typeId & asTYPEID_OBJHANDLE) )
	{
		// Arrays with primitives cannot form circular references,
		// thus there is no need to garbage collect them
		dontGarbageCollect = true;
	}
	else
	{
		assert( typeId & asTYPEID_OBJHANDLE );

		// It is not necessary to set the array as garbage collected for all handle types.
		// If it is possible to determine that the handle cannot refer to an object type
		// that can potentially form a circular reference with the array then it is not
		// necessary to make the array garbage collected.
		asITypeInfo *subtype = ti->GetEngine()->GetTypeInfoById(typeId);
		asQWORD flags = subtype->GetFlags();
		if( !(flags & asOBJ_GC) )
		{
			if( (flags & asOBJ_SCRIPT_OBJECT) )
			{
				// Even if a script class is by itself not garbage collected, it is possible
				// that classes that derive from it may be, so it is not possible to know
				// that no circular reference can occur.
				if( (flags & asOBJ_NOINHERIT) )
				{
					// A script class declared as final cannot be inherited from, thus
					// we can be certain that the object cannot be garbage collected.
					dontGarbageCollect = true;
				}
			}
			else
			{
				// For application registered classes we assume the application knows
				// what it is doing and don't mark the array as garbage collected unless
				// the type is also garbage collected.
				dontGarbageCollect = true;
			}
		}
	}

	// The type is ok
	return true;
}

asINT64 CScriptArray_opForBegin(const CScriptArray*)
{
	return 0;
}

bool CScriptArray_opForEnd(asINT64 iter, const CScriptArray*arr)
{
	if (arr == 0 || arr->GetSize() <= iter)
		return true;

	return false;
}

asINT64 CScriptArray_opForNext(asINT64 iter, const CScriptArray*)
{
	return iter + 1;
}

asINT64 CScriptArray_opForValue1(asINT64 iter, const CScriptArray*)
{
	return iter;
}

// Registers the template array type
void RegisterScriptArray(asIScriptEngine *engine, bool defaultArray)
{
	engine->SetUserData(&OwnBufferSwapLock(), ARRAY_BUFFER_LOCK); // see BufferSwapLock()

	if( strstr(asGetLibraryOptions(), "AS_MAX_PORTABILITY") == 0 )
		RegisterScriptArray_Native(engine);
	else
		RegisterScriptArray_Generic(engine);

	if( defaultArray )
	{
		int r = engine->RegisterDefaultArrayType("array<T>"); assert( r >= 0 );
		UNUSED_VAR(r);
	}
}

static void RegisterScriptArray_Native(asIScriptEngine *engine)
{
	int r = 0;
	UNUSED_VAR(r);

	// Register the object type user data clean up
	engine->SetTypeInfoUserDataCleanupCallback(CleanupTypeInfoArrayCache, ARRAY_CACHE);

	// Register the array type as a template
	r = engine->RegisterObjectType("array<class T>", 0, asOBJ_REF | asOBJ_GC | asOBJ_TEMPLATE); assert( r >= 0 );

	// Register a callback for validating the subtype before it is used
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_TEMPLATE_CALLBACK, "bool f(int&in, bool&out)", asFUNCTION(ScriptArrayTemplateCallback), asCALL_CDECL); assert( r >= 0 );

	// Templates receive the object type as the first parameter. To the script writer this is hidden
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_FACTORY, "array<T>@ f(int&in)", asFUNCTIONPR(CScriptArray::Create, (asITypeInfo*), CScriptArray*), asCALL_CDECL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_FACTORY, "array<T>@ f(int&in, uint length) explicit", asFUNCTIONPR(CScriptArray::Create, (asITypeInfo*, asUINT), CScriptArray*), asCALL_CDECL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_FACTORY, "array<T>@ f(int&in, uint length, const T &in value)", asFUNCTIONPR(CScriptArray::Create, (asITypeInfo*, asUINT, void *), CScriptArray*), asCALL_CDECL); assert( r >= 0 );

	// Register the factory that will be used for initialization lists
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_LIST_FACTORY, "array<T>@ f(int&in type, int&in list) {repeat T}", asFUNCTIONPR(CScriptArray::Create, (asITypeInfo*, void*), CScriptArray*), asCALL_CDECL); assert( r >= 0 );

	// The memory management methods
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_ADDREF, "void f()", asMETHOD(CScriptArray,AddRef), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_RELEASE, "void f()", asMETHOD(CScriptArray,Release), asCALL_THISCALL); assert( r >= 0 );

	// The index operator returns the template subtype
	r = engine->RegisterObjectMethod("array<T>", "T &opIndex(int64 index)", asMETHODPR(CScriptArray, At, (asINT64), void*), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "const T &opIndex(int64 index) const", asMETHODPR(CScriptArray, At, (asINT64) const, const void*), asCALL_THISCALL); assert( r >= 0 );

	// Support for foreach
	r = engine->RegisterObjectMethod("array<T>", "int64 opForBegin() const", asFUNCTIONPR(CScriptArray_opForBegin, (const CScriptArray *), asINT64), asCALL_CDECL_OBJLAST); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "bool opForEnd(int64 iterator) const", asFUNCTIONPR(CScriptArray_opForEnd, (asINT64, const CScriptArray*), bool), asCALL_CDECL_OBJLAST); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "int64 opForNext(int64 iterator) const", asFUNCTIONPR(CScriptArray_opForNext, (asINT64, const CScriptArray*), asINT64), asCALL_CDECL_OBJLAST); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "const T &opForValue0(int64 index) const", asMETHODPR(CScriptArray, At, (asINT64) const, const void*), asCALL_THISCALL); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "int64 opForValue1(int64 index) const", asFUNCTIONPR(CScriptArray_opForValue1, (asINT64, const CScriptArray*), asINT64), asCALL_CDECL_OBJLAST); assert(r >= 0);

	// The assignment operator
	r = engine->RegisterObjectMethod("array<T>", "array<T> &opAssign(const array<T>&in other)", asMETHOD(CScriptArray, operator=), asCALL_THISCALL); assert( r >= 0 );

	// Other methods
	r = engine->RegisterObjectMethod("array<T>", "void insert_at(uint index, const T&in value)", asMETHODPR(CScriptArray, InsertAt, (asUINT, void *), void), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void insert_at(uint index, const array<T>& arr)", asMETHODPR(CScriptArray, InsertAt, (asUINT, const CScriptArray &), void), asCALL_THISCALL); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void insert_last(const T&in value)", asMETHODPR(CScriptArray, InsertLast, (void*), void), asCALL_THISCALL); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void extend(const array<T>& arr)", asMETHODPR(CScriptArray, InsertLast, (const CScriptArray &), void), asCALL_THISCALL); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void remove_at(uint index)", asMETHOD(CScriptArray, RemoveAt), asCALL_THISCALL); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void remove_last()", asMETHOD(CScriptArray, RemoveLast), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void remove_range(uint start, uint count)", asMETHOD(CScriptArray, RemoveRange), asCALL_THISCALL); assert(r >= 0);
	// TODO: Should length() and resize() be deprecated as the property accessors do the same thing?
	// TODO: Register as size() for consistency with other types
#if AS_USE_ACCESSORS != 1
	r = engine->RegisterObjectMethod("array<T>", "uint length() const", asMETHOD(CScriptArray, GetSize), asCALL_THISCALL); assert( r >= 0 );
#endif
	r = engine->RegisterObjectMethod("array<T>", "void reserve(uint length)", asMETHOD(CScriptArray, Reserve), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void resize(uint length)", asMETHODPR(CScriptArray, Resize, (asUINT), void), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_ascending()", asMETHODPR(CScriptArray, SortAsc, (), void), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_ascending(uint startAt, uint count)", asMETHODPR(CScriptArray, SortAsc, (asUINT, asUINT), void), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_descending()", asMETHODPR(CScriptArray, SortDesc, (), void), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_descending(uint startAt, uint count)", asMETHODPR(CScriptArray, SortDesc, (asUINT, asUINT), void), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "T &front()", asMETHOD(CScriptArray, Front), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "T &back()", asMETHOD(CScriptArray, Back), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void reverse()", asMETHOD(CScriptArray, Reverse), asCALL_THISCALL); assert( r >= 0 );
	// The token 'if_handle_then_const' tells the engine that if the type T is a handle, then it should refer to a read-only object
	r = engine->RegisterObjectMethod("array<T>", "int find(const T&in if_handle_then_const value) const", asMETHODPR(CScriptArray, Find, (const void*) const, int), asCALL_THISCALL); assert( r >= 0 );
	// TODO: It should be "int find(const T&in value, uint startAt = 0) const"
	r = engine->RegisterObjectMethod("array<T>", "int find(uint startAt, const T&in if_handle_then_const value) const", asMETHODPR(CScriptArray, Find, (asUINT, const void*) const, int), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "int find_by_ref(const T&in if_handle_then_const value) const", asMETHODPR(CScriptArray, FindByRef, (const void*) const, int), asCALL_THISCALL); assert( r >= 0 );
	// TODO: It should be "int find_by_ref(const T&in value, uint startAt = 0) const"
	r = engine->RegisterObjectMethod("array<T>", "int find_by_ref(uint startAt, const T&in if_handle_then_const value) const", asMETHODPR(CScriptArray, FindByRef, (asUINT, const void*) const, int), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "bool opEquals(const array<T>&in other) const", asMETHOD(CScriptArray, operator==), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "bool is_empty() const", asMETHOD(CScriptArray, IsEmpty), asCALL_THISCALL); assert( r >= 0 );

	// Sort with callback for comparison
	r = engine->RegisterFuncdef("bool array<T>::less(const T&in if_handle_then_const a, const T&in if_handle_then_const b)"); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort(const less &in callback, uint startAt = 0, uint count = uint(-1))", asMETHODPR(CScriptArray, Sort, (asIScriptFunction*, asUINT, asUINT), void), asCALL_THISCALL); assert(r >= 0);

#if AS_USE_STLNAMES != 1 && AS_USE_ACCESSORS == 1
	// Register virtual properties
	r = engine->RegisterObjectMethod("array<T>", "uint get_length() const property", asMETHOD(CScriptArray, GetSize), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void set_length(uint length) property", asMETHODPR(CScriptArray, Resize, (asUINT), void), asCALL_THISCALL); assert( r >= 0 );
#endif

	// Register GC behaviours in case the array needs to be garbage collected
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_GETREFCOUNT, "int f()", asMETHOD(CScriptArray, GetRefCount), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_SETGCFLAG, "void f()", asMETHOD(CScriptArray, SetFlag), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_GETGCFLAG, "bool f()", asMETHOD(CScriptArray, GetFlag), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_ENUMREFS, "void f(int&in)", asMETHOD(CScriptArray, EnumReferences), asCALL_THISCALL); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_RELEASEREFS, "void f(int&in)", asMETHOD(CScriptArray, ReleaseAllHandles), asCALL_THISCALL); assert( r >= 0 );

#if AS_USE_STLNAMES == 1
	// Same as length
	r = engine->RegisterObjectMethod("array<T>", "uint size() const", asMETHOD(CScriptArray, GetSize), asCALL_THISCALL); assert( r >= 0 );
	// Same as isEmpty
	r = engine->RegisterObjectMethod("array<T>", "bool empty() const", asMETHOD(CScriptArray, IsEmpty), asCALL_THISCALL); assert( r >= 0 );
	// Same as insertLast
	r = engine->RegisterObjectMethod("array<T>", "void push_back(const T&in value)", asMETHODPR(CScriptArray, InsertLast, (void*), void), asCALL_THISCALL); assert( r >= 0 );
	// Same as removeLast
	r = engine->RegisterObjectMethod("array<T>", "void pop_back()", asMETHOD(CScriptArray, RemoveLast), asCALL_THISCALL); assert( r >= 0 );
	// Same as insertAt
	r = engine->RegisterObjectMethod("array<T>", "void insert(uint index, const T&in value)", asMETHODPR(CScriptArray, InsertAt, (asUINT, void *), void), asCALL_THISCALL); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void insert(uint index, const array<T>& arr)", asMETHODPR(CScriptArray, InsertAt, (asUINT, const CScriptArray &), void), asCALL_THISCALL); assert(r >= 0);
	// Same as removeAt
	r = engine->RegisterObjectMethod("array<T>", "void erase(uint index)", asMETHOD(CScriptArray, RemoveAt), asCALL_THISCALL); assert( r >= 0 );
#endif
}

CScriptArray &CScriptArray::operator=(const CScriptArray &other)
{
	// Only perform the copy if the array types are the same
	if( &other != this &&
		other.GetArrayObjectType() == GetArrayObjectType() )
	{
		// ALTERED: both arrays are held, see CopyElements
		SArrayHold holdThis(this), holdOther(&other);

		// Make sure the arrays are of the same size
		Resize(other.buffer->numElements);

		// Copy the value of each element
		CopyElements(other);
	}

	return *this;
}

CScriptArray::CScriptArray(asITypeInfo *ti, void *buf)
{
	// The object type should be the template instance of the array
	assert( ti && string(ti->GetName()) == "array" );

	refCount = 1;
	gcFlag.store(false, std::memory_order_relaxed);
	objType = ti;
	objType->AddRef();
	buffer = 0;

	Precache();

	asIScriptEngine *engine = ti->GetEngine();

	// Determine element size
	if( subTypeId & asTYPEID_MASK_OBJECT )
		elementSize = sizeof(asPWORD);
	else
		elementSize = engine->GetSizeOfPrimitiveType(subTypeId);

	// Determine the initial size from the buffer
	asUINT length = *(asUINT*)buf;

	// Make sure the array size isn't too large for us to handle
	if( !CheckMaxSize(length) )
	{
		// Don't continue with the initialization
		return;
	}

	// Copy the values of the array elements from the buffer
	if( (ti->GetSubTypeId() & asTYPEID_MASK_OBJECT) == 0 )
	{
		CreateBuffer(&buffer, length);
		if( !buffer ) return; // ALTERED: see the constructor below

		// Copy the values of the primitive type into the internal buffer
		if( length > 0 )
			memcpy(At(0), (((asUINT*)buf)+1), size_t(length) * elementSize);
	}
	else if( ti->GetSubTypeId() & asTYPEID_OBJHANDLE )
	{
		CreateBuffer(&buffer, length);
		if( !buffer ) return; // ALTERED: see the constructor below

		// Copy the handles into the internal buffer
		if( length > 0 )
			memcpy(At(0), (((asUINT*)buf)+1), size_t(length) * elementSize);

		// With object handles it is safe to clear the memory in the received buffer
		// instead of increasing the ref count. It will save time both by avoiding the
		// call the increase ref, and also relieve the engine from having to release
		// its references too
		memset((((asUINT*)buf)+1), 0, size_t(length) * elementSize);
	}
	else if( ti->GetSubType()->GetFlags() & asOBJ_REF )
	{
		// Only allocate the buffer, but not the objects
		subTypeId |= asTYPEID_OBJHANDLE;
		CreateBuffer(&buffer, length);
		if( !buffer ) return; // ALTERED: see the constructor below; a throw here lost the memory Create() allocated
		subTypeId &= ~asTYPEID_OBJHANDLE;

		// Copy the handles into the internal buffer
		if( length > 0 )
			memcpy(buffer->data, (((asUINT*)buf)+1), size_t(length) * elementSize);

		// For ref types we can do the same as for handles, as they are
		// implicitly stored as handles.
		memset((((asUINT*)buf)+1), 0, size_t(length) * elementSize);
	}
	else
	{
		// TODO: Optimize by calling the copy constructor of the object instead of
		//       constructing with the default constructor and then assigning the value
		// TODO: With C++11 ideally we should be calling the move constructor, instead
		//       of the copy constructor as the engine will just discard the objects in the
		//       buffer afterwards.
		CreateBuffer(&buffer, length);
		if( !buffer ) return; // ALTERED: see the constructor below

		// For value types we need to call the opAssign for each individual object
		// ALTERED: the copying stops at the first element that couldn't be assigned (its opAssign raised an exception, or the
		// element couldn't be made for want of memory): the rest were assigned with the exception raised, running the script's
		// opAssign for each of them anyway.
		asIScriptContext *ctx = asGetActiveContext();
		for( asUINT n = 0; n < length; n++ )
		{
			void *obj = At(n);
			asBYTE *srcObj = (asBYTE*)buf;
			srcObj += 4 + n*ti->GetSubType()->GetSize();
			if( engine->AssignScriptObject(obj, srcObj, ti->GetSubType()) < 0 || (ctx && ctx->GetState() == asEXECUTION_EXCEPTION) )
				break;
		}
	}

	// Notify the GC of the successful creation
	if( objType->GetFlags() & asOBJ_GC )
		objType->GetEngine()->NotifyGarbageCollectorOfNewObject(this, objType);
}

CScriptArray::CScriptArray(asUINT length, asITypeInfo *ti)
{
	// The object type should be the template instance of the array
	assert( ti && string(ti->GetName()) == "array" );

	refCount = 1;
	gcFlag.store(false, std::memory_order_relaxed);
	objType = ti;
	objType->AddRef();
	buffer = 0;

	Precache();

	// Determine element size
	if( subTypeId & asTYPEID_MASK_OBJECT )
		elementSize = sizeof(asPWORD);
	else
		elementSize = objType->GetEngine()->GetSizeOfPrimitiveType(subTypeId);

	// Make sure the array size isn't too large for us to handle
	if( !CheckMaxSize(length) )
	{
		// Don't continue with the initialization
		return;
	}

	CreateBuffer(&buffer, length);
	// ALTERED: out of memory, see the constructor below
	if( !buffer ) return;

	// Notify the GC of the successful creation
	if( objType->GetFlags() & asOBJ_GC )
		objType->GetEngine()->NotifyGarbageCollectorOfNewObject(this, objType);
}

CScriptArray::CScriptArray(const CScriptArray &other)
{
	refCount = 1;
	gcFlag.store(false, std::memory_order_relaxed);
	objType = other.objType;
	objType->AddRef();
	buffer = 0;

	Precache();

	elementSize = other.elementSize;

	if( objType->GetFlags() & asOBJ_GC )
		objType->GetEngine()->NotifyGarbageCollectorOfNewObject(this, objType);

	CreateBuffer(&buffer, 0);

	// Copy the content
	*this = other;
}

CScriptArray::CScriptArray(asUINT length, void *defVal, asITypeInfo *ti)
{
	// The object type should be the template instance of the array
	assert( ti && string(ti->GetName()) == "array" );

	refCount = 1;
	gcFlag.store(false, std::memory_order_relaxed);
	objType = ti;
	objType->AddRef();
	buffer = 0;

	Precache();

	// Determine element size
	if( subTypeId & asTYPEID_MASK_OBJECT )
		elementSize = sizeof(asPWORD);
	else
		elementSize = objType->GetEngine()->GetSizeOfPrimitiveType(subTypeId);

	// Make sure the array size isn't too large for us to handle
	if( !CheckMaxSize(length) )
	{
		// Don't continue with the initialization
		return;
	}

	CreateBuffer(&buffer, length);
	// ALTERED: when the buffer couldn't be allocated the script has its exception, and there is nothing to initialize: GetSize() below
	// read the size from the null buffer (array<int>(536870912, 7) with 2 GB not to be had), and the collector was told of an array
	// EnumReferences() can't walk.
	if( !buffer ) return;

	// Notify the GC of the successful creation
	if( objType->GetFlags() & asOBJ_GC )
		objType->GetEngine()->NotifyGarbageCollectorOfNewObject(this, objType);

	// Initialize the elements with the default value
	for( asUINT n = 0; n < GetSize(); n++ )
		SetValue(n, defVal);
}

void CScriptArray::SetValue(asINT64 index, void *value)
{
	// At() will take care of the out-of-bounds checking, though
	// if called from the application then nothing will be done
	void *ptr = At(index);
	if( ptr == 0 ) return;

	if ((subTypeId & ~asTYPEID_MASK_SEQNBR) && !(subTypeId & asTYPEID_OBJHANDLE))
	{
		asITypeInfo *subType = objType->GetSubType();
		// ALTERED: the element and the value are held while the assignment runs, see SElementHold. A caller that goes on using
		// the array after this holds it.
		SElementHold holdElement(objType->GetEngine(), subType, ptr), holdValue(objType->GetEngine(), subType, value);
		if (subType->GetFlags() & asOBJ_ASHANDLE)
		{
			// For objects that should work as handles we must use the opHndlAssign method
			// TODO: Must support alternative syntaxes as well
			// TODO: Move the lookup of the opHndlAssign method to Precache() so it is only done once
			string decl = string(subType->GetName()) + "& opHndlAssign(const " + string(subType->GetName()) + "&in)";
			asIScriptFunction* func = subType->GetMethodByDecl(decl.c_str());
			if (func)
			{
				// TODO: Reuse active context if existing
				asIScriptEngine* engine = objType->GetEngine();
				asIScriptContext* ctx = engine->RequestContext();
				// ALTERED: the engine's pool can't always give a context (no memory to make one), which was prepared all the same (a crash)
				if (!ctx)
				{
					if (asIScriptContext* active = asGetActiveContext())
						active->SetException("Out of memory");
					return;
				}
				ctx->Prepare(func);
				ctx->SetObject(ptr);
				ctx->SetArgAddress(0, value);
				// TODO: Handle errors
				ctx->Execute();
				engine->ReturnContext(ctx);
			}
			else
			{
				// opHndlAssign doesn't exist, so try ordinary value assign instead
				objType->GetEngine()->AssignScriptObject(ptr, value, subType);
			}
		}
		else
			objType->GetEngine()->AssignScriptObject(ptr, value, subType);
	}
	else if( subTypeId & asTYPEID_OBJHANDLE )
	{
		void *tmp = *(void**)ptr;
		*(void**)ptr = *(void**)value;
		objType->GetEngine()->AddRefScriptObject(*(void**)value, objType->GetSubType());
		if( tmp )
			objType->GetEngine()->ReleaseScriptObject(tmp, objType->GetSubType());
	}
	else if( subTypeId == asTYPEID_BOOL ||
			 subTypeId == asTYPEID_INT8 ||
			 subTypeId == asTYPEID_UINT8 )
		*(char*)ptr = *(char*)value;
	else if( subTypeId == asTYPEID_INT16 ||
			 subTypeId == asTYPEID_UINT16 )
		*(short*)ptr = *(short*)value;
	else if( subTypeId == asTYPEID_INT32 ||
			 subTypeId == asTYPEID_UINT32 ||
			 subTypeId == asTYPEID_FLOAT )
		*(int*)ptr = *(int*)value;
	else if( subTypeId == asTYPEID_INT64 ||
			 subTypeId == asTYPEID_UINT64 ||
			 subTypeId == asTYPEID_DOUBLE )
		*(double*)ptr = *(double*)value;
	else // ALTERED: an enum (they have a type id larger than doubles), of its underlying type's size, see CompareEnum
		memcpy(ptr, value, elementSize);
}

CScriptArray::~CScriptArray()
{
	if( buffer )
	{
		DeleteBuffer(buffer);
		buffer = 0;
	}
	if( objType ) objType->Release();
}

asUINT CScriptArray::GetSize() const
{
	return buffer->numElements;
}

bool CScriptArray::IsEmpty() const
{
	return buffer->numElements == 0;
}

void CScriptArray::Reserve(asUINT maxElements)
{
	if( maxElements <= buffer->maxElements )
		return;

	if( !CheckMaxSize(maxElements) )
		return;

	// Allocate memory for the buffer
	SArrayBuffer *newBuffer = reinterpret_cast<SArrayBuffer*>(userAlloc(sizeof(SArrayBuffer)-1 + size_t(elementSize)*maxElements));
	if( newBuffer )
	{
		newBuffer->numElements = buffer->numElements;
		newBuffer->maxElements = maxElements;
	}
	else
	{
		// Out of memory
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Out of memory");
		return;
	}

	// As objects in arrays of objects are not stored inline, it is safe to use memcpy here
	// since we're just copying the pointers to objects and not the actual objects.
	memcpy(newBuffer->data, buffer->data, size_t(buffer->numElements)*elementSize);

	// Install the new buffer before releasing the old one, see BufferSwapLock. Only an array the garbage collector
	// tracks can be walked by it.
	SArrayBuffer *oldBuffer = buffer;
	{
		std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
		if( objType->GetFlags() & asOBJ_GC ) guard.lock();
		buffer = newBuffer;
	}
	userFree(oldBuffer);
}

void CScriptArray::Resize(asUINT numElements)
{
	if( !CheckMaxSize(numElements) )
		return;

	Resize((int)numElements - (int)buffer->numElements, (asUINT)-1);
}

void CScriptArray::RemoveRange(asUINT start, asUINT count)
{
	if (count == 0)
		return;

	if( buffer == 0 || start > buffer->numElements )
	{
		// If this is called from a script we raise a script exception
		asIScriptContext *ctx = asGetActiveContext();
		if (ctx)
			ctx->SetException("Index out of bounds");
		return;
	}

	// Cap count to the end of the array
	if (count > buffer->numElements - start)
		count = buffer->numElements - start;

	// ALTERED: the removed elements are taken out of the array first and released after, with the array held. Their
	// destructors are script code, which can let go of the array or change it: they ran while the elements were still in
	// it, and the removal then went on releasing and compacting a buffer they had freed or moved.
	SArrayHold hold(this);
	void *few[8];
	std::vector<void*> many;
	void **removed = 0;
	if( subTypeId & asTYPEID_MASK_OBJECT )
	{
		if( count > 8 )
			many.resize(count);
		removed = count > 8 ? &many[0] : few;
		memcpy(removed, buffer->data + size_t(start)*elementSize, count*sizeof(void*));
	}

	// Compact the elements
	// As objects in arrays of objects are not stored inline, it is safe to use memmove here
	// since we're just copying the pointers to objects and not the actual objects.
	{
		// ALTERED: see CollectorReadsElements
		std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
		if( CollectorReadsElements(objType, subTypeId) ) guard.lock();
		memmove(buffer->data + size_t(start)*elementSize, buffer->data + size_t(start + count)*elementSize, size_t(buffer->numElements - start - count)*elementSize);
		buffer->numElements -= count;
	}

	// Destroy the elements that were removed
	if( removed )
	{
		asIScriptEngine *engine = objType->GetEngine();
		asITypeInfo *subType = objType->GetSubType();
		for( asUINT n = 0; n < count; n++ )
			if( removed[n] )
				engine->ReleaseScriptObject(removed[n], subType);
	}
}

// Internal
// ALTERED: the constructors and destructors of the elements are script code, which can let go of the array or change it. The
// array is held for the call, the new elements are made before the array is changed and then put in where it then is, and
// removed elements are taken out before they are released (see RemoveRange). Constructors ran into a buffer not yet
// installed, so the resize then installed it over whatever they had done (an element they added was lost, one they removed
// was released again) or into a freed array, and destructors ran on elements still in the array.
// ALTERED: returns false when the elements couldn't be added (the exception is raised), and then leaves the array as it was: an element
// that couldn't be made was left null in it, where the application code that resized an array to fill it wrote through it, and
// InsertAt's SetValue() replaced the exception with "Index out of bounds" when no room could be made.
bool CScriptArray::Resize(int delta, asUINT at)
{
	if( delta < 0 )
	{
		if( -delta > (int)buffer->numElements )
			delta = -(int)buffer->numElements;
		if( at > buffer->numElements + delta )
			at = buffer->numElements + delta;
		if( delta < 0 )
			RemoveRange(at, (asUINT)-delta);
		return true;
	}

	if( delta == 0 ) return true;

	// Make sure the array size isn't too large for us to handle
	if( !CheckMaxSize(buffer->numElements + delta) )
		return false;

	SArrayHold hold(this);
	asIScriptEngine *engine = objType->GetEngine();
	asITypeInfo *subType = objType->GetSubType();

	// Create an object using the default constructor/factory for each new element of an array of objects. If one fails the
	// array isn't changed and the ones made are released below. There is no need to set an exception on the context, as
	// CreateScriptObject has already done that
	void *few[8];
	std::vector<void*> many;
	void **made = 0;
	bool allMade = true;
	if( (subTypeId & asTYPEID_MASK_OBJECT) && !(subTypeId & asTYPEID_OBJHANDLE) )
	{
		if( delta > 8 )
			many.resize(delta);
		made = delta > 8 ? &many[0] : few;
		memset(made, 0, delta*sizeof(void*));
		for( int n = 0; n < delta; n++ )
			if( (made[n] = engine->CreateScriptObject(subType)) == 0 )
			{
				allMade = false;
				break;
			}
	}

	// The constructors may have changed the array
	if( at > buffer->numElements )
		at = buffer->numElements;
	bool fits = allMade && CheckMaxSize(buffer->numElements + delta);
	SArrayBuffer *newBuffer = 0;
	if( fits && buffer->maxElements < buffer->numElements + delta )
	{
		// Allocate memory for the buffer. ALTERED: with room to grow by half again, so that elements added one at a time (insert_last in
		// a loop) cost an amortized constant time; a buffer exactly as large as needed copied every element on every addition, quadratic
		// in the length, which kept threads appending to a long array busy copying for seconds. The room is unused memory that nothing
		// can see (reserve() makes the same); when there is no memory for it, the buffer is made exactly as large as needed, as before.
		asUINT needed = buffer->numElements + delta;
		asUINT room = GrownCapacity(needed);
		if( room > needed )
			newBuffer = reinterpret_cast<SArrayBuffer*>(userAlloc(sizeof(SArrayBuffer)-1 + size_t(elementSize)*room));
		if( !newBuffer )
		{
			room = needed;
			newBuffer = reinterpret_cast<SArrayBuffer*>(userAlloc(sizeof(SArrayBuffer)-1 + size_t(elementSize)*needed));
		}
		if( newBuffer )
		{
			newBuffer->numElements = needed;
			newBuffer->maxElements = room;
		}
		else
		{
			// Out of memory
			asIScriptContext *ctx = asGetActiveContext();
			if( ctx )
				ctx->SetException("Out of memory");
			fits = false;
		}
	}
	if( !fits )
	{
		for( int n = 0; made && n < delta; n++ )
			if( made[n] )
				engine->ReleaseScriptObject(made[n], subType);
		return false;
	}

	// As objects in arrays of objects are not stored inline, it is safe to use memcpy and memmove here
	// since we're just copying the pointers to objects and not the actual objects.
	SArrayBuffer *dst = newBuffer ? newBuffer : buffer;
	{
		// ALTERED: the elements are moved in the installed buffer under the lock when the collector reads them, see
		// CollectorReadsElements
		std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
		if( !newBuffer && CollectorReadsElements(objType, subTypeId) ) guard.lock();
		if( newBuffer )
			memcpy(newBuffer->data, buffer->data, size_t(at)*elementSize);
		memmove(dst->data + size_t(at+delta)*elementSize, buffer->data + size_t(at)*elementSize, size_t(buffer->numElements - at)*elementSize);

		// Initialize the new elements with the objects made above, or set them to zero whether they are handles or primitives
		if( made )
			memcpy(dst->data + size_t(at)*elementSize, made, delta*sizeof(void*));
		else
			memset(dst->data + size_t(at)*elementSize, 0, size_t(delta)*elementSize);

		if( !newBuffer )
			buffer->numElements += delta;
	}

	if( newBuffer )
	{
		// Install the new buffer before releasing the old one, see BufferSwapLock. Only an array the garbage collector
		// tracks can be walked by it.
		SArrayBuffer *oldBuffer = buffer;
		{
			std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
			if( objType->GetFlags() & asOBJ_GC ) guard.lock();
			buffer = newBuffer;
		}
		userFree(oldBuffer);
	}
	return true;
}

// internal, ALTERED: the capacity Resize() gives a buffer it grows to hold numElements: half as much again as the array held, at
// least numElements, and never more than CheckMaxSize() allows
asUINT CScriptArray::GrownCapacity(asUINT numElements) const
{
	asUINT maxSize = 0xFFFFFFFFul - sizeof(SArrayBuffer) + 1;
	if( elementSize > 0 )
		maxSize /= elementSize;
	if( maxSize > 0x7FFFFFFFul )
		maxSize = 0x7FFFFFFFul;
	asUINT current = buffer->numElements;
	asUINT grown = current + current/2;
	if( grown < current || grown > maxSize ) // overflowed, or past the largest buffer
		grown = maxSize;
	return grown > numElements ? grown : numElements;
}

// internal
bool CScriptArray::CheckMaxSize(asUINT numElements)
{
	// This code makes sure the size of the buffer that is allocated
	// for the array doesn't overflow and becomes smaller than requested

	asUINT maxSize = 0xFFFFFFFFul - sizeof(SArrayBuffer) + 1;
	if( elementSize > 0 )
		maxSize /= elementSize;
	if( maxSize > 0x7FFFFFFFul )
		maxSize = 0x7FFFFFFFul;

	if( numElements > maxSize )
	{
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Too large array size");

		return false;
	}

	// OK
	return true;
}

asITypeInfo *CScriptArray::GetArrayObjectType() const
{
	return objType;
}

int CScriptArray::GetArrayTypeId() const
{
	return objType->GetTypeId();
}

int CScriptArray::GetElementTypeId() const
{
	return subTypeId;
}

int CScriptArray::GetElementSize() const
{
	return elementSize;
}

void CScriptArray::InsertAt(asUINT index, void *value)
{
	if( index > buffer->numElements )
	{
		// If this is called from a script we raise a script exception
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Index out of bounds");
		return;
	}

	// ALTERED: the array and the value are held while the new element is made and assigned (script code, see Resize and
	// SetValue). A handle is read before, as its variable can be changed.
	SArrayHold hold(this);
	void *handle = 0;
	if( subTypeId & asTYPEID_OBJHANDLE )
	{
		handle = *(void**)value;
		value = &handle;
	}
	SElementHold holdValue(objType->GetEngine(), objType->GetSubType(), (subTypeId & asTYPEID_OBJHANDLE) ? handle : ((subTypeId & asTYPEID_MASK_OBJECT) ? value : 0));

	// Make room for the new element
	// ALTERED: nothing more when it couldn't be made (see Resize)
	if( !Resize(1, index) )
		return;

	// Set the value of the new element
	SetValue(index, value);
}

void CScriptArray::InsertAt(asUINT index, const CScriptArray &arr)
{
	if (index > buffer->numElements)
	{
		asIScriptContext *ctx = asGetActiveContext();
		if (ctx)
			ctx->SetException("Index out of bounds");
		return;
	}

	if (objType != arr.objType)
	{
		// This shouldn't really be possible to happen when
		// called from a script, but let's check for it anyway
		asIScriptContext *ctx = asGetActiveContext();
		if (ctx)
			ctx->SetException("Mismatching array types");
		return;
	}

	// ALTERED: both arrays are held while the new elements are made and assigned (script code, see Resize and SetValue). The
	// elements are read from where they then are, as the assignments can change either array.
	SArrayHold holdThis(this), holdOther(&arr);
	// ALTERED: no more elements are assigned once an exception is raised (by the constructor of a new element, see Resize, or
	// by an element's opAssign), as for the array's assignment (see CopyElements), or exit() is called (see
	// ArrayCallbacksStopped): every element's opAssign ran after it.
	asIScriptContext *ctx = asGetActiveContext();
	const bool hadException = ctx && ctx->GetState() == asEXECUTION_EXCEPTION;
#define INSERT_STOPPED (ctx && ((!hadException && ctx->GetState() == asEXECUTION_EXCEPTION) || ArrayCallbacksStopped(ctx, 0)))
	asUINT elements = arr.GetSize();
	Resize(elements, index);
	if (&arr != this)
	{
		for (asUINT n = 0; n < arr.GetSize(); n++)
		{
			if (INSERT_STOPPED)
				break;
			// This const cast is allowed, since we know the
			// value will only be used to make a copy of it
			void *value = const_cast<void*>(arr.At(n));
			SetValue(index + n, value);
		}
	}
	else
	{
		// The array that is being inserted is the same as this one.
		// So we should iterate over the elements before the index,
		// and then the elements after
		for (asUINT n = 0; n < index; n++)
		{
			if (INSERT_STOPPED)
				break;
			// This const cast is allowed, since we know the
			// value will only be used to make a copy of it
			void *value = const_cast<void*>(arr.At(n));
			SetValue(index + n, value);
		}

		for (asUINT n = index + elements, m = 0; n < arr.GetSize(); n++, m++)
		{
			if (INSERT_STOPPED)
				break;
			// This const cast is allowed, since we know the
			// value will only be used to make a copy of it
			void *value = const_cast<void*>(arr.At(n));
			SetValue(index + index + m, value);
		}
	}
}
#undef INSERT_STOPPED

void CScriptArray::InsertLast(void *value)
{
	InsertAt(buffer->numElements, value);
}

void CScriptArray::InsertLast(const CScriptArray &arr)
{
	InsertAt(buffer->numElements, arr);
}

void CScriptArray::RemoveAt(asUINT index)
{
	if( index >= buffer->numElements )
	{
		// If this is called from a script we raise a script exception
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Index out of bounds");
		return;
	}

	// Remove the element
	Resize(-1, index);
}

void CScriptArray::RemoveLast()
{
	RemoveAt(buffer->numElements-1);
}

// Return a pointer to the array element. Returns 0 if the index is out of bounds
const void *CScriptArray::At(asINT64 index) const
{
	if( buffer && index < 0) index = buffer->numElements + index; // after the null check (no buffer after an allocation failure)
	if( buffer == 0 || index < 0 || index >= buffer->numElements )
	{
		// If this is called from a script we raise a script exception
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Index out of bounds");
		return 0;
	}

	if( (subTypeId & asTYPEID_MASK_OBJECT) && !(subTypeId & asTYPEID_OBJHANDLE) )
		return *(void**)(buffer->data + size_t(elementSize)*index);
	else
		return buffer->data + size_t(elementSize)*index;
}
void *CScriptArray::At(asINT64 index)
{
	return const_cast<void*>(const_cast<const CScriptArray *>(this)->At(index));
}

void *CScriptArray::Front()
{
	return this->At(0);
}
void *CScriptArray::Back()
{
	return this->At(-1);
}

void *CScriptArray::GetBuffer()
{
	return buffer->data;
}


// internal
void CScriptArray::CreateBuffer(SArrayBuffer **buf, asUINT numElements)
{
	*buf = reinterpret_cast<SArrayBuffer*>(userAlloc(sizeof(SArrayBuffer)-1+size_t(elementSize)*numElements));

	if( *buf )
	{
		(*buf)->numElements = numElements;
		(*buf)->maxElements = numElements;
		Construct(*buf, 0, numElements);
		// ALTERED: an element that couldn't be made (no memory, or its constructor raised an exception) fails the buffer, and with it
		// the array (see ArrayOrNull): Construct leaves it and the elements after it null, which the array then held. The script that
		// made the array gets the exception either way, but the application code making one, as array<string>(n) for a list it fills,
		// wrote through the null elements (vector_to_scriptarray and NVGT's other string[] makers, uri's query parameters).
		if( numElements > 0 && (subTypeId & asTYPEID_MASK_OBJECT) && !(subTypeId & asTYPEID_OBJHANDLE) &&
			((void**)(*buf)->data)[numElements - 1] == 0 )
		{
			DeleteBuffer(*buf);
			*buf = 0;
		}
	}
	else
	{
		// Oops, out of memory
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Out of memory");
	}
}

// internal
void CScriptArray::DeleteBuffer(SArrayBuffer *buf)
{
	Destruct(buf, 0, buf->numElements);

	// Free the buffer
	userFree(buf);
}

// internal
void CScriptArray::Construct(SArrayBuffer *buf, asUINT start, asUINT end)
{
	if( (subTypeId & asTYPEID_MASK_OBJECT) && !(subTypeId & asTYPEID_OBJHANDLE) )
	{
		// Create an object using the default constructor/factory for each element
		void **max = (void**)(buf->data + end * sizeof(void*));
		void **d = (void**)(buf->data + start * sizeof(void*));

		asIScriptEngine *engine = objType->GetEngine();
		asITypeInfo *subType = objType->GetSubType();

		for( ; d < max; d++ )
		{
			*d = (void*)engine->CreateScriptObject(subType);
			if( *d == 0 )
			{
				// Set the remaining entries to null so the destructor
				// won't attempt to destroy invalid objects later
				memset(d, 0, sizeof(void*)*(max-d));

				// There is no need to set an exception on the context,
				// as CreateScriptObject has already done that
				return;
			}
		}
	}
	else
	{
		// Set all elements to zero whether they are handles or primitives
		void *d = (void*)(buf->data + size_t(start) * elementSize);
		memset(d, 0, size_t(end-start)*elementSize);
	}
}

// internal
void CScriptArray::Destruct(SArrayBuffer *buf, asUINT start, asUINT end)
{
	if( subTypeId & asTYPEID_MASK_OBJECT )
	{
		asIScriptEngine *engine = objType->GetEngine();

		void **max = (void**)(buf->data + end * sizeof(void*));
		void **d   = (void**)(buf->data + start * sizeof(void*));

		for( ; d < max; d++ )
		{
			if( *d )
				engine->ReleaseScriptObject(*d, objType->GetSubType());
		}
	}
}


// internal
bool CScriptArray::Less(const void *a, const void *b, bool asc)
{
	if( !asc )
	{
		// Swap items
		const void *TEMP = a;
		a = b;
		b = TEMP;
	}

	if( !(subTypeId & ~asTYPEID_MASK_SEQNBR) )
	{
		// Simple compare of values
		switch( subTypeId )
		{
			#define COMPARE(T) *((const T*)a) < *((const T*)b)
			case asTYPEID_BOOL:   return COMPARE(bool);
			case asTYPEID_INT8:   return COMPARE(asINT8);
			case asTYPEID_INT16:  return COMPARE(asINT16);
			case asTYPEID_INT32:  return COMPARE(asINT32);
			case asTYPEID_INT64:  return COMPARE(asINT64);
			case asTYPEID_UINT8:  return COMPARE(asBYTE);
			case asTYPEID_UINT16: return COMPARE(asWORD);
			case asTYPEID_UINT32: return COMPARE(asDWORD);
			case asTYPEID_UINT64: return COMPARE(asQWORD);
			case asTYPEID_FLOAT:  return COMPARE(float);
			case asTYPEID_DOUBLE: return COMPARE(double);
			default: return CompareEnum(a, b, objType->GetSubType()) < 0; // ALTERED: all enums fall in this case, see CompareEnum
			#undef COMPARE
		}
	}

	return false;
}

void CScriptArray::Reverse()
{
	asUINT size = GetSize();

	if( size >= 2 )
	{
		// ALTERED: see CollectorReadsElements
		std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
		if( CollectorReadsElements(objType, subTypeId) ) guard.lock();

		asBYTE TEMP[16];

		for( asUINT i = 0; i < size / 2; i++ )
		{
			Copy(TEMP, GetArrayItemPointer(i));
			Copy(GetArrayItemPointer(i), GetArrayItemPointer(size - i - 1));
			Copy(GetArrayItemPointer(size - i - 1), TEMP);
		}
	}
}

bool CScriptArray::operator==(const CScriptArray &other) const
{
	if( objType != other.objType )
		return false;

	if( GetSize() != other.GetSize() )
		return false;

	asIScriptContext *cmpContext = 0;
	bool isNested = false;
	asIScriptContext *callerCtx = asGetActiveContext(); // ALTERED: see ArrayCallbacksStopped
	SArrayHold holdThis(this), holdOther(&other); // ALTERED: see SArrayHold

	if( subTypeId & ~asTYPEID_MASK_SEQNBR )
	{
		// Try to reuse the active context
		cmpContext = asGetActiveContext();
		if( cmpContext )
		{
			if( cmpContext->GetEngine() == objType->GetEngine() && cmpContext->PushState() >= 0 )
				isNested = true;
			else
				cmpContext = 0;
		}
		if( cmpContext == 0 )
		{
			// ALTERED: from the engine's pool, as for sorting, rather than a new context without the application's
			// callbacks: NVGT counts the statements of every context it runs towards a script_function.call()'s limit and
			// has its debugger stop at their breakpoints with its line callback, which a new context lacks.
			cmpContext = objType->GetEngine()->RequestContext();
			// ALTERED: the engine's pool can't always give a context (no memory to make one), which the comparisons then used (a crash)
			if( cmpContext == 0 )
			{
				if( callerCtx )
					callerCtx->SetException("Out of memory");
				return false;
			}
			// ALTERED: see OWN_CALLBACK_CONTEXT_USER_DATA (the context made here had no callbacks of the application's)
			cmpContext->SetUserData((void*)1, OWN_CALLBACK_CONTEXT_USER_DATA);
		}
	}

	// Check if all elements are equal
	bool isEqual = true;
	SArrayCache *cache = reinterpret_cast<SArrayCache*>(objType->GetUserData(ARRAY_CACHE));
	for( asUINT n = 0; n < GetSize(); n++ )
	{
		// ALTERED: an opEquals can change either array. At() gives null for an element that is no longer there, which was
		// then read as the element (a crash for an array of handles); arrays that changed size aren't equal any more.
		if( n >= other.GetSize() || !Equals(At(n), other.At(n), cmpContext, cache) )
		{
			isEqual = false;
			break;
		}
		// ALTERED: no more opEquals calls once the script is ending, see ArrayCallbacksStopped
		if( cmpContext && ArrayCallbacksStopped(callerCtx, cmpContext) )
			break;
	}
	if( isEqual && GetSize() != other.GetSize() )
		isEqual = false;

	if( cmpContext )
	{
		if( isNested )
		{
			asEContextState state = cmpContext->GetState();
			cmpContext->PopState();
			if( state == asEXECUTION_ABORTED )
				cmpContext->Abort();
		}
		else
		{
			cmpContext->SetUserData(0, OWN_CALLBACK_CONTEXT_USER_DATA); // ALTERED: see above
			objType->GetEngine()->ReturnContext(cmpContext);
		}
	}

	return isEqual;
}

// A comparison or sort callback run as a nested call of the script's context can't be left suspended (by the
// context manager's sleep() or yield() in it): the next Prepare() was refused, and the nested state popped while suspended
// left the callback's frames where PopState() expects the nested call's marker. It is resumed until it ends, as
// AngelScript's own nested calls are.
static int ExecuteResumed(asIScriptContext *ctx)
{
	int r;
	while( (r = ctx->Execute()) == asEXECUTION_SUSPENDED ) {}
	return r;
}

// ALTERED: sets the other element as the argument of an opEquals or opCmp, which can take it as a handle by &out reference
// (T@ &out), whose argument is the address of a handle: it is given that of a handle holding the element, and whatever the
// method left there is let go when this goes. The element itself was passed as that address, so the method's write to its
// parameter went over the element's first bytes and a read of it took them for a handle. It must live until the call ends.
struct SCompareArg
{
	asIScriptEngine *engine;
	asITypeInfo     *type;
	void            *handle;
	SCompareArg(asIScriptContext *ctx, asIScriptFunction *func, void *obj) : engine(ctx->GetEngine()), type(0), handle(0)
	{
		int typeId = 0;
		asDWORD flags = 0;
		func->GetParam(0, &typeId, &flags);
		if( (typeId & asTYPEID_OBJHANDLE) && (flags & asTM_OUTREF) )
		{
			type = engine->GetTypeInfoById(typeId);
			handle = obj;
			if( handle )
				engine->AddRefScriptObject(handle, type);
			ctx->SetArgAddress(0, &handle);
		}
		else
			ctx->SetArgObject(0, obj);
	}
	~SCompareArg()
	{
		if( handle )
			engine->ReleaseScriptObject(handle, type);
	}
	SCompareArg(const SCompareArg &) = delete;
	SCompareArg &operator=(const SCompareArg &) = delete;
};

// internal
bool CScriptArray::Equals(const void *a, const void *b, asIScriptContext *ctx, SArrayCache *cache) const
{
	// ALTERED: not an element that isn't there (see operator==)
	if( a == 0 || b == 0 )
		return false;

	if( !(subTypeId & ~asTYPEID_MASK_SEQNBR) )
	{
		// Simple compare of values
		switch( subTypeId )
		{
			#define COMPARE(T) *((const T*)a) == *((const T*)b)
			case asTYPEID_BOOL:   return COMPARE(bool);
			case asTYPEID_INT8:   return COMPARE(asINT8);
			case asTYPEID_INT16:  return COMPARE(asINT16);
			case asTYPEID_INT32:  return COMPARE(asINT32);
			case asTYPEID_INT64:  return COMPARE(asINT64);
			case asTYPEID_UINT8:  return COMPARE(asBYTE);
			case asTYPEID_UINT16: return COMPARE(asWORD);
			case asTYPEID_UINT32: return COMPARE(asDWORD);
			case asTYPEID_UINT64: return COMPARE(asQWORD);
			case asTYPEID_FLOAT:  return COMPARE(float);
			case asTYPEID_DOUBLE: return COMPARE(double);
			default: return CompareEnum(a, b, objType->GetSubType()) == 0; // ALTERED: all enums fall here, see CompareEnum
			#undef COMPARE
		}
	}
	else
	{
		int r = 0;

		if( subTypeId & asTYPEID_OBJHANDLE )
		{
			// Allow the find to work even if the array contains null handles
			if( *(const void*const*)a == *(const void*const*)b ) return true;
		}

		// ALTERED: both objects are held while the comparison runs (see SElementHold), as the sort holds the elements it compares:
		// an opEquals or opCmp that took its own element out of the array (or the other operand's out of the other array, for
		// ==) freed the object it was running on, or its argument, in the middle of the call.
		asIScriptEngine *engine = objType->GetEngine();
		SElementHold holdA(engine, objType->GetSubType(), (subTypeId & asTYPEID_OBJHANDLE) ? *((void**)a) : (void*)a);
		SElementHold holdB(engine, objType->GetSubType(), (subTypeId & asTYPEID_OBJHANDLE) ? *((void**)b) : (void*)b);

		// Execute object opEquals if available
		if( cache && cache->eqFunc )
		{
			// TODO: Add proper error handling
			r = ctx->Prepare(cache->eqFunc); assert(r >= 0);

			if( subTypeId & asTYPEID_OBJHANDLE )
			{
				r = ctx->SetObject(*((void**)a)); assert(r >= 0);
			}
			else
			{
				r = ctx->SetObject((void*)a); assert(r >= 0);
			}
			SCompareArg arg(ctx, cache->eqFunc, (subTypeId & asTYPEID_OBJHANDLE) ? *((void**)b) : (void*)b); // ALTERED: see SCompareArg

			r = ExecuteResumed(ctx);

			if( r == asEXECUTION_FINISHED )
				return ctx->GetReturnByte() != 0;

			return false;
		}

		// Execute object opCmp if available
		if( cache && cache->cmpFunc )
		{
			// TODO: Add proper error handling
			r = ctx->Prepare(cache->cmpFunc); assert(r >= 0);

			if( subTypeId & asTYPEID_OBJHANDLE )
			{
				r = ctx->SetObject(*((void**)a)); assert(r >= 0);
			}
			else
			{
				r = ctx->SetObject((void*)a); assert(r >= 0);
			}
			SCompareArg arg(ctx, cache->cmpFunc, (subTypeId & asTYPEID_OBJHANDLE) ? *((void**)b) : (void*)b); // ALTERED: see SCompareArg

			r = ExecuteResumed(ctx);

			if( r == asEXECUTION_FINISHED )
				return (int)ctx->GetReturnDWord() == 0;

			return false;
		}
	}

	return false;
}

int CScriptArray::FindByRef(const void *ref) const
{
	return FindByRef(0, ref);
}

int CScriptArray::FindByRef(asUINT startAt, const void *ref) const
{
	// Find the matching element by its reference
	asUINT size = GetSize();
	if( subTypeId & asTYPEID_OBJHANDLE )
	{
		// Dereference the pointer
		ref = *(const void*const*)ref;
		for( asUINT i = startAt; i < size; i++ )
		{
			if( *(const void*const*)At(i) == ref )
				return i;
		}
	}
	else
	{
		// Compare the reference directly
		for( asUINT i = startAt; i < size; i++ )
		{
			if( At(i) == ref )
				return i;
		}
	}

	return -1;
}

int CScriptArray::Find(const void *value) const
{
	return Find(0, value);
}

int CScriptArray::Find(asUINT startAt, const void *value) const
{
	// Check if the subtype really supports find()
	// TODO: Can't this be done at compile time too by the template callback
	SArrayCache *cache = 0;
	if( subTypeId & ~asTYPEID_MASK_SEQNBR )
	{
		cache = reinterpret_cast<SArrayCache*>(objType->GetUserData(ARRAY_CACHE));
		if( !cache || (cache->cmpFunc == 0 && cache->eqFunc == 0) )
		{
			asIScriptContext *ctx = asGetActiveContext();
			asITypeInfo* subType = objType->GetEngine()->GetTypeInfoById(subTypeId);

			// Throw an exception
			if( ctx )
			{
				char tmp[512];

				if( cache && cache->eqFuncReturnCode == asMULTIPLE_FUNCTIONS )
#if defined(_MSC_VER) && _MSC_VER >= 1500 && !defined(__S3E__)
					sprintf_s(tmp, 512, "Type '%s' has multiple matching opEquals or opCmp methods", subType->GetName());
#else
					snprintf(tmp, sizeof(tmp), "Type '%s' has multiple matching opEquals or opCmp methods", subType->GetName());
#endif
				else
#if defined(_MSC_VER) && _MSC_VER >= 1500 && !defined(__S3E__)
					sprintf_s(tmp, 512, "Type '%s' does not have a matching opEquals or opCmp method", subType->GetName());
#else
					snprintf(tmp, sizeof(tmp), "Type '%s' does not have a matching opEquals or opCmp method", subType->GetName());
#endif
				ctx->SetException(tmp);
			}

			return -1;
		}
	}

	asIScriptContext *cmpContext = 0;
	bool isNested = false;
	asIScriptContext *callerCtx = asGetActiveContext(); // ALTERED: see ArrayCallbacksStopped
	SArrayHold hold(this); // ALTERED: see SArrayHold

	if( subTypeId & ~asTYPEID_MASK_SEQNBR )
	{
		// Try to reuse the active context
		cmpContext = asGetActiveContext();
		if( cmpContext )
		{
			if( cmpContext->GetEngine() == objType->GetEngine() && cmpContext->PushState() >= 0 )
				isNested = true;
			else
				cmpContext = 0;
		}
		if( cmpContext == 0 )
		{
			// ALTERED: from the engine's pool, as for sorting, rather than a new context without the application's
			// callbacks: NVGT counts the statements of every context it runs towards a script_function.call()'s limit and
			// has its debugger stop at their breakpoints with its line callback, which a new context lacks.
			cmpContext = objType->GetEngine()->RequestContext();
			// ALTERED: see operator==
			if( cmpContext == 0 )
			{
				if( callerCtx )
					callerCtx->SetException("Out of memory");
				return -1;
			}
			cmpContext->SetUserData((void*)1, OWN_CALLBACK_CONTEXT_USER_DATA); // ALTERED: see operator==
		}
	}

	// Find the matching element
	int ret = -1;
	bool aborted = false; // ALTERED: a comparison was aborted, see ArrayScriptEnding

	// ALTERED: the size is read again after each comparison, as an opEquals can shrink the array; the element past its new
	// end was read as null, a crash for an array of handles
	for( asUINT i = startAt; i < GetSize(); i++ )
	{
		// value passed by reference
		if( Equals(At(i), value, cmpContext, cache) )
		{
			ret = (int)i;
			break;
		}
		// ALTERED: an aborted comparison is remembered, so that the abort is passed on below although the next comparison's
		// Prepare() clears it, and exit() ends the search, see ArrayScriptEnding
		if( cmpContext && cmpContext->GetState() == asEXECUTION_ABORTED )
			aborted = true;
		if( cmpContext && ArrayScriptEnding(callerCtx, cmpContext) )
			break;
	}

	if( cmpContext )
	{
		if( isNested )
		{
			asEContextState state = cmpContext->GetState();
			cmpContext->PopState();
			if( state == asEXECUTION_ABORTED || aborted ) // ALTERED: see aborted above
				cmpContext->Abort();
		}
		else
		{
			cmpContext->SetUserData(0, OWN_CALLBACK_CONTEXT_USER_DATA); // ALTERED: see above
			objType->GetEngine()->ReturnContext(cmpContext);
		}
	}

	return ret;
}



// internal
// Copy object handle or primitive value
// Even in arrays of objects the objects are allocated on
// the heap and the array stores the pointers to the objects
void CScriptArray::Copy(void *dst, void *src)
{
	memcpy(dst, src, elementSize);
}


// internal
// Swap two elements
// Even in arrays of objects the objects are allocated on 
// the heap and the array stores the pointers to the objects.
void CScriptArray::Swap(void* a, void* b)
{
	// ALTERED: see CollectorReadsElements
	std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
	if( CollectorReadsElements(objType, subTypeId) ) guard.lock();
	asBYTE tmp[16];
	Copy(tmp, a);
	Copy(a, b);
	Copy(b, tmp);
}


// internal
// Return pointer to array item (object handle or primitive value)
void *CScriptArray::GetArrayItemPointer(int index)
{
	return buffer->data + size_t(index) * elementSize;
}

// internal
// Return pointer to data in buffer (object or primitive)
void *CScriptArray::GetDataPointer(void *buf)
{
	if ((subTypeId & asTYPEID_MASK_OBJECT) && !(subTypeId & asTYPEID_OBJHANDLE) )
	{
		// Real address of object
		return reinterpret_cast<void*>(*(size_t*)buf);
	}
	else
	{
		// Primitive is just a raw data
		return buf;
	}
}


// Sort ascending
void CScriptArray::SortAsc()
{
	Sort(0, GetSize(), true);
}

// Sort ascending
void CScriptArray::SortAsc(asUINT startAt, asUINT count)
{
	Sort(startAt, count, true);
}

// Sort descending
void CScriptArray::SortDesc()
{
	Sort(0, GetSize(), false);
}

// Sort descending
void CScriptArray::SortDesc(asUINT startAt, asUINT count)
{
	Sort(startAt, count, false);
}

// internal
void CScriptArray::Sort(asUINT startAt, asUINT count, bool asc)
{
	// Subtype isn't primitive and doesn't have opCmp
	SArrayCache *cache = reinterpret_cast<SArrayCache*>(objType->GetUserData(ARRAY_CACHE));
	if( subTypeId & ~asTYPEID_MASK_SEQNBR )
	{
		if( !cache || cache->cmpFunc == 0 )
		{
			asIScriptContext *ctx = asGetActiveContext();
			asITypeInfo* subType = objType->GetEngine()->GetTypeInfoById(subTypeId);

			// Throw an exception
			if( ctx )
			{
				char tmp[512];

				if( cache && cache->cmpFuncReturnCode == asMULTIPLE_FUNCTIONS )
#if defined(_MSC_VER) && _MSC_VER >= 1500 && !defined(__S3E__)
					sprintf_s(tmp, 512, "Type '%s' has multiple matching opCmp methods", subType->GetName());
#else
					snprintf(tmp, sizeof(tmp), "Type '%s' has multiple matching opCmp methods", subType->GetName());
#endif
				else
#if defined(_MSC_VER) && _MSC_VER >= 1500 && !defined(__S3E__)
					sprintf_s(tmp, 512, "Type '%s' does not have a matching opCmp method", subType->GetName());
#else
					snprintf(tmp, sizeof(tmp), "Type '%s' does not have a matching opCmp method", subType->GetName());
#endif

				ctx->SetException(tmp);
			}

			return;
		}
	}

	// No need to sort
	if( count < 2 )
	{
		return;
	}

	int start = startAt;
	int end = startAt + count;

	// Check if we could access invalid item while sorting
	if( startAt >= buffer->numElements || count > buffer->numElements - startAt )
	{
		asIScriptContext *ctx = asGetActiveContext();

		// Throw an exception
		if( ctx )
		{
			ctx->SetException("Index out of bounds");
		}

		return;
	}

	if( subTypeId & ~asTYPEID_MASK_SEQNBR )
	{
		asIScriptContext *cmpContext = 0;
		bool isNested = false;
		asIScriptContext *callerCtx = asGetActiveContext(); // ALTERED: see ArrayCallbacksStopped
		SArrayHold arrayHold(this); // ALTERED: see SArrayHold

		// Try to reuse the active context
		cmpContext = asGetActiveContext();
		if( cmpContext )
		{
			if( cmpContext->GetEngine() == objType->GetEngine() && cmpContext->PushState() >= 0 )
				isNested = true;
			else
				cmpContext = 0;
		}
		if( cmpContext == 0 )
			cmpContext = objType->GetEngine()->RequestContext();
		// ALTERED: see operator==
		if( cmpContext == 0 )
		{
			if( callerCtx )
				callerCtx->SetException("Out of memory");
			return;
		}

		// Do the sorting
		bool aborted = false; // ALTERED: a comparison was aborted, see ArrayScriptEnding
		struct {
			bool               asc;
			asIScriptContext  *cmpContext;
			asIScriptFunction *cmpFunc;
			asIScriptContext  *callerCtx;
			bool              *aborted;
			bool operator()(void *a, void *b) const
			{
				if( !asc )
				{
					// Swap items
					void *TEMP = a;
					a = b;
					b = TEMP;
				}

				int r = 0;

				// Allow sort to work even if the array contains null handles
				// ALTERED: a null handle sorts before every object, and two of them compare equal. Each was less than the other,
				// so std::sort walked out of the elements (see below).
				if( a == 0 ) return b != 0;
				if( b == 0 ) return false;

				// ALTERED: no more comparisons once the script is ending (exit()), see ArrayScriptEnding
				if( cmpFunc && ArrayScriptEnding(callerCtx, cmpContext) ) return false;

				// Execute object opCmp
				if( cmpFunc )
				{
					// TODO: Add proper error handling
					r = cmpContext->Prepare(cmpFunc); assert(r >= 0);
					r = cmpContext->SetObject(a); assert(r >= 0);
					SCompareArg arg(cmpContext, cmpFunc, b); // ALTERED: see SCompareArg
					r = ExecuteResumed(cmpContext);

					if( r == asEXECUTION_FINISHED )
					{
						return (int)cmpContext->GetReturnDWord() < 0;
					}
					// ALTERED: remembered, so that the abort is passed on afterwards although the next comparison's Prepare()
					// clears it, see ArrayScriptEnding
					if( r == asEXECUTION_ABORTED )
						*aborted = true;
				}

				return false;
			}
		} customLess = {asc, cmpContext, cache ? cache->cmpFunc : 0, callerCtx, &aborted};
		// ALTERED: the sort works on a copy of the elements' pointers, each object held by a reference, not on the array's
		// buffer: an opCmp that changed the array (resized it, removed or replaced an element) freed the buffer or the
		// objects that the sort was still reading and writing. The sorted order is written back only if the array still
		// has its size and the elements that were sorted, in the same places; otherwise it is left as the comparisons left
		// it and the script gets an exception. The buffer keeps all its references throughout, for the garbage collector.
		// ALTERED: only a type whose references are counted is held. A scoped type (asOBJ_SCOPED) has a release behaviour that
		// destroys the object and no addref, so every element was destroyed when it was let go here, and again with the
		// array. Its opCmp is the application's, which can't change the array.
		asIScriptEngine *engine = objType->GetEngine();
		asITypeInfo *subType = objType->GetSubType();
		bool hold = subType && (subType->GetFlags() & asOBJ_REF) && !(subType->GetFlags() & (asOBJ_NOCOUNT | asOBJ_SCOPED));
		asUINT size = buffer->numElements;
		// ALTERED: the copies are made before anything is held, and their bad_alloc (an array too large for two more copies of its
		// pointers) is caught: it left this function with the elements held for good and the nested state pushed on the script's
		// context never popped, which the context then took for the interrupted function's frame. The sort raises "Out of memory".
		std::vector<void*> before, items, merged;
		bool noMemory = false;
		try
		{
			before.assign((void**)GetArrayItemPointer(start), (void**)GetArrayItemPointer(end));
			items = before;
			merged.resize(before.size());
		}
		catch( const std::bad_alloc & )
		{
			noMemory = true;
		}
		bool changed = false;
		if( !noMemory )
		{
		if( hold )
			for( void *p : before )
				if( p ) engine->AddRefScriptObject(p, subType);
		// ALTERED: a merge sort, which reads and writes only inside the elements whatever the comparisons answer. std::sort
		// requires a strict weak ordering and relies on it to stop at the ends of the range: the script's opCmp is not
		// bound to give one (one saying less for equal elements, one that changes its answers), and libstdc++ and libc++
		// then read and wrote past the elements, calling opCmp on whatever was there. It is also stable.
		{
			size_t n = items.size();
			for( size_t width = 1; width < n; width *= 2 )
			{
				for( size_t lo = 0; lo < n; lo += 2 * width )
				{
					size_t mid = lo + width < n ? lo + width : n;
					size_t hi = lo + 2 * width < n ? lo + 2 * width : n;
					size_t i = lo, j = mid, k = lo;
					while( i < mid && j < hi )
						merged[k++] = customLess(items[j], items[i]) ? items[j++] : items[i++];
					while( i < mid )
						merged[k++] = items[i++];
					while( j < hi )
						merged[k++] = items[j++];
				}
				items.swap(merged);
			}
		}
		changed = buffer->numElements != size || memcmp(GetArrayItemPointer(start), before.data(), before.size() * sizeof(void*)) != 0;
		if( !changed )
		{
			// ALTERED: see CollectorReadsElements
			std::unique_lock<std::mutex> guard(BufferSwapLock(objType->GetEngine()), std::defer_lock);
			if( CollectorReadsElements(objType, subTypeId) ) guard.lock();
			memcpy(GetArrayItemPointer(start), items.data(), items.size() * sizeof(void*));
		}
		if( hold )
			for( void *p : before )
				if( p ) engine->ReleaseScriptObject(p, subType);
		}
		// ALTERED: not when the script is ending, whose abort is passed on below (an aborted comparison, see ArrayScriptEnding, too)
		bool stopped = (cmpContext && ArrayCallbacksStopped(callerCtx, cmpContext)) || aborted;

		// Clean up
		if( cmpContext )
		{
			if( isNested )
			{
				asEContextState state = cmpContext->GetState();
				cmpContext->PopState();
				if( state == asEXECUTION_ABORTED || aborted ) // ALTERED: see aborted above
					cmpContext->Abort();
			}
			else
				objType->GetEngine()->ReturnContext(cmpContext);
		}

		if( noMemory && callerCtx )
			callerCtx->SetException("Out of memory");
		else if( changed && !stopped && callerCtx )
			callerCtx->SetException("the array was changed while it was being sorted");
	}
	else
	{
		// ALTERED: a bottom-up merge sort of the elements' values, as the sort of objects above does, instead of an insertion sort, whose
		// time grew with the square of the count: sort_ascending() of 600000 numbers took minutes, which a game sorting a large list sat
		// frozen in. It is stable as that was, so elements comparing equal (0 and -0, say) keep their order, and like it, it reads and
		// writes only inside the range whatever the comparisons answer (NaN). The values are numbers, bools or enums, which no script code
		// copies or compares.
		// ALTERED: the insertion sort's results are kept where the comparisons aren't a strict weak ordering, as with NaN, which compares
		// false with every value: no element was moved past a NaN, so each NaN stayed where it was and only the elements between two of
		// them were sorted ([3, NaN, 1, 2] gave [3, NaN, 1, 2]). Those runs are sorted one by one here; with no NaN the whole range is one
		// run, and the stable sort of a strict weak ordering is the one order there is, which the insertion sort gave too.
		size_t n = size_t(end - start), es = size_t(elementSize);
		std::vector<asBYTE> items, merged;
		try
		{
			items.resize(n * es);
			merged.resize(n * es);
		}
		catch( const std::bad_alloc & )
		{
			// ALTERED: with no memory for the merge, the insertion sort in place, as before, which needs none (it was slow, not refused)
			asBYTE tmp[16];
			for( int i = start + 1; i < end; i++ )
			{
				Copy(tmp, GetArrayItemPointer(i));
				int j = i - 1;
				while( j >= start && Less(GetDataPointer(tmp), At(j), asc) )
				{
					Copy(GetArrayItemPointer(j + 1), GetArrayItemPointer(j));
					j--;
				}
				Copy(GetArrayItemPointer(j + 1), tmp);
			}
			return;
		}
		memcpy(items.data(), GetArrayItemPointer(start), n * es);
		auto isNaN = [&](size_t k) -> bool
		{
			if( subTypeId == asTYPEID_FLOAT )
			{
				float f;
				memcpy(&f, &items[k * es], sizeof(f));
				return f != f;
			}
			if( subTypeId == asTYPEID_DOUBLE )
			{
				double d;
				memcpy(&d, &items[k * es], sizeof(d));
				return d != d;
			}
			return false;
		};
		size_t runStart = 0;
		for( size_t r = 0; r <= n; r++ )
		{
			if( r < n && !isNaN(r) )
				continue;
			// Elements runStart to r (a NaN or the end) are a run
			size_t base = runStart, len = r - runStart;
			runStart = r + 1;
			for( size_t width = 1; width < len; width *= 2 )
			{
				for( size_t lo = 0; lo < len; lo += 2 * width )
				{
					size_t mid = lo + width < len ? lo + width : len;
					size_t hi = lo + 2 * width < len ? lo + 2 * width : len;
					size_t i = lo, j = mid, k = lo;
					while( i < mid && j < hi )
					{
						bool takeRight = Less(&items[(base + j) * es], &items[(base + i) * es], asc);
						memcpy(&merged[(base + k++) * es], takeRight ? &items[(base + j++) * es] : &items[(base + i++) * es], es);
					}
					if( i < mid )
						memcpy(&merged[(base + k) * es], &items[(base + i) * es], (mid - i) * es), k += mid - i;
					if( j < hi )
						memcpy(&merged[(base + k) * es], &items[(base + j) * es], (hi - j) * es);
				}
				memcpy(&items[base * es], &merged[base * es], len * es);
			}
		}
		memcpy(GetArrayItemPointer(start), items.data(), n * es);
	}
}

// Sort with script callback for comparing elements
void CScriptArray::Sort(asIScriptFunction *func, asUINT startAt, asUINT count)
{
	// No need to sort
	if (count < 2)
		return;

	// Check if we could access invalid item while sorting
	asUINT start = startAt;
	asUINT end = asQWORD(startAt) + asQWORD(count) >= (asQWORD(1)<<32) ? 0xFFFFFFFF : startAt + count;
	if (end > buffer->numElements)
		end = buffer->numElements;

	// ALTERED: an empty array has nothing to sort: sort(callback) of one (start 0, every element) raised "Index out of bounds", while
	// sort_ascending() of one does nothing. A start at the end of an array that has elements is out of bounds as before, as it is for
	// sort_ascending() and sort_descending().
	if (start > buffer->numElements || (start == buffer->numElements && start > 0))
	{
		asIScriptContext *ctx = asGetActiveContext();

		// Throw an exception
		if (ctx)
			ctx->SetException("Index out of bounds");

		return;
	}
	if (end - start < 2)
		return;

	asIScriptContext *cmpContext = 0;
	bool isNested = false;
	asIScriptContext *callerCtx = asGetActiveContext(); // ALTERED: see ArrayCallbacksStopped
	SArrayHold hold(this); // ALTERED: see SArrayHold

	// Try to reuse the active context
	cmpContext = asGetActiveContext();
	if (cmpContext)
	{
		if (cmpContext->GetEngine() == objType->GetEngine() && cmpContext->PushState() >= 0)
			isNested = true;
		else
			cmpContext = 0;
	}
	if (cmpContext == 0)
		cmpContext = objType->GetEngine()->RequestContext();
	// ALTERED: see operator==
	if (cmpContext == 0)
	{
		if (callerCtx)
			callerCtx->SetException("Out of memory");
		return;
	}

	// TODO: Security issue: If the array is accessed from the callback while the sort is going on the result may be unpredictable
	//       For example, the callback resizes the array in the middle of the sort
	//       Possible solution: set a lock flag on the array, and prohibit modifications while the lock flag is set

	// ALTERED: a merge sort of the elements as they were when the sort began, which makes O(n log n) calls of the callback: the selection
	// sort here made one for every pair of elements, n(n-1)/2 (1999000 for 2000 elements, about 50 million for 10000). The callback gets
	// each element as it did (see SCallbackArg), made from what the sort keeps of it: a handle's or a primitive's value, an object of a
	// reference type, held, or a copy of an object of a value type, made once, as the callback can let go of the array's own. The callback
	// can change the array: the sorted order is written back only if the array still has its size and the elements that were sorted, in
	// their places; otherwise it is left as the callback left it and the script gets the exception, as it did when the size changed. The
	// sort is stable: elements the callback doesn't put apart keep their order.
	asUINT size = GetSize();
	bool changed = false;
	bool noMemory = false; // ALTERED: see below
	bool aborted = false; // ALTERED: a callback was aborted, see ArrayScriptEnding
	{
		asIScriptEngine *engine = objType->GetEngine();
		asITypeInfo *subType = objType->GetSubType();
		asQWORD flags = subType ? subType->GetFlags() : 0;
		bool isObject = (subTypeId & asTYPEID_MASK_OBJECT) && !(subTypeId & asTYPEID_OBJHANDLE);
		bool counted = (flags & asOBJ_REF) && !(flags & (asOBJ_NOCOUNT | asOBJ_SCOPED));
		bool copyValues = isObject && (flags & asOBJ_VALUE);
		size_t n = size_t(end - start), es = size_t(elementSize);
		// ALTERED: every buffer the sort needs before it writes the result back is made before anything is held, see the sort with opCmp (an
		// array too large for them left the elements held and the nested state pushed, and a push_back of kept could throw midway through
		// holding them). kept gets room for the objects there are to hold (none in an array of primitives), no more than its growth took.
		// The buffer of the sorted elements is made at the end, as it was, once the callbacks have run and only when the result is written
		// back (see there): made here, a sort the script stopped or changed, which never needs it, raised "Out of memory" before any
		// callback when there was memory for the sort but not for that buffer as well.
		std::vector<asBYTE> before, sorted;
		std::vector<void*> data, kept;
		std::vector<size_t> order, merged;
		std::vector<bool> uncopied; // ALTERED: see below
		try
		{
			before.resize(n * es);
			data.resize(n);
			if( counted || copyValues )
			{
				size_t objects = 0;
				for( size_t k = 0; k < n; k++ )
				{
					if( (isObject || (subTypeId & asTYPEID_OBJHANDLE)) && *(void**)GetArrayItemPointer(asUINT(start + k)) )
						objects++;
				}
				kept.reserve(objects);
			}
			order.resize(n);
			merged.resize(n);
			if( copyValues )
				uncopied.resize(n);
		}
		catch( const std::bad_alloc & )
		{
			noMemory = true;
		}
		// ALTERED: an element of a value type whose copy couldn't be made (CreateScriptObjectCopy failed: no memory, string included, or a
		// type with no way to copy it, none of NVGT's own) is passed as the array's own object, as before. The callback can destroy it while
		// keeping the size (resize(0) then resize(n), or remove_at() and insert_last()): later calls passed the freed object. Whether it is
		// still in the array (where the callback can also have moved it) is checked before each call that passes it; one that is gone ends
		// the sort as a size change does, with the exception that the array was changed, which the sort would raise at its end anyway.
		auto uncopiedGone = [&](size_t k) -> bool
		{
			if( !copyValues || !uncopied[k] )
				return false;
			void *obj = data[k];
			if( start + k < GetSize() && *(void**)GetArrayItemPointer(asUINT(start + k)) == obj )
				return false;
			for( asUINT m = 0; m < GetSize(); m++ )
				if( *(void**)GetArrayItemPointer(m) == obj )
					return false;
			return true;
		};
		if( !noMemory )
		{
		memcpy(before.data(), GetArrayItemPointer(start), n * es);
		for( size_t k = 0; k < n; k++ )
		{
			void *slot = &before[k * es];
			data[k] = isObject ? *(void**)slot : slot;
			void *obj = isObject ? data[k] : (subTypeId & asTYPEID_OBJHANDLE) ? *(void**)slot : 0;
			if( !obj )
				continue;
			if( counted )
			{
				engine->AddRefScriptObject(obj, subType);
				kept.push_back(obj);
			}
			else if( copyValues )
			{
				void *copy = engine->CreateScriptObjectCopy(obj, subType);
				if( copy )
				{
					data[k] = copy;
					kept.push_back(copy);
				}
				else
					uncopied[k] = true; // ALTERED: see uncopiedGone
			}
		}
		for( size_t k = 0; k < n; k++ )
			order[k] = k;
		bool stop = false;
		for( size_t width = 1; width < n && !stop; width *= 2 )
		{
			for( size_t lo = 0; lo < n; lo += 2 * width )
			{
				size_t mid = lo + width < n ? lo + width : n;
				size_t hi = lo + 2 * width < n ? lo + 2 * width : n;
				size_t i = lo, j = mid, k = lo;
				while( i < mid && j < hi )
				{
					bool takeRight = false;
					// ALTERED: no more callbacks once the script is ending (exit()), whose abort is passed on below, see ArrayScriptEnding
					if( !stop && ArrayScriptEnding(callerCtx, cmpContext) )
						stop = true;
					// ALTERED: see uncopiedGone
					if( !stop && (uncopiedGone(order[j]) || uncopiedGone(order[i])) )
						changed = stop = true;
					if( !stop )
					{
						cmpContext->Prepare(func);
						SCallbackArg argA(engine, subType, subTypeId, elementSize, data[order[j]]);
						SCallbackArg argB(engine, subType, subTypeId, elementSize, data[order[i]]);
						cmpContext->SetArgAddress(0, argA.address);
						cmpContext->SetArgAddress(1, argB.address);
						int r = ExecuteResumed(cmpContext);
						// ALTERED: any other abort of a callback (the console debugger's, a plugin's, a script_function.call() statement
						// limit) ends only that call, as it always did, and the sort goes on, taking it as false; the abort is remembered and
						// passed on once the sort is over, although the next call's Prepare() clears it, see ArrayScriptEnding. It ended the
						// whole sort, which left the array unsorted.
						if( r == asEXECUTION_ABORTED && !ArrayScriptEnding(callerCtx, cmpContext) )
						{
							aborted = true;
							if( GetSize() != size )
								changed = stop = true;
						}
						// ALTERED: a callback that raised an exception ends only that call, taken as false, and the sort goes on, as the
						// selection sort this replaced went on to its next pass (the exception isn't passed on, as it never was). It ended
						// the whole sort, which left the array unsorted.
						else if( r == asEXECUTION_EXCEPTION )
						{
							if( GetSize() != size )
								changed = stop = true;
						}
						else if( r != asEXECUTION_FINISHED )
							stop = true;
						else if( GetSize() != size )
							changed = stop = true;
						else
							takeRight = *(bool*)(cmpContext->GetAddressOfReturnValue());
					}
					merged[k++] = takeRight ? order[j++] : order[i++];
				}
				while( i < mid )
					merged[k++] = order[i++];
				while( j < hi )
					merged[k++] = order[j++];
			}
			order.swap(merged);
		}
		if( !stop )
		{
			if( GetSize() != size || memcmp(GetArrayItemPointer(start), before.data(), n * es) != 0 )
				changed = true;
			else
			{
				// ALTERED: with no memory for it the result isn't written back and the sort raises "Out of memory", once the held elements
				// are let go of and the nested state is popped below; the bad_alloc left the elements held and the state pushed
				try
				{
					sorted.resize(n * es);
				}
				catch( const std::bad_alloc & )
				{
					noMemory = true;
				}
				if( !noMemory )
				{
				for( size_t k = 0; k < n; k++ )
					memcpy(&sorted[k * es], &before[order[k] * es], es);
				// ALTERED: see CollectorReadsElements
				std::unique_lock<std::mutex> guard(BufferSwapLock(engine), std::defer_lock);
				if( CollectorReadsElements(objType, subTypeId) ) guard.lock();
				memcpy(GetArrayItemPointer(start), sorted.data(), n * es);
				}
			}
		}
		for( void *obj : kept )
			engine->ReleaseScriptObject(obj, subType);
		}
	}

	// ALTERED: not when the script is ending, whose abort is passed on below (an aborted callback, see ArrayScriptEnding, too)
	bool stopped = ArrayCallbacksStopped(callerCtx, cmpContext) || aborted;

	if (cmpContext)
	{
		if (isNested)
		{
			asEContextState state = cmpContext->GetState();
			cmpContext->PopState();
			if (state == asEXECUTION_ABORTED || aborted) // ALTERED: see aborted above
				cmpContext->Abort();
		}
		else
			objType->GetEngine()->ReturnContext(cmpContext);
	}

	if (noMemory && callerCtx)
		callerCtx->SetException("Out of memory");
	else if (changed && !stopped && callerCtx)
		callerCtx->SetException("the array was changed while it was being sorted");
}

// internal
// ALTERED: copies the elements of another array of the same type into this one, from where each then is in both arrays, up
// to the end of the shorter one. The copies are script code (opAssign or opHndlAssign, or the destructor of a replaced
// handle), which can let go of either array or change it: CopyBuffer went on through the two buffers as they were at the
// start, which the script code could have freed or moved, and the elements of the copy weren't held (see SElementHold). The
// caller holds both arrays.
void CScriptArray::CopyElements(const CScriptArray &other)
{
	asIScriptEngine *engine = objType->GetEngine();
	asITypeInfo *subType = objType->GetSubType();
	if( !(subTypeId & asTYPEID_MASK_OBJECT) )
	{
		// Primitives are copied byte for byte
		asUINT count = buffer->numElements > other.buffer->numElements ? other.buffer->numElements : buffer->numElements;
		if( count > 0 )
			memcpy(buffer->data, other.buffer->data, size_t(count)*elementSize);
		return;
	}

	asIScriptFunction *hndlAssign = 0;
	asIScriptContext *ctx = 0;
	if( !(subTypeId & asTYPEID_OBJHANDLE) && (subType->GetFlags() & asOBJ_ASHANDLE) )
	{
		// For objects that should work as handles we must use the opHndlAssign method
		// TODO: Must support alternative syntaxes as well
		// TODO: Move the lookup of the opHndlAssign method to Precache() so it is only done once
		string decl = string(subType->GetName()) + "& opHndlAssign(const " + string(subType->GetName()) + "&in)";
		hndlAssign = subType->GetMethodByDecl(decl.c_str());
		// TODO: Reuse active context if existing
		if( hndlAssign )
		{
			ctx = engine->RequestContext();
			// ALTERED: the engine's pool can't always give a context (no memory to make one), and the elements were then copied by
			// value (AssignScriptObject below) where the type's handle assignment belongs: a dictionaryValue holding an object copied
			// the object instead of referring to the same one. Nothing is copied, with the exception, as SetValue does.
			if( !ctx )
			{
				if( asIScriptContext *active = asGetActiveContext() )
					active->SetException("Out of memory");
				return;
			}
		}
	}

	// ALTERED: see below; exit() called meanwhile (by an element's opAssign run in a context of its own, or by another thread)
	// stops the copy too, see ArrayCallbacksStopped
	asIScriptContext *callerCtx = asGetActiveContext();
	for( asUINT n = 0; n < buffer->numElements && n < other.buffer->numElements; n++ )
	{
		if( ArrayCallbacksStopped(callerCtx, 0) )
			break;
		void **d = (void**)(buffer->data + n * sizeof(void*));
		void **s = (void**)(other.buffer->data + n * sizeof(void*));
		if( subTypeId & asTYPEID_OBJHANDLE )
		{
			// Copy the reference and increase the reference counter
			void *tmp = *d;
			*d = *s;
			if( *d )
				engine->AddRefScriptObject(*d, subType);
			// Release the old ref after incrementing the new to avoid problem incase it is the same ref
			if( tmp )
				engine->ReleaseScriptObject(tmp, subType);
			continue;
		}

		// Call the assignment operator on the object
		// ALTERED: the copy stops at the first element whose assignment failed (its opAssign or opHndlAssign raised an
		// exception), as the script's own execution stops at the exception. The rest were assigned after it, each script
		// class's opAssign then run on a context of its own (the script's context refuses a nested call once it has the
		// exception), whose exception was lost: every element's opAssign ran.
		SElementHold holdDst(engine, subType, *d), holdSrc(engine, subType, *s);
		if( ctx )
		{
			ctx->Prepare(hndlAssign);
			ctx->SetObject(*d);
			ctx->SetArgAddress(0, *s);
			// TODO: Handle errors
			if( ctx->Execute() != asEXECUTION_FINISHED )
				break;
		}
		else
		{
			// opHndlAssign doesn't exist, so try ordinary value assign instead
			if( engine->AssignScriptObject(*d, *s, subType) < 0 )
				break;
		}
	}

	if( ctx )
		engine->ReturnContext(ctx);
}

// internal
// Precache some info
void CScriptArray::Precache()
{
	subTypeId = objType->GetSubTypeId();

	// Check if it is an array of objects. Only for these do we need to cache anything
	// Type ids for primitives and enums only has the sequence number part
	if( !(subTypeId & ~asTYPEID_MASK_SEQNBR) )
		return;

	// The opCmp and opEquals methods are cached because the searching for the
	// methods is quite time consuming if a lot of array objects are created.

	// First check if a cache already exists for this array type
	SArrayCache *cache = reinterpret_cast<SArrayCache*>(objType->GetUserData(ARRAY_CACHE));
	if( cache ) return;

	// We need to make sure the cache is created only once, even
	// if multiple threads reach the same point at the same time
	asAcquireExclusiveLock();

	// Now that we got the lock, we need to check again to make sure the
	// cache wasn't created while we were waiting for the lock
	cache = reinterpret_cast<SArrayCache*>(objType->GetUserData(ARRAY_CACHE));
	if( cache )
	{
		asReleaseExclusiveLock();
		return;
	}

	// Create the cache
	cache = reinterpret_cast<SArrayCache*>(userAlloc(sizeof(SArrayCache)));
	if( !cache )
	{
		asIScriptContext *ctx = asGetActiveContext();
		if( ctx )
			ctx->SetException("Out of memory");
		asReleaseExclusiveLock();
		return;
	}
	memset(cache, 0, sizeof(SArrayCache));

	// If the sub type is a handle to const, then the methods must be const too
	bool mustBeConst = (subTypeId & asTYPEID_HANDLETOCONST) ? true : false;

	asITypeInfo *subType = objType->GetEngine()->GetTypeInfoById(subTypeId);
	if( subType )
	{
		for( asUINT i = 0; i < subType->GetMethodCount(); i++ )
		{
			asIScriptFunction *func = subType->GetMethodByIndex(i);

			if( func->GetParamCount() == 1 && (!mustBeConst || func->IsReadOnly()) )
			{
				asDWORD flags = 0;
				int returnTypeId = func->GetReturnTypeId(&flags);

				// The method must not return a reference
				if( flags != asTM_NONE )
					continue;

				// opCmp returns an int and opEquals returns a bool
				bool isCmp = false, isEq = false;
				if( returnTypeId == asTYPEID_INT32 && strcmp(func->GetName(), "opCmp") == 0 )
					isCmp = true;
				if( returnTypeId == asTYPEID_BOOL && strcmp(func->GetName(), "opEquals") == 0 )
					isEq = true;

				if( !isCmp && !isEq )
					continue;

				// The parameter must either be a reference to the subtype or a handle to the subtype
				int paramTypeId;
				func->GetParam(0, &paramTypeId, &flags);

				if( (paramTypeId & ~(asTYPEID_OBJHANDLE|asTYPEID_HANDLETOCONST)) != (subTypeId &  ~(asTYPEID_OBJHANDLE|asTYPEID_HANDLETOCONST)) )
					continue;

				if( (flags & asTM_INREF) )
				{
					if( (paramTypeId & asTYPEID_OBJHANDLE) || (mustBeConst && !(flags & asTM_CONST)) )
						continue;
				}
				else if( paramTypeId & asTYPEID_OBJHANDLE )
				{
					if( mustBeConst && !(paramTypeId & asTYPEID_HANDLETOCONST) )
						continue;
				}
				else
					continue;

				if( isCmp )
				{
					if( cache->cmpFunc || cache->cmpFuncReturnCode )
					{
						cache->cmpFunc = 0;
						cache->cmpFuncReturnCode = asMULTIPLE_FUNCTIONS;
					}
					else
						cache->cmpFunc = func;
				}
				else if( isEq )
				{
					if( cache->eqFunc || cache->eqFuncReturnCode )
					{
						cache->eqFunc = 0;
						cache->eqFuncReturnCode = asMULTIPLE_FUNCTIONS;
					}
					else
						cache->eqFunc = func;
				}
			}
		}
	}

	if( cache->eqFunc == 0 && cache->eqFuncReturnCode == 0 )
		cache->eqFuncReturnCode = asNO_FUNCTION;
	if( cache->cmpFunc == 0 && cache->cmpFuncReturnCode == 0 )
		cache->cmpFuncReturnCode = asNO_FUNCTION;

	// Set the user data only at the end so others that retrieve it will know it is complete
	objType->SetUserData(cache, ARRAY_CACHE);

	asReleaseExclusiveLock();
}

// GC behaviour
void CScriptArray::EnumReferences(asIScriptEngine *engine)
{
	// The collector may run on another thread than the one using this array, so hold the buffer in place while it
	// is walked, see BufferSwapLock
	std::lock_guard<std::mutex> guard(BufferSwapLock(engine));

	// If the array is holding handles, then we need to notify the GC of them
	if( subTypeId & asTYPEID_MASK_OBJECT )
	{
		void **d = (void**)buffer->data;

		asITypeInfo *subType = engine->GetTypeInfoById(subTypeId);
		if ((subType->GetFlags() & asOBJ_REF))
		{
			// For reference types we need to notify the GC of each instance
			for (asUINT n = 0; n < buffer->numElements; n++)
			{
				if (d[n])
					engine->GCEnumCallback(d[n]);
			}
		}
		else if ((subType->GetFlags() & asOBJ_VALUE) && (subType->GetFlags() & asOBJ_GC))
		{
			// For value types we need to forward the enum callback
			// to the object so it can decide what to do
			for (asUINT n = 0; n < buffer->numElements; n++)
			{
				if (d[n])
					engine->ForwardGCEnumReferences(d[n], subType);
			}
		}
	}
}

// GC behaviour
void CScriptArray::ReleaseAllHandles(asIScriptEngine *)
{
	// Resizing to zero will release everything
	Resize(0);
}

void CScriptArray::AddRef() const
{
	// Clear the GC flag then increase the counter
	gcFlag.store(false, std::memory_order_relaxed);
	asAtomicInc(refCount);
}

void CScriptArray::Release() const
{
	// Clearing the GC flag then descrease the counter
	gcFlag.store(false, std::memory_order_relaxed);
	if( asAtomicDec(refCount) == 0 )
	{
		// When reaching 0 no more references to this instance
		// exists and the object should be destroyed
		this->~CScriptArray();
		userFree(const_cast<CScriptArray*>(this));
	}
}

// GC behaviour
int CScriptArray::GetRefCount()
{
	return refCount;
}

// GC behaviour
void CScriptArray::SetFlag()
{
	gcFlag.store(true, std::memory_order_relaxed);
}

// GC behaviour
bool CScriptArray::GetFlag()
{
	return gcFlag.load(std::memory_order_relaxed);
}

//--------------------------------------------
// Generic calling conventions

static void ScriptArrayFactory_Generic(asIScriptGeneric *gen)
{
	asITypeInfo *ti = *(asITypeInfo**)gen->GetAddressOfArg(0);

	*reinterpret_cast<CScriptArray**>(gen->GetAddressOfReturnLocation()) = CScriptArray::Create(ti);
}

static void ScriptArrayFactory2_Generic(asIScriptGeneric *gen)
{
	asITypeInfo *ti = *(asITypeInfo**)gen->GetAddressOfArg(0);
	asUINT length = gen->GetArgDWord(1);

	*reinterpret_cast<CScriptArray**>(gen->GetAddressOfReturnLocation()) = CScriptArray::Create(ti, length);
}

static void ScriptArrayListFactory_Generic(asIScriptGeneric *gen)
{
	asITypeInfo *ti = *(asITypeInfo**)gen->GetAddressOfArg(0);
	void *buf = gen->GetArgAddress(1);

	*reinterpret_cast<CScriptArray**>(gen->GetAddressOfReturnLocation()) = CScriptArray::Create(ti, buf);
}

static void ScriptArrayFactoryDefVal_Generic(asIScriptGeneric *gen)
{
	asITypeInfo *ti = *(asITypeInfo**)gen->GetAddressOfArg(0);
	asUINT length = gen->GetArgDWord(1);
	void *defVal = gen->GetArgAddress(2);

	*reinterpret_cast<CScriptArray**>(gen->GetAddressOfReturnLocation()) = CScriptArray::Create(ti, length, defVal);
}

static void ScriptArrayTemplateCallback_Generic(asIScriptGeneric *gen)
{
	asITypeInfo *ti = *(asITypeInfo**)gen->GetAddressOfArg(0);
	bool *dontGarbageCollect = *(bool**)gen->GetAddressOfArg(1);
	*reinterpret_cast<bool*>(gen->GetAddressOfReturnLocation()) = ScriptArrayTemplateCallback(ti, *dontGarbageCollect);
}

static void ScriptArrayAssignment_Generic(asIScriptGeneric *gen)
{
	CScriptArray *other = (CScriptArray*)gen->GetArgObject(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	*self = *other;
	gen->SetReturnObject(self);
}

static void ScriptArrayEquals_Generic(asIScriptGeneric *gen)
{
	CScriptArray *other = (CScriptArray*)gen->GetArgObject(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnByte(self->operator==(*other));
}

static void ScriptArrayFind_Generic(asIScriptGeneric *gen)
{
	void *value = gen->GetArgAddress(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnDWord(self->Find(value));
}

static void ScriptArrayFind2_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	void *value = gen->GetArgAddress(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnDWord(self->Find(index, value));
}

static void ScriptArrayFindByRef_Generic(asIScriptGeneric *gen)
{
	void *value = gen->GetArgAddress(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnDWord(self->FindByRef(value));
}

static void ScriptArrayFindByRef2_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	void *value = gen->GetArgAddress(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnDWord(self->FindByRef(index, value));
}

static void ScriptArrayAt_Generic(asIScriptGeneric *gen)
{
	asINT64 index = gen->GetArgQWord(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();

	gen->SetReturnAddress(self->At(index));
}

static void ScriptArrayFront_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnAddress(self->Front());
}

static void ScriptArrayBack_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	gen->SetReturnAddress(self->Back());
}

static void ScriptArrayInsertAt_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	void *value = gen->GetArgAddress(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->InsertAt(index, value);
}

static void ScriptArrayInsertAtArray_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	CScriptArray *array = (CScriptArray*)gen->GetArgAddress(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->InsertAt(index, *array);
}

static void ScriptArrayRemoveAt_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->RemoveAt(index);
}

static void ScriptArrayRemoveRange_Generic(asIScriptGeneric *gen)
{
	asUINT start = gen->GetArgDWord(0);
	asUINT count = gen->GetArgDWord(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->RemoveRange(start, count);
}

static void ScriptArrayInsertLast_Generic(asIScriptGeneric *gen)
{
	void *value = gen->GetArgAddress(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->InsertLast(value);
}

static void ScriptArrayRemoveLast_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->RemoveLast();
}

static void ScriptArrayLength_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();

	gen->SetReturnDWord(self->GetSize());
}

static void ScriptArrayResize_Generic(asIScriptGeneric *gen)
{
	asUINT size = gen->GetArgDWord(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();

	self->Resize(size);
}

static void ScriptArrayReserve_Generic(asIScriptGeneric *gen)
{
	asUINT size = gen->GetArgDWord(0);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->Reserve(size);
}

static void ScriptArraySortAsc_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->SortAsc();
}

static void ScriptArrayReverse_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->Reverse();
}

static void ScriptArrayIsEmpty_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	*reinterpret_cast<bool*>(gen->GetAddressOfReturnLocation()) = self->IsEmpty();
}

static void ScriptArraySortAsc2_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	asUINT count = gen->GetArgDWord(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->SortAsc(index, count);
}

static void ScriptArraySortDesc_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->SortDesc();
}

static void ScriptArraySortDesc2_Generic(asIScriptGeneric *gen)
{
	asUINT index = gen->GetArgDWord(0);
	asUINT count = gen->GetArgDWord(1);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->SortDesc(index, count);
}

static void ScriptArraySortCallback_Generic(asIScriptGeneric *gen)
{
	asIScriptFunction *callback = (asIScriptFunction*)gen->GetArgAddress(0);
	asUINT startAt = gen->GetArgDWord(1);
	asUINT count = gen->GetArgDWord(2);
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->Sort(callback, startAt, count);
}

static void ScriptArrayAddRef_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->AddRef();
}

static void ScriptArrayRelease_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->Release();
}

static void ScriptArrayGetRefCount_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	*reinterpret_cast<int*>(gen->GetAddressOfReturnLocation()) = self->GetRefCount();
}

static void ScriptArraySetFlag_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	self->SetFlag();
}

static void ScriptArrayGetFlag_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	*reinterpret_cast<bool*>(gen->GetAddressOfReturnLocation()) = self->GetFlag();
}

static void ScriptArrayEnumReferences_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	asIScriptEngine *engine = *(asIScriptEngine**)gen->GetAddressOfArg(0);
	self->EnumReferences(engine);
}

static void ScriptArrayReleaseAllHandles_Generic(asIScriptGeneric *gen)
{
	CScriptArray *self = (CScriptArray*)gen->GetObject();
	asIScriptEngine *engine = *(asIScriptEngine**)gen->GetAddressOfArg(0);
	self->ReleaseAllHandles(engine);
}

static void ScriptArray_opForBegin_Generic(asIScriptGeneric* gen)
{
	*reinterpret_cast<asINT64*>(gen->GetAddressOfReturnLocation()) = CScriptArray_opForBegin(reinterpret_cast<CScriptArray*>(gen->GetObject()));
}

static void ScriptArray_opForEnd_Generic(asIScriptGeneric* gen)
{
	*reinterpret_cast<bool*>(gen->GetAddressOfReturnLocation()) = CScriptArray_opForEnd(asINT64(gen->GetArgQWord(0)), reinterpret_cast<CScriptArray*>(gen->GetObject()));
}

static void ScriptArray_opForNext_Generic(asIScriptGeneric* gen)
{
	*reinterpret_cast<asINT64*>(gen->GetAddressOfReturnLocation()) = CScriptArray_opForNext(asINT64(gen->GetArgQWord(0)), reinterpret_cast<CScriptArray*>(gen->GetObject()));
}

static void ScriptArray_opForValue1_Generic(asIScriptGeneric* gen)
{
	*reinterpret_cast<asINT64*>(gen->GetAddressOfReturnLocation()) = CScriptArray_opForValue1(asINT64(gen->GetArgQWord(0)), reinterpret_cast<CScriptArray*>(gen->GetObject()));
}

static void RegisterScriptArray_Generic(asIScriptEngine *engine)
{
	int r = 0;
	UNUSED_VAR(r);

	engine->SetTypeInfoUserDataCleanupCallback(CleanupTypeInfoArrayCache, ARRAY_CACHE);

	r = engine->RegisterObjectType("array<class T>", 0, asOBJ_REF | asOBJ_GC | asOBJ_TEMPLATE); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_TEMPLATE_CALLBACK, "bool f(int&in, bool&out)", asFUNCTION(ScriptArrayTemplateCallback_Generic), asCALL_GENERIC); assert( r >= 0 );

	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_FACTORY, "array<T>@ f(int&in)", asFUNCTION(ScriptArrayFactory_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_FACTORY, "array<T>@ f(int&in, uint length) explicit", asFUNCTION(ScriptArrayFactory2_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_FACTORY, "array<T>@ f(int&in, uint length, const T &in value)", asFUNCTION(ScriptArrayFactoryDefVal_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_LIST_FACTORY, "array<T>@ f(int&in type, int&in list) {repeat T}", asFUNCTION(ScriptArrayListFactory_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_ADDREF, "void f()", asFUNCTION(ScriptArrayAddRef_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_RELEASE, "void f()", asFUNCTION(ScriptArrayRelease_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "T &opIndex(int64 index)", asFUNCTION(ScriptArrayAt_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "const T &opIndex(int64 index) const", asFUNCTION(ScriptArrayAt_Generic), asCALL_GENERIC); assert( r >= 0 );

	r = engine->RegisterObjectMethod("array<T>", "int64 opForBegin() const", asFUNCTION(ScriptArray_opForBegin_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "bool opForEnd(int64 iterator) const", asFUNCTION(ScriptArray_opForEnd_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "int64 opForNext(int64 iterator) const", asFUNCTION(ScriptArray_opForNext_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "const T &opForValue0(int64 index) const", asFUNCTION(ScriptArrayAt_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "int64 opForValue1(int64 index) const", asFUNCTION(ScriptArray_opForValue1_Generic), asCALL_GENERIC); assert(r >= 0);

	r = engine->RegisterObjectMethod("array<T>", "array<T> &opAssign(const array<T>&in other)", asFUNCTION(ScriptArrayAssignment_Generic), asCALL_GENERIC); assert( r >= 0 );

	r = engine->RegisterObjectMethod("array<T>", "void insert_at(uint index, const T&in value)", asFUNCTION(ScriptArrayInsertAt_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void insert_at(uint index, const array<T>& arr)", asFUNCTION(ScriptArrayInsertAtArray_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void insert_last(const T&in value)", asFUNCTION(ScriptArrayInsertLast_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "void remove_at(uint index)", asFUNCTION(ScriptArrayRemoveAt_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void remove_last()", asFUNCTION(ScriptArrayRemoveLast_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void remove_range(uint start, uint count)", asFUNCTION(ScriptArrayRemoveRange_Generic), asCALL_GENERIC); assert(r >= 0);
	r = engine->RegisterObjectMethod("array<T>", "T &front()", asFUNCTION(ScriptArrayFront_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "T &back()", asFUNCTION(ScriptArrayBack_Generic), asCALL_GENERIC); assert( r >= 0 );
#if AS_USE_ACCESSORS != 1
	r = engine->RegisterObjectMethod("array<T>", "uint length() const", asFUNCTION(ScriptArrayLength_Generic), asCALL_GENERIC); assert( r >= 0 );
#endif
	r = engine->RegisterObjectMethod("array<T>", "void reserve(uint length)", asFUNCTION(ScriptArrayReserve_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void resize(uint length)", asFUNCTION(ScriptArrayResize_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_ascending()", asFUNCTION(ScriptArraySortAsc_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_ascending(uint startAt, uint count)", asFUNCTION(ScriptArraySortAsc2_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_descending()", asFUNCTION(ScriptArraySortDesc_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort_descending(uint startAt, uint count)", asFUNCTION(ScriptArraySortDesc2_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void reverse()", asFUNCTION(ScriptArrayReverse_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "int find(const T&in if_handle_then_const value) const", asFUNCTION(ScriptArrayFind_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "int find(uint startAt, const T&in if_handle_then_const value) const", asFUNCTION(ScriptArrayFind2_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "int find_by_ref(const T&in if_handle_then_const value) const", asFUNCTION(ScriptArrayFindByRef_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "int find_by_ref(uint startAt, const T&in if_handle_then_const value) const", asFUNCTION(ScriptArrayFindByRef2_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "bool opEquals(const array<T>&in other) const", asFUNCTION(ScriptArrayEquals_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "bool is_empty() const", asFUNCTION(ScriptArrayIsEmpty_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterFuncdef("bool array<T>::less(const T&in if_handle_then_const a, const T&in if_handle_then_const b)"); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void sort(const less &in callback, uint startAt = 0, uint count = uint(-1))", asFUNCTION(ScriptArraySortCallback_Generic), asCALL_GENERIC); assert(r >= 0);
#if AS_USE_STLNAMES != 1 && AS_USE_ACCESSORS == 1
	r = engine->RegisterObjectMethod("array<T>", "uint get_length() const property", asFUNCTION(ScriptArrayLength_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectMethod("array<T>", "void set_length(uint length) property", asFUNCTION(ScriptArrayResize_Generic), asCALL_GENERIC); assert( r >= 0 );
#endif
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_GETREFCOUNT, "int f()", asFUNCTION(ScriptArrayGetRefCount_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_SETGCFLAG, "void f()", asFUNCTION(ScriptArraySetFlag_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_GETGCFLAG, "bool f()", asFUNCTION(ScriptArrayGetFlag_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_ENUMREFS, "void f(int&in)", asFUNCTION(ScriptArrayEnumReferences_Generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterObjectBehaviour("array<T>", asBEHAVE_RELEASEREFS, "void f(int&in)", asFUNCTION(ScriptArrayReleaseAllHandles_Generic), asCALL_GENERIC); assert( r >= 0 );
}

END_AS_NAMESPACE
