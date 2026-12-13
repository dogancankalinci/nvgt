#include <assert.h>
#include <string>

#include "contextmgr.h"

using namespace std;

// TODO: Should have a pool of free asIScriptContext so that new contexts
//       won't be allocated every time. The application must not keep
//       its own references, instead it must tell the context manager
//       that it is using the context. Otherwise the context manager may
//       think it can reuse the context too early.

// TODO: Need to have a callback for when scripts finishes, so that the
//       application can receive return values.

BEGIN_AS_NAMESPACE

// The id for the context manager user data.
// The add-ons have reserved the numbers 1000
// through 1999 for this purpose, so we should be fine.
const asPWORD CONTEXT_MGR = 1002;

struct SContextInfo
{
	// ALTERED: when it was put to sleep and for how long. The time to wake up at, kept instead, wrapped around with the 32-bit clock: a
	// sleep() of more than it had left until then didn't sleep at all (sleep(4294967295) never did), and once the program had run
	// for 49.7 days, one due in the clock's last millisecond slept for another 49.7 days.
	bool                      sleeping;
	asUINT                    sleepStart;
	asUINT                    sleepTime;
	vector<asIScriptContext*> coRoutines;
	asUINT                    currentCoRoutine;
	asIScriptContext *        keepCtxAfterExecution;
};

void ScriptSleep(asUINT milliSeconds)
{
	// Get a pointer to the context that is currently being executed
	asIScriptContext *ctx = asGetActiveContext();
	if( ctx )
	{
		// Get the context manager from the user data
		CContextMgr *ctxMgr = reinterpret_cast<CContextMgr*>(ctx->GetUserData(CONTEXT_MGR));
		if( ctxMgr )
		{
			// Suspend its execution. The VM will continue until the current
			// statement is finished and then return from the Execute() method
			// ALTERED: not in a nested call (a callback that a registered function runs on the script's own context), which
			// can't stay suspended: a function popping it while suspended crashed, and the callers resume it until it ends,
			// as AngelScript's own nested calls do. The sleep time is still set, as it was when such a call was resumed: the
			// interrupted execution's next yield() waits for the rest of it.
			if( !ctx->IsNested() )
				ctx->Suspend();

			// Tell the context manager when the context is to continue execution
			ctxMgr->SetSleeping(ctx, milliSeconds);
		}
	}
}

static void ScriptYield()
{
	// Get a pointer to the context that is currently being executed
	asIScriptContext *ctx = asGetActiveContext();
	if( ctx )
	{
		// Get the context manager from the user data
		CContextMgr *ctxMgr = reinterpret_cast<CContextMgr*>(ctx->GetUserData(CONTEXT_MGR));
		if( ctxMgr )
		{
			// Let the context manager know that it should run the next co-routine
			// ALTERED: in a nested call too, as before, so that the co-routine order stays as it was: the next yield() of the
			// interrupted execution moves on from there. The manager removes a co-routine that ends from its own place in the
			// list (see ExecuteScripts), so the moved position no longer makes it remove the next co-routine instead.
			ctxMgr->NextCoRoutine();

			// The current context must be suspended so that VM will return from
			// the Execute() method where the context manager will continue.
			// ALTERED: not in a nested call, such as a callback that a registered function runs on the script's own context:
			// that function resumes the call until it ends (see ScriptSleep), so it can't be suspended there.
			if( !ctx->IsNested() )
				ctx->Suspend();
		}
	}
}

void ScriptCreateCoRoutine(asIScriptFunction *func, CScriptDictionary *arg)
{
	if( func == 0 )
		return;

	asIScriptContext *ctx = asGetActiveContext();
	if( ctx )
	{
		// Get the context manager from the user data
		CContextMgr *ctxMgr = reinterpret_cast<CContextMgr*>(ctx->GetUserData(CONTEXT_MGR));
		if( ctxMgr )
		{
			// Create a new context for the co-routine
			asIScriptContext *coctx = ctxMgr->AddContextForCoRoutine(ctx, func);

			// Pass the argument to the context
			// ALTERED: there is none when the function couldn't be prepared (e.g. it needs more stack than
			// asEP_MAX_STACK_SIZE allows), and SetArgObject was called on a null pointer
			if( coctx )
				coctx->SetArgObject(0, arg);

			// The context manager will call Execute() on the context when it is time
		}
	}
}

#ifdef AS_MAX_PORTABILITY
void ScriptYield_generic(asIScriptGeneric *)
{
	ScriptYield();
}

void ScriptCreateCoRoutine_generic(asIScriptGeneric *gen)
{
	asIScriptFunction *func = reinterpret_cast<asIScriptFunction*>(gen->GetArgAddress(0));
	CScriptDictionary *dict = reinterpret_cast<CScriptDictionary*>(gen->GetArgAddress(1));
	ScriptCreateCoRoutine(func, dict);
}
#endif

CContextMgr::CContextMgr()
{
	m_getTimeFunc   = 0;
	m_currentThread = 0;

	m_ownerThread           = std::this_thread::get_id();
	m_executingCtx          = 0;
	m_abortAllRequested     = false;
	m_abortedWhileExecuting = false;
	m_returnAfterExecution  = 0;

	m_numExecutions         = 0;
	m_numGCObjectsCreated   = 0;
	m_numGCObjectsDestroyed = 0;
}

CContextMgr::~CContextMgr()
{
	asUINT n;

	// Free the memory
	for( n = 0; n < m_threads.size(); n++ )
	{
		if( m_threads[n] )
		{
			for( asUINT c = 0; c < m_threads[n]->coRoutines.size(); c++ )
			{
				asIScriptContext *ctx = m_threads[n]->coRoutines[c];
				if( ctx )
				{
					// Return the context to the engine (and possible context pool configured in it)
					ctx->GetEngine()->ReturnContext(ctx);
				}
			}

			delete m_threads[n];
		}
	}

	for( n = 0; n < m_freeThreads.size(); n++ )
	{
		if( m_freeThreads[n] )
		{
			assert( m_freeThreads[n]->coRoutines.size() == 0 );

			delete m_freeThreads[n];
		}
	}
}

int CContextMgr::ExecuteScripts()
{
	// TODO: Should have an optional time out for this function. If not all scripts executed before the
	//       time out, the next time the function is called the loop should continue
	//       where it left off.

	// TODO: There should be a time out per thread as well. If a thread executes for too
	//       long, it should be aborted. A group of co-routines count as a single thread.

	// ALTERED: AbortAll called on another thread (exit() in a script thread) only aborted the context being executed
	if( m_abortAllRequested.exchange(false) )
	{
		AbortAll();
		return 0;
	}

	// Check if the system time is higher than the time set for the contexts
	asUINT time = m_getTimeFunc ? m_getTimeFunc() : 0;
	for( m_currentThread = 0; m_currentThread < m_threads.size(); m_currentThread++ )
	{
		SContextInfo *thread = m_threads[m_currentThread];
		if( !thread->sleeping || time - thread->sleepStart > thread->sleepTime )
		{
			thread->sleeping = false;
			int currentCoRoutine = thread->currentCoRoutine;
			asIScriptContext *ctx = thread->coRoutines[currentCoRoutine];

			// Gather some statistics from the GC
			asIScriptEngine *engine = ctx->GetEngine();
			asUINT gcSize1, gcSize2, gcSize3;
			engine->GetGCStatistics(&gcSize1);

			// ALTERED: published before the request flag is checked, and the flag set before this is read in AbortAll, so
			// either this sees the request or AbortAll on the other thread sees the context and aborts it. Under the lock AbortAll
			// reads it under: a plain store here, a weakly ordered CPU (ARM) could let both miss, AbortAll reading no context and
			// the exchange below not yet seeing the flag, so the execution started went on after exit() until it ended or yielded.
			{
				std::lock_guard<std::mutex> guard(m_executingLock);
				m_executingCtx = ctx;
			}
			if( m_abortAllRequested.exchange(false) )
			{
				ClearExecutingCtx();
				AbortAll();
				return 0;
			}

			// Execute the script for this thread and co-routine
			int r = ctx->Execute();

			ClearExecutingCtx();

			// Determine how many new objects were created in the GC
			engine->GetGCStatistics(&gcSize2);
			m_numGCObjectsCreated += gcSize2 - gcSize1;
			m_numExecutions++;

			// ALTERED: AbortAll was called during the execution (exit() in the script). It has emptied the lists and left
			// this context, which it couldn't give back while it was still running, to be given back now.
			if( m_abortedWhileExecuting )
			{
				m_abortedWhileExecuting = false;
				if( m_returnAfterExecution )
				{
					asIScriptContext *done = m_returnAfterExecution;
					m_returnAfterExecution = 0;
					engine->ReturnContext(done);
				}
				return 0;
			}

			// ALTERED: AbortAll called on another thread while this executed aborted it; the rest is done here
			if( m_abortAllRequested.exchange(false) )
			{
				AbortAll();
				return 0;
			}

			if( r != asEXECUTION_SUSPENDED )
			{
				// The context has terminated execution (for one reason or other)
				// Unless the application has requested to keep the context we'll return it to the pool now
				// ALTERED: once it is out of the lists. Giving it back cleans up its stack, which can run script destructors,
				// and one calling exit() made AbortAll empty the lists, which were then erased past their end here.
				bool keep = thread->keepCtxAfterExecution == ctx;

				// ALTERED: the co-routine that ended is removed from where it is, not from the current position. A yield() that its
				// execution never acted on had already moved the current position on to the next co-routine: one called through a
				// function handle or a delegate is only acted on at the next suspend point, and in a build without line cues (NVGT's
				// compiled release builds) the function could end first. The next co-routine was removed instead, never to run or be
				// given back, and the slot of the one that ended, left null, was executed by the next ExecuteScripts (a crash). The
				// current position keeps pointing at the co-routine it was moved to.
				thread->coRoutines.erase(thread->coRoutines.begin() + currentCoRoutine);
				if( thread->currentCoRoutine > asUINT(currentCoRoutine) )
					thread->currentCoRoutine--;
				if( thread->currentCoRoutine >= thread->coRoutines.size() )
					thread->currentCoRoutine = 0;

				// If this was the last co-routine terminate the thread
				if( thread->coRoutines.size() == 0 )
				{
					m_freeThreads.push_back(thread);
					m_threads.erase(m_threads.begin() + m_currentThread);
					m_currentThread--;
				}

				if( !keep )
					engine->ReturnContext(ctx);
			}
			/*
			// Destroy all known garbage if any new objects were created
			if( gcSize2 > gcSize1 )
			{
				engine->GarbageCollect(asGC_FULL_CYCLE | asGC_DESTROY_GARBAGE);

				// Determine how many objects were destroyed
 				engine->GetGCStatistics(&gcSize3);
				m_numGCObjectsDestroyed += gcSize3 - gcSize2;
			}

			// TODO: If more objects are created per execution than destroyed on average
			//       then it may be necessary to run more iterations of the detection of
			//       cyclic references. At the startup of an application there is usually
			//       a lot of objects created that will live on through out the application
			//       so the average number of objects created per execution will be higher
			//       than the number of destroyed objects in the beginning, but afterwards
			//       it usually levels out to be more or less equal.

			// Just run an incremental step for detecting cyclic references
			engine->GarbageCollect(asGC_ONE_STEP | asGC_DETECT_GARBAGE);
			*/
		}
	}

	return int(m_threads.size());
}

// ALTERED: AbortAll on another thread aborts the context it reads here under m_executingLock. Cleared outside the lock, the
// context could be given back, handed out by the pool and prepared for something else (on_exit(), a destructor's call)
// before that thread's Abort() landed, which then aborted that execution instead.
void CContextMgr::ClearExecutingCtx()
{
	std::lock_guard<std::mutex> guard(m_executingLock);
	m_executingCtx = 0;
}

void CContextMgr::DoneWithContext(asIScriptContext *ctx)
{
	ctx->GetEngine()->ReturnContext(ctx);
}

void CContextMgr::NextCoRoutine()
{
	// ALTERED: nothing to switch to once AbortAll has emptied the list (yield() later in the execution that called exit())
	if( m_currentThread >= m_threads.size() )
		return;

	m_threads[m_currentThread]->currentCoRoutine++;
	if( m_threads[m_currentThread]->currentCoRoutine >= m_threads[m_currentThread]->coRoutines.size() )
		m_threads[m_currentThread]->currentCoRoutine = 0;
}

void CContextMgr::AbortAll()
{
	// Abort all contexts and release them. The script engine will make
	// sure that all resources held by the scripts are properly released.

	// ALTERED: called on another thread (exit() in a script thread), the lists were changed under ExecuteScripts, which
	// then read a co-routine list already emptied and erased past its end, or gave back a context a second time. Only
	// the context being executed is aborted here, so that it returns; ExecuteScripts, which must have published it
	// before reading the flag, does the rest.
	if( std::this_thread::get_id() != m_ownerThread )
	{
		m_abortAllRequested = true;
		// ALTERED: see ClearExecutingCtx
		std::lock_guard<std::mutex> guard(m_executingLock);
		asIScriptContext *ctx = m_executingCtx;
		if( ctx )
			ctx->Abort();
		return;
	}

	// ALTERED: the lists are emptied before any context is given back. Giving one back cleans up its stack, which can run
	// script destructors, and one calling exit() came back here while the lists were being walked: contexts were given
	// back twice and the lists indexed past their end.
	std::vector<SContextInfo*> threads;
	threads.swap(m_threads);
	m_currentThread = 0;

	asIScriptContext *executing = m_executingCtx;
	if( executing )
		m_abortedWhileExecuting = true;

	for( asUINT n = 0; n < threads.size(); n++ )
	{
		for( asUINT c = 0; c < threads[n]->coRoutines.size(); c++ )
		{
			asIScriptContext *ctx = threads[n]->coRoutines[c];
			if( ctx )
			{
				ctx->Abort();

				// ALTERED: a context added to be kept is the application's to give back (DoneWithContext), as after it
				// ends normally. It was given back here too, so the application gave it back a second time, or, not to,
				// had to know whether exit() had been called. And the context still being executed (exit() was called
				// by its script) went to the pool while running: a destructor run by the garbage collector before its
				// Execute() returned took it from the pool, and giving it back cleaned up its stack under the running
				// Execute(), which then returned asERROR; or another thread prepared it while the application read its
				// state. It is given back once its Execute() has returned.
				if( ctx == threads[n]->keepCtxAfterExecution )
					;
				else if( ctx == executing )
					m_returnAfterExecution = ctx;
				else
					ctx->GetEngine()->ReturnContext(ctx);
			}
		}
		threads[n]->coRoutines.resize(0);

		m_freeThreads.push_back(threads[n]);
	}
}

asIScriptContext *CContextMgr::AddContext(asIScriptEngine *engine, asIScriptFunction *func, bool keepCtxAfterExec)
{
	// ALTERED: an AbortAll requested by another thread (see AbortAll) is for the contexts there are now, not for this one
	if( m_abortAllRequested.exchange(false) )
		AbortAll();

	// Use RequestContext instead of CreateContext so we can take 
	// advantage of possible context pooling configured with the engine
	asIScriptContext *ctx = engine->RequestContext();
	if( ctx == 0 )
		return 0;

	// Prepare it to execute the function
	int r = ctx->Prepare(func);
	if( r < 0 )
	{
		engine->ReturnContext(ctx);
		return 0;
	}

	// Set the context manager as user data with the context so it
	// can be retrieved by the functions registered with the engine
	ctx->SetUserData(this, CONTEXT_MGR);

	// Add the context to the list for execution
	// ALTERED: with no memory for the thread's info or for a longer list (std::bad_alloc) the prepared context was never given back (it
	// held the function, and with it the module, for good) and a new info was lost. Both are given back, and the exception passed on.
	SContextInfo *info = 0;
	bool reused = false;
	try
	{
		if( m_freeThreads.size() > 0 )
		{
			info = *m_freeThreads.rbegin();
			reused = true;
		}
		else
		{
			info = new SContextInfo;
		}

		info->coRoutines.push_back(ctx);
		info->currentCoRoutine      = 0;
		info->sleeping              = false;
		info->keepCtxAfterExecution = keepCtxAfterExec ? ctx : 0;
		m_threads.push_back(info);
	}
	catch( ... )
	{
		if( info )
		{
			info->coRoutines.clear();
			if( !reused )
				delete info;
		}
		engine->ReturnContext(ctx);
		throw;
	}
	if( reused )
		m_freeThreads.pop_back();

	return ctx;
}

asIScriptContext *CContextMgr::AddContextForCoRoutine(asIScriptContext *currCtx, asIScriptFunction *func)
{
	asIScriptEngine *engine = currCtx->GetEngine();
	asIScriptContext *coctx = engine->RequestContext();
	if( coctx == 0 )
	{
		return 0;
	}

	// Prepare the context
	int r = coctx->Prepare(func);
	if( r < 0 )
	{
		// Couldn't prepare the context
		engine->ReturnContext(coctx);
		return 0;
	}

	// Set the context manager as user data with the context so it
	// can be retrieved by the functions registered with the engine
	coctx->SetUserData(this, CONTEXT_MGR);

	// Find the current context thread info
	// ALTERED: by the calling context's place in the list, not only at the current position. A yield() its execution hasn't
	// acted on yet (one called through a function handle or a delegate is only acted on at the next suspend point, see
	// ExecuteScripts) has already moved the current position on to the next co-routine, and a create_coroutine() called
	// before that point, in a thread with more than one co-routine, found no thread: the new co-routine was given back and
	// never ran.
	bool added = false;
	for( asUINT n = 0; n < m_threads.size() && !added; n++ )
	{
		for( asUINT c = 0; c < m_threads[n]->coRoutines.size(); c++ )
		{
			if( m_threads[n]->coRoutines[c] == currCtx )
			{
				// Add the coRoutine to the list
				// ALTERED: with no memory for a longer list (std::bad_alloc) the prepared context was never given back (it held the
				// co-routine's function, a delegate's object and the module for good): it is given back, and the exception passed on
				try
				{
					m_threads[n]->coRoutines.push_back(coctx);
				}
				catch( ... )
				{
					engine->ReturnContext(coctx);
					throw;
				}
				added = true;
				break;
			}
		}
	}

	// ALTERED: the calling context isn't one the manager runs (any more, e.g. after AbortAll): the new context was never
	// executed nor given back
	if( !added )
	{
		engine->ReturnContext(coctx);
		return 0;
	}

	return coctx;
}

// ALTERED: see the declaration. A thread is due once more than its sleep time has passed (see ExecuteScripts).
asUINT CContextMgr::GetTimeUntilNextWake() const
{
	if( m_threads.size() == 0 || m_abortAllRequested )
		return 0;

	asUINT time = m_getTimeFunc ? m_getTimeFunc() : 0;
	asUINT wait = asUINT(-1);
	for( asUINT n = 0; n < m_threads.size(); n++ )
	{
		const SContextInfo *thread = m_threads[n];
		if( !thread->sleeping )
			return 0;
		asUINT elapsed = time - thread->sleepStart;
		if( elapsed > thread->sleepTime )
			return 0;
		// Due once more than sleepTime has passed, so one millisecond after; sleep(4294967295) has no millisecond after in 32 bits
		asUINT left = thread->sleepTime - elapsed;
		if( left < asUINT(-1) )
			left++;
		if( left < wait )
			wait = left;
	}
	return wait;
}

void CContextMgr::SetSleeping(asIScriptContext *ctx, asUINT milliSeconds)
{
	assert( m_getTimeFunc != 0 );

	// Find the context and update the timeStamp
	// for when the context is to be continued

	// TODO: Start with the current thread

	// ALTERED: by the context's place in the list, see AddContextForCoRoutine (a pending yield() had moved the current
	// position on, and the sleep was lost)
	for( asUINT n = 0; n < m_threads.size(); n++ )
	{
		for( asUINT c = 0; c < m_threads[n]->coRoutines.size(); c++ )
		{
			if( m_threads[n]->coRoutines[c] == ctx )
			{
				m_threads[n]->sleeping   = true;
				m_threads[n]->sleepStart = m_getTimeFunc ? m_getTimeFunc() : 0;
				m_threads[n]->sleepTime  = milliSeconds;
			}
		}
	}
}

void CContextMgr::RegisterThreadSupport(asIScriptEngine *engine)
{
	int r;

	// Must set the get time callback function for this to work
	assert( m_getTimeFunc != 0 );

	// Register the sleep function
	r = engine->RegisterGlobalFunction("void sleep(uint milliseconds)", asFUNCTION(ScriptSleep), asCALL_CDECL); assert( r >= 0 );

	// TODO: Add support for spawning new threads, waiting for signals, etc
}

void CContextMgr::RegisterCoRoutineSupport(asIScriptEngine *engine)
{
	int r = 0; 

	// The dictionary add-on must have been registered already
	assert( engine->GetTypeInfoByDecl("dictionary") );

#ifndef AS_MAX_PORTABILITY
	r = engine->RegisterGlobalFunction("void yield()", asFUNCTION(ScriptYield), asCALL_CDECL); assert( r >= 0 );
	r = engine->RegisterFuncdef("void coroutine(dictionary@ args)"); assert( r >= 0 );
	r = engine->RegisterGlobalFunction("void create_coroutine(coroutine @+ func, dictionary @+ args)", asFUNCTION(ScriptCreateCoRoutine), asCALL_CDECL); assert( r >= 0 );
#else
	r = engine->RegisterGlobalFunction("void yield()", asFUNCTION(ScriptYield_generic), asCALL_GENERIC); assert( r >= 0 );
	r = engine->RegisterFuncdef("void coroutine(dictionary@ args)"); assert( r >= 0 );
	r = engine->RegisterGlobalFunction("void create_coroutine(coroutine @+ func, dictionary @+ args)", asFUNCTION(ScriptCreateCoRoutine_generic), asCALL_GENERIC); assert( r >= 0 );
#endif
}

void CContextMgr::SetGetTimeCallback(TIMEFUNC_t func)
{
	m_getTimeFunc = func;
}

END_AS_NAMESPACE
