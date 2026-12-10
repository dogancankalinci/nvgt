#include "sapibridge.h"

int sb_sapi_initialise(sb_sapi* sapi)
{
if(!sapi) return 0;
if(sbz_sapi_is_init(sapi)) return 0;
sbz_sapi_reset(sapi);

/* Unfortunately, because we're runtime linking, we have to specify the COM ID sapi manually. */
CLSID CLSID_SpVoice={0x96749377, 0x3391, 0x11D2, {0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96}};
IID IID_ISpVoice={0x6C44DF74, 0x72B9, 0x4992, {0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4}};
if(!sbz_com_initialise(&sapi->com)) return 0;
if(!sbz_com_create_instance(&sapi->com, &CLSID_SpVoice, &IID_ISpVoice, (void**) &sapi->voice))
{
sbz_sapi_cleanup(sapi);
return 0;
}
if(!sbz_sapi_refresh_voices(sapi))
{
sbz_sapi_cleanup(sapi);
return 0;
}
if(!sbz_sapi_cache_audio_attributes(sapi))
{
sbz_sapi_cleanup(sapi);
return 0;
}
return sbz_sapi_set_init_flag(sapi);
}
int sb_sapi_speak(sb_sapi* sapi, char* text, int interrupt)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((!text)||(!*text)) return 0;
if(interrupt) sb_sapi_stop(sapi);
if(!sbz_sapi_output_to_device(sapi)) return 0;
sbz_sapi_follow_default_rate(sapi);
WCHAR* speak=sbz_char_to_wchar(text);
if(!speak) return 0;
HRESULT hr=sapi->voice->lpVtbl->Speak(sapi->voice, speak, SPF_ASYNC, NULL);
free(speak);
if(FAILED(hr)) return 0;
return 1;
}
int sb_sapi_speak_to_memory(sb_sapi* sapi, char* text, void** buffer, int* size)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((!text)||(!*text)) return 0;
if(!buffer) return 0;
if(!size) return 0;
sb_sapi_stop(sapi);
sbz_sapi_follow_default_rate(sapi);
return sbz_sapi_speak_to_memory(sapi, text, buffer, size);
}
int sb_sapi_is_speaking(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
SPVOICESTATUS status;
HRESULT hr=sapi->voice->lpVtbl->GetStatus(sapi->voice, &status, NULL);
if(FAILED(hr)) return 0;
if(status.dwRunningState!=SPRS_DONE) return 1;
return 0;
}
int sb_sapi_stop(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
sapi->voice->lpVtbl->Speak(sapi->voice, NULL, SPF_PURGEBEFORESPEAK, NULL);
return 1;
}
int sb_sapi_pause(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
HRESULT hr=sapi->voice->lpVtbl->Pause(sapi->voice);
if(FAILED(hr)) return 0;
return 1;
}
int sb_sapi_resume(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
HRESULT hr=sapi->voice->lpVtbl->Resume(sapi->voice);
if(FAILED(hr)) return 0;
return 1;
}
int sb_sapi_set_volume(sb_sapi* sapi, int volume)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((volume<0)||(volume>100)) return 0;
HRESULT hr=sapi->voice->lpVtbl->SetVolume(sapi->voice, volume);
if(FAILED(hr)) return 0;
return 1;
}
int sb_sapi_get_volume(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
USHORT volume=0;
HRESULT hr=sapi->voice->lpVtbl->GetVolume(sapi->voice, &volume);
if(FAILED(hr)) return 0;
return volume;
}
int sb_sapi_set_rate(sb_sapi* sapi, int rate)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((rate<-10)||(rate>10)) return 0;
HRESULT hr=sapi->voice->lpVtbl->SetRate(sapi->voice, rate);
if(FAILED(hr)) return 0;
sapi->rate_chosen=1;
return 1;
}
/* Goes back to the user's default rate, which is then followed as it changes (see sbz_sapi_follow_default_rate). */
int sb_sapi_reset_rate(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
sapi->rate_chosen=0;
sbz_sapi_follow_default_rate(sapi);
return 1;
}
/* The user's default rate, from the Speech settings where SAPI reads it, or 0 when there is none. */
int sbz_sapi_default_rate(void)
{
DWORD stored=0, size=sizeof(stored);
if(RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Speech\\Voices", L"DefaultTTSRate", RRF_RT_REG_DWORD, NULL, &stored, &size)!=ERROR_SUCCESS) return 0;
int rate=(int)stored; /* A negative rate is stored in two's complement. */
if(rate<-10) rate=-10;
if(rate>10) rate=10;
return rate;
}
/* Without a chosen rate, sets the user's default rate as it is now. SAPI takes up a change to it on its own only while no rate was ever set, and reports it only after its next speech, so an engine put back to the default rate after a script set one would keep the rate it was given, which could already be an old one. */
void sbz_sapi_follow_default_rate(sb_sapi* sapi)
{
if(sapi->rate_chosen) return;
int rate=sbz_sapi_default_rate();
long current=0;
if(SUCCEEDED(sapi->voice->lpVtbl->GetRate(sapi->voice, &current))&&current==rate) return;
sapi->voice->lpVtbl->SetRate(sapi->voice, rate);
}
int sb_sapi_get_rate(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if(!sapi->rate_chosen) return sbz_sapi_default_rate(); /* What the next speech uses; GetRate reports a change to it only after that speech. */
long rate=0;
HRESULT hr=sapi->voice->lpVtbl->GetRate(sapi->voice, &rate);
if(FAILED(hr)) return 0;
return rate;
}
int sb_sapi_set_pitch(sb_sapi* sapi, int pitch)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((pitch<-10)||(pitch>10)) return 0;
WCHAR buffer[100];
swprintf(buffer, 100, L"<pitch absmiddle=\"%d\"/>", pitch);
HRESULT hr=sapi->voice->lpVtbl->Speak(sapi->voice, buffer, SPF_IS_XML|SPF_PERSIST_XML|SPF_PARSE_SAPI|SPF_ASYNC, NULL);
if(FAILED(hr)) return 0;
sapi->pitch=pitch;
return 1;
}
int sb_sapi_get_pitch(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
return sapi->pitch;
}
int sb_sapi_refresh_voices(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
return sbz_sapi_refresh_voices(sapi);
}
int sb_sapi_count_voices(sb_sapi* sapi)
{
if(!sb_sapi_refresh_voices(sapi)) return 0;
return sapi->voice_count;
}
/* The voices as the last count, current voice lookup or refresh listed them, listed now if there are none yet. SAPI lists the user's default voice first, so a list made again after the default changed numbers the voices otherwise, and a name, language or voice asked for by a number must come from the listing the number came from. */
int sbz_sapi_listed_voices(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((sapi->voices)&&(sapi->voice_count>0)) return 1;
return sbz_sapi_refresh_voices(sapi);
}
char* sb_sapi_get_voice_name(sb_sapi* sapi, int id)
{
if(!sbz_sapi_listed_voices(sapi)) return NULL;
if((id<0)||(id>=sapi->voice_count)) return NULL;
return sapi->voices[id].name;
}
char* sb_sapi_get_voice_language(sb_sapi* sapi, int id)
{
if(!sbz_sapi_listed_voices(sapi)) return NULL;
if((id<0)||(id>=sapi->voice_count)) return NULL;
return sapi->voices[id].language;
}
int sb_sapi_set_voice(sb_sapi* sapi, int id)
{
if(!sbz_sapi_listed_voices(sapi)) return 0;
if((id<0)||(id>=sapi->voice_count)) return 0;
HRESULT hr= sapi->voice->lpVtbl->SetVoice(sapi->voice, sapi->voices[id].token);
if(FAILED(hr)) return 0;
sapi->voice_chosen=1;
 
/* Todo: What should we do if this fails? */
/* Don't want to just return 0 because technically the voice has changed. */
/* But neither do I want to return 1 if there could be a problem with the audio attribute system that might complicate speaking the new voice to memory. */
sbz_sapi_cache_audio_attributes(sapi);
return 1;
}
/* Goes back to the user's default voice, which SAPI then follows when the user changes it, as it does before a voice is set. Setting that voice by its token would keep it after the user changed the default. */
int sb_sapi_reset_voice(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if(FAILED(sapi->voice->lpVtbl->SetVoice(sapi->voice, NULL))) return 0;
sapi->voice_chosen=0;
sbz_sapi_cache_audio_attributes(sapi);
return 1;
}
int sb_sapi_get_voice(sb_sapi* sapi)
{
if(!sb_sapi_refresh_voices(sapi)) return -1;
/* Without a chosen voice SAPI follows the user's default voice, but takes up a new default only at its next speech, and GetVoice reports the old one until then. The default voice itself is what speaks next, so it is reported instead. */
if(!sapi->voice_chosen)
{
int x=sbz_sapi_default_voice_index(sapi);
if(x>=0) return x;
}
ISpObjectToken* current=NULL;
if(FAILED(sapi->voice->lpVtbl->GetVoice(sapi->voice, &current))) return -1;
for(int x=0; x<sapi->voice_count; x++)
{
if(sapi->voices[x].token!=current && sapi->voices[x].default_token!=current) continue;
current->lpVtbl->Release(current);
return x;
}
// Sam: Otherwise we're probably dealing with the default voice, in which case the current token will not have been allocated within the refresh voices enumeration and thus can't be direct compared with voices[x].token.
// We fall back to name comparison only once, then cache the default token for much quicker comparison in future calls.
WCHAR* name = NULL;
if(FAILED(current->lpVtbl->GetStringValue(current, NULL, &name)))
{
current->lpVtbl->Release(current);
return -1;
}
char* utf8=sbz_wchar_to_char(name);
sbz_com_free_memory(&sapi->com, name);
if(!utf8)
{
current->lpVtbl->Release(current);
return -1;
}
for(int x=0; x<sapi->voice_count; x++)
{
if(strcmp(sapi->voices[x].name, utf8)) continue;
sapi->voices[x].default_token = current;
free(utf8);
return x; // We don't release the token in this case as it will be done at voice cache clean.
}
free(utf8);
current->lpVtbl->Release(current);
return -1;
}
int sb_sapi_get_channels(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
return sapi->audio_channels;
}
int sb_sapi_get_sample_rate(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
return sapi->audio_sample_rate;
}
int sb_sapi_get_bit_depth(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
return sapi->audio_bit_depth;
}
void sb_sapi_cleanup(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return;
sb_sapi_stop(sapi);
sbz_sapi_cleanup(sapi);
}
int sbz_sapi_is_init(sb_sapi* sapi)
{
if(!sapi) return 0;
if(sapi->begin!=sbz_sapi_begin) return 0;
if(sapi->end!=sbz_sapi_end) return 0;
return 1;
}
int sbz_sapi_set_init_flag(sb_sapi* sapi)
{
if(!sapi) return 0;
sapi->begin=sbz_sapi_begin;
sapi->end=sbz_sapi_end;
return 1;
}
int sbz_sapi_refresh_voices(sb_sapi* sapi)
{
if(!sapi) return 0;
sbz_sapi_clean_voice_cache(sapi);
IEnumSpObjectTokens* enum_tokens=NULL;
if(!sbz_sapi_get_voice_enum(sapi, &enum_tokens)) return 0;
ULONG count=0;
HRESULT hr=enum_tokens->lpVtbl->GetCount(enum_tokens, &count);
if((FAILED(hr))||(count<=0))
{
enum_tokens->lpVtbl->Release(enum_tokens);
return 0;
}
if(!sbz_sapi_populate_voices_from_tokens(sapi, &enum_tokens, count))
{
enum_tokens->lpVtbl->Release(enum_tokens);
return 0;
}
enum_tokens->lpVtbl->Release(enum_tokens);
return 1;
}
int sbz_sapi_get_voice_category(sb_sapi* sapi, ISpObjectTokenCategory** category)
{
if((!sapi)||(!category)) return 0;
*category=NULL;

/* Like other GUIDs, we're having to declare these manually. */
CLSID CLSID_SpObjectTokenCategory={0xA910187F, 0x0C7A, 0x45AC, {0x92, 0xCC, 0x59, 0xED, 0xAF, 0xB7, 0x7B, 0x53}};
IID IID_ISpObjectTokenCategory={0x2D3D3845, 0x39AF, 0x4850, {0xBB, 0xF9, 0x40, 0xB4, 0x97, 0x80, 0x01, 0x1D}};
if(!sbz_com_create_instance(&sapi->com, &CLSID_SpObjectTokenCategory, &IID_ISpObjectTokenCategory, (void**)category)) return 0;
HRESULT hr=(*category)->lpVtbl->SetId(*category, SPCAT_VOICES, FALSE);
if(FAILED(hr))
{
(*category)->lpVtbl->Release(*category);
*category=NULL;
return 0;
}
return 1;
}
int sbz_sapi_get_voice_enum(sb_sapi* sapi, IEnumSpObjectTokens** enum_tokens)
{
ISpObjectTokenCategory* category=NULL;
if(!sbz_sapi_get_voice_category(sapi, &category)) return 0;
HRESULT hr=category->lpVtbl->EnumTokens(category, NULL, NULL, enum_tokens);
category->lpVtbl->Release(category);
if(FAILED(hr)) return 0;
return 1;
}
/* The index of the user's default voice in the voice cache, found by its token ID, or -1. */
int sbz_sapi_default_voice_index(sb_sapi* sapi)
{
ISpObjectTokenCategory* category=NULL;
if(!sbz_sapi_get_voice_category(sapi, &category)) return -1;
WCHAR* default_id=NULL;
HRESULT hr=category->lpVtbl->GetDefaultTokenId(category, &default_id);
category->lpVtbl->Release(category);
if((FAILED(hr))||(!default_id)) return -1;
int found=-1;
for(int x=0; x<sapi->voice_count && found<0; x++)
{
WCHAR* id=NULL;
if(FAILED(sapi->voices[x].token->lpVtbl->GetId(sapi->voices[x].token, &id))||(!id)) continue;
if(!_wcsicmp(id, default_id)) found=x;
sbz_com_free_memory(&sapi->com, id);
}
sbz_com_free_memory(&sapi->com, default_id);
return found;
}
int sbz_sapi_populate_voices_from_tokens(sb_sapi* sapi, IEnumSpObjectTokens** enum_tokens, int count)
{
if(!sapi) return 0;
sbz_sapi_voice* voice=malloc(sizeof(sbz_sapi_voice)*count);
if(!voice) return 0;
int written=0;
for(int x=0; x<count; x++)
{
ISpObjectToken* token = NULL;
WCHAR* name = NULL;
if((*enum_tokens)->lpVtbl->Next(*enum_tokens, 1, &token, NULL)!=S_OK) break;
if(FAILED(token->lpVtbl->GetStringValue(token, NULL, &name)))
{
token->lpVtbl->Release(token);
continue;
}
char* utf8=sbz_wchar_to_char(name);
sbz_com_free_memory(&sapi->com, name);
if(!utf8)
{
token->lpVtbl->Release(token);
continue;
}
LANGID langid=0x0409;
char* lang=sbz_sapi_voice_language(sapi, token, &langid);
voice[written].token=token;
voice[written].default_token=NULL;
voice[written].name=utf8;
voice[written].langid=langid;
voice[written].language=lang;
written++;
}
if(written<=0)
{
free(voice);
return 0;
}
sapi->voices=voice;
sapi->voice_count=written;
return 1;
}
/* The language of a voice as a lowercase locale name such as "en-us", from its Language attribute, a list of hex LCIDs such as "409;9". A voice without one may put a Language value on its token itself, which is passed on as it is. */
char* sbz_sapi_voice_language(sb_sapi* sapi, ISpObjectToken* token, LANGID* langid)
{
WCHAR* value=NULL;
ISpDataKey* attributes=NULL;
if(SUCCEEDED(token->lpVtbl->OpenKey(token, L"Attributes", &attributes))&&attributes)
{
if(FAILED(attributes->lpVtbl->GetStringValue(attributes, L"Language", &value))) value=NULL;
attributes->lpVtbl->Release(attributes);
}
if(value)
{
LANGID id=(LANGID)wcstoul(value, NULL, 16);
sbz_com_free_memory(&sapi->com, value);
WCHAR name[LOCALE_NAME_MAX_LENGTH];
if(id&&LCIDToLocaleName(MAKELCID(id, SORT_DEFAULT), name, LOCALE_NAME_MAX_LENGTH, 0)>0)
{
*langid=id;
for(WCHAR* c=name; *c; c++) *c=towlower(*c);
return sbz_wchar_to_char(name);
}
}
value=NULL;
if(FAILED(token->lpVtbl->GetStringValue(token, L"Language", &value))||!value) return NULL;
*langid=(LANGID)wcstoul(value, NULL, 16);
char* lang=sbz_wchar_to_char(value);
sbz_com_free_memory(&sapi->com, value);
return lang;
}
int sbz_sapi_speak_to_memory(sb_sapi* sapi, char* text, void** buffer, int* size)
{
*buffer=NULL;
*size=0;
if(!sapi) return 0;
if(!sbz_sapi_prepare_memory_stream(sapi)) return 0;
WCHAR* speak=sbz_char_to_wchar(text);
if(!speak) return 0;
HRESULT hr=sapi->voice->lpVtbl->Speak(sapi->voice, speak, SPF_IS_NOT_XML, NULL);
free(speak);
if(FAILED(hr)) return 0;
/* The audio is in the voice's own format, so a voice whose format can't be read or isn't supported fails here rather than having its audio read in the format of the voice before. */
if(!sbz_sapi_cache_audio_attributes(sapi)) return 0;
int ok=sbz_sapi_capture_stream_output(sapi, buffer, size);
if(ok&&((sapi->audio_kind==24)||(sapi->audio_kind==32))) ok=sbz_int_to_float(sapi->audio_kind, buffer, size);
return ok;
}
/* Turns 24 or 32-bit little-endian integer samples into 32-bit float in a new buffer, which replaces the old one. */
int sbz_int_to_float(int bits, void** buffer, int* size)
{
if((!buffer)||(!*buffer)||(!size)||(*size<0)) return 0;
int in_bytes=bits/8;
unsigned int count=((unsigned int) *size)/in_bytes;
if(count==0) return 1;
if(count>0x1FFFFFFFu) return 0;
float* out=(float*) malloc(count*sizeof(float));
if(!out) return 0;
const unsigned char* in=(const unsigned char*) *buffer;
for(unsigned int i=0; i<count; i++)
{
const unsigned char* p=in+i*in_bytes;
if(bits==24)
{
int v=(int) (((unsigned int) p[0]<<8)|((unsigned int) p[1]<<16)|((unsigned int) p[2]<<24));
out[i]=(float) ((double) v/2147483648.0);
}
else
{
int v=(int) ((unsigned int) p[0]|((unsigned int) p[1]<<8)|((unsigned int) p[2]<<16)|((unsigned int) p[3]<<24));
out[i]=(float) ((double) v/2147483648.0);
}
}
free(*buffer);
*buffer=out;
*size=(int) (count*sizeof(float));
return 1;
}
int sbz_sapi_create_memory_stream(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;

/* Manual GUID declarations */
CLSID CLSID_SpMemoryStream={0x5FB7EF7D, 0xDFF4, 0x468a, {0xB6, 0xB7, 0x2F, 0xCB, 0xD1, 0x88, 0xF9, 0x94}};
IID IID_ISpStream={0x12E3CCA9, 0x7518, 0x44C5, {0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E}};

if(!sbz_com_create_instance(&sapi->com, &CLSID_SpMemoryStream, &IID_ISpStream, (void**) &sapi->mem)) return 0;
return 1;
}
int sbz_sapi_capture_stream_output(sb_sapi* sapi, void** buffer, int* size)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if((!buffer)||(!size)) return 0;
*buffer=NULL;
*size = 0;
LARGE_INTEGER zero={0};
ULARGE_INTEGER end_pos;
ISpStream* stream=sapi->mem;
if(!stream) return 0;
if(FAILED(stream->lpVtbl->Seek(stream, zero, STREAM_SEEK_END, &end_pos))) return 0;
ULONG total_size=(ULONG) end_pos.QuadPart;
/* Text with nothing to say synthesizes to no audio, which is empty audio rather than a failure, as with the other engines. */
if(total_size==0)
{
*buffer=malloc(1);
return *buffer!=NULL;
}
if(FAILED(stream->lpVtbl->Seek(stream, zero, STREAM_SEEK_SET, NULL))) return 0;
void* wav=malloc(total_size);
if(!wav) return 0;
ULONG bytes_read=0;
HRESULT hr=stream->lpVtbl->Read(stream, wav, total_size, &bytes_read);
if((FAILED(hr))||(bytes_read!=total_size))
{
free(wav);
return 0;
}
*buffer=wav;
*size=total_size;
return 1;
}
int sbz_sapi_cache_audio_attributes(sb_sapi* sapi)
{
if(!sapi) return 0;
WAVEFORMATEX* wf=NULL;
if(!sbz_sapi_get_waveformatex(sapi, &wf)) return 0;
if(!sbz_validate_waveformatex(wf))
{
sbz_com_free_memory(&sapi->com, wf);
return 0;
}
sapi->audio_channels=wf->nChannels;
sapi->audio_sample_rate=wf->nSamplesPerSec;
sapi->audio_kind=sbz_wave_kind(wf);
sapi->audio_bit_depth=(sapi->audio_kind==1)? wf->wBitsPerSample : 32; /* Integer samples of 24 or 32 bits are given as 32-bit float. */
sbz_com_free_memory(&sapi->com, wf);
return 1;
}
int sbz_sapi_get_waveformatex(sb_sapi* sapi, WAVEFORMATEX** wf)
{
if((!sapi)||(!wf)) return 0;
*wf=NULL;
ISpAudio* audio=NULL;
ISpStreamFormat* format=NULL;
WAVEFORMATEX* pwfx=NULL;
GUID id;
HRESULT hr=sapi->voice->lpVtbl->GetOutputStream(sapi->voice, &format);
if((FAILED(hr))||(!format)) return 0;
hr=format->lpVtbl->GetFormat(format, &id, &pwfx);
if((FAILED(hr))||(!pwfx)) goto fail;
*wf=pwfx;
format->lpVtbl->Release(format);
return 1;

fail:
if(pwfx) sbz_com_free_memory(&sapi->com, pwfx);
if(format) format->lpVtbl->Release(format);
return 0;
}
int sbz_sapi_output_to_device(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if(!sapi->output) return 1;
sapi->voice->lpVtbl->SetOutput(sapi->voice, NULL, TRUE);
sapi->output=NULL;
return 1;
}
int sbz_sapi_output_to_stream(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if(!sapi->mem)
{
if(!sbz_sapi_create_memory_stream(sapi)) return 0;
}
if(sapi->output==sapi->mem) return 1;
HRESULT hr=sapi->voice->lpVtbl->SetOutput(sapi->voice, (IUnknown*) (sapi->mem), TRUE);
if(FAILED(hr)) return 0;
sapi->output=sapi->mem;
return 1;
}
int sbz_sapi_prepare_memory_stream(sb_sapi* sapi)
{
if(!sbz_sapi_is_init(sapi)) return 0;
if(!sbz_sapi_output_to_stream(sapi)) return 0;
LARGE_INTEGER zero;
zero.QuadPart=0;
ULARGE_INTEGER size;
size.QuadPart=0;
if(FAILED(sapi->mem->lpVtbl->Seek(sapi->mem, zero, STREAM_SEEK_SET, NULL))) return 0;
if(FAILED(sapi->mem->lpVtbl->SetSize(sapi->mem, size))) return 0;
if(FAILED(sapi->mem->lpVtbl->Seek(sapi->mem, zero, STREAM_SEEK_SET, NULL))) return 0;
return 1;
}
void sbz_sapi_reset_voice_cache(sb_sapi* sapi)
{
if(!sapi) return;
sapi->voices=NULL;
sapi->voice_count=0;
}
void sbz_sapi_clean_voice_cache(sb_sapi* sapi)
{
if(!sapi) return;
for(int x=0; x<sapi->voice_count; x++)
{
sapi->voices[x].token->lpVtbl->Release(sapi->voices[x].token);
if(sapi->voices[x].default_token) sapi->voices[x].default_token->lpVtbl->Release(sapi->voices[x].default_token);
if (sapi->voices[x].name) free(sapi->voices[x].name);
if (sapi->voices[x].language) free(sapi->voices[x].language);
}
if(sapi->voices) free(sapi->voices);
sbz_sapi_reset_voice_cache(sapi);
}
void sbz_sapi_cleanup(sb_sapi* sapi)
{
if(!sapi) return;
if(sapi->voice) sapi->voice->lpVtbl->Release(sapi->voice);
if(sapi->mem)
{
sapi->mem->lpVtbl->Close(sapi->mem);
sapi->mem->lpVtbl->Release(sapi->mem);
}
sbz_sapi_clean_voice_cache(sapi);
sbz_com_cleanup(&sapi->com);
sbz_sapi_reset(sapi);
}
void sbz_sapi_reset(sb_sapi* sapi)
{
if(!sapi) return;
sbz_com_reset(&sapi->com);
sbz_sapi_reset_voice_cache(sapi);
sapi->voice = NULL;
sapi->voice_chosen=0;
sapi->rate_chosen=0;
sapi->mem=NULL;
sapi->output=NULL;
sapi->pitch=0;
sapi->audio_channels=0;
sapi->audio_bit_depth=0;
sapi->audio_sample_rate=0;
sapi->audio_kind=0;
sapi->begin=0;
sapi->end=0;
}
int sbz_com_initialise(sbz_com* com)
{
if(!com) return 0;
if(sbz_com_is_init(com)) return 0;
sbz_com_reset(com);
if(!sbz_com_load(com)) return 0;
HRESULT hr=com->CoInitializeEx(NULL, COINIT_MULTITHREADED);
com->init_thread=GetCurrentThreadId();
if(hr==RPC_E_CHANGED_MODE) return sbz_com_set_init_flag(com, 0);
if(FAILED(hr))
{
FreeLibrary(com->ole);
sbz_com_reset(com);
return 0;
}
return sbz_com_set_init_flag(com, 1);
}
int sbz_com_load(sbz_com* com)
{
if(!com) return 0;
com->ole=LoadLibraryW(L"Ole32.dll");
if(!com->ole) return 0;
com->CoInitializeEx=(HRESULT(WINAPI*)(LPVOID, DWORD)) GetProcAddress(com->ole, "CoInitializeEx");
if(!com->CoInitializeEx)
{
FreeLibrary(com->ole);
sbz_com_reset(com);
return 0;
}
com->CoCreateInstance=(HRESULT(WINAPI*)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*)) GetProcAddress(com->ole, "CoCreateInstance");
if(!com->CoCreateInstance)
{
FreeLibrary(com->ole);
sbz_com_reset(com);
return 0;
}
com->CoTaskMemFree=(void(WINAPI*)(void*)) GetProcAddress(com->ole, "CoTaskMemFree");
if(!com->CoTaskMemFree)
{
FreeLibrary(com->ole);
sbz_com_reset(com);
return 0;
}
com->CoUninitialize=(void(WINAPI*)(void)) GetProcAddress(com->ole, "CoUninitialize");
if(!com->CoUninitialize)
{
FreeLibrary(com->ole);
sbz_com_reset(com);
return 0;
}
return 1;
}
int sbz_com_is_init(sbz_com* com)
{
if(!com) return 0;
if(com->begin!=sbz_com_begin) return 0;
if(com->end!=sbz_com_end) return 0;
return 1;
}
int sbz_com_set_init_flag(sbz_com* com, int flag)
{
if(!com) return 0;
com->begin=sbz_com_begin;
com->end=sbz_com_end;
com->self_init=flag;
return 1;
}
int sbz_com_create_instance(sbz_com* com, CLSID* clsid, IID* iid, void** data)
{
if(!sbz_com_is_init(com)) return 0;
HRESULT hr=com->CoCreateInstance(clsid, NULL, CLSCTX_ALL, iid, data);
if(FAILED(hr)) return 0;
return 1;
}
int sbz_com_free_memory(sbz_com* com, void* data)
{
if(!sbz_com_is_init(com)) return 0;
com->CoTaskMemFree(data);
return 1;
}
void sbz_com_reset(sbz_com* com)
{
if(!com) return;
com->ole=NULL;
com->CoInitializeEx=NULL;
com->CoCreateInstance=NULL;
com->CoTaskMemFree=NULL;
com->CoUninitialize=NULL;
com->begin=0;
com->self_init=0;
com->init_thread=0;
com->end=0;
}
void sbz_com_cleanup(sbz_com* com)
{
if(!sbz_com_is_init(com)) return;
/* CoUninitialize undoes the calling thread's own CoInitializeEx, so on another thread, where a tts_voice can be released, it would unbalance that thread's COM instead; the initialising thread keeps its count then. */
if(com->self_init && GetCurrentThreadId()==com->init_thread) com->CoUninitialize();
FreeLibrary(com->ole);
sbz_com_reset(com);
}
WCHAR* sbz_char_to_wchar(char* text)
{
if((!text)||(!*text)) return NULL;
int source_length=strlen(text);
int destination_length=MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, source_length, NULL, 0);
if(destination_length<=0) return NULL;
WCHAR* wtext=malloc((destination_length+1)*sizeof(WCHAR));
if(!wtext) return NULL;
int written=MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, source_length, wtext, destination_length);
if(written!=destination_length)
{
free(wtext);
return NULL;
}
wtext[destination_length]=0;
return wtext;
}
char* sbz_wchar_to_char(WCHAR* wtext)
{
if((!wtext)||(!*wtext)) return NULL;
int len=WideCharToMultiByte(CP_UTF8, 0, wtext, -1, NULL, 0, NULL, NULL);
if(len<=0) return NULL;
char* result=malloc(len);
if(!result) return NULL;
WideCharToMultiByte(CP_UTF8, 0, wtext, -1, result, len, NULL, NULL);
    return result;
}
/* What a voice's format holds: 1 = 8 or 16-bit integer samples given as they are, 3 = 32-bit float samples given as they are, 24 or 32 = 24 or 32-bit integer samples that sbz_sapi_speak_to_memory turns into 32-bit float, 0 = a format that can't be used. Voices that speak in 32-bit float or 24-bit, often given as WAVE_FORMAT_EXTENSIBLE (the Natural Voice adapter's and other newer voices), failed every speech once this accepted only plain 8 and 16-bit PCM. */
int sbz_wave_kind(WAVEFORMATEX* wf)
{
if(!wf) return 0;
if((wf->nChannels!=1)&&(wf->nChannels!=2)) return 0;
if((wf->nSamplesPerSec<8000)||(wf->nSamplesPerSec>192000)) return 0;
int tag=wf->wFormatTag;
if(tag==0xFFFE)
{
/* WAVEFORMATEXTENSIBLE: Samples (2 bytes) and dwChannelMask (4 bytes) follow the 18 bytes of WAVEFORMATEX, then the SubFormat GUID, whose first 4 bytes are the format tag it stands for. */
if(wf->cbSize<22) return 0;
DWORD sub=0;
memcpy(&sub, ((const unsigned char*) wf)+24, sizeof(sub));
tag=(int) sub;
}
int bits=wf->wBitsPerSample;
if(wf->nBlockAlign!=wf->nChannels*(bits/8)) return 0;
if(tag==1)
{
if((bits==8)||(bits==16)) return 1;
if((bits==24)||(bits==32)) return bits;
return 0;
}
if((tag==3)&&(bits==32)) return 3;
return 0;
}
int sbz_validate_waveformatex(WAVEFORMATEX* wf)
{
return sbz_wave_kind(wf)!=0;
}
