/* internet.cpp - code for wrapping http, ftp and more mostly wrapping PocoNet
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

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <streambuf>
#include <string>
#include <unordered_map>
#include <obfuscate.h>
#include <Poco/Format.h>
#include <Poco/NullStream.h>
#include <Poco/RefCountedObject.h>
#include <Poco/Runnable.h>
#include <Poco/StreamCopier.h>
#include <Poco/String.h>
#include <Poco/SynchronizedObject.h>
#include <Poco/Thread.h>
#include <Poco/URI.h>
#include <Poco/URIStreamOpener.h>
#include <Poco/UUIDGenerator.h>
#include <Poco/Net/InvalidCertificateHandler.h>
#include <Poco/Net/VerificationErrorArgs.h>
#include <Poco/Net/Context.h>
#include <Poco/Net/DNS.h>
#include <Poco/Net/FTPClientSession.h>
#include <Poco/Net/HTTPClientSession.h>
#include <Poco/Net/HTTPCredentials.h>
#include <Poco/Net/HTTPMessage.h>
#include <Poco/Net/HTTPResponse.h>
#include <Poco/Net/HTTPRequest.h>
#include <Poco/Net/HTTPSClientSession.h>
#include <Poco/Net/FTPStreamFactory.h>
#include <Poco/Net/HTTPSStreamFactory.h>
#include <Poco/Net/HTTPStreamFactory.h>
#include <Poco/Net/MessageHeader.h>
#include <Poco/Net/SSLException.h>
#include <Poco/Net/SSLManager.h>
#include <Poco/Net/WebSocket.h>
#ifndef _WIN32
	#include <openssl/ssl.h> // SSL_CTX_set_default_verify_paths, see set_ssl_verify_certificates
#endif
#include <scriptarray.h>
#include <scriptdictionary.h>
#include <entities.h>
#include "datastreams.h"
#include "internet.h"
#include "nvgt.h"
#include "nvgt_angelscript.h"
#include "pocostuff.h" // angelscript_refcounted
#include "threading.h" // poco_ms
#include "version.h"

using namespace std;
using namespace Poco;
using namespace Poco::Net;

// The decoder works on C strings: input with a 0 byte in it was cut there ("x\0y&amp;z" gave "x"). Each run between 0 bytes is decoded on
// its own, and the length the decoder returns is used rather than the first 0 byte of its output.
string html_entities_decode(const string& input) {
	string result;
	size_t start = 0;
	for (;;) {
		const size_t nul = input.find('\0', start);
		const string part = input.substr(start, nul == string::npos ? string::npos : nul - start);
		vector<char> buffer(part.size() + 1, '\0');
		result.append(buffer.data(), decode_html_entities_utf8(buffer.data(), part.c_str()));
		if (nul == string::npos) break;
		result += '\0';
		start = nul + 1;
	}
	return result;
}

string url_encode(const string& url, const string& reserved) {
	string result;
	URI::encode(url, reserved, result);
	return result;
}
string url_decode(const string& url, bool plus_as_space) {
	string result;
	// Poco turns a plus into a space only once it has passed a question mark, so decoding a bare query string or a
	// single parameter value - the usual reason to ask for it - ignored the flag entirely. Convert those here before
	// handing the text over, which is the order a form decoder uses: a plus that must survive arrives as %2B and is
	// untouched by this pass. Text that carries its own question mark still goes to Poco unchanged, so a plus in the
	// path of a full URL keeps its meaning.
	if (plus_as_space && url.find('?') == string::npos) {
		string tmp(url);
		std::replace(tmp.begin(), tmp.end(), '+', ' ');
		URI::decode(tmp, result, false);
		return result;
	}
	URI::decode(url, result, plus_as_space);
	return result;
}

template <class T, typename... A> void generic_construct(T* mem, A... args) { new (mem) T(args...); }
template <class T> void generic_copy_construct(T* mem, const T& other) { new (mem) T(other); }
template <class T> void generic_destruct(T* mem) { mem->~T(); }
template <class T> int opCmp(const T& first, const T& second) {
	if (first < second) return -1;
	else if (first > second) return 1;
	else return 0;
}
template <class T> int opCmpNoGT(const T& first, const T& second) {
	// Some classes have operator< and operator==, but not operator>.
	if (first < second) return -1;
	else if (first == second) return 0;
	else return 1;
}

// We will need to wrap any functions that handle std iostreams.
template <class T> bool message_header_write(MessageHeader* h, datastream* ds) {
	if (!ds || !ds->get_ostr()) return false;
	try {
		h->write(*ds->get_ostr());
	} catch (Exception&) { return false; }
	return true;
}
template <class T> bool message_header_read(MessageHeader* h, datastream* ds) {
	if (!ds || !ds->get_istr()) return false;
	try {
		h->read(*ds->get_istr());
	} catch (Exception&) { return false; }
	return true;
}
// The streams of an http_client's request and response and of an ftp_client's transfer are the session's, which destroys them as it goes
// on (the request's as the response is received, both with the next request, a transfer's as it ends) and as it goes itself. They were
// handed to the script as they are, so a datastream used after that used freed memory (one returned by a function whose http_client was
// a local variable read nothing, or crashed), and the reader or writer each datastream made was never freed. A datastream is given a
// stream of its own now, which passes everything on for as long as the session's stream is there and then ends. The session goes when the
// script lets go of it, as it always did, closing its connection (an ftp_client logs out) whatever datastreams of it are left; they end
// then (see session_release()).
struct session_stream {
	std::mutex mutex;
	std::streambuf* target; // The session's, null once it is gone.
	session_stream(std::streambuf* target) : target(target) {}
	void gone() {
		std::lock_guard<std::mutex> lock(mutex);
		target = nullptr;
	}
};
static std::mutex& session_streams_mutex() {
	static auto* m = new std::mutex; // Never destroyed: a script's last objects can go at the program's end.
	return *m;
}
struct session_stream_pair { std::weak_ptr<session_stream> request, response; }; // A transfer's is the first.
static std::unordered_map<const void*, session_stream_pair>& session_streams() {
	static auto* m = new std::unordered_map<const void*, session_stream_pair>;
	return *m;
}
// The session is about to destroy its request's (or transfer's) stream, and the response's when both.
static void session_streams_gone(const void* session, bool both = true) {
	std::shared_ptr<session_stream> request, response;
	{
		std::lock_guard<std::mutex> lock(session_streams_mutex());
		auto it = session_streams().find(session);
		if (it == session_streams().end()) return;
		request = it->second.request.lock();
		if (both) response = it->second.response.lock();
	}
	if (request) request->gone();
	if (response) response->gone();
}
class session_streambuf : public std::streambuf {
	std::shared_ptr<session_stream> stream;
	char buffer[4096];
protected:
	int_type underflow() override {
		std::lock_guard<std::mutex> lock(stream->mutex);
		if (!stream->target || traits_type::eq_int_type(stream->target->sgetc(), traits_type::eof())) return traits_type::eof();
		std::streamsize n = std::min<std::streamsize>(std::max<std::streamsize>(stream->target->in_avail(), 1), sizeof(buffer)); // What is there already: more would wait for the network.
		n = stream->target->sgetn(buffer, n);
		if (n < 1) return traits_type::eof();
		setg(buffer, buffer, buffer + n);
		return traits_type::to_int_type(*gptr());
	}
	int_type overflow(int_type c) override {
		if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
		std::lock_guard<std::mutex> lock(stream->mutex);
		return stream->target ? stream->target->sputc(traits_type::to_char_type(c)) : traits_type::eof();
	}
	std::streamsize xsputn(const char* data, std::streamsize size) override {
		std::lock_guard<std::mutex> lock(stream->mutex);
		return stream->target ? stream->target->sputn(data, size) : 0;
	}
	int sync() override {
		std::lock_guard<std::mutex> lock(stream->mutex);
		return stream->target ? stream->target->pubsync() : -1;
	}
public:
	session_streambuf(std::shared_ptr<session_stream> stream) : stream(std::move(stream)) { setg(buffer, buffer, buffer); }
};
// Base is std::istream, std::ostream or std::iostream, whichever the session's stream is.
template <class Base> class session_proxy_stream : public Base {
	session_streambuf buf;
public:
	session_proxy_stream(std::shared_ptr<session_stream> stream) : Base(nullptr), buf(std::move(stream)) { this->rdbuf(&buf); }
	~session_proxy_stream() { this->rdbuf(nullptr); } // The buffer goes before the base.
};
template <class Base, class T> static datastream* session_datastream(T* session, Base& stream, bool response, const std::string& encoding, int byteorder) {
	auto state = std::make_shared<session_stream>(stream.rdbuf());
	{
		std::lock_guard<std::mutex> lock(session_streams_mutex());
		session_stream_pair& streams = session_streams()[session];
		(response ? streams.response : streams.request) = state;
	}
	auto proxy = std::make_unique<session_proxy_stream<Base>>(state);
	datastream* ds = new datastream(proxy.get(), encoding, byteorder, nullptr);
	proxy.release(); // The datastream's.
	return ds;
}
// The release behaviour of http_client, https_client and ftp_client: the datastreams of a session that goes (see session_stream) end
// first, while its streams are still there, so that one read or written on another thread meanwhile finishes before they are destroyed.
template <class T> void session_release(T* obj) {
	angelscript_refcounted* rc = angelscript_refcounted_get(obj);
	if (!rc || asAtomicDec(rc->refcount) >= 1) return;
	session_streams_gone(obj);
	{
		std::lock_guard<std::mutex> lock(session_streams_mutex());
		session_streams().erase(obj);
	}
	obj->~T();
	free(rc);
}
template <class T> void register_client_session(asIScriptEngine* engine, const std::string& type) {
	engine->RegisterObjectType(type.c_str(), 0, asOBJ_REF);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_ADDREF, "void f()", asFUNCTION(angelscript_refcounted_duplicate<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_RELEASE, "void f()", asFUNCTION(session_release<T>), asCALL_CDECL_OBJFIRST);
}
template<class T> datastream* http_client_send_request(T* s, HTTPRequest& req, const std::string& encoding, int byteorder) {
	session_streams_gone(s);
	return session_datastream<std::ostream>(s, s->sendRequest(req), false, encoding, byteorder);
}
template<class T> datastream* http_client_receive_response(T* s, HTTPResponse& response, const std::string& encoding, int byteorder) {
	session_streams_gone(s);
	return session_datastream<std::istream>(s, s->receiveResponse(response), true, encoding, byteorder);
}
template<class T> void http_client_flush_request(T* s) {
	session_streams_gone(s, false);
	s->flushRequest();
}
static WebSocket* web_socket_factory(HTTPClientSession& cs, HTTPRequest& request, HTTPResponse& response) {
	session_streams_gone(&cs); // It makes its request and receives its response on the session.
	return angelscript_refcounted_factory<WebSocket, HTTPClientSession&, HTTPRequest&, HTTPResponse&>(cs, request, response);
}
static WebSocket* web_socket_factory_credentials(HTTPClientSession& cs, HTTPRequest& request, HTTPResponse& response, HTTPCredentials& credentials) {
	session_streams_gone(&cs);
	return angelscript_refcounted_factory<WebSocket, HTTPClientSession&, HTTPRequest&, HTTPResponse&, HTTPCredentials&>(cs, request, response, credentials);
}
template<class T> datastream* ftp_client_begin_download(T* s, const std::string& path, const std::string& encoding, int byteorder) {
	session_streams_gone(s);
	return session_datastream<std::istream>(s, s->beginDownload(path), false, encoding, byteorder);
}
template<class T> datastream* ftp_client_begin_upload(T* s, const std::string& path, const std::string& encoding, int byteorder) {
	session_streams_gone(s);
	return session_datastream<std::ostream>(s, s->beginUpload(path), false, encoding, byteorder);
}
template<class T> datastream* ftp_client_begin_list(T* s, const std::string& path, bool extended, const std::string& encoding, int byteorder) {
	session_streams_gone(s);
	return session_datastream<std::istream>(s, s->beginList(path, extended), false, encoding, byteorder);
}
// The methods of an ftp_client that end a transfer under way.
template <class T, auto F, typename... A> static void ftp_client_ending(T* s, A... args) {
	session_streams_gone(s);
	(s->*F)(args...);
}

// Some functions for name_value_collection and derivatives that we can't directly wrap.
template <class T> T* name_value_collection_list_factory(asBYTE* buffer) {
	// This is the first time I've written a repeating list factory wrapper for use with Angelscript, so it is heavily based on the example in asAddon/src/scriptdictionary.cpp but omitting the reference type checks.
	T* nvc = new (angelscript_refcounted_create<T>()) T();
	asUINT length = *(asUINT*)buffer;
	buffer += 4;
	while (length--) {
		if (asPWORD(buffer) & 0x3)
			buffer += 4 - (asPWORD(buffer) & 0x3); // No idea if we need this while only working with strings.
		std::string name = *(std::string*) buffer;
		buffer += sizeof(std::string);
		std::string value = *(std::string*) buffer;
		buffer += sizeof(std::string);
		nvc->add(name, value);
	}
	return nvc;
}
template <class T> const string& name_value_collection_name_at(T* nvc, unsigned int index) {
	if (index >= nvc->size()) throw RangeException(format("index %u into name_value_collection out of bounds (contains %z elements)", index, nvc->size()));
	return (nvc->begin() + index)->first;
}
template <class T> const string& name_value_collection_value_at(T* nvc, unsigned int index) {
	if (index >= nvc->size()) throw RangeException(format("index %u into name_value_collection out of bounds (contains %z elements)", index, nvc->size()));
	return (nvc->begin() + index)->second;
}

// Wrappers for vector->scriptarray conversion.
CScriptArray* host_entry_get_aliases(const HostEntry& e) { return vector_to_scriptarray<string>(e.aliases(), "string"); }
CScriptArray* host_entry_get_addresses(const HostEntry& e) { return vector_to_scriptarray<IPAddress>(e.addresses(), "spec::ip_address"); }

// In NVGT we tend to overuse std::string, make sure sockets can handle this datatype. We should try to register versions of SendBytes and ReceiveBytes that works with a lower level datatype when possible especially because of the unnecessary memory usage incurred with std::string in this case.
template <class T> bool socket_bind(T& sock, const SocketAddress& address, bool reuse_address, bool ipv6_only) {
	sock.bind(address, reuse_address, ipv6_only);
	return true;
}
template <class T> int socket_send_bytes(T& sock, const string& data, int flags) { return sock.sendBytes(data.data(), data.size(), flags); }
template <class T> string socket_receive_bytes(T& sock, int length, int flags) {
	if (length <= 0) return std::string();
	string result(length, 0); // ooouuuch this initialization to null chars hurts and is a waste, find a way to fix it!
	int recv_len = sock.receiveBytes(result.data(), length, flags);
	// A non-blocking socket with nothing to read gives -1 (Poco's SocketImpl::receiveBytes), which resize() took as the largest size: the script got a "string too long" exception instead of an empty string.
	result.resize(recv_len > 0 ? recv_len : 0);
	return result;
}
template <class T> string socket_receive_bytes_buf(T& sock, int flags, const Timespan& timeout) {
	if (!sock.poll(timeout, Socket::SELECT_READ)) return std::string();
	Buffer<char> buf(0);
	sock.receiveBytes(buf, flags, timeout);
	return string(buf.begin(), buf.end());
}
int websocket_send_frame(WebSocket& sock, const string& data, int flags) { return sock.sendFrame(data.data(), data.size(), flags); }
string websocket_receive_frame(WebSocket& sock, int& flags) {
	Buffer<char> buf(0);
	int recv_len = sock.receiveFrame(buf, flags);
	if (recv_len == 0) return "";
	return string(buf.begin(), buf.end());
}


// size() is a uint64 in the script; size_t is 4 bytes on 32-bit targets.
template <class T> asQWORD name_value_collection_size(const T& collection) { return collection.size(); }
template <class T> void RegisterNameValueCollection(asIScriptEngine* engine, const string& type) {
	angelscript_refcounted_register<T>(engine, type.c_str());
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f()", type).c_str(), asFUNCTION(angelscript_refcounted_factory<T>), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const %s&in other)", type, type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const T&>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_LIST_FACTORY, format("%s@ f(int&in) {repeat {string, string}}", type).c_str(), asFUNCTION(name_value_collection_list_factory<T>), asCALL_CDECL);
	engine->RegisterObjectMethod(type.c_str(), format("%s& opAssign(const %s&in other)", type, type).c_str(), asMETHODPR(T, operator=, (const T&), T&), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_opIndex(const string&in name) const property", asMETHOD(T, operator[]), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_opIndex(const string&in name, const string&in value) property", asMETHOD(T, set), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set(const string&in name, const string&in value)", asMETHOD(T, set), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void add(const string&in name, const string&in value)", asMETHOD(T, add), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "string get(const string&in name, const string&in default_value = \"\") const", asMETHODPR(T, get, (const string&, const string&) const, string), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool exists(const string&in name) const", asMETHOD(T, has), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool empty() const", asMETHOD(T, empty), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "uint64 size() const", asFUNCTION(name_value_collection_size<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void erase(const string&in name)", asMETHODPR(T, erase, (const std::string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void secure_erase(const string&in name)", asMETHODPR(T, secureErase, (const std::string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void clear()", asMETHOD(T, clear), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& name_at(uint index) const", asFUNCTION(name_value_collection_name_at<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "const string& value_at(uint index) const", asFUNCTION(name_value_collection_value_at<T>), asCALL_CDECL_OBJFIRST);
}
template <class T, class P> void RegisterMessageHeader(asIScriptEngine* engine, const string& type, const string& parent) {
	RegisterNameValueCollection<T>(engine, type);
	engine->RegisterObjectMethod(parent.c_str(), format("%s@ opCast()", type).c_str(), asFUNCTION((angelscript_refcounted_refcast<P, T>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), format("%s@ opImplCast()", parent).c_str(), asFUNCTION((angelscript_refcounted_refcast<T, P>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool write(datastream@+ stream) const", asFUNCTION(message_header_write<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool read(datastream@+ stream)", asFUNCTION(message_header_read<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool get_auto_decode() const property", asMETHOD(T, getAutoDecode), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_auto_decode(bool enabled) property", asMETHOD(T, setAutoDecode), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "string get_decoded(const string&in name, const string&in default_value = \"\")", asMETHODPR(T, getDecoded, (const std::string&, const std::string&) const, std::string), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_field_limit() const property", asMETHOD(T, getFieldLimit), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_field_limit(int limit) property", asMETHOD(T, setFieldLimit), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_name_length_limit() const property", asMETHOD(T, getNameLengthLimit), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_name_length_limit(int limit) property", asMETHOD(T, setNameLengthLimit), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_value_length_limit() const property", asMETHOD(T, getValueLengthLimit), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_value_length_limit(int limit) property", asMETHOD(T, setValueLengthLimit), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool has_token(const string&in name, const string&in token)", asMETHOD(T, hasToken), asCALL_THISCALL);
}
template <class T, class P> void RegisterHTTPMessage(asIScriptEngine* engine, const string& type, const string& parent) {
	RegisterMessageHeader<T, P>(engine, type, parent);
	engine->RegisterObjectMethod(type.c_str(), "void set_version(const string&in version) property", asMETHOD(T, setVersion), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_version() const property", asMETHOD(T, getVersion), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_content_length(int64 length) property", asMETHOD(T, setContentLength64), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int64 get_content_length() const property", asMETHOD(T, getContentLength64), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_has_content_length() const property", asMETHOD(T, hasContentLength), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_transfer_encoding(const string&in encoding) property", asMETHOD(T, setTransferEncoding), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "string get_transfer_encoding() const property", asMETHODPR(T, getTransferEncoding, () const, std::string), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_chunked_transfer_encoding(bool enabled) property", asMETHOD(T, setChunkedTransferEncoding), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_chunked_transfer_encoding() const property", asMETHOD(T, getChunkedTransferEncoding), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_content_type(const string&in media_type) property", asMETHODPR(T, setContentType, (const string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "string get_content_type() const property", asMETHODPR(T, getContentType, () const, std::string), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_keep_alive(bool enabled) property", asMETHOD(T, setKeepAlive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_keep_alive() const property", asMETHOD(T, getKeepAlive), asCALL_THISCALL);
}
template <class T, class P> void RegisterHTTPRequest(asIScriptEngine* engine, const string& type, const string& parent) {
	RegisterHTTPMessage<T, P>(engine, type, parent);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const string&in method, const string&in uri, const string&in version = HTTP_1_1)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const string&, const string&, const string&>)), asCALL_CDECL);
	engine->RegisterObjectMethod(type.c_str(), "void set_method(const string&in method) property", asMETHOD(T, setMethod), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_method() const property", asMETHOD(T, getMethod), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_uri(const string&in uri) property", asMETHOD(T, setURI), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_uri() const property", asMETHOD(T, getURI), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_host(const string&in host) property", asMETHODPR(T, setHost, (const string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_host(const string&in host, uint16 port) property", asMETHODPR(T, setHost, (const string&, UInt16), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_host() const property", asMETHOD(T, getHost), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_cookies(const name_value_collection& cookies)", asMETHOD(T, setCookies), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_cookies(name_value_collection& cookies) const", asMETHOD(T, getCookies), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_has_credentials() const property", asMETHOD(T, hasCredentials), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_credentials(string& scheme, string& auth_info) const", asMETHODPR(T, getCredentials, (string&, string&) const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_credentials(const string&in scheme, const string&in auth_info)", asMETHODPR(T, setCredentials, (const string&, const string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void remove_credentials()", asMETHOD(T, removeCredentials), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_expect_continue() const property", asMETHOD(T, getExpectContinue), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_expect_continue(bool expect) property", asMETHOD(T, setExpectContinue), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_has_proxy_credentials() const property", asMETHOD(T, hasProxyCredentials), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_proxy_credentials(string& scheme, string& auth_info) const", asMETHOD(T, getProxyCredentials), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_proxy_credentials(const string&in scheme, const string&in auth_info)", asMETHOD(T, setProxyCredentials), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void remove_proxy_credentials()", asMETHOD(T, removeProxyCredentials), asCALL_THISCALL);
}
template <class T, class P> void RegisterHTTPResponse(asIScriptEngine* engine, const string& type, const string& parent) {
	RegisterHTTPMessage<T, P>(engine, type, parent);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(http_status status)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, HTTPResponse::HTTPStatus>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(http_status status, const string&in reason)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, HTTPResponse::HTTPStatus, const string&>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const string&in version, http_status status, const string&in reason)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const string&, HTTPResponse::HTTPStatus, const string&>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const string&in version, http_status status)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const string&, HTTPResponse::HTTPStatus>)), asCALL_CDECL);
	engine->RegisterObjectMethod(type.c_str(), "void set_status(http_status status) property", asMETHODPR(T, setStatus, (HTTPResponse::HTTPStatus), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "http_status get_status() const property", asMETHOD(T, getStatus), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_status(const string&in status)", asMETHODPR(T, setStatus, (const string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_reason(const string&in reason) property", asMETHOD(T, setReason), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_reason() const property", asMETHOD(T, getReason), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_status_and_reason(http_status status, const string&in reason)", asMETHODPR(T, setStatusAndReason, (HTTPResponse::HTTPStatus, const string&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_status_and_reason(http_status status)", asMETHODPR(T, setStatusAndReason, (HTTPResponse::HTTPStatus), void), asCALL_THISCALL);
}
template <class T> void RegisterHTTPSession(asIScriptEngine* engine, const string& type) {
	register_client_session<T>(engine, type); // See session_release().
	engine->RegisterObjectMethod(type.c_str(), "void set_keep_alive(bool enabled) property", asMETHOD(T, setKeepAlive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_keep_alive() const property", asMETHOD(T, getKeepAlive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_connected() const property", asMETHOD(T, connected), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void abort()", asMETHOD(T, abort), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_keep_alive_timeout(const timespan&in timeout) property", asMETHOD(T, setKeepAliveTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const timespan& get_keep_alive_timeout() const property", asMETHOD(T, getKeepAliveTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_send_timeout(const timespan&in timeout) property", asMETHOD(T, setSendTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "timespan get_send_timeout() const property", asMETHOD(T, getSendTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_receive_timeout(const timespan&in timeout) property", asMETHOD(T, setReceiveTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "timespan get_receive_timeout() const property", asMETHOD(T, getReceiveTimeout), asCALL_THISCALL);
}
template <class T> void RegisterHTTPClientSession(asIScriptEngine* engine, const string& type) {
	RegisterHTTPSession<T>(engine, type);
	if constexpr(std::is_same<T, HTTPSClientSession>::value) engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const string&in host, uint16 port = 443)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const string&, UInt16>)), asCALL_CDECL);
	else engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const string&in host, uint16 port = 80)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const string&, UInt16>)), asCALL_CDECL);
	engine->RegisterObjectMethod(type.c_str(), "void set_host(const string&in host) property", asMETHOD(T, setHost), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_host() const property", asMETHOD(T, getHost), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_port(uint16 port) property", asMETHOD(T, setPort), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "uint16 get_port() const property", asMETHOD(T, getPort), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "datastream@ send_request(http_request& request, const string&in encoding = \"\", int byteorder = STREAM_BYTE_ORDER_NATIVE)", asFUNCTION(http_client_send_request<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "datastream@ receive_response(http_response& response, const string&in encoding = \"\", int byteorder = STREAM_BYTE_ORDER_NATIVE)", asFUNCTION(http_client_receive_response<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "bool peek_response(http_response& response)", asMETHOD(T, peekResponse), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void flush_request()", asFUNCTION(http_client_flush_request<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void reset()", asMETHOD(T, reset), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_secure() const property", asMETHOD(T, secure), asCALL_THISCALL);
}
template <class T> void RegisterFTPClientSession(asIScriptEngine* engine, const std::string& type) {
	register_client_session<T>(engine, type); // See session_release().
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(uint16 active_data_port = 0)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, UInt16>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const string&in host, uint16 port = 21, const string&in username = \"\", const string&in password = \"\", uint16 active_data_port = 0)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const string&, UInt16, const string&, const string&, UInt16>)), asCALL_CDECL);
	engine->RegisterObjectMethod(type.c_str(), "void set_passive(bool passive, bool use_rfc1738 = true)", asMETHOD(T, setPassive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_passive() const property", asMETHOD(T, getPassive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void open(const string&in host, uint16 port, const string&in username = \"\", const string&in password = \"\")", asFUNCTION((ftp_client_ending<T, static_cast<void (T::*)(const std::string&, Poco::UInt16, const std::string&, const std::string&)>(&T::open), const std::string&, Poco::UInt16, const std::string&, const std::string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void login(const string&in username, const string&in password)", asFUNCTION((ftp_client_ending<T, static_cast<void (T::*)(const std::string&, const std::string&)>(&T::login), const std::string&, const std::string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void logout()", asFUNCTION((ftp_client_ending<T, &T::logout>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void close()", asFUNCTION((ftp_client_ending<T, &T::close>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "string system_type()", asMETHOD(T, systemType), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_file_type(ftp_file_type type)", asMETHOD(T, setFileType), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "ftp_file_type get_file_type() const property", asMETHOD(T, getFileType), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_working_directory(const string&in path)", asMETHOD(T, setWorkingDirectory), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "string get_working_directory()", asMETHOD(T, getWorkingDirectory), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void cdup()", asMETHOD(T, cdup), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void rename(const string&in source, const string&in destination)", asMETHOD(T, rename), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void remove(const string&in path)", asMETHOD(T, remove), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void create_directory(const string&in path)", asMETHOD(T, createDirectory), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void remove_directory(const string&in path)", asMETHOD(T, removeDirectory), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "datastream@ begin_download(const string&in path, const string&in encoding = \"\", int byteorder = STREAM_BYTE_ORDER_NATIVE)", asFUNCTION(ftp_client_begin_download<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void end_download()", asFUNCTION((ftp_client_ending<T, &T::endDownload>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "datastream@ begin_upload(const string&in path, const string&in encoding = \"\", int byteorder = STREAM_BYTE_ORDER_NATIVE)", asFUNCTION(ftp_client_begin_upload<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void end_upload()", asFUNCTION((ftp_client_ending<T, &T::endUpload>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "datastream@ begin_list(const string&in path = \"\", bool extended = false, const string&in encoding = \"\", int byteorder = STREAM_BYTE_ORDER_NATIVE)", asFUNCTION(ftp_client_begin_list<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void end_list()", asFUNCTION((ftp_client_ending<T, &T::endList>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "void abort()", asMETHOD(T, abort), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int send_command(const string&in command, string& response)", asMETHODPR(T, sendCommand, (const string&, string&), int), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int send_command(const string&in command, const string&in argument, string& response)", asMETHODPR(T, sendCommand, (const string&, const string&, string&), int), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_open() const property", asMETHOD(T, isOpen), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_logged_in() const property", asMETHOD(T, isLoggedIn), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_secure() const property", asMETHOD(T, isSecure), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "const string& get_welcome_message() const property", asMETHOD(T, welcomeMessage), asCALL_THISCALL);
}
void RegisterHTTPCredentials(asIScriptEngine* engine) {
	angelscript_refcounted_register<HTTPCredentials>(engine, "http_credentials");
	engine->RegisterObjectBehaviour("http_credentials", asBEHAVE_FACTORY, "http_credentials@ f()", asFUNCTION((angelscript_refcounted_factory<HTTPCredentials>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour("http_credentials", asBEHAVE_FACTORY, "http_credentials@ f(const string&in username, const string&in password)", asFUNCTION((angelscript_refcounted_factory<HTTPCredentials, const string&, const string&>)), asCALL_CDECL);
	engine->RegisterObjectMethod("http_credentials", "void from_user_info(const string&in user_info)", asMETHOD(HTTPCredentials, fromUserInfo), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void from_uri(const spec::uri&in uri)", asMETHOD(HTTPCredentials, fromURI), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void clear()", asMETHOD(HTTPCredentials, clear), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void set_username(const string&in username) property", asMETHOD(HTTPCredentials, setUsername), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "const string& get_username() const property", asMETHOD(HTTPCredentials, getUsername), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void set_password(const string&in password) property", asMETHOD(HTTPCredentials, setPassword), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "const string& get_password() const property", asMETHOD(HTTPCredentials, getPassword), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void set_host(const string&in host) property", asMETHOD(HTTPCredentials, setHost), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "const string& get_host() const property", asMETHOD(HTTPCredentials, getHost), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "bool get_empty() const property", asMETHOD(HTTPCredentials, empty), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void authenticate(http_request& request, const http_response&in response)", asMETHOD(HTTPCredentials, authenticate), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void update_auth_info(http_request& request)", asMETHOD(HTTPCredentials, updateAuthInfo), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void proxy_authenticate(http_request& request, const http_response&in response)", asMETHOD(HTTPCredentials, proxyAuthenticate), asCALL_THISCALL);
	engine->RegisterObjectMethod("http_credentials", "void update_proxy_auth_info(http_request& request)", asMETHOD(HTTPCredentials, updateProxyAuthInfo), asCALL_THISCALL);
	engine->RegisterGlobalFunction("bool http_credentials_is_basic(const string&in header)", asFUNCTION(HTTPCredentials::isBasicCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_digest(const string&in header)", asFUNCTION(HTTPCredentials::isDigestCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_ntlm(const string&in header)", asFUNCTION(HTTPCredentials::isNTLMCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_basic(const http_request&in request)", asFUNCTION(HTTPCredentials::hasBasicCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_digest(const http_request&in request)", asFUNCTION(HTTPCredentials::hasDigestCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_ntlm(const http_request&in request)", asFUNCTION(HTTPCredentials::hasNTLMCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_proxy_basic(const http_request&in request)", asFUNCTION(HTTPCredentials::hasProxyBasicCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_proxy_digest(const http_request&in request)", asFUNCTION(HTTPCredentials::hasProxyDigestCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool http_credentials_is_proxy_ntlm(const http_request&in request)", asFUNCTION(HTTPCredentials::hasProxyNTLMCredentials), asCALL_CDECL);
	engine->RegisterGlobalFunction("void http_credentials_extract(const string&in user_info, string&out username, string&out password)", asFUNCTIONPR(HTTPCredentials::extractCredentials, (const string&, string&, string&), void), asCALL_CDECL);
	engine->RegisterGlobalFunction("void http_credentials_extract(const spec::uri&in uri, string&out username, string&out password)", asFUNCTIONPR(HTTPCredentials::extractCredentials, (const URI&, string&, string&), void), asCALL_CDECL);
}
void RegisterIPAddress(asIScriptEngine* engine) {
	// Also registers SocketAddress as an aside.
	engine->SetDefaultNamespace("spec");
	engine->RegisterEnum("ip_address_family");
	engine->RegisterEnumValue("ip_address_family", "IP_FAMILY_UNKNOWN", AddressFamily::UNKNOWN);
	#ifdef POCO_HAS_UNIX_SOCKET
	engine->RegisterEnumValue("ip_address_family", "IP_FAMILY_unix_local", AddressFamily::UNIX_LOCAL);
	#else
	engine->RegisterEnumValue("ip_address_family", "IP_FAMILY_unix_local", AddressFamily::UNKNOWN);
	#endif
	engine->RegisterEnumValue("ip_address_family", "IP_FAMILY_IPV4", AddressFamily::IPv4);
	engine->RegisterEnumValue("ip_address_family", "IP_FAMILY_IPV6", AddressFamily::IPv6);
	engine->RegisterObjectType("ip_address", sizeof(IPAddress), asOBJ_VALUE | asGetTypeTraits<IPAddress>());
	engine->RegisterObjectBehaviour("ip_address", asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(generic_construct<IPAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("ip_address", asBEHAVE_CONSTRUCT, "void f(ip_address_family family)", asFUNCTION((generic_construct<IPAddress, AddressFamily::Family>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("ip_address", asBEHAVE_CONSTRUCT, "void f(const string&in addr)", asFUNCTION((generic_construct<IPAddress, const string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("ip_address", asBEHAVE_CONSTRUCT, "void f(const string&in addr, ip_address_family family)", asFUNCTION((generic_construct<IPAddress, const string&, AddressFamily::Family>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("ip_address", asBEHAVE_CONSTRUCT, "void f(const ip_address&in other)", asFUNCTION(generic_copy_construct<IPAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("ip_address", asBEHAVE_DESTRUCT, "void f()", asFUNCTION(generic_destruct<IPAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("ip_address", "ip_address& opAssign(const ip_address&in addr)", asMETHODPR(IPAddress, operator=, (const IPAddress&), IPAddress&), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_v4() const property", asMETHOD(IPAddress, isV4), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_v6() const property", asMETHOD(IPAddress, isV6), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "ip_address_family get_family() const property", asMETHOD(IPAddress, family), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "uint get_scope() const property", asMETHOD(IPAddress, scope), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "string opImplConv() const", asMETHOD(IPAddress, toString), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_wildcard() const property", asMETHOD(IPAddress, isWildcard), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_broadcast() const property", asMETHOD(IPAddress, isBroadcast), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_loopback() const property", asMETHOD(IPAddress, isLoopback), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_multicast() const property", asMETHOD(IPAddress, isMulticast), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_unicast() const property", asMETHOD(IPAddress, isUnicast), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_link_local() const property", asMETHOD(IPAddress, isLinkLocal), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_site_local() const property", asMETHOD(IPAddress, isSiteLocal), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_IPV4_compatible() const property", asMETHOD(IPAddress, isIPv4Compatible), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_IPV4_mapped() const property", asMETHOD(IPAddress, isIPv4Mapped), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_well_known_multicast() const property", asMETHOD(IPAddress, isWellKnownMC), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_node_local_multicast() const property", asMETHOD(IPAddress, isNodeLocalMC), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_link_local_multicast() const property", asMETHOD(IPAddress, isLinkLocalMC), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_site_local_multicast() const property", asMETHOD(IPAddress, isSiteLocalMC), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_org_local_multicast() const property", asMETHOD(IPAddress, isOrgLocalMC), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool get_is_global_multicast() const property", asMETHOD(IPAddress, isGlobalMC), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "bool opEquals(const ip_address&in addr) const", asMETHOD(IPAddress, operator==), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "int opCmp(const ip_address&in other)", asFUNCTION(opCmp<IPAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("ip_address", "ip_address opAnd(const ip_address&in addr) const", asMETHOD(IPAddress, operator&), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "ip_address opOr(const ip_address&in addr) const", asMETHOD(IPAddress, operator|), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "ip_address opXor(const ip_address&in addr) const", asMETHOD(IPAddress, operator^), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "ip_address opCom() const", asMETHOD(IPAddress, operator~), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "uint get_prefix_length() const property", asMETHOD(IPAddress, prefixLength), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "void mask(const ip_address&in mask)", asMETHODPR(IPAddress, mask, (const IPAddress&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod("ip_address", "void mask(const ip_address&in mask, const ip_address&in set)", asMETHODPR(IPAddress, mask, (const IPAddress&, const IPAddress&), void), asCALL_THISCALL);
	engine->RegisterGlobalFunction("bool parse_ip_address(const string&in addr_in, ip_address&out addr_out)", asFUNCTION(IPAddress::tryParse), asCALL_CDECL);
	engine->RegisterGlobalFunction("ip_address wildcard_ip_address(spec::ip_address_family family)", asFUNCTION(IPAddress::wildcard), asCALL_CDECL);
	engine->RegisterGlobalFunction("ip_address broadcast_ip_address()", asFUNCTION(IPAddress::broadcast), asCALL_CDECL);
	engine->SetDefaultNamespace("");
	engine->RegisterObjectType("socket_address", sizeof(SocketAddress), asOBJ_VALUE | asGetTypeTraits<SocketAddress>());
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(generic_construct<SocketAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(spec::ip_address_family family) explicit", asFUNCTION((generic_construct<SocketAddress, AddressFamily::Family>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(uint16 port) explicit", asFUNCTION((generic_construct<SocketAddress, UInt16>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(const spec::ip_address&in addr, uint16 port)", asFUNCTION((generic_construct<SocketAddress, const IPAddress&, UInt16>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(const string&in host_and_port)", asFUNCTION((generic_construct<SocketAddress, const string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(const string&in host, uint16 port)", asFUNCTION((generic_construct<SocketAddress, const string&, UInt16>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(spec::ip_address_family family, uint16 port)", asFUNCTION((generic_construct<SocketAddress, AddressFamily::Family, UInt16>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(spec::ip_address_family family, const string&in addr)", asFUNCTION((generic_construct<SocketAddress, AddressFamily::Family, const string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(spec::ip_address_family family, const string&in host, uint16 port)", asFUNCTION((generic_construct<SocketAddress, AddressFamily::Family, const string&, UInt16>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(spec::ip_address_family family, const string&in host, const string&in port)", asFUNCTION((generic_construct<SocketAddress, AddressFamily::Family, const string&, const string&>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_CONSTRUCT, "void f(const socket_address&in other)", asFUNCTION(generic_copy_construct<SocketAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("socket_address", asBEHAVE_DESTRUCT, "void f()", asFUNCTION(generic_destruct<SocketAddress>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("socket_address", "socket_address& opAssign(const socket_address&in addr)", asMETHODPR(SocketAddress, operator=, (const SocketAddress&), SocketAddress&), asCALL_THISCALL);
	engine->RegisterObjectMethod("socket_address", "spec::ip_address get_host() const property", asMETHOD(SocketAddress, host), asCALL_THISCALL);
	engine->RegisterObjectMethod("socket_address", "uint16 get_port() const property", asMETHOD(SocketAddress, port), asCALL_THISCALL);
	engine->RegisterObjectMethod("socket_address", "string opImplConv() const", asMETHOD(SocketAddress, toString), asCALL_THISCALL);
	engine->RegisterObjectMethod("socket_address", "spec::ip_address_family get_family() const property", asMETHOD(SocketAddress, family), asCALL_THISCALL);
	engine->RegisterObjectMethod("socket_address", "int opCmp(const socket_address&in other)", asFUNCTION(opCmpNoGT<SocketAddress>), asCALL_CDECL_OBJFIRST);
}
template <class T> void RegisterSocket(asIScriptEngine* engine, const std::string& type) {
	angelscript_refcounted_register<T>(engine, type.c_str());
	if constexpr(!std::is_same_v<T, WebSocket>) engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f()", type).c_str(), asFUNCTION(angelscript_refcounted_factory<T>), asCALL_CDECL);
	if (type != "socket") 	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const socket&in sock)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const Socket&>)), asCALL_CDECL);
	engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const %s&in sock)", type, type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const T&>)), asCALL_CDECL);
	if (type != "socket") 	engine->RegisterObjectMethod(type.c_str(), format("%s& opAssign(const socket&in sock)", type).c_str(), asMETHODPR(T, operator=, (const Socket&), T&), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), format("%s& opAssign(const %s&in socket)", type, type).c_str(), asMETHODPR(T, operator=, (const T&), T&), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), format("int opCmp(const %s&in other)", type).c_str(), asFUNCTION(opCmp<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), format("socket_type get_type() const property", type).c_str(), asMETHOD(T, type), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_null() const property", asMETHOD(T, isNull), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_stream() const property", asMETHOD(T, isStream), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_datagram() const property", asMETHOD(T, isDatagram), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_is_raw() const property", asMETHOD(T, isRaw), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void close()", asMETHOD(T, close), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool poll(const timespan& timeout, int mode) const", asMETHOD(T, poll), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_available() const property", asMETHOD(T, available), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_error() const property", asMETHOD(T, getError), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_send_buffer_size(int size) property", asMETHOD(T, setSendBufferSize), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_send_buffer_size() const property", asMETHOD(T, getSendBufferSize), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_receive_buffer_size(int size) property", asMETHOD(T, setReceiveBufferSize), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int get_receive_buffer_size() const property", asMETHOD(T, getReceiveBufferSize), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_send_timeout(const timespan&in timeout) property", asMETHOD(T, setSendTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "timespan get_send_timeout() const property", asMETHOD(T, getSendTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_receive_timeout(const timespan&in timeout) property", asMETHOD(T, setReceiveTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "timespan get_receive_timeout() const property", asMETHOD(T, getReceiveTimeout), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_option(int level, int option, int value)", asMETHODPR(T, setOption, (int, int, int), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_option(int level, int option, uint value)", asMETHODPR(T, setOption, (int, int, unsigned), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_option(int level, int option, uint8 value)", asMETHODPR(T, setOption, (int, int, unsigned char), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_option(int level, int option, const timespan&in value)", asMETHODPR(T, setOption, (int, int, const Timespan&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_option(int level, int option, const spec::ip_address&in value)", asMETHODPR(T, setOption, (int, int, const IPAddress&), void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_option(int level, int option, int&out value) const", asMETHODPR(T, getOption, (int, int, int&) const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_option(int level, int option, uint&out value) const", asMETHODPR(T, getOption, (int, int, unsigned&) const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_option(int level, int option, uint8&out value) const", asMETHODPR(T, getOption, (int, int, unsigned char&) const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_option(int level, int option, timespan&out value) const", asMETHODPR(T, getOption, (int, int, Timespan&) const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_option(int level, int option, spec::ip_address&out value)", asMETHODPR(T, getOption, (int, int, IPAddress&) const, void), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_linger(bool on, int seconds)", asMETHOD(T, setLinger), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void get_linger(bool&out on, int&out seconds)", asMETHOD(T, getLinger), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_no_delay(bool flag) property", asMETHOD(T, setNoDelay), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_no_delay() const property", asMETHOD(T, getNoDelay), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_keep_alive(bool flag) property", asMETHOD(T, setKeepAlive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_keep_alive() const property", asMETHOD(T, getKeepAlive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_reuse_address(bool flag) property", asMETHOD(T, setReuseAddress), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_reuse_address() const property", asMETHOD(T, getReuseAddress), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_reuse_port(bool flag) property", asMETHOD(T, setReusePort), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_reuse_port() const property", asMETHOD(T, getReusePort), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_oob_inline(bool flag) property", asMETHOD(T, setOOBInline), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_oob_inline() const property", asMETHOD(T, getOOBInline), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void set_blocking(bool flag) property", asMETHOD(T, setBlocking), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_blocking() const property", asMETHOD(T, getBlocking), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "socket_address get_address() const property", asMETHOD(T, address), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "socket_address get_peer_address() const property", asMETHOD(T, peerAddress), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "bool get_secure() const property", asMETHOD(T, secure), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "void init(int af)", asMETHOD(T, init), asCALL_THISCALL);
}
template <class T> void RegisterStreamSocket(asIScriptEngine* engine, const std::string& type) {
	RegisterSocket<T>(engine, type);
	if constexpr(!std::is_same_v<T, WebSocket>) {
		engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const socket_address&in address)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, const SocketAddress&>)), asCALL_CDECL);
		engine->RegisterObjectBehaviour(type.c_str(), asBEHAVE_FACTORY, format("%s@ f(const spec::ip_address_family family)", type).c_str(), asFUNCTION((angelscript_refcounted_factory<T, SocketAddress::Family>)), asCALL_CDECL);
		engine->RegisterObjectMethod(type.c_str(), "void connect(const socket_address&in address)", asMETHODPR(T, connect, (const SocketAddress&), void), asCALL_THISCALL);
		engine->RegisterObjectMethod(type.c_str(), "void connect(const socket_address&in address, const timespan&in timeout)", asMETHODPR(T, connect, (const SocketAddress&, const Timespan&), void), asCALL_THISCALL);
		engine->RegisterObjectMethod(type.c_str(), "void connect_nonblocking(const socket_address&in address)", asMETHOD(T, connectNB), asCALL_THISCALL);
		engine->RegisterObjectMethod(type.c_str(), "bool bind(const socket_address&in address, bool reuse_address = false, bool IPv6_only = false)", asFUNCTION(socket_bind<T>), asCALL_CDECL_OBJFIRST);
	}
	engine->RegisterObjectMethod(type.c_str(), "void shutdown_receive()", asMETHOD(T, shutdownReceive), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int shutdown_send()", asMETHOD(T, shutdownSend), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int shutdown()", asMETHODPR(T, shutdown, (), int), asCALL_THISCALL);
	engine->RegisterObjectMethod(type.c_str(), "int send_bytes(const string&in data, int flags = 0)", asFUNCTION(socket_send_bytes<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "string receive_bytes(int length, int flags = 0)", asFUNCTION(socket_receive_bytes<T>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(type.c_str(), "string receive_bytes(int flags = 0, const timespan&in timeout = 100000)", asFUNCTION(socket_receive_bytes_buf<T>), asCALL_CDECL_OBJFIRST);
}
void RegisterWebSocket(asIScriptEngine* engine) {
	engine->RegisterEnum("web_socket_mode");
	engine->RegisterEnumValue("web_socket_mode", "WS_SERVER", WebSocket::WS_SERVER);
	engine->RegisterEnumValue("web_socket_mode", "WS_CLIENT", WebSocket::WS_CLIENT);
	engine->RegisterEnum("web_socket_frame_flags");
	engine->RegisterEnumValue("web_socket_frame_flags", "WS_FRAME_FLAG_FIN", WebSocket::FRAME_FLAG_FIN);
	engine->RegisterEnum("web_socket_frame_opcodes");
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_CONT", WebSocket::FRAME_OP_CONT);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_TEXT", WebSocket::FRAME_OP_TEXT);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_BINARY", WebSocket::FRAME_OP_BINARY);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_CLOSE", WebSocket::FRAME_OP_CLOSE);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_PING", WebSocket::FRAME_OP_PING);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_PONG", WebSocket::FRAME_OP_PONG);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_BITMASK", WebSocket::FRAME_OP_BITMASK);
	engine->RegisterEnumValue("web_socket_frame_opcodes", "WS_FRAME_OP_SETRAW", WebSocket::FRAME_OP_SETRAW);
	engine->RegisterEnum("web_socket_send_flags");
	engine->RegisterEnumValue("web_socket_send_flags", "WS_FRAME_TEXT", WebSocket::FRAME_TEXT);
	engine->RegisterEnumValue("web_socket_send_flags", "WS_FRAME_BINARY", WebSocket::FRAME_BINARY);
	engine->RegisterEnum("web_socket_status_codes");
	engine->RegisterEnumValue("web_socket_status_codes", "WS_NORMAL_CLOSE", WebSocket::WS_NORMAL_CLOSE);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_ENDPOINT_GOING_AWAY", WebSocket::WS_ENDPOINT_GOING_AWAY);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_PROTOCOL_ERROR", WebSocket::WS_PROTOCOL_ERROR);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_PAYLOAD_NOT_ACCEPTABLE", WebSocket::WS_PAYLOAD_NOT_ACCEPTABLE);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_RESERVED", WebSocket::WS_RESERVED);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_RESERVED_NO_STATUS_CODE", WebSocket::WS_RESERVED_NO_STATUS_CODE);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_RESERVED_ABNORMAL_CLOSE", WebSocket::WS_RESERVED_ABNORMAL_CLOSE);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_MALFORMED_PAYLOAD", WebSocket::WS_MALFORMED_PAYLOAD);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_POLICY_VIOLATION", WebSocket::WS_POLICY_VIOLATION);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_PAYLOAD_TOO_BIG", WebSocket::WS_PAYLOAD_TOO_BIG);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_EXTENSION_REQUIRED", WebSocket::WS_EXTENSION_REQUIRED);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_UNEXPECTED_CONDITION", WebSocket::WS_UNEXPECTED_CONDITION);
	engine->RegisterEnumValue("web_socket_status_codes", "WS_RESERVED_TLS_FAILURE", WebSocket::WS_RESERVED_TLS_FAILURE);
	engine->RegisterEnum("web_socket_error_codes");
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_NO_HANDSHAKE", WebSocket::WS_ERR_NO_HANDSHAKE);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_HANDSHAKE_NO_VERSION", WebSocket::WS_ERR_HANDSHAKE_NO_VERSION);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_HANDSHAKE_UNSUPPORTED_VERSION", WebSocket::WS_ERR_HANDSHAKE_UNSUPPORTED_VERSION);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_HANDSHAKE_NO_KEY", WebSocket::WS_ERR_HANDSHAKE_NO_KEY);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_HANDSHAKE_ACCEPT", WebSocket::WS_ERR_HANDSHAKE_ACCEPT);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_UNAUTHORIZED", WebSocket::WS_ERR_UNAUTHORIZED);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_PAYLOAD_TOO_BIG", WebSocket::WS_ERR_PAYLOAD_TOO_BIG);
	engine->RegisterEnumValue("web_socket_error_codes", "WS_ERR_INCOMPLETE_FRAME", WebSocket::WS_ERR_INCOMPLETE_FRAME);
	RegisterStreamSocket<WebSocket>(engine, "web_socket");
	engine->RegisterObjectBehaviour("web_socket", asBEHAVE_FACTORY, "web_socket@ s(http_client& cs, http_request& request, http_response& response)", asFUNCTION(web_socket_factory), asCALL_CDECL);
	engine->RegisterObjectBehaviour("web_socket", asBEHAVE_FACTORY, "web_socket@ s(http_client& cs, http_request& request, http_response& response, http_credentials& credentials)", asFUNCTION(web_socket_factory_credentials), asCALL_CDECL);
	engine->RegisterObjectMethod("web_socket", "int shutdown(uint16 status_code, const string&in status_message = \"\")", asMETHODPR(WebSocket, shutdown, (UInt16, const string&), int), asCALL_THISCALL);
	engine->RegisterObjectMethod("web_socket", "int send_frame(const string&in data, int flags = WS_FRAME_TEXT)", asFUNCTION(websocket_send_frame), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("web_socket", "string receive_frame(int&out flags)", asFUNCTION(websocket_receive_frame), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("web_socket", "web_socket_mode get_mode() const property", asMETHOD(WebSocket, mode), asCALL_THISCALL);
	engine->RegisterObjectMethod("web_socket", "void set_max_payload_size(int size) property", asMETHOD(WebSocket, setMaxPayloadSize), asCALL_THISCALL);
	engine->RegisterObjectMethod("web_socket", "int get_max_payload_size() const property", asMETHOD(WebSocket, getMaxPayloadSize), asCALL_THISCALL);
}
void RegisterDNS(asIScriptEngine* engine) {
	engine->RegisterObjectType("dns_host_entry", sizeof(HostEntry), asOBJ_VALUE | asGetTypeTraits<HostEntry>());
	engine->RegisterObjectBehaviour("dns_host_entry", asBEHAVE_CONSTRUCT, "void f()", asFUNCTION(generic_construct<HostEntry>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("dns_host_entry", asBEHAVE_CONSTRUCT, "void f(const dns_host_entry&in other)", asFUNCTION(generic_copy_construct<HostEntry>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectBehaviour("dns_host_entry", asBEHAVE_DESTRUCT, "void f()", asFUNCTION(generic_destruct<HostEntry>), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("dns_host_entry", "dns_host_entry& opAssign(const dns_host_entry&in e)", asMETHOD(HostEntry, operator=), asCALL_THISCALL);
	engine->RegisterObjectMethod("dns_host_entry", "const string& get_name() const property", asMETHOD(HostEntry, name), asCALL_THISCALL);
	engine->RegisterObjectMethod("dns_host_entry", "string[]@ get_aliases() const", asFUNCTION(host_entry_get_aliases), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("dns_host_entry", "spec::ip_address[]@ get_addresses() const", asFUNCTION(host_entry_get_addresses), asCALL_CDECL_OBJFIRST);
	engine->RegisterGlobalFunction("dns_host_entry dns_resolve(const string&in address)", asFUNCTION(DNS::resolve), asCALL_CDECL);
	engine->RegisterGlobalFunction("spec::ip_address dns_resolve_single(const string&in address)", asFUNCTION(DNS::resolveOne), asCALL_CDECL);
	engine->RegisterGlobalFunction("dns_host_entry system_dns_host_entry()", asFUNCTION(DNS::thisHost), asCALL_CDECL);
}

// NVGT's mid-level HTTP. This wraps the various Poco HTTP classes into a convenient asynchronous interface.
class http : public RefCountedObject, Runnable, public SynchronizedObject {
	HTTPClientSession* _session;
	HTTPRequest _request;
	HTTPResponse _response;
	HTTPCredentials _creds;
	UUID _uuid;
	string _request_body, _response_body, _user_agent;
	Thread worker;
	URI _url;
	streamsize _bytes_downloaded;
	atomic<bool> _keepalive;
	atomic<unsigned int> _max_retries, _retry_delay, _connect_timeout, _send_timeout, _receive_timeout, _keepalive_timeout;
public:
	http() : _session(nullptr), _uuid(UUIDGenerator::defaultGenerator().createOne()), _bytes_downloaded(0), _max_retries(10), _retry_delay(0), _keepalive(false), _connect_timeout(30000), _send_timeout(60000), _receive_timeout(60000),  _keepalive_timeout(10000) { set_user_agent(); }
	bool request(const string& method, const URI& url, const NameValueCollection* headers, const string& body, const HTTPCredentials* creds = nullptr) {
		if (worker.isRunning()) return false;
		if (url.getScheme() != "http" && url.getScheme() != "https") return false;
		ScopedLock lock(*this);
		reset();
		_request.setMethod(method);
		_request.setContentLength(body.length());
		_url = url;
		if (creds) {
			_creds.setHost(creds->getHost());
			_creds.setUsername(creds->getUsername());
			_creds.setPassword(creds->getPassword());
		}
		if (!url.getUserInfo().empty()) _creds.fromURI(url);
		_request_body = body;
		if (headers) {
			for (const auto& header : *headers) _request.set(header.first, header.second);
		}
		duplicate(); // For the worker, see run().
		try {
			worker.start(*this);
		} catch (...) {
			release();
			throw;
		}
		return true;
	}
	~http() { reset(); }
	// Letting go of the last handle to an http object whose request is in progress cancels the request, and waited for it: for as long as
	// the server took to answer or the timeouts are (a minute and a half with the default ones) the script stood still, and so did the
	// end of the program for an object in a global variable. The worker holds the object too, and lets go of it when it notices.
	void script_release() {
		if (referenceCount() == 2 && worker.isRunning()) notify();
		release();
	}
	void reset(bool configuration = false) {
		if (Thread::current() == &worker); // The worker let go of the object last.
		else if (worker.isRunning()) {
			notify();
			worker.join();
		} else worker.tryJoin(0); // A finished request's thread still has to be joined: Poco's start() would otherwise replace it without ever joining it, so it would keep its stack until the process ends.
		// max_retries and retry_delay are settings like the timeouts, which only reset(true) puts back: every request calls reset(), so
		// they went back to 10 and 0 before each request started, whatever the script had set. reset(true) gives what the constructor does
		// (it gave a keepalive_timeout of 30000 ms, the constructor 10000, and kept the user agent).
		if (configuration) {
			_max_retries = 10;
			_retry_delay = 0;
			_keepalive = false;
			_connect_timeout = 30000;
			_send_timeout = _receive_timeout = 60000;
			_keepalive_timeout = 10000;
			set_user_agent();
		}
		_request_body = _response_body = "";
		_creds.clear();
		_request = HTTPRequest(HTTPMessage::HTTP_1_1);
		_request.setContentLength(0);
		_request.set("User-Agent", _user_agent);
		_response.clear();
		_bytes_downloaded = 0;
		tryWait(0); // Try making sure the event is not signaled.
	}
	bool get(const URI& url, const NameValueCollection* headers, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_GET, url, headers, "", creds); }
	bool head(const URI& url, const NameValueCollection* headers, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_HEAD, url, headers, "", creds); }
	bool post(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_POST, url, headers, body, creds); }
	bool put(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_PUT, url, headers, body, creds); }
	bool options(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_OPTIONS, url, headers, body, creds); }
	bool delete_(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_DELETE, url, headers, body, creds); }
	bool trace(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_TRACE, url, headers, body, creds); }
	bool connect(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_CONNECT, url, headers, body, creds); }
	bool patch(const URI& url, const string& body, const NameValueCollection* headers = nullptr, const HTTPCredentials* creds = nullptr) { return request(HTTPRequest::HTTP_PATCH, url, headers, body, creds); }
	void run() {
		try {
			perform();
		} catch (...) {} // Nothing of it to report, as of a request that failed.
		release(); // Can delete this object.
	}
	void perform() {
		bool authorize = false;
		// The attempts, the first included (a redirect followed or the request sent again with credentials is one more). 0 makes the one
		// attempt, as 1 does: it made none, and the request ended at once with no response. Unsigned: as an int, a value over INT_MAX
		// was negative and counted down for about 2^32 attempts, so a redirect loop went on for hours.
		unsigned int tries = _max_retries ? (unsigned int)_max_retries : 1;
		string download_buffer(1024 * 32, '\0'); // Should the user be able to configure this, larger buffer = faster download?
		// retry_delay is the wait before each retry (a redirect followed, the request sent again with credentials): it was also waited before the first attempt, so every request with a retry delay set started that much later. The first attempt only checks for a cancel (reset() or the object going).
		bool first = true;
		while (tries && !tryWait(first ? 0 : poco_ms(_retry_delay))) { // See poco_ms() in threading.cpp.
			first = false;
			tries--;
			try {
				string path = _url.getPathAndQuery();
				if (path.empty()) path = "/";
				HTTPRequest req(_request);
				HTTPResponse tmp_response = _response;
				{
					ScopedLock lock(*this);
					req.setHost(_url.getHost());
					req.setURI(path);
					if (req.getContentType() == HTTPMessage::UNKNOWN_CONTENT_TYPE) req.setContentType("application/x-www-form-urlencoded");
					if (!_session) _session = _url.getScheme() == "http"? new HTTPClientSession(_url.getHost(), _url.getPort()) : new HTTPSClientSession(_url.getHost(), _url.getPort());
					if (authorize) _creds.authenticate(req, tmp_response);
					_session->setKeepAlive(_keepalive);
					// In microseconds, computed in 64 bits: the milliseconds times 1000 as an unsigned int wrapped for timeouts of 4294968 ms
					// (71.6 minutes) or more, so a longer timeout became a short, unrelated one (5000000 ms gave 705 seconds, 4294968 ms 704 us).
					_session->setTimeout(Timespan::TimeDiff(_connect_timeout) * 1000, Timespan::TimeDiff(_send_timeout) * 1000, Timespan::TimeDiff(_receive_timeout) * 1000);
					_session->setKeepAliveTimeout(Timespan::TimeDiff(_keepalive_timeout) * 1000);
				}
				std::ostream& ostr = _session->sendRequest(req);
				if (tryWait(0)) break;
				ostr << _request_body;
				std::istream& istr = _session->receiveResponse(tmp_response);
				{
					ScopedLock lock(*this);
					_response = tmp_response;
					bool moved = (_response.getStatus() == HTTPResponse::HTTP_MOVED_PERMANENTLY || _response.getStatus() == HTTPResponse::HTTP_FOUND || _response.getStatus() == HTTPResponse::HTTP_SEE_OTHER || _response.getStatus() == HTTPResponse::HTTP_TEMPORARY_REDIRECT || _response.getStatus() == HTTPResponse::HTTP_PERMANENT_REDIRECT);
					if (moved) {
						URI from = _url;
						_url.resolve(_response.get("Location"));
						if (_url.getScheme() != "http" && _url.getScheme() != "https") break; // Nothing this can follow.
						// Another host, or the same one without encryption, isn't sent what was given for the first: the credentials answered its
						// 401, and the Authorization and Cookie headers went along.
						if (icompare(from.getHost(), _url.getHost()) != 0 || (from.getScheme() == "https" && _url.getScheme() == "http")) {
							_creds.clear();
							_request.erase("Authorization");
							_request.erase("Cookie");
						}
						// 303 refers to what is to be fetched (RFC 9110 15.4.4), such as the page shown after a form was posted: the post was made again there.
						if (_response.getStatus() == HTTPResponse::HTTP_SEE_OTHER && _request.getMethod() != HTTPRequest::HTTP_GET && _request.getMethod() != HTTPRequest::HTTP_HEAD) {
							_request.setMethod(HTTPRequest::HTTP_GET);
							_request.setContentLength(0);
							_request.erase("Content-Type");
							_request_body.clear();
						}
						authorize = false;
						delete _session;
						_session = nullptr;
						continue;
					} else if (_response.getStatus() == HTTPResponse::HTTP_UNAUTHORIZED && !authorize && !_creds.empty()) {
						authorize = true;
						NullOutputStream null;
						StreamCopier::copyStream(istr, null);
						continue;
					}
				};
				while (istr.good() && !tryWait(0)) {
					istr.read(download_buffer.data(), download_buffer.size());
					streamsize count = istr.gcount();
					ScopedLock lock(*this);
					_response_body.append(download_buffer.begin(), download_buffer.begin() + count); // Todo: avoid extra copy, and in get_response_body, return a blank string if mutex is locked.
					_bytes_downloaded += count;
				}
				break;
			} catch(Exception& e) { // A network error uses up one of the tries and the request is sent again after the retry delay, throwing away whatever part of the body arrived so it isn't duplicated.
				if (_session) delete _session;
				_session = nullptr;
				ScopedLock lock(*this);
				_response_body.clear();
				_bytes_downloaded = 0;
				if (dynamic_cast<SSLContextException*>(&e) || (dynamic_cast<SSLException*>(&e) && toLower(e.displayText()).find("certificate") != string::npos)) break; // A rejected certificate or broken TLS setup would only fail the same way again. Poco reports a certificate rejected during the handshake as SSLConnectionUnexpectedlyClosedException, the same as a dropped connection that is worth retrying, so only the message, such as "certificate verify failed", tells them apart.
			}
		}
		if (_session) {
			_session->reset();
			delete _session;
		}
		_session = nullptr;
		return;
	}
	HTTPResponse* get_response_headers() {
		ScopedLock lock(*this);
		return angelscript_refcounted_factory<HTTPResponse, const HTTPResponse&>(_response);
	}
	string operator[](const string& key) {
		ScopedLock lock(*this);
		return _response[key];
	}
	string get_response_body() {
		ScopedLock lock(*this);
		string r = _response_body;
		_response_body.clear();
		return r;
	}
	int get_status_code() {
		ScopedLock lock(*this);
		if (_response.empty()) return 0;
		return _response.getStatus();
	}
	float get_progress() {
		ScopedLock lock(*this);
		if (_response.empty()) return 0;
		else if (!_response.hasContentLength()) return -1;
		// A response whose body is empty (Content-Length: 0, such as an empty answer to a POST) is all there once its headers are: it gave 0 / 0, NaN.
		if (_response.getContentLength() == 0) return 1;
		return float(_bytes_downloaded) / _response.getContentLength();
	}
	URI get_url() {
		ScopedLock lock(*this);
		return _url;
	}
	const UUID& get_uuid() const { return _uuid; }
	string get_user_agent() const { return _user_agent; }
	void set_user_agent(const string& agent = "") {
		if (agent.empty()) _user_agent = "nvgt " + NVGT_VERSION;
		else _user_agent = agent;
	}
	unsigned int get_max_retries() const { return _max_retries; }
	void set_max_retries(unsigned int retries) { _max_retries = retries; }
	unsigned int get_retry_delay() const { return _retry_delay; }
	void set_retry_delay(unsigned int delay = 0) { _retry_delay = delay; }
	bool get_keepalive() const { return _keepalive; }
	void set_keepalive(bool enabled) { _keepalive = enabled; }
	unsigned int get_connect_timeout() const { return _connect_timeout; }
	void set_connect_timeout(unsigned int timeout) { _connect_timeout = timeout; }
	unsigned int get_send_timeout() const { return _send_timeout; }
	void set_send_timeout(unsigned int timeout) { _send_timeout = timeout; }
	unsigned int get_receive_timeout() const { return _receive_timeout; }
	void set_receive_timeout(unsigned int timeout) { _receive_timeout = timeout; }
	unsigned int get_keepalive_timeout() const { return _keepalive_timeout; }
	void set_keepalive_timeout(unsigned int timeout) { _keepalive_timeout = timeout; }
	void wait() {
		if (!worker.isRunning()) return;
		return worker.join();
	}
	bool is_complete() {
		return !worker.isRunning() || worker.tryJoin(0);
	}
	bool is_running() const {
		return worker.isRunning();
	}
};
http* http_factory() { return new http(); }
void RegisterHTTP(asIScriptEngine* engine) {
	engine->RegisterObjectType("http", 0, asOBJ_REF);
	engine->RegisterObjectBehaviour("http", asBEHAVE_FACTORY, "http@ f()", asFUNCTION(http_factory), asCALL_CDECL);
	engine->RegisterObjectBehaviour("http", asBEHAVE_ADDREF, "void f()", asMETHODPR(http, duplicate, () const, void), asCALL_THISCALL);
	engine->RegisterObjectBehaviour("http", asBEHAVE_RELEASE, "void f()", asMETHOD(http, script_release), asCALL_THISCALL); // See there.
	engine->RegisterObjectMethod("http", "bool get(const spec::uri&in url, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, get), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool head(const spec::uri&in url, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, head), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool post(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, post), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool put(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, put), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool options(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, options), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool delete(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, delete_), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool trace(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, trace), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool connect(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, connect), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool patch(const spec::uri&in url, const string&in body, const name_value_collection@+ headers = null, const http_credentials@+ creds = null)", asMETHOD(http, patch), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "http_response@ get_response_headers() property", asMETHOD(http, get_response_headers), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "string get_response_body() property", asMETHOD(http, get_response_body), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "string request()", asMETHOD(http, get_response_body), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "string opIndex(const string&in key)", asMETHOD(http, operator[]), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "spec::uri get_url() property", asMETHOD(http, get_url), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "const uuid& get_uuid() const property", asMETHOD(http, get_uuid), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "float get_progress() property", asMETHOD(http, get_progress), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "int get_status_code() property", asMETHOD(http, get_status_code), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "string get_user_agent() const property", asMETHOD(http, get_user_agent), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_user_agent(const string&in agent = \"\") property", asMETHOD(http, set_user_agent), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "uint get_max_retries() const property", asMETHOD(http, get_max_retries), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_max_retries(uint retries) property", asMETHOD(http, set_max_retries), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "uint get_retry_delay() const property", asMETHOD(http, get_retry_delay), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_retry_delay(uint delay = 0) property", asMETHOD(http, set_retry_delay), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool get_keepalive() const property", asMETHOD(http, get_keepalive), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_keepalive(bool enabled) property", asMETHOD(http, set_keepalive), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "uint get_connect_timeout() const property", asMETHOD(http, get_connect_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_connect_timeout(uint timeout) property", asMETHOD(http, set_connect_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "uint get_send_timeout() const property", asMETHOD(http, get_send_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_send_timeout(uint timeout) property", asMETHOD(http, set_send_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "uint get_receive_timeout() const property", asMETHOD(http, get_receive_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_receive_timeout(uint timeout) property", asMETHOD(http, set_receive_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "uint get_keepalive_timeout() const property", asMETHOD(http, get_keepalive_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void set_keepalive_timeout(uint timeout) property", asMETHOD(http, set_keepalive_timeout), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool get_complete() property", asMETHOD(http, is_complete), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "bool get_running() property", asMETHOD(http, is_running), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void wait()", asMETHOD(http, wait), asCALL_THISCALL);
	engine->RegisterObjectMethod("http", "void reset(bool configuration = false)", asMETHOD(http, reset), asCALL_THISCALL);
}

// NVGT's highest level HTTP.
string url_request(const string& method, const string& url, const string& data, HTTPResponse* resp) {
	http h;
	bool sent = h.request(method, URI(url), nullptr, data);
	if (sent) h.wait();
	if (resp) {
		if (!sent || h.get_status_code() == 0) resp->setStatusAndReason(HTTPResponse::HTTPStatus(0), ""); // No response arrived, and a default constructed HTTPResponse would otherwise claim 200 OK.
		else {
			HTTPResponse* headers = h.get_response_headers();
			*resp = *headers;
			angelscript_refcounted_release(headers);
		}
	}
	return sent ? h.get_response_body() : "";
}
string url_get(const string& url, HTTPResponse* resp) { return url_request(HTTPRequest::HTTP_GET, url, "", resp); }
string url_post(const string& url, const string& data, HTTPResponse* resp) { return url_request(HTTPRequest::HTTP_POST, url, data, resp); }

// Whether the certificates of TLS servers (https, secure web sockets, SMTP over TLS and every other client connection) are checked. Every
// certificate was accepted (AcceptCertificateHandler): expired, self-signed, untrusted and revoked ones connected as valid ones do, so anyone
// between a game and its update, login or download server could stand in for the server. On Windows the TLS layer checks the chain against
// the system's root certificates, so the check is on by default there. Elsewhere it uses OpenSSL with no certificate store loaded, which
// would refuse every server, so the default stays off; a script that turns it on gets OpenSSL's default certificate locations loaded.
static std::atomic<bool> g_ssl_verify_certificates(
#ifdef _WIN32
	true
#else
	false
#endif
);
static Context::Ptr g_ssl_client_context;
class nvgt_certificate_handler : public InvalidCertificateHandler {
public:
	nvgt_certificate_handler() : InvalidCertificateHandler(false) {}
	void onInvalidCertificate(const void* sender, VerificationErrorArgs& args) override { args.setIgnoreError(!g_ssl_verify_certificates.load(std::memory_order_relaxed)); }
};
static bool get_ssl_verify_certificates() { return g_ssl_verify_certificates.load(std::memory_order_relaxed); }
static void set_ssl_verify_certificates(bool verify) {
	#ifndef _WIN32
		if (verify && g_ssl_client_context) {
			static std::once_flag default_cas;
			std::call_once(default_cas, [] { SSL_CTX_set_default_verify_paths(g_ssl_client_context->sslContext()); });
		}
	#endif
	g_ssl_verify_certificates.store(verify, std::memory_order_relaxed);
}

void RegisterInternet(asIScriptEngine* engine) {
	Context::Ptr client_context = new Context(Context::TLS_CLIENT_USE, "");
	g_ssl_client_context = client_context;
	#ifdef _WIN32
		client_context->disableProtocols(Context::PROTO_TLSV1_3); // Poco 1.15.4's NetSSL_Win completes TLS 1.3 handshakes but then reads nothing from some servers such as letsencrypt.org and mastodon.social (pocoproject/poco#5452). Its main branch has the fixes, so turn TLS 1.3 back on once a Poco release includes them.
	#endif
	SSLManager::instance().initializeClient(NULL, new nvgt_certificate_handler(), client_context);
	FTPStreamFactory::registerFactory();
	HTTPStreamFactory::registerFactory();
	HTTPSStreamFactory::registerFactory();
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_DATA);
	map<string, int> http_statuses({
		{"HTTP_CONTINUE", 100}, {"HTTP_SWITCHING_PROTOCOLS", 101}, {"HTTP_PROCESSING", 102}, {"HTTP_OK", 200}, {"HTTP_CREATED", 201}, {"HTTP_ACCEPTED", 202}, {"HTTP_NONAUTHORITATIVE", 203}, {"HTTP_NO_CONTENT", 204}, {"HTTP_RESET_CONTENT", 205}, {"HTTP_PARTIAL_CONTENT", 206}, {"HTTP_MULTI_STATUS", 207}, {"HTTP_ALREADY_REPORTED", 208}, {"HTTP_IM_USED", 226},
		{"HTTP_MULTIPLE_CHOICES", 300}, {"HTTP_MOVED_PERMANENTLY", 301}, {"HTTP_FOUND", 302}, {"HTTP_SEE_OTHER", 303}, {"HTTP_NOT_MODIFIED", 304}, {"HTTP_USE_PROXY", 305}, {"HTTP_TEMPORARY_REDIRECT", 307}, {"HTTP_PERMANENT_REDIRECT", 308},
		{"HTTP_BAD_REQUEST", 400}, {"HTTP_UNAUTHORIZED", 401}, {"HTTP_PAYMENT_REQUIRED", 402}, {"HTTP_FORBIDDEN", 403}, {"HTTP_NOT_FOUND", 404}, {"HTTP_METHOD_NOT_ALLOWED", 405}, {"HTTP_NOT_ACCEPTABLE", 406}, {"HTTP_PROXY_AUTHENTICATION_REQUIRED", 407}, {"HTTP_REQUEST_TIMEOUT", 408}, {"HTTP_CONFLICT", 409}, {"HTTP_GONE", 410}, {"HTTP_LENGTH_REQUIRED", 411}, {"HTTP_PRECONDITION_FAILED", 412}, {"HTTP_REQUEST_ENTITY_TOO_LARGE", 413}, {"HTTP_REQUEST_URI_TOO_LONG", 414}, {"HTTP_UNSUPPORTED_MEDIA_TYPE", 415}, {"HTTP_REQUESTED_RANGE_NOT_SATISFIABLE", 416}, {"HTTP_EXPECTATION_FAILED", 417}, {"HTTP_IM_A_TEAPOT", 418}, {"HTTP_ENCHANCE_YOUR_CALM", 420}, {"HTTP_MISDIRECTED_REQUEST", 421}, {"HTTP_UNPROCESSABLE_ENTITY", 422}, {"HTTP_LOCKED", 423}, {"HTTP_FAILED_DEPENDENCY", 424}, {"HTTP_TOO_EARLY", 425}, {"HTTP_UPGRADE_REQUIRED", 426}, {"HTTP_PRECONDITION_REQUIRED", 428}, {"HTTP_TOO_MANY_REQUESTS", 429}, {"HTTP_REQUEST_HEADER_FIELDS_TOO_LARGE", 431}, {"HTTP_UNAVAILABLE_FOR_LEGAL_REASONS", 451},
		{"HTTP_INTERNAL_SERVER_ERROR", 500}, {"HTTP_NOT_IMPLEMENTED", 501}, {"HTTP_BAD_GATEWAY", 502}, {"HTTP_SERVICE_UNAVAILABLE", 503}, {"HTTP_GATEWAY_TIMEOUT", 504}, {"HTTP_VERSION_NOT_SUPPORTED", 505}, {"HTTP_VARIANT_ALSO_NEGOTIATES", 506}, {"HTTP_INSUFFICIENT_STORAGE", 507}, {"HTTP_LOOP_DETECTED", 508}, {"HTTP_NOT_EXTENDED", 510}, {"HTTP_NETWORK_AUTHENTICATION_REQUIRED", 511}
	});
	engine->RegisterEnum("http_status");
	for (const auto& k : http_statuses) engine->RegisterEnumValue("http_status", k.first.c_str(), k.second);
	engine->RegisterGlobalFunction("const string& http_status_reason(http_status status)", asFUNCTION(HTTPResponse::getReasonForStatus), asCALL_CDECL);
	engine->RegisterGlobalProperty("const string HTTP_1_0", (void*)&HTTPMessage::HTTP_1_0);
	engine->RegisterGlobalProperty("const string HTTP_1_1", (void*)&HTTPMessage::HTTP_1_1);
	engine->RegisterGlobalProperty("const string HTTP_IDENTITY_TRANSFER_ENCODING", (void*)&HTTPMessage::IDENTITY_TRANSFER_ENCODING);
	engine->RegisterGlobalProperty("const string HTTP_CHUNKED_TRANSFER_ENCODING", (void*)&HTTPMessage::CHUNKED_TRANSFER_ENCODING);
	engine->RegisterGlobalProperty("const int HTTP_UNKNOWN_CONTENT_LENGTH", (void*)&HTTPMessage::UNKNOWN_CONTENT_LENGTH);
	engine->RegisterGlobalProperty("const string HTTP_UNKNOWN_CONTENT_TYPE", (void*)&HTTPMessage::UNKNOWN_CONTENT_TYPE);
	engine->RegisterGlobalProperty("const string HTTP_GET", (void*)&HTTPRequest::HTTP_GET);
	engine->RegisterGlobalProperty("const string HTTP_POST", (void*)&HTTPRequest::HTTP_POST);
	engine->RegisterGlobalProperty("const string HTTP_HEAD", (void*)&HTTPRequest::HTTP_HEAD);
	engine->RegisterGlobalProperty("const string HTTP_PUT", (void*)&HTTPRequest::HTTP_PUT);
	engine->RegisterGlobalProperty("const string HTTP_DELETE", (void*)&HTTPRequest::HTTP_DELETE);
	engine->RegisterGlobalProperty("const string HTTP_PATCH", (void*)&HTTPRequest::HTTP_PATCH);
	engine->RegisterGlobalProperty("const string HTTP_OPTIONS", (void*)&HTTPRequest::HTTP_OPTIONS);
	engine->RegisterEnum("ftp_file_type");
	engine->RegisterEnumValue("ftp_file_type", "FTP_FILE_TYPE_TEXT", FTPClientSession::TYPE_TEXT);
	engine->RegisterEnumValue("ftp_file_type", "FTP_FILE_TYPE_BINARY", FTPClientSession::TYPE_BINARY);
	engine->RegisterEnum("socket_type");
	engine->RegisterEnumValue("socket_type", "SOCKET_TYPE_STREAM", Socket::Type::SOCKET_TYPE_STREAM);
	engine->RegisterEnumValue("socket_type", "SOCKET_TYPE_DATAGRAM", Socket::Type::SOCKET_TYPE_DATAGRAM);
	engine->RegisterEnumValue("socket_type", "SOCKET_TYPE_RAW", Socket::Type::SOCKET_TYPE_RAW);
	engine->RegisterEnum("socket_select_mode");
	engine->RegisterEnumValue("socket_select_mode", "SOCKET_SELECT_READ", Socket::SELECT_READ);
	engine->RegisterEnumValue("socket_select_mode", "SOCKET_SELECT_WRITE", Socket::SELECT_WRITE);
	engine->RegisterEnumValue("socket_select_mode", "SOCKET_SELECT_ERROR", Socket::SELECT_ERROR);
	engine->RegisterGlobalFunction(_O("string html_entities_decode(const string&in input)"), asFUNCTION(html_entities_decode), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string url_encode(const string&in url, const string&in reserved = \"\")"), asFUNCTION(url_encode), asCALL_CDECL);
	engine->RegisterGlobalFunction(_O("string url_decode(const string&in url, bool plus_as_space = true)"), asFUNCTION(url_decode), asCALL_CDECL);
	RegisterNameValueCollection<NameValueCollection>(engine, "name_value_collection");
	RegisterMessageHeader<MessageHeader, NameValueCollection>(engine, "internet_message_header", "name_value_collection");
	RegisterHTTPRequest<HTTPRequest, MessageHeader>(engine, "http_request", "internet_message_header");
	RegisterHTTPResponse<HTTPResponse, MessageHeader>(engine, "http_response", "internet_message_header");
	engine->SetDefaultAccessMask(NVGT_SUBSYSTEM_NET);
	RegisterHTTPClientSession<HTTPClientSession>(engine, "http_client");
	RegisterHTTPClientSession<HTTPSClientSession>(engine, "https_client");
	engine->RegisterObjectMethod("http_client", "https_client@ opCast()", asFUNCTION((angelscript_refcounted_refcast<HTTPClientSession, HTTPSClientSession>)), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod("https_client", "http_client@ opImplCast()", asFUNCTION((angelscript_refcounted_refcast<HTTPSClientSession, HTTPClientSession>)), asCALL_CDECL_OBJFIRST);
	RegisterHTTPCredentials(engine);
	RegisterIPAddress(engine);
	RegisterFTPClientSession<FTPClientSession>(engine, "ftp_client");
	RegisterSocket<Socket>(engine, "socket");
	RegisterStreamSocket<StreamSocket>(engine, "stream_socket");
	RegisterWebSocket(engine);
	RegisterDNS(engine);
	RegisterHTTP(engine);
	engine->RegisterGlobalFunction("string url_request(const string&in method, const string&in url, const string&in data = \"\", http_response&out response = void)", asFUNCTION(url_request), asCALL_CDECL);
	engine->RegisterGlobalFunction("string url_get(const string&in url, http_response&out response = void)", asFUNCTION(url_get), asCALL_CDECL);
	engine->RegisterGlobalFunction("string url_post(const string&in url, const string&in data, http_response&out response = void)", asFUNCTION(url_post), asCALL_CDECL);
	engine->RegisterGlobalFunction("bool get_ssl_verify_certificates() property", asFUNCTION(get_ssl_verify_certificates), asCALL_CDECL);
	engine->RegisterGlobalFunction("void set_ssl_verify_certificates(bool verify) property", asFUNCTION(set_ssl_verify_certificates), asCALL_CDECL);
}
