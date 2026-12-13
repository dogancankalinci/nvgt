/* midi_in_apple.mm - CoreMIDI backend of midi_in.cpp (iOS and macOS)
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

// One client and one input port for the process, made at the first use. The port receives MIDI 1.0 as Universal MIDI
// Packets (MIDIInputPortCreateWithProtocol, iOS 14 / macOS 11; NVGT's minimum is iOS 16 / macOS 14): a MIDI 1.0
// channel voice message is one 32-bit word of message type 2, (2 << 28) | (group << 24) | (status << 16) |
// (data1 << 8) | data2, so no byte stream framing or running status has to be handled here. Every other message type
// (utility, system real time / common, system exclusive, MIDI 2.0) is skipped by its word count.
// The receive block runs on CoreMIDI's own thread and only queues (midi_in_push, under a mutex).

#import <CoreMIDI/CoreMIDI.h>
#import <CoreFoundation/CoreFoundation.h>
#include <mutex>
#include <string>
#include <vector>
#include "midi_in.h"

static std::mutex g_apple_midi_mutex;
static MIDIClientRef g_apple_midi_client = 0;
static MIDIPortRef g_apple_midi_port = 0;
static MIDIEndpointRef g_apple_midi_source = 0; // the connected source, 0 when none
static std::vector<MIDIUniqueID> g_apple_midi_listed; // unique ids of the last device list, so an index stays the device the script saw
static bool g_apple_midi_failed = false;

// words of one Universal MIDI Packet message, by its message type (UMP spec 1.1, table 2)
static UInt32 ump_message_words(UInt32 word) {
	switch (word >> 28) {
		case 0x0: case 0x1: case 0x2: case 0x6: case 0x7: return 1;
		case 0x3: case 0x4: case 0x8: case 0x9: case 0xA: return 2;
		case 0xB: case 0xC: return 3;
		default: return 4;
	}
}

static std::string cf_to_utf8(CFStringRef s) {
	if (!s) return "";
	CFIndex len = CFStringGetLength(s);
	CFIndex max = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
	std::vector<char> buf((size_t)max);
	if (!CFStringGetCString(s, buf.data(), max, kCFStringEncodingUTF8)) return "";
	return std::string(buf.data());
}

static std::string status_text(const char* what, OSStatus st) {
	return std::string(what) + " (error " + std::to_string((long)st) + ")";
}

// under g_apple_midi_mutex
static bool apple_midi_ensure(std::string& error) {
	if (g_apple_midi_port) return true;
	if (g_apple_midi_failed) {
		error = "the system MIDI service could not be started";
		return false;
	}
	OSStatus st = MIDIClientCreateWithBlock(CFSTR("NVGT MIDI input"), &g_apple_midi_client, nil);
	if (st != noErr) {
		g_apple_midi_client = 0;
		g_apple_midi_failed = true;
		error = status_text("the system MIDI service could not be started", st);
		return false;
	}
	st = MIDIInputPortCreateWithProtocol(g_apple_midi_client, CFSTR("NVGT MIDI input port"), kMIDIProtocol_1_0, &g_apple_midi_port, ^(const MIDIEventList* list, void* srcConnRefCon) {
		(void)srcConnRefCon;
		if (!list) return;
		const MIDIEventPacket* packet = &list->packet[0];
		for (UInt32 p = 0; p < list->numPackets; p++) {
			UInt32 k = 0;
			while (k < packet->wordCount) {
				UInt32 w = packet->words[k];
				if ((w >> 28) == 0x2) {
					UInt32 status = (w >> 16) & 0xFF;
					if (status >= 0x80 && status < 0xF0) midi_in_push(status | (((w >> 8) & 0x7F) << 8) | ((w & 0x7F) << 16));
				}
				k += ump_message_words(w);
			}
			packet = MIDIEventPacketNext(packet);
		}
	});
	if (st != noErr) {
		g_apple_midi_port = 0;
		g_apple_midi_failed = true;
		error = status_text("the MIDI input port could not be made", st);
		return false;
	}
	return true;
}

bool apple_midi_in_supported() {
	return true; // CoreMIDI is part of every supported iOS and macOS
}

std::vector<std::string> apple_midi_in_devices() {
	std::vector<std::string> names;
	std::vector<MIDIUniqueID> ids;
	ItemCount n = MIDIGetNumberOfSources();
	for (ItemCount i = 0; i < n; i++) {
		MIDIEndpointRef src = MIDIGetSource(i);
		if (!src) continue;
		SInt32 offline = 0;
		if (MIDIObjectGetIntegerProperty(src, kMIDIPropertyOffline, &offline) == noErr && offline) continue;
		MIDIUniqueID uid = 0;
		MIDIObjectGetIntegerProperty(src, kMIDIPropertyUniqueID, &uid);
		CFStringRef cf = nullptr;
		std::string name;
		if (MIDIObjectGetStringProperty(src, kMIDIPropertyDisplayName, &cf) == noErr && cf) {
			name = cf_to_utf8(cf);
			CFRelease(cf);
		}
		if (name.empty()) name = "MIDI input " + std::to_string((unsigned long)ids.size() + 1);
		names.push_back(name);
		ids.push_back(uid);
	}
	std::lock_guard<std::mutex> lock(g_apple_midi_mutex);
	g_apple_midi_listed = ids;
	return names;
}

// under g_apple_midi_mutex
static void apple_midi_disconnect() {
	if (g_apple_midi_port && g_apple_midi_source) MIDIPortDisconnectSource(g_apple_midi_port, g_apple_midi_source);
	g_apple_midi_source = 0;
}

bool apple_midi_in_open(int index, std::string& error) {
	std::lock_guard<std::mutex> lock(g_apple_midi_mutex);
	apple_midi_disconnect();
	if (index < 0 || index >= (int)g_apple_midi_listed.size()) {
		error = "no such MIDI device";
		return false;
	}
	if (!apple_midi_ensure(error)) return false;
	MIDIObjectRef obj = 0;
	MIDIObjectType type;
	OSStatus st = MIDIObjectFindByUniqueID(g_apple_midi_listed[index], &obj, &type);
	if (st != noErr || !obj || type != kMIDIObjectType_Source) {
		error = "the MIDI device is no longer connected";
		return false;
	}
	st = MIDIPortConnectSource(g_apple_midi_port, (MIDIEndpointRef)obj, nullptr);
	if (st != noErr) {
		error = status_text("the MIDI device could not be opened", st);
		return false;
	}
	g_apple_midi_source = (MIDIEndpointRef)obj;
	return true;
}

void apple_midi_in_close() {
	std::lock_guard<std::mutex> lock(g_apple_midi_mutex);
	apple_midi_disconnect();
}
