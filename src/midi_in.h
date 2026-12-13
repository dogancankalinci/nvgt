/* midi_in.h - MIDI input (keyboards, pads) on Android (android.media.midi) and iOS / macOS (CoreMIDI)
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

#pragma once
#include <angelscript.h>
#include <cstdint>
#include <string>
#include <vector>

// States reported by midi_input_state(); the same numbers on every platform.
enum midi_input_state_value {
	MIDI_INPUT_CLOSED = 0,
	MIDI_INPUT_OPENING = 1,
	MIDI_INPUT_OPEN = 2,
	MIDI_INPUT_FAILED = -1
};

// For the Apple backend (midi_in_apple.mm): queue one packed short message (status | data1 << 8 | data2 << 16) and
// set the state. Thread safe; called from CoreMIDI's own thread.
void midi_in_push(uint32_t packed);
void midi_in_set_state(int state, const std::string& error);

#ifdef __APPLE__
bool apple_midi_in_supported();
std::vector<std::string> apple_midi_in_devices();
bool apple_midi_in_open(int index, std::string& error); // the list of the last apple_midi_in_devices() call
void apple_midi_in_close();
#endif

void RegisterMidiIn(asIScriptEngine* engine);
