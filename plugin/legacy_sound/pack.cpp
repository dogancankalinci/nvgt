/* pack.cpp - legacy pack file implementation code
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

#include <atomic>
#include <errno.h>
#include <obfuscate.h>
#include <Poco/FileStream.h>
#include <Poco/Format.h>
#include <Poco/StreamCopier.h>
#include <Poco/Thread.h>
#include <Poco/Util/Application.h>
#ifndef _WIN32
	#include <sys/stat.h>
	#include <unistd.h>
#else
	#include <windows.h>
	#include <io.h>
#endif
#include "config.h"
#define NVGT_PLUGIN_INCLUDE
#include "../../src/nvgt_plugin.h"
#include "pack.h"

using namespace std;

// Positions in 64 bits: long is 32 bits on Windows, so past 2 GB, which a pack's unsigned 32-bit offsets reach up to 4 GB, ftell() gave -1 and fseek() failed.
static int pack_fseek(FILE* f, int64_t offset, int origin) {
	#ifdef _WIN32
	return _fseeki64(f, offset, origin);
	#else
	return fseeko(f, (off_t)offset, origin);
	#endif
}
static int64_t pack_ftell(FILE* f) {
	#ifdef _WIN32
	return _ftelli64(f);
	#else
	return (int64_t)ftello(f);
	#endif
}
// Cuts the file at pos through its own handle, flushed first, and leaves the handle at the new end. An add that failed part way (a full disk, a read error) cuts what it wrote: the next add appended after those bytes, which the next open read as an item.
static bool pack_cut(FILE* f, int64_t pos) {
	if (fflush(f) != 0) return false;
	#ifdef _WIN32
	const bool cut = _chsize_s(_fileno(f), pos) == 0;
	#else
	const bool cut = ftruncate(fileno(f), (off_t)pos) == 0;
	#endif
	pack_fseek(f, 0, SEEK_END);
	return cut;
}
// A global property that allows a scripter to set the pack identifier for all subsequently created packs. Under its lock: a script thread setting it while another made a pack, which copies it, changed the string under the copy.
static std::string g_pack_ident = "NVPK";
static std::mutex g_pack_ident_mutex;
static std::string get_pack_global_identifier() {
	std::lock_guard<std::mutex> g(g_pack_ident_mutex);
	return g_pack_ident;
}

#ifdef _WIN32
// A path as UTF-16. NVGT's strings are UTF-8, and fopen/CreateFileA read a path in the ANSI code page: one with any other character (a
// user folder with a Turkish or German name, say) didn't open, and a new pack got a garbled name. The fixed 1024-character buffer this
// replaces was left without its terminator by a longer path, which GetFileAttributesW then read past.
static std::wstring pack_wide_path(const string& path) {
	int n = path.empty() ? 0 : MultiByteToWideChar(CP_UTF8, 0, path.data(), (int)path.size(), NULL, 0);
	std::wstring result(n > 0 ? n : 0, L'\0');
	if (n > 0) MultiByteToWideChar(CP_UTF8, 0, path.data(), (int)path.size(), &result[0], n);
	return result;
}
#endif
static FILE* pack_fopen(const string& path, const char* mode) {
	if (path.empty()) return NULL;
	#ifdef _WIN32
	std::wstring wide_mode(mode, mode + strlen(mode));
	FILE* f = _wfopen(pack_wide_path(path).c_str(), wide_mode.c_str());
	// An existing file found by its ANSI name, as before (only to open one: a new file gets its right name).
	if (!f && mode[0] == 'r') f = fopen(path.c_str(), mode);
	return f;
	#else
	return fopen(path.c_str(), mode);
	#endif
}

bool NVGTFileExists(const string& path) {
	#ifdef _WIN32
	// Check if the path exists and is a directory
	DWORD attrib = GetFileAttributesW(pack_wide_path(path).c_str());
	if (attrib == INVALID_FILE_ATTRIBUTES || (attrib & FILE_ATTRIBUTE_DIRECTORY))
		return false;
	return true;
	#else
	// Check if the path exists and is a file
	struct stat st;
	if (stat(path.c_str(), &st) == -1)
		return false;
	if ((st.st_mode & S_IFDIR) != 0)
		return false;
	return true;
	#endif
	return false;
}

legacy_pack::legacy_pack() {
	fptr = NULL;
	mptr = NULL;
	pack_items.clear();
	pack_filenames.clear();
	pack_streams.clear();
	current_filename = "";
	set_pack_identifier(get_pack_global_identifier());
	next_stream_idx = 0;
	open_mode = PACK_OPEN_MODE_NONE;
	file_offset = 0;
	mptr_size = 0;
	RefCount = 1;
}
void legacy_pack::AddRef() {
	asAtomicInc(RefCount);
}
void legacy_pack::Release() {
	if (asAtomicDec(RefCount) < 1) {
		close();
		delete this;
	}
}

// Sets the 8 byte header used when loading and saving packs.
bool legacy_pack::set_pack_identifier(const std::string& ident) {
	if (ident == "") return false;
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex); // As every call that changes the pack or its handle: see open().

	pack_ident = ident;
	if (pack_ident.size() > 8) pack_ident.resize(8);
	while (pack_ident.size() < 8) pack_ident += '\0';
	return true;
}
// Loads or creates the given pack file based on mode.
bool legacy_pack::open(const string& filename_in, pack_open_mode mode, bool memload) {
	// The calls that change the pack (open, close, add, delete, raw_seek, set_pack_identifier) hold the script streams lock, close() taking it as before: on one pack from two script threads, an add wrote through the handle close() had just freed, two adds wrote over each other, and a raw_seek moved the handle under another's read. The readers on the sound threads take the streams lock, which the fields they read are set under.
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex);
	if (fptr || mptr) {
			if (!close()) return false; // A pack file is already opened and was unable to close, maybe some sounds are actively playing from it.
		}
	static std::atomic<uint64_t> next_open_serial{0};
	open_serial = ++next_open_serial; // See open_serial.
	if (mode <= PACK_OPEN_MODE_NONE || mode >= PACK_OPEN_MODES_TOTAL)
		return false; // Invalid mode.
	// Every failure leaves the pack closed. The handle was closed but kept: is_active() was true after a failed open, the next open or
	// the pack's release closed it again (a double fclose: heap corruption where fclose frees the FILE, and on Windows, where the CRT
	// reuses it, the closing of whichever file was opened next, another pack's for one), and the offset of an embedded pack stayed for
	// the next open.
	auto fail = [this]() {
		if (fptr) fclose(fptr);
		fptr = NULL;
		std::lock_guard<std::mutex> g(streams_mutex); // As every other change to the items readers on sound threads walk under it.
		pack_items.clear();
		pack_filenames.clear();
		file_offset = 0;
		return false;
	};
	string filename = filename_in;
	uint64_t pack_size;
	uint64_t embedded_offset = 0;
	const bool embedded = find_embedded_pack(filename, embedded_offset, pack_size);
	{
		std::lock_guard<std::mutex> g(streams_mutex); // As read_file_locked() reads it.
		file_offset = embedded_offset;
	}
	if (embedded && mode != PACK_OPEN_MODE_READ) return fail();
	if (mode == PACK_OPEN_MODE_APPEND && !NVGTFileExists(filename))
		mode = PACK_OPEN_MODE_CREATE;
	if (mode == PACK_OPEN_MODE_CREATE) {
		// Read and write: delete_file() reads the items after the one it removes to move them, which a "wb" handle couldn't, so in a
		// pack being created it (and add_file()/add_memory() replacing an item) failed after forgetting the item, and the pack closed
		// with the last item's place given to the deleted one.
		fptr = pack_fopen(filename, "wb+");
		if (fptr == NULL)
			return fail();
		pack_header h;
		memset(&h, 0, sizeof(pack_header));
		memcpy(&h, &pack_ident[0], 8);
		h.filecount = 0;
		if (fwrite(&h, sizeof(pack_header), 1, fptr) != 1)
			return fail();
		std::lock_guard<std::mutex> g(streams_mutex);
		current_filename = filename;
		open_mode = mode;
		return true;
	} else if (mode == PACK_OPEN_MODE_APPEND || mode == PACK_OPEN_MODE_READ) {
		fptr = pack_fopen(filename, mode == PACK_OPEN_MODE_APPEND ? "rb+" : "rb");
		if (!fptr)
			return fail();
		unsigned int total_size = 0;
		#ifdef _WIN32
		total_size = (unsigned int)_filelengthi64(fileno(fptr));
		#else
		struct stat st;
		if (fstat(fileno(fptr), &st) == 0)
			total_size = st.st_size;
		#endif
		pack_fseek(fptr, file_offset, SEEK_SET);
		if (file_offset > 0) { // Embedded pack, size provided.
			total_size = pack_size;
		}
		pack_header h;
		if (!fread(&h, sizeof(pack_header), 1, fptr))
			return fail();
		if (memcmp(h.ident, &pack_ident[0], 8) != 0)
			return fail();
		// Read into these, put in place under the streams lock below: the sound cache's filler thread reads the items of a pack while it reads a member in pieces, and a reopen rebuilding the map under its lookups, as on a level change, was undefined.
		std::unordered_map<std::string, pack_item> items;
		std::vector<std::string> filenames;
		for (unsigned int c = 0; c < h.filecount; c++) {
			pack_item i;
			memset(&i, 0, sizeof(pack_item));
			if (fread(&i, sizeof(unsigned int), 3, fptr) < 3)
				return fail();
			// The sizes are checked before the name gets room: a damaged header's length allocated up to 4 GB first.
			if ((i.filesize * i.namelen * 2) != i.magic || i.namelen > total_size || i.filesize > total_size)
				return fail();
			string fn(i.namelen, '\0');
			if (fread(&fn[0], 1, i.namelen, fptr) < i.namelen)
				return fail();
			i.offset = pack_ftell(fptr) - file_offset;
			items[fn] = i;
			filenames.push_back(fn);
			pack_fseek(fptr, i.filesize, SEEK_CUR);
		}
		{
			std::lock_guard<std::mutex> g(streams_mutex);
			pack_items.swap(items);
			pack_filenames.swap(filenames);
		}
		// Perform any extra read/append initialization
		if (mode == PACK_OPEN_MODE_READ && memload) {
			unsigned char* mem = (unsigned char*)malloc(total_size);
			uint64_t mem_size = 0;
			// Read only ("rb+" left a read-only pack out of memory), and only what was read counts: the reads from memory stop there
			// as the reads from the file stop at its end.
			FILE* mtmp = mem ? pack_fopen(filename, "rb") : NULL;
			if (mtmp) {
				pack_fseek(mtmp, file_offset, SEEK_SET);
				mem_size = fread(mem, 1, total_size, mtmp);
				fclose(mtmp);
			} else {
				free(mem);
				mem = NULL;
			}
			std::lock_guard<std::mutex> g(streams_mutex);
			mptr = mem;
			mptr_size = mem_size;
		}
	}
	std::lock_guard<std::mutex> g(streams_mutex);
	current_filename = filename;
	open_mode = mode;
	return true;
}

bool legacy_pack::close() {
	// The streams the script opened, whose index was its only way to them, closed with the pack: dropped from the map, as they were, they kept their file handle (the pack file stayed open, undeletable on Windows), their memory and their reference on the pack, which was then never freed. Streams of sounds stay theirs to close; they read nothing once the pack has closed (see open_serial).
	std::vector<pack_stream*> script_streams;
	bool ret = false;
	{
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex); // As the script's stream calls take it, before the streams lock.
	// Held for the whole teardown: a sound being cached on another thread reads through
	// read_file_locked(), which takes this same lock, so the handle cannot be closed underneath
	// a read in progress.
	std::lock_guard<std::mutex> g(streams_mutex);
	if (fptr && (open_mode == PACK_OPEN_MODE_APPEND || open_mode == PACK_OPEN_MODE_CREATE)) {
		pack_header h;
		memset(&h, 0, sizeof(pack_header));
		memcpy(h.ident, &pack_ident[0], 8);
		h.filecount = pack_items.size();
		pack_fseek(fptr, 0, SEEK_SET);
		ret = fwrite(&h, sizeof(pack_header), 1, fptr) == 1;
	} else
		ret = true;
	// For a pack being written, what was left in the FILE's buffer reaches the disk here (a full disk fails only now).
	if (fptr && fclose(fptr) != 0 && open_mode != PACK_OPEN_MODE_READ)
		ret = false;
	pack_items.clear();
	pack_filenames.clear();
	for (auto& e : pack_streams)
		if (e.second->script) script_streams.push_back(e.second);
	pack_streams.clear();
	current_filename = "";
	file_offset = 0;
	//next_stream_idx=0;
	open_mode = PACK_OPEN_MODE_NONE;
	fptr = NULL;
	if (mptr)
		free(mptr);
	mptr = NULL;
	mptr_size = 0;
	}
	if (script_streams.empty()) return ret;
	AddRef(); // Held while their references go: the last one could otherwise free the pack under this loop.
	for (pack_stream* s : script_streams) {
		if (s->reader) fclose(s->reader);
		delete s;
		Release();
	}
	Release(); // Nothing of the pack is touched after this, which can free it.
	return ret;
}

// Whether an item of this name and size fits under the 4 GB an item's 32-bit offset and size can reach, once an item of the name it replaces is gone.
bool legacy_pack::fits_after_replace(const string& pack_filename, uint64_t size) {
	pack_fseek(fptr, 0, SEEK_END);
	int64_t end = pack_ftell(fptr);
	if (end < 0) return false;
	{
		std::lock_guard<std::mutex> g(streams_mutex);
		auto it = pack_items.find(pack_filename);
		if (it != pack_items.end())
			end -= sizeof(unsigned int) * 3 + it->second.namelen + it->second.filesize;
	}
	return (uint64_t)end + sizeof(unsigned int) * 3 + pack_filename.size() + size <= 0xffffffffull;
}
// Adds a file from disk to the pack. Returns false if disk filename doesn't exist or can't be read, pack_filename is already an item in the pack and allow_replace is false, or this object is not opened in append/create mode.
bool legacy_pack::add_file(const string& disk_filename, const string& pack_filename, bool allow_replace) {
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex); // As every call that changes the pack or its handle: see open().
	if (!fptr || file_offset > 0)
		return false;
	if (open_mode != PACK_OPEN_MODE_APPEND && open_mode != PACK_OPEN_MODE_CREATE)
		return false;
	if (!NVGTFileExists(disk_filename))
		return false;
	// Opened, and the size checked, before a replaced item is deleted: a file that exists but can't be opened (locked, no permission), or one too large, returned false with the old item already gone.
	FILE* dptr = pack_fopen(disk_filename, "rb");
	if (!dptr)
		return false;
	pack_fseek(dptr, 0, SEEK_END);
	const int64_t disk_size = pack_ftell(dptr);
	pack_fseek(dptr, 0, SEEK_SET);
	if (disk_size < 0 || !fits_after_replace(pack_filename, (uint64_t)disk_size)) {
		fclose(dptr);
		return false;
	}
	if (file_exists(pack_filename)) {
		if (!allow_replace || !delete_file(pack_filename)) { // The old item that couldn't be deleted, as on a full disk, is reported rather than added to after a half moved pack.
			fclose(dptr);
			return false;
		}
	}
	pack_fseek(fptr, 0, SEEK_END); // Appended at the end, wherever an earlier call left the handle.
	unsigned int cur_pos = pack_ftell(fptr);
	if ((uint64_t)cur_pos + sizeof(unsigned int) * 3 + pack_filename.size() + (uint64_t)disk_size > 0xffffffffull) { // Past 4 GB, which an item's 32-bit offset and size can't reach.
		fclose(dptr);
		return false;
	}
	pack_item i;
	memset(&i, 0, sizeof(pack_item));
	i.namelen = pack_filename.size();
	i.offset = cur_pos + i.namelen + (sizeof(unsigned int) * 3);
	if (fwrite(&i, sizeof(unsigned int), 3, fptr) < 3) {
		pack_cut(fptr, cur_pos);
		fclose(dptr);
		return false;
	}
	if (fwrite(pack_filename.c_str(), sizeof(char), i.namelen, fptr) < i.namelen) {
		pack_cut(fptr, cur_pos);
		fclose(dptr);
		return false;
	}
	unsigned char read_buffer[4096];
	uint64_t remaining = (uint64_t)disk_size; // Only the size measured and checked above: read to the end, a file still growing, as the pack's own file added to itself, was copied until the disk was full.
	while (remaining > 0) {
		const unsigned int want = remaining < 4096 ? (unsigned int)remaining : 4096;
		unsigned int dataread = fread(read_buffer, 1, want, dptr);
		if (dataread < 1)
			break;
		remaining -= dataread;
		for (unsigned int j = 0; j < dataread; j++)
			read_buffer[j] = pack_char_encrypt(read_buffer[j], i.filesize + j, i.namelen);
		if (fwrite(read_buffer, 1, dataread, fptr) != dataread) { // a full disk: the item would claim data that isn't there
			fclose(dptr);
			pack_cut(fptr, cur_pos);
			return false;
		}
		i.filesize += dataread;
		if (dataread < want)
			break;
	}
	const bool read_failed = ferror(dptr) != 0; // A read error ended the loop as the end of the file did, and the item was stored cut short.
	fclose(dptr);
	if (read_failed) {
		pack_cut(fptr, cur_pos);
		return false;
	}
	pack_fseek(fptr, cur_pos, SEEK_SET);
	i.magic = i.filesize * i.namelen * 2;
	if (fwrite(&i, sizeof(unsigned int), 3, fptr) < 3) {
		pack_cut(fptr, cur_pos);
		return false; // dptr is closed already (it was closed a second time here)
	}
	pack_fseek(fptr, 0, SEEK_END);
	{
		std::lock_guard<std::mutex> g(streams_mutex); // See open().
		pack_items[pack_filename] = i;
		pack_filenames.push_back(pack_filename);
	}
	return true;
}

bool legacy_pack::add_memory(const string& pack_filename, unsigned char* data, unsigned int size, bool allow_replace) {
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex); // As every call that changes the pack or its handle: see open().
	if ((open_mode != PACK_OPEN_MODE_APPEND && open_mode != PACK_OPEN_MODE_CREATE) || !fptr || file_offset > 0)
		return false;
	if (!fits_after_replace(pack_filename, size)) // Before a replaced item is deleted (see add_file()).
		return false;
	if (file_exists(pack_filename)) {
		if (!allow_replace || !delete_file(pack_filename)) // The old item that couldn't be deleted, as on a full disk, is reported rather than added to after a half moved pack.
			return false;
	}
	pack_fseek(fptr, 0, SEEK_END); // Appended at the end, wherever an earlier call left the handle.
	unsigned int cur_pos = pack_ftell(fptr);
	if ((uint64_t)cur_pos + sizeof(unsigned int) * 3 + pack_filename.size() + size > 0xffffffffull) // As in add_file().
		return false;
	pack_item i;
	memset(&i, 0, sizeof(pack_item));
	i.filesize = size;
	i.namelen = pack_filename.size();
	i.magic = i.filesize * i.namelen * 2;
	i.offset = cur_pos + i.namelen + (sizeof(unsigned int) * 3);
	if (fwrite(&i, sizeof(unsigned int), 3, fptr) < 3) {
		pack_cut(fptr, cur_pos);
		return false;
	}
	if (fwrite(pack_filename.c_str(), sizeof(char), i.namelen, fptr) < i.namelen) {
		pack_cut(fptr, cur_pos);
		return false;
	}
	char tmp[1024];
	int bufsize = 1024; // Keep at multiple of 16 for encryption.
	for (uint64_t p = 0; p < size; p += bufsize) {
		if (p + bufsize >= size) bufsize = size - p;
		for (unsigned int j = 0; j < bufsize; j++)
			tmp[j] = pack_char_encrypt(data[p + j], p + j, i.namelen);
		if (fwrite(tmp, 1, bufsize, fptr) != bufsize) {
			pack_cut(fptr, cur_pos);
			return false;
		}
	}
	pack_fseek(fptr, 0, SEEK_END);
	{
		std::lock_guard<std::mutex> g(streams_mutex); // See open().
		pack_items[pack_filename] = i;
		pack_filenames.push_back(pack_filename);
	}
	return true;
}
// Adds memory, but getting data from a C++ string.
bool legacy_pack::add_memory(const string& pack_filename, const string& data, bool allow_replace) {
	return add_memory(pack_filename, (unsigned char*)data.c_str(), data.size(), allow_replace);
}

// Deletes a file from the pack if it exists, and returns true on success. This operation is usually highly intensive, and if you must do it over and over again, it's best to just recompile your pack. If this function returns false, and you are sure your arguments are correct, you can consider that your pack file is now probably corrupt. This should only happen if the pack contains invalid headers or incomplete file data in the first place.
bool legacy_pack::delete_file(const string& pack_filename) {
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex); // As every call that changes the pack or its handle: see open().
	if (open_mode != PACK_OPEN_MODE_APPEND && open_mode != PACK_OPEN_MODE_CREATE || !fptr || file_offset > 0)
		return false;
	std::lock_guard<std::mutex> g(streams_mutex); // The items change below (see open()).
	unsigned int idx = 0;
	for (idx = 0; idx < pack_filenames.size(); idx++) {
		if (pack_filenames[idx] == pack_filename)
			break;
	}
	if (idx >= pack_filenames.size())
		return false;
	unsigned int oldblock = pack_items[pack_filename].namelen + pack_items[pack_filename].filesize + (sizeof(unsigned int) * 3);
	unsigned int oldnlen = pack_items[pack_filename].namelen;
	unsigned int oldoff = pack_items[pack_filename].offset;
	pack_items.erase(pack_filename);
	pack_filenames.erase(pack_filenames.begin() + idx);
	unsigned char tmp[4096];
	unsigned int new_eof = oldoff - oldnlen - (sizeof(unsigned int) * 3);
	for (unsigned int i = idx; i < pack_filenames.size(); i++) {
		pack_item item = pack_items[pack_filenames[i]];
		unsigned int total_bytesread = 0;
		while (total_bytesread < item.filesize) {
			if (pack_fseek(fptr, item.offset + total_bytesread, SEEK_SET) != 0)
				return false;
			unsigned int bytes_to_read = 4096;
			if (item.filesize - total_bytesread < 4096)
				bytes_to_read = item.filesize - total_bytesread;
			unsigned int bytesread = fread(tmp, sizeof(unsigned char), bytes_to_read, fptr);
			if (bytesread < bytes_to_read)
				return false; // something went really wrong!
			// A seek or write that failed, as on a full disk, is reported: it returned true over a pack left half moved.
			if (pack_fseek(fptr, item.offset + total_bytesread - oldblock, SEEK_SET) != 0 || fwrite(tmp, sizeof(unsigned char), bytesread, fptr) != bytesread)
				return false;
			total_bytesread += bytesread;
		}
		new_eof = item.offset - oldblock + item.filesize; // Where the moved item now ends: the handle's position after the moves, as it was, missed an empty item, which moves no data, and cut into the item before it.
		pack_items[pack_filenames[i]].offset -= oldblock;
		item.offset -= oldblock;
		if (pack_fseek(fptr, item.offset - item.namelen - (sizeof(unsigned int) * 3), SEEK_SET) != 0 || fwrite(&item, sizeof(unsigned int), 3, fptr) != 3 || fwrite(pack_filenames[i].c_str(), 1, item.namelen, fptr) != item.namelen)
			return false;
		//new_eof+=total_bytesread+item.namelen+(sizeof(unsigned int)*3);
	}
	// This sucks...
	//new_eof-=oldblock-oldsize;
	// Cut through the pack's own handle, flushed first so the moved items are in the file before it is cut: a second handle, as there was on Windows, could fail to open while another program held the file, and then returned true with the handle left in the middle of the pack, where the next add wrote over an item, and with the old tail left in the file, which broke the next open's walk through the items.
	return pack_cut(fptr, new_eof);
}

// The item readers take the streams lock, which open(), add and delete change the items under (see open()).
bool legacy_pack::file_exists(const string& pack_filename) {
	std::lock_guard<std::mutex> g(streams_mutex);
	return pack_items.find(pack_filename) != pack_items.end();
}

unsigned int legacy_pack::get_file_name(int idx, char* buffer, unsigned int size) {
	std::lock_guard<std::mutex> g(streams_mutex);
	if (idx < 0 || idx >= pack_filenames.size())
		return 0;
	if (!buffer || size <= pack_filenames[idx].size())
		return pack_filenames[idx].size() + 1;
	size = pack_filenames[idx].size();
	strncpy(buffer, pack_filenames[idx].c_str(), size);
	buffer[size] = '\0';
	return size;
}
string legacy_pack::get_file_name(int idx) {
	std::lock_guard<std::mutex> g(streams_mutex);
	if (idx < 0 || idx >= pack_filenames.size())
		return "";
	return pack_filenames[idx];
}
// The type of the string arrays list_files() returns, looked up once when the plugin registers its functions. Looked up on every
// call, the lookup ran on the script's thread with no lock while a build on another thread could add template instances to the
// engine's list it walks (NVGT's own lookups take its build lock, see get_array_type(), which a plugin can't reach). Plugins are
// loaded only while the engine is set up, before any script runs, and the declarations registered below made the type.
static asITypeInfo* g_pack_string_array_type = nullptr;
CScriptArray* legacy_pack::list_files() {
	std::lock_guard<std::mutex> g(streams_mutex);
	unsigned int count = pack_filenames.size();
	CScriptArray* array = CScriptArray::Create(g_pack_string_array_type);
	if (!array) return NULL; // As on running out of memory, which the script then sees as a null handle rather than a crash here.
	array->Reserve(count);
	for (int i = 0; i < count; i++)
		array->InsertLast(&pack_filenames[i]);
	return array;
}

unsigned int legacy_pack::get_file_size(const string& pack_filename) {
	std::lock_guard<std::mutex> g(streams_mutex);
	if (pack_items.find(pack_filename) != pack_items.end())
		return pack_items[pack_filename].filesize;
	else
		return 0;
}

unsigned int legacy_pack::get_file_offset(const string& pack_filename) {
	std::lock_guard<std::mutex> g(streams_mutex);
	if (pack_items.find(pack_filename) != pack_items.end())
		return file_offset + pack_items[pack_filename].offset;
	else
		return 0;
}

unsigned int legacy_pack::read_file(const string& pack_filename, unsigned int offset, unsigned char* buffer, unsigned int size, FILE* reader) {
	if (pack_items.find(pack_filename) == pack_items.end()) return 0;
	unsigned int item_size = pack_items[pack_filename].filesize;
	if (offset >= item_size)
		return 0;
	unsigned int bytes_to_read = size;
	if (size > item_size - offset) // not offset + size > item_size, which wrapped for a size near 4 GB and read past the item
		bytes_to_read = item_size - offset;
	if (!buffer)
		return bytes_to_read;
	if (open_mode == PACK_OPEN_MODE_READ && mptr) {
		// A pack shorter than its items say (cut off while it was copied) has less in memory than they claim, and the copy read past
		// the end of the allocation: only what is there, as a read from the file gives.
		uint64_t start = (uint64_t)pack_items[pack_filename].offset + offset;
		if (start >= mptr_size) return 0;
		if (bytes_to_read > mptr_size - start) bytes_to_read = (unsigned int)(mptr_size - start);
		memcpy(buffer, mptr + start, bytes_to_read);
		for (unsigned int i = 0; i < bytes_to_read; i++)
			buffer[i] = pack_char_decrypt(buffer[i], offset + i, pack_items[pack_filename].namelen);
		return bytes_to_read;
	}
	if (!reader)
		reader = fptr;
	if (open_mode != PACK_OPEN_MODE_READ || !reader || pack_items.find(pack_filename) == pack_items.end())
		return 0;
	pack_fseek(reader, file_offset + pack_items[pack_filename].offset + offset, SEEK_SET);
	unsigned int dataread = fread(buffer, 1, bytes_to_read, reader);
	for (unsigned int i = 0; i < dataread; i++)
		buffer[i] = pack_char_decrypt(buffer[i], offset + i, pack_items[pack_filename].namelen);
	return dataread;
}
// Reads from the pack's own file handle under the streams lock, so several threads loading
// sounds at once cannot interleave their seeks and reads on the shared FILE*.
unsigned int legacy_pack::read_file_locked(const string& pack_filename, unsigned int offset, unsigned char* buffer, unsigned int size) {
	std::lock_guard<std::mutex> g(streams_mutex);
	return read_file(pack_filename, offset, buffer, size, NULL);
}
std::string legacy_pack::read_file_string(const string& pack_filename, unsigned int offset, unsigned int size) {
	// Only as much room as can be read (a count of 0xffffffff, "the rest", allocated 4 GB first).
	std::string result(read_file_locked(pack_filename, offset, nullptr, size), '\0');
	if (result.empty()) return result;
	result.resize(read_file_locked(pack_filename, offset, (unsigned char*)&result[0], (unsigned int)result.size()));
	return result;
}

// Function to force the file pointer for the open pack to seek by a relative position either from the beginning or the end of the file. This function should only be used if you are absolutely sure you know what you are doing, incorrect usage will lead to corrupt packs. If offset is negative, seek from the end, else from the beginning.
bool legacy_pack::raw_seek(int offset) {
	std::lock_guard<std::recursive_mutex> sg(script_streams_mutex); // As every call that changes the pack or its handle: see open().
	std::lock_guard<std::mutex> g(streams_mutex); // Not between the seek and read of read_file_locked() on a sound thread.
	if (!fptr)
		return false;
	if (offset < 0)
		return pack_fseek(fptr, offset, SEEK_END) == 0;
	else
		return pack_fseek(fptr, offset, SEEK_SET) == 0; // fseek's 0 is success: this returned false for every seek that worked
}

// Closes an opened stream, basically freeing it's structure of data.
bool legacy_pack::stream_close(pack_stream* stream, bool while_reading) {
	if (stream->reading) {
		stream->close = true;
		std::lock_guard<std::mutex> g(streams_mutex);
		pack_streams.find(stream->stridx) != pack_streams.end()&&pack_streams.erase(stream->stridx);
		return true;
	}
	bool ret;
	{
		std::lock_guard<std::mutex> g(streams_mutex);
		const bool found = pack_streams.erase(stream->stridx) > 0; // Whatever while_reading says: `!while_reading & found && erase()` left the entry of a stream closed while reading in the map, pointing at the stream deleted below.
		ret = found && !while_reading;
	}
	stream->stridx = 0;
	if (stream->reader)
		fclose(stream->reader);
	delete stream;
	Release();
	return ret;
}
// The script's calls find their stream under the streams lock: stream_open() and stream_close() change the map from the threads that
// load and free sounds, and a lookup during that walked it unlocked. Only a stream the script opened: indexes are counted from 0 for
// every stream, the ones sound.stream() and load() open for BASS too, so that a stale or default index closed a playing sound's stream
// under BASS's reads, which then used it freed; another's stream reads as an index not open.
pack_stream* legacy_pack::find_stream(unsigned int idx) {
	std::lock_guard<std::mutex> g(streams_mutex);
	auto it = pack_streams.find(idx);
	return it == pack_streams.end() || !it->second->script ? NULL : it->second;
}
bool legacy_pack::stream_close_script(unsigned int idx) {
	std::lock_guard<std::recursive_mutex> g(script_streams_mutex);
	pack_stream* stream = find_stream(idx);
	if (!stream)
		return false;
	return stream_close(stream);
}

// Creates a pack_stream structure for the given filename at the given offset. Pack streams are simple structures meant to expidite the process of sequentially reading from a file in the pack. Returns 0xffffffff on failure.
pack_stream* legacy_pack::stream_open(const string& pack_filename, unsigned int offset) {
	if (pack_filename == "")
		return NULL;
	pack_item found;
	std::string filename;
	bool in_memory;
	uint64_t serial, pack_offset;
	{
		std::lock_guard<std::mutex> g(streams_mutex); // As the other item readers (see open()); the file is opened after it.
		auto item = pack_items.find(pack_filename);
		if (item == pack_items.end())
			return NULL;
		found = item->second;
		filename = current_filename;
		in_memory = mptr != NULL;
		serial = open_serial.load();
		pack_offset = file_offset;
	}
	pack_stream* s = new pack_stream();
	s->filename = pack_filename;
	s->offset = offset;
	s->filesize = found.filesize;
	s->item_offset = found.offset;
	s->namelen = found.namelen;
	s->read_pos = -1;
	s->open_serial = serial;
	s->file_offset = pack_offset;
	s->reading = false;
	s->close = false;
	if (!in_memory) {
		s->reader = pack_fopen(filename, "rb");
		if (!s->reader) {
			delete s; // was left allocated
			return NULL;
		}
	} else
		s->reader = NULL;
	{
		std::lock_guard<std::mutex> g(streams_mutex);
		pack_streams[next_stream_idx] = s;
		s->stridx = next_stream_idx;
		next_stream_idx += 1;
	}
	AddRef();
	return s;
}
unsigned int legacy_pack::stream_open_script(const string& pack_filename, unsigned int offset) {
	std::lock_guard<std::recursive_mutex> g(script_streams_mutex); // Marked before close() can look for it.
	pack_stream* stream = stream_open(pack_filename, offset);
	if (stream) {
		std::lock_guard<std::mutex> lock(streams_mutex); // As find_stream() reads it.
		stream->script = true;
		return stream->stridx;
	}
	else return 0xffffffff;
}

// Reads bytes from a stream and increments it's offset by the number of bytes read. Returns the number of bytes read on success, 0xffffffff (-1) on failure either do to end of file or invalid stream.
unsigned int legacy_pack::stream_read(pack_stream* stream, unsigned char* buffer, unsigned int size) {
	stream->reading = true;
	unsigned int bytesread = stream_read_fast(stream, buffer, size);
	stream->reading = false;
	bool close = stream->close;
	if (stream->close)
		stream_close(stream);
	if (bytesread == 0xffffffff)
		return 0xffffffff;
	if (!close)
		stream->offset += bytesread;
	return bytesread;
}
// Hot path for BASS file reads: uses the offset/namelen cached at stream_open time (no
// per-read filename hashing) and skips the fseek on sequential reads - each stream owns its
// FILE*, so its position is entirely ours to track. Decryption goes through the regular
// pack_char_decrypt interface so this works with any config.h implementation.
unsigned int legacy_pack::stream_read_fast(pack_stream* stream, unsigned char* buffer, unsigned int size) {
	unsigned int offset = stream->offset;
	if (offset >= stream->filesize)
		return 0;
	unsigned int bytes_to_read = size;
	if (size > stream->filesize - offset) // not offset + size > filesize, which wrapped for a size near 4 GB and read past the item
		bytes_to_read = stream->filesize - offset;
	if (!buffer)
		return bytes_to_read;
	unsigned int dataread = 0;
	if (!stream->reader) { // Made while the pack was in memory.
		// Under the streams lock, which close() frees mptr under: read without it, a close() or open() on another thread while a member streamed from memory freed mptr under this copy. A memory copy is short, so the audio thread waits on it no longer than on another copy.
		std::lock_guard<std::mutex> g(streams_mutex);
		if (open_mode != PACK_OPEN_MODE_READ || !mptr || stream->open_serial != open_serial.load())
			return 0;
		uint64_t start = (uint64_t)stream->item_offset + offset; // only what is in memory, as in read_file()
		if (start >= mptr_size) return 0;
		if (bytes_to_read > mptr_size - start) bytes_to_read = (unsigned int)(mptr_size - start);
		memcpy(buffer, mptr + start, bytes_to_read);
		dataread = bytes_to_read;
	} else {
		// Only ever the stream's own handle: this path runs without the streams lock, while
		// read_file_locked() seeks the pack's shared fptr under it, so borrowing that handle
		// here would let two reads interleave their seeks and return another member's bytes.
		FILE* reader = stream->reader;
		if (open_mode != PACK_OPEN_MODE_READ || stream->open_serial != open_serial.load()) // Reopened, file_offset is the new file's.
			return 0;
		int64_t want = (int64_t)(stream->file_offset + stream->item_offset + offset); // The offset of the pack the stream was opened in, as its handle is that pack's: read from the pack, an open() between the check above and here gave the new file's.
		if (stream->read_pos != want)
			pack_fseek(reader, want, SEEK_SET);
		dataread = fread(buffer, 1, bytes_to_read, reader);
		stream->read_pos = want + (int64_t)dataread;
	}
	for (unsigned int i = 0; i < dataread; i++)
		buffer[i] = pack_char_decrypt(buffer[i], offset + i, stream->namelen);
	return dataread;
}
unsigned int legacy_pack::stream_read_script(unsigned int idx, unsigned char* buffer, unsigned int size) {
	std::lock_guard<std::recursive_mutex> g(script_streams_mutex);
	pack_stream* stream = find_stream(idx);
	if (!stream)
		return 0xffffffff;
	return stream_read(stream, buffer, size);
}
std::string legacy_pack::stream_read_string(unsigned int idx, unsigned int size) {
	std::lock_guard<std::recursive_mutex> g(script_streams_mutex);
	pack_stream* stream = find_stream(idx);
	if (!stream)
		return ""; // nothing for a stream that isn't open
	// Only as much room as is left in the stream (a count of 0xffffffff, "the rest", allocated 4 GB first).
	unsigned int left = stream->offset < stream->filesize ? stream->filesize - stream->offset : 0;
	std::string result(size < left ? size : left, '\0');
	unsigned int actual_size = stream_read(stream, (unsigned char*)result.data(), (unsigned int)result.size());
	result.resize(actual_size == 0xffffffff ? 0 : actual_size); // only what was read
	return result;
}

// Seeks within a stream. We're using the exact same argument convention actually as fseek here, origin means the same thing. In this case though, we return true on success, not 0.
// The offset is relative to the origin and can be negative, as fseek's is. It was unsigned: SEEK_END, which needs a negative offset,
// never succeeded, and SEEK_CUR couldn't go back. The position reached must be within the item, as before.
bool legacy_pack::stream_seek(pack_stream* stream, long long offset, int origin) {
	long long base;
	if (origin == SEEK_SET)
		base = 0;
	else if (origin == SEEK_CUR)
		base = stream->offset;
	else if (origin == SEEK_END)
		base = stream->filesize;
	else
		return false;
	long long target = base + offset;
	if (target < 0 || target >= (long long)stream->filesize)
		return false;
	stream->offset = (unsigned int)target;
	if (!mptr && stream->reader)
		stream->read_pos = -1; // The next read repositions itself (the old fseek here missed item_offset anyway).
	return true;
}
bool legacy_pack::stream_seek_script(unsigned int idx, int offset, int origin) {
	std::lock_guard<std::recursive_mutex> g(script_streams_mutex);
	pack_stream* stream = find_stream(idx);
	if (!stream)
		return false;
	// In 32-bit unsigned arithmetic, as a script's seeks always were: SEEK_SET takes any offset below the item's size, past 2 GB too, and a SEEK_CUR move wraps, so that one whose wrapped target lies inside the item lands there (signed, as stream_seek() takes it for BASS, both were refused in items over 2 GB). SEEK_END with a negative offset reaches back from the end.
	unsigned int base;
	if (origin == SEEK_SET)
		base = 0;
	else if (origin == SEEK_CUR)
		base = stream->offset;
	else if (origin == SEEK_END)
		base = stream->filesize;
	else
		return false;
	const unsigned int target = base + (unsigned int)offset;
	return target < stream->filesize && stream_seek(stream, (long long)target, SEEK_SET);
}

bool pack_set_global_identifier(const std::string& identifier) {
	if (identifier == "") return false;
	std::lock_guard<std::mutex> g(g_pack_ident_mutex);
	g_pack_ident = identifier;
	return true; // Further validation will be performed in legacy_pack::set_pack_identifier.
}

legacy_pack* ScriptPack_Factory() {
	return new legacy_pack();
}

int packmode1 = PACK_OPEN_MODE_NONE, packmode2 = PACK_OPEN_MODE_APPEND, packmode3 = PACK_OPEN_MODE_CREATE, packmode4 = PACK_OPEN_MODE_READ;
// stream_seek is a uint in the script; the C++ returns a bool, of whose register the script would read 4 bytes.
static unsigned int pack_stream_seek(legacy_pack* pack, unsigned int idx, int offset, int origin) {
	return pack->stream_seek_script(idx, offset, origin) ? 1 : 0;
}
void RegisterScriptLegacyPack(asIScriptEngine* engine) {
	// engine->SetDefaultNamespace("legacy");
	engine->RegisterGlobalProperty(_O("const int PACK_OPEN_MODE_NONE"), &packmode1);
	engine->RegisterGlobalProperty(_O("const int PACK_OPEN_MODE_APPEND"), &packmode2);
	engine->RegisterGlobalProperty(_O("const int PACK_OPEN_MODE_CREATE"), &packmode3);
	engine->RegisterGlobalProperty(_O("const int PACK_OPEN_MODE_READ"), &packmode4);
	engine->RegisterGlobalFunction(_O("string get_pack_global_identifier() property"), asFUNCTION(get_pack_global_identifier), asCALL_CDECL); // Read through its lock, read-only as the const property it was.
	engine->RegisterGlobalFunction(_O("bool pack_set_global_identifier(const string&in)"), asFUNCTION(pack_set_global_identifier), asCALL_CDECL);
	engine->RegisterObjectType(_O("pack"), 0, asOBJ_REF);
	engine->RegisterObjectBehaviour(_O("pack"), asBEHAVE_FACTORY, _O("pack @p()"), asFUNCTION(ScriptPack_Factory), asCALL_CDECL);
	engine->RegisterObjectBehaviour(_O("pack"), asBEHAVE_ADDREF, _O("void f()"), asMETHOD(legacy_pack, AddRef), asCALL_THISCALL);
	engine->RegisterObjectBehaviour(_O("pack"), asBEHAVE_RELEASE, _O("void f()"), asMETHOD(legacy_pack, Release), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool set_pack_identifier(const string&in)"), asMETHOD(legacy_pack, set_pack_identifier), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool open(const string &in, uint = PACK_OPEN_MODE_READ, bool = false)"), asMETHOD(legacy_pack, open), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool close()"), asMETHOD(legacy_pack, close), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool add_file(const string &in disc_filename, const string& in pack_filename, bool allow_replace = false)"), asMETHOD(legacy_pack, add_file), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool add_memory(const string &in pack_filename, const string& in data, bool allow_replace = false)"), asMETHODPR(legacy_pack, add_memory, (const string&, const string&, bool), bool), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool delete_file(const string &in pack_filename)"), asMETHOD(legacy_pack, delete_file), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool file_exists(const string &in pack_filename) const"), asMETHOD(legacy_pack, file_exists), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("string get_file_name(int index) const"), asMETHODPR(legacy_pack, get_file_name, (int), string), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("string[]@ list_files() const"), asMETHODPR(legacy_pack, list_files, (), CScriptArray*), asCALL_THISCALL);
	g_pack_string_array_type = engine->GetTypeInfoByDecl("array<string>");
	engine->RegisterObjectMethod(_O("pack"), _O("uint get_file_size(const string &in pack_filename) const"), asMETHOD(legacy_pack, get_file_size), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("uint get_file_offset(const string &in pack_filename) const"), asMETHOD(legacy_pack, get_file_offset), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("string read_file(const string &in pack_filename, uint offset_in_file, uint read_byte_count) const"), asMETHOD(legacy_pack, read_file_string), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool raw_seek(int offset)"), asMETHOD(legacy_pack, raw_seek), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool stream_close(uint index)"), asMETHOD(legacy_pack, stream_close_script), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("uint stream_open(const string &in pack_filename, uint offset_in_file) const"), asMETHOD(legacy_pack, stream_open_script), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("string stream_read(uint index, uint read_byte_count) const"), asMETHOD(legacy_pack, stream_read_string), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("uint stream_pos(uint index) const"), asMETHOD(legacy_pack, stream_pos_script), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("uint stream_seek(uint index, int offset, int origin) const"), asFUNCTION(pack_stream_seek), asCALL_CDECL_OBJFIRST);
	engine->RegisterObjectMethod(_O("pack"), _O("uint stream_size(uint index) const"), asMETHOD(legacy_pack, stream_size_script), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("bool get_active() const property"), asMETHOD(legacy_pack, is_active), asCALL_THISCALL);
	engine->RegisterObjectMethod(_O("pack"), _O("uint get_size() const property"), asMETHOD(legacy_pack, size), asCALL_THISCALL);
	// engine->SetDefaultNamespace("");
}
