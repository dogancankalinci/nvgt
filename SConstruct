# Build script for NVGT using the scons build system.
# NVGT - NonVisual Gaming Toolkit (https://nvgt.dev)
# Copyright (c) 2022-2026 Sam Tupy
# license: zlib

import os, multiprocessing, re, shutil, subprocess

Help("""
	Available custom build switches for NVGT:
		copylibs=0 or 1 (default 1): Copy shared libraries to release/lib after building?
		debug=0 or 1 (default 0): Include debug symbols in the resulting binaries?
		deps=build, download, or unmanaged (default download): How to fetch dependencies required to build NVGT? build = use vcpkg to build from source, download = download prebuilt binaries from nvgt.dev if newer than existing, unmanaged = assume dependencies are in place.
		deps_path=path: Optional location where dependencies are stored? Defaults to a folder named after the platform in the repository root.
		no_upx=0 or 1 (default 1): Disable UPX stubs?
		no_plugins=0 or 1 (default 0): Disable the plugin system entirely?
		no_shared_plugins=0 or 1 (default 0): Only compile plugins statically?
		no_stubs=0 or 1 (default 0): Disable compilation of all stubs?
		no_user=0 or 1 (default 0): Pretend that the user directory doesn't exist?
		no_<plugname>_plugin=1: Disable a plugin by name.
		static_<plugname>_plugin=1: Cause the given plugin to be linked statically if possible.
		stub_obfuscation=0 or 1 (default 0): Obfuscate some Angelscript function registration strings in the resulting stubs? Could make them bigger.
		warnings (0 or 1, default 0): enable compiler warnings?
		warnings_as_errors (0 or 1, default 0): treat compiler warnings as errors?
	You can also run scons install (for now only on windows) to install the build into C:/nvgt. STILL WIP!
	Note that custom switches or targets may be added by any plugin SConscript and may not be documented here.
""")

# setup
if ARGUMENTS.get("target", "") == "android":
	env = Environment(tools=['mingw'])
else:
	env = Environment()
# Prevent scons from wiping out the environment for certain tools, e.g. scan-build
env["CC"] = os.getenv("CC") or env["CC"]
env["CXX"] = os.getenv("CXX") or env["CXX"]
env["ENV"].update(x for x in os.environ.items() if x[0].startswith("CCC_"))
Decider('content-timestamp')
env.Alias("install", "c:/nvgt")
SConscript("build/upx_sconscript.py", exports = ["env"])
SConscript("build/version_sconscript.py", exports = ["env"])
env.SetOption("num_jobs", multiprocessing.cpu_count())
SConscript("build/osdev_sconscript.py", exports = ["env"])
SConscript("vcpkg/_SConscript", exports = ["env"])
if ARGUMENTS.get("debug", "0") == "1":
	env.Tool('compilation_db')
	cdb = env.CompilationDatabase()
	Alias('cdb', cdb)

# Platform setup and system libraries
common_libs = ["PocoJSON", "PocoNet", "PocoNetSSL", "PocoUtil", "PocoXML", "PocoCrypto", "PocoFoundation", "expat", "angelscript", "SDL3_ttf", "freetype", "bz2", "enet", "Jolt", "ssl", "crypto", "utf8proc", "pcre2-8", "vorbisfile", "vorbisenc", "vorbis", "ogg", "opusfile", "opusenc", "opus", "tinyexpr", "tiny-aes-c", "ffi"]
if env["NVGT_TARGET"] == "windows":
	# HTTPS uses Windows' own TLS rather than OpenSSL, see vcpkg/triplets/x64-windows.cmake. OpenSSL itself stays on the list for
	# the iOS signer in src/bundling.cpp, which only the compiler needs: the stubs link it only if they reference it.
	common_libs = [l for l in common_libs if l not in ("PocoNetSSL", "PocoCrypto")] + ["PocoNetSSLWin"]
	deb_rel_flags = ["/MTd", "/Od", "/Z7"] if ARGUMENTS.get("debug", "0") == "1" else ["/MT", "/O2", "/Gw"]
	env.Append(CCFLAGS = ["/EHsc", "/J", "/utf-8", "/Gy", "/std:c++20", "/GF", "/Zc:inline", "/bigobj", "/permissive-", "/W3" if ARGUMENTS.get("warnings", "0") == "1" else "", "/WX" if ARGUMENTS.get("warnings_as_errors", "0") == "1" else ""] + deb_rel_flags)
	env.Append(LINKFLAGS = ["/NOEXP", "/NOIMPLIB"], no_import_lib = 1)
	env.Append(LIBS = ["Kernel32", "User32", "imm32", "OneCoreUAP", "dinput8", "dxguid", "gdi32", "winspool", "shell32", "iphlpapi", "ole32", "oleaut32", "delayimp", "uuid", "comdlg32", "advapi32", "netapi32", "secur32", "winmm", "version", "crypt32", "bcrypt", "normaliz", "wldap32", "ws2_32", "ntdll", "wbemuuid"])
	env.Append(CPPDEFINES = ["NVGT_NO_IAP"])
else:
	env.Append(CXXFLAGS = ["-fms-extensions", "-std=c++20", "-fpermissive", "-O0" if ARGUMENTS.get("debug", 0) == "1" else "-O3", "-Wno-narrowing", "-Wno-int-to-pointer-cast", "-Wno-delete-incomplete", "-Wno-unused-result", "-g" if ARGUMENTS.get("debug", 0) == "1" else "", "-Wall" if ARGUMENTS.get("warnings", "0") == "1" else "", "-Wextra" if ARGUMENTS.get("warnings", "0") == "1" else "", "-Werror" if ARGUMENTS.get("warnings_as_errors", "0") == "1" else ""], LIBS = ["m"])
if env["NVGT_TARGET"] == "macos":
	# homebrew paths and other libraries/flags for MacOS
	env.Append(CCFLAGS = ["-mmacosx-version-min=12.0", "-arch", "arm64", "-arch", "x86_64"], LINKFLAGS = ["-arch", "arm64", "-arch", "x86_64"])
	env["FRAMEWORKPREFIX"] = "-weak_framework"
elif env["NVGT_TARGET"] == "ios":
	import subprocess
	env["ENV"]["SDKROOT"] = subprocess.check_output(["xcrun", "-sdk", "iphoneos", "--show-sdk-path"]).decode().strip()
	# The deployment target belongs here, before plugin_env is cloned below, so plugin objects and dylibs carry the same
	# minimum OS as the stubs that load them instead of defaulting to whatever SDK the build machine has.
	env.Append(CCFLAGS = ["-arch", "arm64", "-xobjective-c++", "-miphoneos-version-min=16.0"], LINKFLAGS = ["-arch", "arm64", "-miphoneos-version-min=16.0"])
	env["FRAMEWORKPREFIX"] = "-weak_framework"
elif env["NVGT_TARGET"] == "linux":
	# enable the gold linker, drop unused functions and data, strip the resulting binaries, and add /usr/local/lib to the libpath because it seems we aren't finding libraries unless we do manually.
	env.Append(CPPPATH = ["lindev/include", "/usr/local/include"], LIBPATH = ["lindev/lib", "/usr/local/lib", "/usr/lib/x86_64-linux-gnu"], CCFLAGS = ["-ffunction-sections", "-fdata-sections"], LINKFLAGS = ["-fuse-ld=gold", "-Wl,--gc-sections", "-g" if ARGUMENTS.get("debug", 0) == "1" else "-s"])
	env.Append(CPPDEFINES = ["NVGT_NO_IAP"])
elif env["NVGT_TARGET"] == "android":
	SConscript("build/android_sconscript.py", exports = ["env"])
	env.Append(LIBS = common_libs + ["z", "GLESv1_CM", "GLESv2", "OpenSLES", "log", "android"])
env.Append(CPPDEFINES = ["POCO_STATIC", "POCO_NO_AUTOMATIC_LIBS", "PRISM_STATIC", "DEBUG" if ARGUMENTS.get("debug", "0") == "1" else "NDEBUG", "UNICODE"])
env.Append(CPPPATH = ["#ASAddon/include", "#dep"], LIBPATH = ["#build/lib"])
# Output directory for NVGT's own static libs (deps, ASAddon, per-plugin). The android build overrides this per ABI so the
# plugin static libs from each ABI's SConscript pass don't collide on one hardcoded path.
env["NVGT_LIB_DIR"] = "#build/lib"
env["PLUGIN_DEST_DIR"] = "#release/lib_android/arm64-v8a" if env["NVGT_TARGET"] == "android" else "#release/lib"

# plugins
static_plugins = []
static_plugins_object = None
plugin_env = env.Clone()
all_plugin_scripts = Glob("plugin/*/_SConscript") + Glob("plugin/*/SConscript") + Glob("extra/plugin/integrated/*/_SConscript") + Glob("extra/plugin/integrated/*/SConscript")
def plugin_identity(script):
	"""Returns (folder, load name, entry symbol suffix) of a plugin by reading its SConscript, without running it.
	A plugin is loaded by the name of its shared library (#pragma plugin nvgt_curl) while its static entry point is
	named after the NVGT_PLUGIN_STATIC define (nvgt_plugin_nvgt_curl), and neither has to match the folder
	(extra/plugin/integrated/curl). Registering by folder name, as this file used to, made every static build of
	the extra plugins fail to link, and would have registered them under names no script ever asks for."""
	folder = str(script).split(os.path.sep)[-2]
	try:
		with open(str(script), "r", encoding = "utf-8", errors = "replace") as f: text = f.read()
	except OSError: text = ""
	m = re.search(r'\(\s*"NVGT_PLUGIN_STATIC"\s*,\s*"([A-Za-z0-9_]+)"\s*\)', text)
	symbol = m.group(1) if m else folder
	m = re.search(r'PLUGIN_DEST_DIR"\]\s*\+\s*"/([A-Za-z0-9_]+)"', text)
	load_name = m.group(1) if m else symbol
	return folder, load_name, symbol
plugin_identities = {} # folder -> (load name, entry symbol suffix)
for s in all_plugin_scripts:
	folder, load_name, symbol = plugin_identity(s)
	plugin_identities[folder] = (load_name, symbol)
plugin_shared_deps = {} # folder -> redistributable shared libraries a statically embedded plugin still needs at runtime (bass for legacy_sound, git2 for git2nvgt)
def plugin_folder(name):
	"""user/static_plugins and the static_<name>_plugin switches accept either a plugin's folder or its load name."""
	for folder, (load_name, symbol) in plugin_identities.items():
		if name in (folder, load_name): return folder
	return name
def static_plugin_requested(folder):
	load_name = plugin_identities.get(folder, (folder, folder))[0]
	return ARGUMENTS.get(f"static_{folder}_plugin", "0") == "1" or ARGUMENTS.get(f"static_{load_name}_plugin", "0") == "1"
def write_static_plugins_source(path, folders):
	"""Generates the translation unit registering every statically embedded plugin. The load name is decoupled from
	the entry symbol (see plugin_identity), and a marker string names the shared libraries the plugin still depends
	on, so the bundler can learn them by scanning a stub that carries the plugin (see src/bundling.cpp)."""
	with open(path, "w") as f:
		f.write("#define NVGT_LOAD_STATIC_PLUGINS\n#include <nvgt_plugin.h>\n")
		for folder in folders:
			load_name, symbol = plugin_identities.get(folder, (folder, folder))
			deps = ",".join(plugin_shared_deps.get(folder, []))
			f.write(f"extern bool nvgt_plugin_{symbol}(nvgt_plugin_shared*);\n")
			f.write(f"extern int nvgt_plugin_version_{symbol}();\n")
			f.write(f'static_plugin_loader nvgt_plugin_static_{symbol}("{load_name}", &nvgt_plugin_{symbol}, &nvgt_plugin_version_{symbol}, "nvgt_static_plugin_libs:{load_name}={deps}");\n')
def split_plugin_link_list(plug):
	"""A plugin SConscript returns its static archive(s) followed by plain names of shared libraries to link."""
	nodes, names = [], []
	for item in Flatten(plug):
		if isinstance(item, str): names.append(item)
		else: nodes.append(item)
	return nodes, names
def windows_import_dll_name(target_env, name):
	"""The DLL an import library binds to, spelled the way the linker sees it (bass_fx.lib imports BASS_FX.dll);
	/delayload only matches that exact spelling."""
	for d in target_env["LIBPATH"]:
		p = os.path.join(target_env.Dir(d).abspath, name + ".lib")
		if not os.path.isfile(p): continue
		with open(p, "rb") as f: data = f.read()
		for m in re.finditer(rb"[A-Za-z0-9_.\-]+\.dll", data):
			found = m.group(0).decode("ascii", "replace")
			if found.lower() == (name + ".dll").lower(): return found
	return name + ".dll"
def ios_xcframework_slice(target_env, name):
	"""Path of the device slice inside <iosdev>/lib/<name>.xcframework, or None when <name> is not an xcframework.
	un4seen ships BASS for iOS only as dynamic frameworks packaged this way."""
	# Absolute on purpose: this runs from inside plugin SConscripts, which SCons executes with the working directory
	# moved into each plugin's variant dir, and the linker receives the path as-is through -F.
	base = os.path.join(target_env.Dir("#").abspath, target_env["NVGT_OSDEV_PATH"], "lib", name + ".xcframework")
	if not os.path.isdir(base): return None
	for entry in sorted(os.listdir(base)):
		if entry.startswith("ios-") and "simulator" not in entry and os.path.isdir(os.path.join(base, entry, name + ".framework")): return os.path.join(base, entry)
	return None
IOS_PLUGIN_FRAMEWORKS = ["Accelerate", "AudioToolbox", "AVFoundation", "CoreAudio", "CoreFoundation", "Foundation", "Security", "SystemConfiguration"]
# What a plugin dylib must add to resolve a static archive it links on iOS (the engine's own link line already carries
# these): Steam Audio needs libmysofa and pffft, and libmysofa in turn needs zlib.
IOS_STATIC_DEPS = {"phonon": ["mysofa", "pffft", "z"]}
# Archives every iOS plugin dylib gets: Poco's optional regex and compression paths resolve against them if a plugin
# happens to pull them in, and an archive nothing references costs nothing.
IOS_PLUGIN_COMMON_LIBS = ["z", "pcre2-8"]
def ios_redist_dylib(target_env, name):
	"""Path of <iosdev>/lib/lib<name>.dylib when a redistributable is built as a plain dylib for iOS (libgit2), else None."""
	p = os.path.join(target_env.Dir("#").abspath, target_env["NVGT_OSDEV_PATH"], "lib", "lib" + name + ".dylib")
	return p if os.path.isfile(p) else None
def ios_framework_version():
	"""CFBundleShortVersionString for the frameworks below: Apple accepts up to three dot-separated integers, so the
	pre-release suffix of NVGT's version (0.90.0-dev) is dropped."""
	try: m = re.match(r"\d+(\.\d+){0,2}", open("version").read().strip())
	except OSError: m = None
	return m.group(0) if m else "1.0"
_ios_toolchain_keys = None
def ios_toolchain_plist_keys():
	"""The build-environment keys Xcode stamps into every bundle it produces (DTXcode, DTSDKName, BuildMachineOSBuild, ...),
	read from the Xcode this build actually runs under, the way un4seen's BASS frameworks carry them. Omitted, rather than
	invented, when the tools are not available (a dry run on another host)."""
	global _ios_toolchain_keys
	if _ios_toolchain_keys is not None: return _ios_toolchain_keys
	keys = {}
	def run(*cmd): return subprocess.check_output(list(cmd), stderr = subprocess.DEVNULL).decode().strip()
	try:
		xcode = run("xcodebuild", "-version").splitlines() # "Xcode 26.6" / "Build version 17F42"
		parts = (xcode[0].split()[1].split(".") + ["0", "0"])[:3]
		keys["DTXcode"] = f"{int(parts[0]):02d}{int(parts[1])}{int(parts[2])}" # Xcode 26.6 -> 2660, the convention Xcode itself uses
		keys["DTXcodeBuild"] = xcode[1].split()[-1]
		sdk_version, sdk_build = run("xcrun", "--sdk", "iphoneos", "--show-sdk-version"), run("xcrun", "--sdk", "iphoneos", "--show-sdk-build-version")
		keys.update({"DTCompiler": "com.apple.compilers.llvm.clang.1_0", "DTPlatformName": "iphoneos", "DTPlatformVersion": sdk_version, "DTPlatformBuild": sdk_build, "DTSDKName": "iphoneos" + sdk_version, "DTSDKBuild": sdk_build, "BuildMachineOSBuild": run("sw_vers", "-buildVersion")})
	except Exception: keys = {}
	_ios_toolchain_keys = keys
	return keys
def ios_framework_info_plist(name, identifier):
	toolchain = "".join(f"\t<key>{k}</key>\n\t<string>{v}</string>\n" for k, v in sorted(ios_toolchain_plist_keys().items()))
	return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>{name}</string>
	<key>CFBundleIdentifier</key>
	<string>{identifier}</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>{name}</string>
	<key>CFBundlePackageType</key>
	<string>FMWK</string>
	<key>CFBundleShortVersionString</key>
	<string>{ios_framework_version()}</string>
	<key>CFBundleSupportedPlatforms</key>
	<array>
		<string>iPhoneOS</string>
	</array>
	<key>CFBundleVersion</key>
	<string>{ios_framework_version()}</string>
{toolchain}	<key>MinimumOSVersion</key>
	<string>16.0</string>
	<key>UIDeviceFamily</key>
	<array>
		<integer>1</integer>
		<integer>2</integer>
	</array>
</dict>
</plist>
"""
def ios_framework(target_env, name, binary, identifier):
	"""Wraps an iOS dylib as release/lib_ios/<name>.framework (the binary plus an Info.plist). iOS accepts third-party
	dynamic code only as framework bundles, never as loose dylibs (Apple, "Placing content in a bundle"; App Store
	Connect rejects a bare dylib with ITMS-90171), so this is the form the bundler embeds. The binary must already carry
	@rpath/<name>.framework/<name> as its install name, which is how everything below links it."""
	fwdir = f"#release/lib_ios/{name}.framework"
	def wrap(target, source, env):
		shutil.copyfile(str(source[0]), str(target[0]))
		os.chmod(str(target[0]), 0o755)
		with open(str(target[1]), "w") as f: f.write(ios_framework_info_plist(name, identifier))
	return target_env.Command([f"{fwdir}/{name}", f"{fwdir}/Info.plist"], binary, Action(wrap, f"Wrapping {name} as an iOS framework"))
def ios_bundle_identifier(prefix, name):
	# A bundle identifier may only contain letters, digits, hyphens and periods.
	return prefix + "." + re.sub(r"[^A-Za-z0-9.-]", "-", name)
def link_static_plugin(target_env, folder, plug):
	"""Links a statically embedded plugin into nvgt and the stubs. The archive is linked as usual; the shared
	libraries it depends on are made lazy or weak wherever the platform allows, so that a stub carrying the plugin
	still starts a game that never loads it and, on Windows, so that the DLLs can live in lib/ like every other
	shared library (an ordinary import is resolved by the loader before SetDllDirectory ever runs)."""
	nodes, names = split_plugin_link_list(plug)
	plugin_shared_deps[folder] = [n for n in names if n in target_env["NVGT_OSDEV_REDIST_LIBS"]]
	target_env.Append(LIBS = nodes)
	for name in names:
		redist = name in target_env["NVGT_OSDEV_REDIST_LIBS"]
		if target_env["NVGT_TARGET"] == "windows" and redist:
			target_env.Append(LIBS = [name], LINKFLAGS = ["/delayload:" + windows_import_dll_name(target_env, name)])
		elif target_env["NVGT_TARGET"] == "macos" and redist:
			target_env.Append(LINKFLAGS = ["-weak-l" + name])
		elif target_env["NVGT_TARGET"] == "ios" and ios_xcframework_slice(target_env, name):
			# SCons' applelink always emits -framework whatever FRAMEWORKPREFIX says, so the weak form goes through LINKFLAGS.
			target_env.Append(FRAMEWORKPATH = [ios_xcframework_slice(target_env, name)], LINKFLAGS = ["-weak_framework", name])
		elif target_env["NVGT_TARGET"] == "ios" and ios_redist_dylib(target_env, name):
			target_env.Append(LINKFLAGS = ["-weak-l" + name])
		else:
			target_env.Append(LIBS = [name])
def ios_plugin_env(base_env):
	"""Environment the plugin SConscripts (some in the read-only extra submodule) run with on iOS. As with
	android_plugin_env below, every difference is applied by wrapping builders rather than by editing a plugin:
	plugins are plain C/C++ so the engine's -xobjective-c++ is dropped (sqlite3.c is not valid Objective-C++);
	x86-only flags a SConscript adds unconditionally are stripped (clang refuses -mavx for arm64-apple-ios); GNU ld
	spellings from the linux branches are translated; static archives go to build/lib_ios so a macOS build in the
	same tree is left alone; and dynamic plugins become @rpath dylibs that find their frameworks beside themselves."""
	pe = base_env.Clone()
	pe["CPPDEFINES"] = list(pe["CPPDEFINES"])
	pe["CCFLAGS"] = [f for f in pe["CCFLAGS"] if f != "-xobjective-c++"]
	pe["PLUGIN_DEST_DIR"] = "#build/lib_ios/dylibs" # the raw dylib; only its framework form (see shlib below) reaches release/lib_ios
	libdir = "#build/lib_ios"
	banned_ccflags = {"-mavx", "-maes"}
	def without_banned(environment, kw):
		# Always freeze CCFLAGS as they are at the call: SCons substitutes variables when a target is built, so flags a
		# SConscript appends after creating its objects (sqlite adds -mavx after compiling scriptarray) would otherwise
		# still reach them.
		if "CCFLAGS" not in kw: kw = dict(kw, CCFLAGS = [f for f in environment["CCFLAGS"] if f not in banned_ccflags])
		return kw
	orig_static = pe["BUILDERS"]["StaticLibrary"]
	def static_redir(environment, target, source, *a, **kw):
		if isinstance(target, str): target = target.replace("#build/lib/", libdir + "/")
		return orig_static(environment, target, source, *a, **without_banned(environment, kw))
	pe.AddMethod(static_redir, "StaticLibrary")
	for bname in ("SharedObject", "Object", "StaticObject"):
		def make(orig):
			def obj_redir(environment, target, source = None, *a, **kw):
				kw = without_banned(environment, kw)
				if source is None: source, target = target, None
				if target is not None: return orig(environment, target, source, *a, **kw)
				# implicit target: name it after the source so #-rooted sources (extra/plugin/dep/...) are built inside this
				# plugin's variant dir rather than beside the source, where the macOS build of the same tree keeps its own.
				out = []
				for s in (source if isinstance(source, list) else [source]): out += orig(environment, os.path.splitext(os.path.basename(str(s)))[0], s, *a, **kw)
				return out
			return obj_redir
		pe.AddMethod(make(pe["BUILDERS"][bname]), bname)
	orig_shlib = pe["BUILDERS"]["SharedLibrary"]
	def shlib(environment, target, source, *a, **kw):
		kw = without_banned(environment, kw) # sources handed straight to the builder are compiled with the environment's own flags
		srcs = []
		for s in (source if isinstance(source, list) else [source]):
			ss = str(s)
			if isinstance(s, str) and ss.startswith("#") and ss.rsplit(".", 1)[-1].lower() in ("c", "cpp", "cc", "cxx", "mm"): srcs += environment.SharedObject(os.path.splitext(os.path.basename(ss))[0], s)
			else: srcs.append(s)
		libs, frameworkpath = [], list(kw.get("FRAMEWORKPATH", environment.get("FRAMEWORKPATH", [])))
		# A LINKFLAGS keyword replaces the environment's flags outright, which would drop -arch and the deployment target
		# (the linux-style branches pass only --no-undefined); merge instead, translating that GNU ld flag on the way.
		linkflags = list(environment["LINKFLAGS"]) + [f for f in kw.get("LINKFLAGS", []) if f not in environment["LINKFLAGS"]]
		linkflags = [f for f in linkflags if f != "-Wl,--no-undefined"]
		for l in kw.get("LIBS", environment["LIBS"]):
			if isinstance(l, str) and l.startswith(":lib") and l.endswith(".a"): l = l[4:-2] # -l:libx.a is a GNU ld spelling
			if isinstance(l, str) and ios_xcframework_slice(environment, l):
				frameworkpath.append(ios_xcframework_slice(environment, l))
				linkflags += ["-framework", l]
			else:
				libs.append(l)
				if isinstance(l, str): libs += [d for d in IOS_STATIC_DEPS.get(l, []) if d not in libs]
		libs += [d for d in IOS_PLUGIN_COMMON_LIBS if d not in libs]
		name = os.path.basename(str(target))
		linkflags += ["-install_name", f"@rpath/{name}.framework/{name}", "-Wl,-rpath,@loader_path", "-Wl,-undefined,error"]
		given = kw.get("FRAMEWORKS", environment.get("FRAMEWORKS", []))
		frameworks = list(given) + [f for f in IOS_PLUGIN_FRAMEWORKS if f not in given]
		kw = dict(kw, LIBS = libs, LINKFLAGS = linkflags, FRAMEWORKPATH = frameworkpath, FRAMEWORKS = frameworks)
		lib = orig_shlib(environment, target, srcs, *a, **kw)
		return lib + ios_framework(environment, name, lib[0], ios_bundle_identifier("dev.nvgt.plugin", name))
	pe.AddMethod(shlib, "SharedLibrary")
	return pe
if  ARGUMENTS.get("no_plugins", "0") == "0":
	try:
		# First, read the list of static plugins we wish to link if available.
		with open(os.path.join("user", "static_plugins"), "r") as f:
			lines = f.readlines()
			for l in lines:
				if not l.strip() or l.startswith("#"): continue
				static_plugins.append(plugin_folder(l.strip()))
	except FileNotFoundError: pass
	# plugin_env is cloned above (before these defines diverge). Normalise CPPDEFINES to a plain list here: SCons keeps it as
	# a deque after Append, and some plugin SConscripts (e.g. sqlite) do `env["CPPDEFINES"] + [...]`, which throws
	# "can only concatenate deque (not list) to deque".
	env["CPPDEFINES"] = list(env["CPPDEFINES"])
	plugin_env["CPPDEFINES"] = list(plugin_env["CPPDEFINES"])
	if env["NVGT_TARGET"] == "android":
		plugin_env.Append(CXXFLAGS = ["-fPIC"])
		plugin_env["SHLIBPREFIX"] = "lib" # see android_plugin_env below for why the prefix matters on Android
	elif env["NVGT_TARGET"] == "ios": plugin_env = ios_plugin_env(plugin_env)
	# Then loop through all known plugins and build them.
	# Android skips the top-level (arm64/base-env) plugin build entirely: each plugin must be compiled per ABI against its
	# own droidev/<abi> headers, which the android build loop does separately. Building them here with the base env would
	# fail (there is no flat droidev/include once deps are laid out per-ABI) and produce arm64-only libs anyway.
	plugin_scripts = [] if env["NVGT_TARGET"] == "android" else all_plugin_scripts
	for s in plugin_scripts:
		plugname = str(s).split(os.path.sep)[-2]
		if ARGUMENTS.get(f"no_{plugname}_plugin", "0") == "1": continue
		if static_plugin_requested(plugname) and not plugname in static_plugins: static_plugins.append(plugname)
		# Build the plugin.
		# A list of static libraries NVGT should link with is returned if the plugin generates any.
		plug = SConscript(s, variant_dir = f"build/obj_plugin{'_ios' if env['NVGT_TARGET'] == 'ios' else ''}/{plugname}", duplicate = 0, exports = {"env": plugin_env, "nvgt_env": env})
		if not plug: continue
		# A plugin registers itself under the name of its static library, which can differ from its directory (plugin/phonon
		# builds nvgt_phonon), so it is linked statically when either is listed.
		static_name = next((os.path.splitext(n.name)[0] for n in Flatten([plug]) if not isinstance(n, str)), plugname)
		if env["NVGT_TARGET"] != "windows" and static_name.startswith("lib"): static_name = static_name[3:]
		if plugname in static_plugins or static_name in static_plugins:
			link_static_plugin(env, static_name, plug)
			static_plugins = [static_name if p in (plugname, static_name) else p for p in static_plugins]
			static_plugins = list(dict.fromkeys(static_plugins))
	# Finally generate nvgt_plugins.cpp, in this checkout: in the system's temporary directory, where it was, every checkout shared it and its
	# object, and one linked the object another had built for other plugins.
	static_plugins_path = os.path.join(Dir("#build").abspath, "nvgt_plugins")
	if len(static_plugins) > 0:
		write_static_plugins_source(static_plugins_path + ".cpp", static_plugins)
		# The android build never links this base-env object; it compiles its own per-ABI copies instead (see android_static_plugins).
		if env["NVGT_TARGET"] != "android": static_plugins_object = env.Object(static_plugins_path, static_plugins_path + ".cpp", CPPPATH = env["CPPPATH"] + ["#src"])

# Project libraries
# Android does not use NVGT's own prebuilt static libs (deps/ASAddon) or the shared libpath here — its build loop compiles
# those sources directly per ABI and replaces LIBS/LIBPATH with a clean per-ABI set. Everyone else links them as usual.
if env["NVGT_TARGET"] != "android":
	env.Append(LIBS = ["deps"] + common_libs + ["zs" if env["NVGT_TARGET"] == "windows" else "z", "SDL3", "ASAddon"])
if env["NVGT_TARGET"] in ("windows", "macos", "linux"): env.Append(LIBS = ["prism", "fmt", "simdutf", "hwy_contrib", "hwy"])
if env["NVGT_TARGET"] == "windows": env.Append(LIBS = ["runtimeobject", "uiautomationcore", "rpcrt4", "powrprof", "xaudio2"])
elif env["NVGT_TARGET"] == "linux": env.Append(LIBS = ["dbus-1"])

# nvgt itself
sources = [str(i)[4:] for i in Glob("src/*.cpp")]
if env["NVGT_TARGET"] != "android" and "android.cpp" in sources:
	sources.remove("android.cpp")
if env["NVGT_TARGET"] != "windows" and "win.cpp" in sources: sources.remove("win.cpp")
if env["NVGT_TARGET"] != "linux" and "linux.cpp" in sources: sources.remove("linux.cpp")
if "version.cpp" in sources: sources.remove("version.cpp")
# version.cpp records the commit and the version the binaries are built from, but the only
# dependencies it can be given here are the C++ sources, and those do not change when the
# revision does: after a commit, an amend, a checkout or a cherry-pick the file still holds the
# previous hash, so the binaries misreport what they were built from and a stub can ship claiming
# a commit it does not contain. (It happened to look reliable because the source list differs
# between targets, so alternating platform builds regenerated it by accident.) Depend on the
# revision itself, and on the version file the generator reads, so it is rebuilt exactly when it
# has gone stale - rather than on every build, which would relink everything each time.
def nvgt_current_revision():
	try:
		if not os.path.isdir(".git"): return "release" # matches what the generator writes without a repository
		return subprocess.check_output(["git", "rev-parse", "HEAD"], stderr = subprocess.DEVNULL).decode().strip()
	except Exception:
		return "release" # git missing or not runnable: leave the generator to decide
version_source = env.Command(target = "src/version.cpp", source = ["src/" + i for i in sources], action = env["generate_version"])
env.Depends(version_source, [env.Value(nvgt_current_revision()), File("version")])
version_object = env.Object("build/obj_src/version", "src/version.cpp") # Things get weird if we do this after VariantDir.
VariantDir("build/obj_src", "src", duplicate = 0)
env.Append(CPPDEFINES = ["NVGT_BUILDING", "NO_OBFUSCATE"])
if env["NVGT_TARGET"] == "windows":
	deb_rel_flags = ["/DEBUG", "/INCREMENTAL:NO"] if ARGUMENTS.get("debug", "0") == "1" else ["/OPT:ICF=3", "/NODEFAULTLIB:libucrt.lib", "ucrt.lib"] # Release builds use the Universal CRT that ships with Windows 10 and later rather than a static copy, saving around 400 KB.
	# static_ucrt=1: the Universal CRT is linked in as well, as debug builds do, so that the program also starts on Windows 7, 8 and 8.1
	# without the Universal CRT update (KB2999226), which those systems lack unless Windows Update installed it; about 400 KB larger.
	if ARGUMENTS.get("static_ucrt", "0") == "1" and ARGUMENTS.get("debug", "0") != "1": deb_rel_flags = ["/OPT:ICF=3"]
	# The Windows Runtime and power notification API sets don't exist before Windows 8 (and the error one before 8.1); delay-loaded,
	# a system without them can still start the program, and a call into one gets a failing stand-in (win.cpp nvgt_delayload_failure).
	deb_rel_flags += ["/delayload:api-ms-win-core-winrt-l1-1-0.dll", "/delayload:api-ms-win-core-winrt-error-l1-1-1.dll", "/delayload:api-ms-win-power-base-l1-1-0.dll"]
	env.Append(CPPDEFINES = ["_SILENCE_CXX20_OLD_SHARED_PTR_ATOMIC_SUPPORT_DEPRECATION_WARNING"], LINKFLAGS = ["/ignore:4099"] + deb_rel_flags)
elif env["NVGT_TARGET"] in ("macos", "ios"):
	sources.append("apple.mm")
	sources.append("midi_in_apple.mm") # CoreMIDI backend of midi_in.cpp
	# We must link Apple frameworks here rather than above in the system libraries section to insure that they don't get linked with random plugins.
	env.Append(FRAMEWORKS = ["AudioToolbox", "AVFoundation", "CoreAudio", "CoreFoundation", "CoreHaptics", "CoreMedia", "CoreMIDI", "CoreVideo", "GameController", "IOKit", "Metal", "QuartzCore", "Security"])
	if env["NVGT_TARGET"] == "macos":
		env.Append(CPPDEFINES = ["NVGT_NO_IAP"])
		env.Append(FRAMEWORKS = ["AppKit", "Carbon", "Cocoa", "CoreServices", "ForceFeedback", "UniformTypeIdentifiers"])
		env.Append(LINKFLAGS = ["-Wl,-rpath,'@loader_path',-rpath,'@loader_path/lib',-rpath,'@loader_path/../Frameworks',-dead_strip_dylibs,-dead_strip", "-mmacosx-version-min=14.0", "-fexperimental-library"])
	else:
		sources.append("iap_apple.mm")
		env.Append(FRAMEWORKS = ["CoreBluetooth", "CoreGraphics", "CoreMotion", "Foundation", "OpenGLES", "StoreKit", "UIKit"])
		# Dynamic plugins and the frameworks they need (BASS) are bundled into <app>/Frameworks by the bundler; this is
		# where a stub looks for anything linked as @rpath, including the weakly linked frameworks of a static plugin.
		env.Append(LINKFLAGS = ["-Wl,-rpath,@executable_path/Frameworks"])
	env.Append(LIBS = ["objc"])
elif env["NVGT_TARGET"] == "linux":
	env.Append(LINKFLAGS = ["-Wl,-rpath,'$$ORIGIN/.',-rpath,'$$ORIGIN/lib'", "-Wl,--dynamic-list=" + File("#build/linux_exports.txt").abspath])
if ARGUMENTS.get("no_user", "0") == "0":
	if os.path.isfile("user/nvgt_config.h"):
		env.Append(CPPDEFINES = ["NVGT_USER_CONFIG"])
	for s in ["_SConscript", "SConscript"]:
		if os.path.isfile(f"user/{s}"):
			SConscript(f"user/{s}", exports = {"plugin_env": plugin_env, "nvgt_env": env})
			break # only execute one script from here
# Non-android links ASAddon/dep as prebuilt static libs. Android instead compiles their sources directly into each
# per-ABI native lib (see the android build loop), so skip the base-env (arm64, no per-ABI headers) build here.
if env["NVGT_TARGET"] != "android":
	SConscript("ASAddon/_SConscript", variant_dir = "build/obj_ASAddon", duplicate = 0, exports = "env")
	SConscript("dep/_SConscript", variant_dir = "build/obj_dep", duplicate = 0, exports = "env")
# We'll clone the environment for stubs now so that we can then add any extra libraries that are not needed for stubs to the main nvgt environment.
stub_env = env.Clone(PROGSUFFIX = ".bin")
if env["NVGT_TARGET"] == "windows":
	env.Append(LINKFLAGS = ["/delayload:plist-2.0.dll", "/delayload:archive.dll"])
	env.Append(LIBS = ["plist-2.0", "archive"])
	env["no_import_lib"] = 0
elif env["NVGT_TARGET"] == "android": env["no_import_lib"] = 1
elif env["NVGT_TARGET"] != "ios": env.Append(LIBS = ["plist-2.0", "archive"])
extra_objects = [version_object]
if static_plugins_object: extra_objects.append(static_plugins_object)
# LZFSE encoder sources, compiled into the main nvgt binary (the iOS Assets.car generator in bundling.cpp uses it).
# Android compiles these per-ABI inside its own build loop below, so exclude them from the shared extra_objects here.
lzfse_srcs = ["lzfse_encode", "lzfse_encode_base", "lzfse_fse", "lzvn_encode_base"]
if env["NVGT_TARGET"] not in ("ios", "android"):
	extra_objects += [env.Object("build/obj_lzfse/" + s, "dep/lzfse/" + s + ".c") for s in lzfse_srcs]
if env["NVGT_TARGET"] == "windows":
	# MASM (ml64) stub for the anti-cheat's VMware backdoor probe: MSVC has no x64 inline
	# assembly, so src/anticheat.cpp calls this hand-written object instead. Added to
	# extra_objects so it links into nvgt, nvgtw and every stub. The masm tool defaults
	# to the 32-bit "ml"; force the 64-bit assembler, which lives beside cl.exe.
	env.Tool("masm")
	env["AS"] = "ml64"
	extra_objects.append(env.Object("build/obj_src/vmware_backdoor", "src/vmware_backdoor.asm"))
if env["NVGT_TARGET"] not in ("ios", "android"):
	if ARGUMENTS.get("debug", "0") == "1": env["PDB"] = "#build/debug/nvgt.pdb"
	nvgt = env.Program("release/nvgt", env.Object([os.path.join("build/obj_src", s) for s in sources]) + extra_objects)
	if env["NVGT_TARGET"] == "macos":
		# On Mac OS, we need to run install_name_tool to modify the paths of any dynamic libraries we link.
		for lib in ["plist-2.0", "archive"]: env.AddPostAction(nvgt, lambda target, source, env: env.Execute(f"install_name_tool -change lib/lib{lib}.dylib @rpath/lib{lib}.dylib " + str(target[0])))
	if env["NVGT_TARGET"] == "windows":
		# Only on windows we must go through the frustrating hastle of compiling a version of nvgt with no console E. the windows subsystem.
		# It is at least set up so that we only need to recompile one object
		if "nvgt.cpp" in sources: sources.remove("nvgt.cpp")
		if ARGUMENTS.get("debug", "0") != "0": env["PDB"] = "#build/debug/nvgtw.pdb"
		nvgtw = env.Program("release/nvgtw", env.Object([os.path.join("build/obj_src", s) for s in sources]) + [env.Object("build/obj_src/nvgtw", "build/obj_src/nvgt.cpp", CPPDEFINES = ["$CPPDEFINES", "NVGT_WIN_APP"]), extra_objects], LINKFLAGS = ["$LINKFLAGS", "/subsystem:windows"])
		sources.append("nvgt.cpp")
		# Todo: Properly implement the install target on other platforms
		env.Install("c:/nvgt", nvgt)
		env.Install("c:/nvgt", nvgtw)
		env.Install("c:/nvgt", "#release/include")
		env.Install("c:/nvgt", "#release/lib")
elif env["NVGT_TARGET"] == "android":
	# Build the runner + both stubs (regular and IAP) for EVERY Android ABI in a single `scons target=android`.
	# Each ABI is compiled independently (its own toolchain, deps and object dirs). IAP is toggled purely by the
	# NVGT_NO_IAP define, matching the old ndk-build: runner + regular stub disable IAP; the IAP stub enables it
	# (Google Play Billing via src/iap/java on the gradle side).
	android_deps = []
	osdev_base = str(Dir("#" + env["NVGT_OSDEV_NAME"]))  # droidev; holds one self-contained subdir per ABI (arm64-v8a, armeabi-v7a)
	tb = env["NDK_TOOLCHAIN_BIN"]; ce = env["NDK_CMD_EXT"]
	# Dynamic plugins are compiled once per ABI into release/lib_android/<abi>. The plugin SConscripts (some in the read-only
	# `extra` submodule) hardcode a single #build/lib/<x> static-lib target and, for a few, implicit-target objects from
	# absolute #-rooted sources; both would clash when a plugin is built for more than one ABI in one scons run. Rather than
	# editing any plugin file, we hand each per-ABI plugin build an env whose StaticLibrary/Object/SharedObject builders are
	# transparently redirected to per-ABI output paths (the static libs are only linked when a plugin is embedded via
	# android_static_plugins below, but must in any case not collide). Shared libs already honour the per-ABI
	# PLUGIN_DEST_DIR we set below.
	def android_plugin_env(base_env, abi):
		pe = base_env.Clone()
		# Normalise CPPDEFINES to a plain list (SCons keeps it as a deque after Append): some plugin SConscripts do
		# `env["CPPDEFINES"] + [...]`, which throws "can only concatenate deque (not list)". Also drop the defines that only
		# apply to building NVGT itself — crucially NVGT_BUILDING: nvgt_plugin.h wraps the entire plugin-side API
		# (plugin_main / prepare_plugin) in `#ifndef NVGT_BUILDING`, so a plugin compiled with it set fails to declare its
		# own entry point. The desktop plugin_env avoids this by being cloned before these defines are appended.
		_nvgt_only_defines = {"NVGT_BUILDING", "NO_OBFUSCATE", "NVGT_USER_CONFIG"}
		pe["CPPDEFINES"] = [d for d in list(pe["CPPDEFINES"]) if (d[0] if isinstance(d, (tuple, list)) else d) not in _nvgt_only_defines]
		pe["PLUGIN_DEST_DIR"] = "#release/lib_android/" + abi
		# Plugins must be lib<name>.so: the Android package installer extracts a non-debuggable app's native libraries only
		# when their names match lib*.so (AOSP NativeLibraryHelper), so a plugin shipped as legacy_sound.so stayed inside the
		# APK on such devices and dlopen failed at startup with "Unable to load legacy_sound". The engine's own native libs
		# are built from abi_env directly, whose empty SHLIBPREFIX keeps libmain.so / libgame.so spelled out in full.
		pe["SHLIBPREFIX"] = "lib"
		pe.Append(CXXFLAGS = ["-fPIC"])
		libdir = "#build/lib_android/" + abi
		orig_static = pe["BUILDERS"]["StaticLibrary"]
		def static_redir(environment, target, source, *a, **kw):
			if isinstance(target, str): target = target.replace("#build/lib/", libdir + "/")
			return orig_static(environment, target, source, *a, **kw)
		pe.AddMethod(static_redir, "StaticLibrary")
		for bname in ("SharedObject", "Object"):
			orig_obj = pe["BUILDERS"][bname]
			def make(orig):
				def obj_redir(environment, target, source = None, *a, **kw):
					if source is None: source, target = target, None
					if target is not None: return orig(environment, target, source, *a, **kw)
					# implicit target: give each source a relative basename target so absolute #-rooted sources land in this
					# plugin's per-ABI variant dir instead of one shared path next to the source (which collides across ABIs).
					srcs = source if isinstance(source, list) else [source]
					out = []
					for s in srcs: out += orig(environment, os.path.splitext(os.path.basename(str(s)))[0], s, *a, **kw)
					return out
				return obj_redir
			pe.AddMethod(make(orig_obj), bname)
		# SharedLibrary compiles any raw source passed to it directly; an absolute #-rooted source (e.g. unicode's
		# "#extra/plugin/dep/uni_algo/data.cpp") would be built to an object next to the source, outside the per-ABI variant
		# dir, and collide across ABIs. Pre-compile such sources into per-ABI shared objects (via the redirected SharedObject).
		orig_shlib = pe["BUILDERS"]["SharedLibrary"]
		def shlib_redir(environment, target, source, *a, **kw):
			srcs = source if isinstance(source, list) else [source]
			new_srcs = []
			for s in srcs:
				ss = str(s)
				if isinstance(s, str) and ss.startswith("#") and ss.rsplit(".", 1)[-1].lower() in ("c", "cpp", "cc", "cxx", "mm"):
					new_srcs += environment.SharedObject(os.path.splitext(os.path.basename(ss))[0], s)
				else: new_srcs.append(s)
			return orig_shlib(environment, target, new_srcs, *a, **kw)
		pe.AddMethod(shlib_redir, "SharedLibrary")
		return pe
	android_plugin_scripts = Glob("plugin/*/_SConscript") + Glob("plugin/*/SConscript") + Glob("extra/plugin/integrated/*/_SConscript") + Glob("extra/plugin/integrated/*/SConscript")
	# Redistributable shared libs (BASS for legacy_sound, libgit2 for git2nvgt, ...) must sit in lib_android/<abi> so the
	# bundler can drop them into the APK next to the plugin that needs them. Stage the same set every other target stages
	# into release/lib, minus the ones already installed beside each native lib in jni/libs below, minus whatever this dev
	# package doesn't build for android (there are no archive/plist builds in droidev, for instance).
	android_redist_libs = [l for l in env["NVGT_OSDEV_REDIST_LIBS"] if l != "SDL3"]
	# Static plugin embedding, honoring the exact same switches as desktop (user/static_plugins and
	# static_<plugname>_plugin=1): each requested plugin's per-ABI static lib plus a per-ABI build of the nvgt_plugins.cpp
	# registration object are linked into every native lib below — libmain.so (runner) and libgame.so (both stubs) — so a
	# plugin embedded this way needs no .so in the APK, and the bundler detects it there just like in a desktop stub.
	android_static_plugins = []
	if ARGUMENTS.get("no_plugins", "0") == "0":
		android_static_plugins = list(static_plugins)
		for s in android_plugin_scripts:
			plugname = str(s).split(os.path.sep)[-2]
			if ARGUMENTS.get(f"no_{plugname}_plugin", "0") == "1": continue
			if static_plugin_requested(plugname) and plugname not in android_static_plugins: android_static_plugins.append(plugname)
		# The registration unit itself is written inside the ABI loop below, once the plugin SConscripts have reported
		# which shared libraries their archives depend on.
	# NVGT's own code compiled directly into every native lib (the old ndk-build LOCAL_SRC_FILES_COMMON): AngelScript addons,
	# a selected set of dep/ C/C++ sources, and all of src/. It is NOT linked as prebuilt static libs (those are arm64-only);
	# only the per-ABI droidev deps + SDL3 + Android system libs are linked below.
	asaddon_srcs = [str(f).replace(os.path.sep, "/") for f in Glob("ASAddon/src/*.cpp")]
	dep_srcs = ["dep/" + s for s in ["entities.cpp", "ma_reverb_node.c", "micropather.cpp", "miniaudio_libopus.c", "miniaudio_libvorbis.c", "miniaudio_wdl_resampler.cpp", "monocypher.c", "resample.cpp", "rng_get_bytes.c", "singleheader.cpp", "sonic.c", "tonar.c", "uncompr.c"]]
	# Clean per-ABI link set: droidev static deps + SDL3 shared + Android system libs. No NVGT static libs; static plugins
	# requested via android_static_plugins are prepended per ABI below (Steam Audio is linked by the phonon plugin).
	android_link_libs = common_libs + ["z", "SDL3", "GLESv1_CM", "GLESv2", "OpenSLES", "log", "android", "m"]
	def prune_android_libs(dest, keep):
		"""Deletes every .so in dest that this build does not put there. gradle packages the whole directory
		(jniLibs.srcDirs in jni/build.gradle), and SCons never removes a file it has stopped installing, so a library
		an earlier build placed here went on shipping in every APK: the prebuilt libphonon.so stayed in each stub
		after Steam Audio became a static library. The directories are build output only (ignored by git)."""
		if GetOption("no_exec") or GetOption("help"): return
		path = Dir("#" + dest).abspath
		if not os.path.isdir(path): return
		for name in sorted(os.listdir(path)):
			if name.endswith(".so") and name not in keep and os.path.isfile(os.path.join(path, name)):
				os.remove(os.path.join(path, name))
				print(f"removed {dest}/{name}, which this build no longer produces")
	for abi, (clang_triple, libcxx_dir) in env["ANDROID_ABIS"].items():
		abi_dev = os.path.join(osdev_base, abi)
		abi_env = env.Clone()
		abi_env["CC"] = os.path.join(tb, f"{clang_triple}-clang{ce}")
		abi_env["CXX"] = os.path.join(tb, f"{clang_triple}-clang++{ce}")
		abi_env["LINK"] = os.path.join(tb, f"{clang_triple}-clang++{ce}")
		abi_env["SHLIBPREFIX"] = ""  # lib names below already carry the "lib" prefix -> emit libmain.so / libgame.so verbatim
		# Each ABI builds strictly against ITS OWN droidev/<abi> tree — nothing flat, never another ABI's headers/libs.
		# These MUST be top-relative ("#..."): the per-plugin SConscript calls below run under a variant_dir, and SCons
		# rewrites any *relative* CPPPATH/LIBPATH entry against that variant dir (yielding bogus paths like
		# build/obj_plugin_android/<abi>/<plug>/droidev/<abi>/include). A "#" anchor keeps them at the project root.
		abi_env.Replace(CPPPATH = ["#" + abi_dev + "/include", "#ASAddon/include", "#dep"])
		abi_env.Replace(LIBPATH = ["#" + abi_dev + "/lib"])
		abi_env.Replace(LIBS = android_link_libs)
		libcxx_path = os.path.join(env["NDK_HOME"], "toolchains", "llvm", "prebuilt", env["NDK_HOST_TAG"], "sysroot", "usr", "lib", libcxx_dir, "libc++_shared.so")
		# Dynamic plugins for this ABI -> release/lib_android/<abi>/*.so (shipped alongside nvgt; the bundler drops the ones a
		# script actually uses into the APK's lib/<abi>/). Built through the sandbox env so per-ABI runs never collide.
		lib_android_dest = f"#release/lib_android/{abi}"
		abi_redist = {l: os.path.join(abi_dev, "lib", f"lib{l}.so") for l in android_redist_libs}
		missing_redist = [l for l, p in abi_redist.items() if not os.path.exists(p)]
		# Say which ones were dropped rather than silently shipping fewer libraries than every other target does.
		if missing_redist: print(f"note: {abi} dev package has no shared build of {', '.join(missing_redist)}, not staging")
		for l, p in abi_redist.items():
			if l not in missing_redist: android_deps.extend(env.Install(lib_android_dest, p))
		abi_static_libs = []
		for s in android_plugin_scripts:
			plugname = str(s).split(os.path.sep)[-2]
			if ARGUMENTS.get(f"no_{plugname}_plugin", "0") == "1": continue
			plug = SConscript(s, variant_dir = f"build/obj_plugin_android/{abi}/{plugname}", duplicate = 0, exports = {"env": android_plugin_env(abi_env, abi), "nvgt_env": abi_env})
			if not plug: continue
			# A plugin registers under its archive's name, see the desktop build above.
			static_name = next((os.path.splitext(n.name)[0] for n in Flatten([plug]) if not isinstance(n, str)), plugname)
			if static_name.startswith("lib"): static_name = static_name[3:]
			if plugname in android_static_plugins or static_name in android_static_plugins:
				abi_static_libs.append(plug)
				android_static_plugins[:] = list(dict.fromkeys(static_name if p in (plugname, static_name) else p for p in android_static_plugins))
				plugin_shared_deps[static_name] = [n for n in split_plugin_link_list(plug)[1] if n in env["NVGT_OSDEV_REDIST_LIBS"]]
		# version + lzfse (bundling.cpp's Assets.car encoder) are arch-specific but variant-independent: build once per ABI.
		shared_objs = [abi_env.Object(f"build/obj_android/{abi}/version", "src/version.cpp")]
		shared_objs += [abi_env.Object(f"build/obj_android/{abi}/lzfse/{s}", "dep/lzfse/" + s + ".c") for s in lzfse_srcs]
		# AngelScript's ARM call routines with correct unwind information, so a C++ exception from a native function reaches the
		# script instead of ending the process. Linked ahead of the prebuilt library, which then leaves out its own copy.
		# SCons on Windows takes .S for .s and would hand it to the host's assembler, so the ABI's clang assembles it.
		callfunc_unwind = {"armeabi-v7a": "as_callfunc_arm_unwind", "arm64-v8a": "as_callfunc_arm64_unwind"}.get(abi)
		if callfunc_unwind: shared_objs.append(abi_env.Object(f"build/obj_android/{abi}/{callfunc_unwind}", f"dep/{callfunc_unwind}.S", AS = abi_env["CC"], ASFLAGS = ["-c", "-x", "assembler-with-cpp"]))
		if android_static_plugins:
			# Archives go first so their own shared deps (e.g. BASS for legacy_sound) resolve left to right at link time.
			abi_env.Prepend(LIBS = abi_static_libs)
			write_static_plugins_source(static_plugins_path + ".cpp", android_static_plugins)
			shared_objs.append(abi_env.Object(f"build/obj_android/{abi}/nvgt_plugins", static_plugins_path + ".cpp", CPPPATH = abi_env["CPPPATH"] + ["#src"]))
		# libc++_shared has to be the first shared library libgame and libmain depend on. The dynamic linker binds every
		# symbol to the first library in that list which defines it, so a shared library listed earlier that exports its own
		# copy of libc++ would supply the exception runtime and the std::exception type information to the whole process.
		# The prebuilt libphonon.so did exactly that until Steam Audio was linked statically, and a C++ exception crossing
		# into a script could then crash inside its personality routine; keeping libc++_shared first rules that out for
		# any shared library added later. lld resolves shared libraries independently of their position, so this changes
		# nothing but the order recorded in the binary.
		abi_env.Prepend(LIBS = ["c++_shared"])
		# The three variants differ only by their defines: runner + regular stub disable IAP, the IAP stub enables it.
		for variant, extra_defines in [("runner", ["NVGT_NO_IAP"]), ("stub", ["NVGT_STUB", "NVGT_NO_IAP"]), ("stub_iap", ["NVGT_STUB"])]:
			venv = abi_env.Clone()
			venv.Append(CPPDEFINES = extra_defines)
			obj_root = f"build/obj_android/{abi}/{variant}"
			objs = [venv.Object(f"{obj_root}/src/{os.path.splitext(s)[0]}", "src/" + s) for s in sources]
			objs += [venv.Object(f"{obj_root}/asaddon/{os.path.splitext(os.path.basename(s))[0]}", s) for s in asaddon_srcs]
			objs += [venv.Object(f"{obj_root}/dep/{os.path.splitext(os.path.basename(s))[0]}", s) for s in dep_srcs]
			objs += shared_objs
			dest = f"jni/libs/{variant}/{abi}"
			libname = "libmain" if variant == "runner" else "libgame"
			lib = venv.SharedLibrary(os.path.join(dest, libname), objs)
			# Statically linked plugins reach the link line through LIBS, which SCons treats as a library search rather
			# than a build input, so a rebuilt plugin archive did not make the shared library relink and gradle kept
			# packaging the previous libgame.so. Declare the archives themselves as explicit dependencies; a plugin's
			# list also names prebuilt libraries (plain strings such as "bass"), which are not files to depend on.
			if android_static_plugins: venv.Depends(lib, [n for n in Flatten(abi_static_libs) if not isinstance(n, str)])
			android_deps.append(lib)
			android_deps.extend(env.Install(dest, libcxx_path))
			android_deps.extend(env.Install(dest, os.path.join(abi_dev, "lib/libSDL3.so")))
			prune_android_libs(dest, {libname + ".so", os.path.basename(libcxx_path), "libSDL3.so"})
			# The compiler-less stub (nvgt_android_nc.bin, selected with #pragma stub nc) links the stub's own objects against angelscript_nc.
			if variant == "stub" and "angelscript" in venv["LIBS"]:
				nc_env = venv.Clone()
				nc_env.Replace(LIBS = ["angelscript_nc" if l == "angelscript" else l for l in venv["LIBS"]])
				nc_dest = f"jni/libs/stub_nc/{abi}"
				nc_lib = nc_env.SharedLibrary(os.path.join(nc_dest, "libgame"), objs)
				if android_static_plugins: nc_env.Depends(nc_lib, [n for n in Flatten(abi_static_libs) if not isinstance(n, str)])
				android_deps.append(nc_lib)
				android_deps.extend(env.Install(nc_dest, libcxx_path))
				android_deps.extend(env.Install(nc_dest, os.path.join(abi_dev, "lib/libSDL3.so")))
				prune_android_libs(nc_dest, {"libgame.so", os.path.basename(libcxx_path), "libSDL3.so"})
	# `scons android_apk` groups the native libs; gradle packaging (assemble*Release) stays a separate manual/CI step (see d260d85).
	def run_gradle(target, source, env):
		import subprocess
		original_dir = os.getcwd()
		os.chdir("jni")
		try:
			subprocess.check_call(env["GRADLE_CMD"] + ["assembleStubRelease", "assembleStubncRelease", "assembleStubIapRelease", "assembleRunnerRelease"])
		finally:
			os.chdir(original_dir)
	apk_alias = env.Alias("android_apk", android_deps)
	#env.AddPostAction(apk_alias, Action(run_gradle, "Packaging Android Stub and Runner..."))
	#env.Default(apk_alias)

# stubs
def fix_stub(target, source, env):
	"""On windows, we replace the first 2 bytes of a stub with 'NV' to stop some sort of antivirus scan upon script compile that makes it take a bit longer. We do the same on MacOS because otherwise 
	apple's notarization service detects the stub as an unsigned binary and fails.
	Stubs must be unsigned until the nvgt scripter signs their compiled games."""
	for t in target:
		if not str(t).endswith(".bin"): continue
		with open(str(t), "rb+") as f:
			f.seek(0)
			f.write(b"NV")
			f.close()

if ARGUMENTS.get("no_stubs", "0") == "0" and env["NVGT_TARGET"] not in ("android"):
	stub_platform = env["NVGT_TARGET"] if env["NVGT_TARGET"] != "macos" else "mac"
	stub_env.Append(CPPDEFINES = ["NVGT_STUB"])
	if env["NVGT_TARGET"] == "windows": stub_env.Append(LINKFLAGS = ["/subsystem:windows"])
	if ARGUMENTS.get("stub_obfuscation", "0") == "1": stub_env["CPPDEFINES"].remove("NO_OBFUSCATE")
	if env["NVGT_TARGET"] in ("macos", "ios"):
		# Apple platforms: separate IAP / non-IAP and MIDI / non-MIDI stub variants. The bundler picks _iap when a script
		# calls iap_* and (13.12.2026) _midi when it calls midi_input_* (src/bundling.cpp), so StoreKit and CoreMIDI reach
		# only the apps that use them: nvgt_<p>, nvgt_<p>_iap, nvgt_<p>_midi, nvgt_<p>_iap_midi, each also as _nc.
		# The two IAP groups compile their objects once; only midi_in.cpp is compiled per MIDI variant (NVGT_NO_MIDI
		# in the non-MIDI ones turns it into the no-backend version) and midi_in_apple.mm is linked only into _midi.
		midi_srcs = ("midi_in.cpp", "midi_in_apple.mm")
		def apple_stub_group(iap):
			genv = stub_env.Clone()
			if iap:
				gsources = list(sources)
				if env["NVGT_TARGET"] == "macos":
					gsources.append("iap_apple.mm")
					genv["CPPDEFINES"] = [d for d in genv.get("CPPDEFINES", []) if d != "NVGT_NO_IAP"]
					genv.Append(FRAMEWORKS = ["StoreKit"])
			else:
				# Non-IAP stub: exclude iap_apple.mm, remove StoreKit, define NVGT_NO_IAP.
				gsources = [s for s in sources if s != "iap_apple.mm"]
				genv.Append(CPPDEFINES = ["NVGT_NO_IAP"])
				genv["FRAMEWORKS"] = [f for f in genv.get("FRAMEWORKS", []) if f != "StoreKit"]
			objdir = "build/obj_stub_iap" if iap else "build/obj_stub"
			VariantDir(objdir, "src", duplicate = 0)
			common = genv.Object([os.path.join(objdir, s) for s in gsources if s not in midi_srcs]) + extra_objects
			for midi in (False, True):
				venv = genv.Clone()
				if midi:
					midi_objects = venv.Object([os.path.join(objdir, s) for s in midi_srcs])
				else:
					venv.Append(CPPDEFINES = ["NVGT_NO_MIDI"])
					venv["FRAMEWORKS"] = [f for f in venv.get("FRAMEWORKS", []) if f != "CoreMIDI"]
					midi_objects = venv.Object(objdir + "_nomidi/midi_in", "src/midi_in.cpp")
				suffix = ("_iap" if iap else "") + ("_midi" if midi else "")
				objects = common + midi_objects
				stub = venv.Program(f"release/stub/nvgt_{stub_platform}{suffix}", objects)
				venv.AddPostAction(stub, fix_stub)
				stublibs = list(venv["LIBS"])
				if "angelscript" in stublibs:
					stublibs[stublibs.index("angelscript")] = "angelscript_nc"
					stub_nc = venv.Program(f"release/stub/nvgt_{stub_platform}_nc{suffix}", objects, LIBS = stublibs)
					venv.AddPostAction(stub_nc, fix_stub)
		apple_stub_group(True)
		apple_stub_group(False)
	else:
		VariantDir("build/obj_stub", "src", duplicate = 0)
		stub_objects = stub_env.Object([os.path.join("build/obj_stub", s) for s in sources]) + extra_objects
		if ARGUMENTS.get("debug", "0") == "1": stub_env["PDB"] = f"#build/debug/nvgt_{stub_platform}.pdb"
		stub = stub_env.Program(f"release/stub/nvgt_{stub_platform}", stub_objects)
		stub_env.AddPostAction(stub, fix_stub)
		if env["NVGT_TARGET"] == "windows":
			env.Install("c:/nvgt/stub", stub)
			if "upx" in env:
				stub_u = stub_env.UPX(f"release/stub/nvgt_{stub_platform}_upx.bin", stub)
				stub_env.AddPostAction(stub_u, fix_stub)
				env.Install("c:/nvgt/stub", stub_u)
		stublibs = list(stub_env["LIBS"])
		if "angelscript" in stublibs:
			stublibs[stublibs.index("angelscript")] = "angelscript_nc"
			if ARGUMENTS.get("debug", "0") == "1": stub_env["PDB"] = f"#build/debug/nvgt_{stub_platform}_nc.pdb"
			stub_nc = stub_env.Program(f"release/stub/nvgt_{stub_platform}_nc", stub_objects, LIBS = stublibs)
			stub_env.AddPostAction(stub_nc, fix_stub)
			if env["NVGT_TARGET"] == "windows":
				env.Install("c:/nvgt/stub", stub_nc)
				if "upx" in env:
					stub_nc_u = stub_env.UPX(f"release/stub/nvgt_{stub_platform}_nc_upx.bin", stub_nc)
					stub_env.AddPostAction(stub_nc_u, fix_stub)
					env.Install("c:/nvgt/stub", stub_nc_u)

if ARGUMENTS.get("copylibs", "1") == "1":
	if env["NVGT_TARGET"] == "ios":
		# iOS has no loose dylibs to copy: the redistributables that exist for it (BASS) are dynamic frameworks inside
		# xcframeworks. Stage each device slice's framework in release/lib_ios, where the bundler picks up whatever a
		# game's plugins ask for and embeds it in the .app next to the plugin dylibs built into the same directory.
		for name in env["NVGT_OSDEV_REDIST_LIBS"]:
			slice_dir = ios_xcframework_slice(env, name)
			if slice_dir: env.Install("#release/lib_ios", Dir(os.path.join(slice_dir, name + ".framework")))
			elif ios_redist_dylib(env, name):
				# build_dependencies.py already gave the dylib the install name @rpath/lib<name>.framework/lib<name>.
				stem = "lib" + name
				ios_framework(env, stem, File(ios_redist_dylib(env, name)), ios_bundle_identifier("dev.nvgt.lib", stem))
	else: env["NVGT_OSDEV_COPY_LIBS"](env)
