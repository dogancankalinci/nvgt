#!/bin/bash
# check_apple_stub_frameworks.sh - run on macOS after the stubs are built (release/stub). Fails unless CoreMIDI is
# linked into the _midi Apple stubs and into no other Apple stub (an app that never calls midi_input_* carries no
# CoreMIDI load command); only warns when StoreKit is not exactly in the iOS _iap stubs.
# The stubs start with "NV" instead of their Mach-O magic (fix_stub in SConstruct), so each is checked from a copy
# whose first two bytes are put back.
set -u
cd "${1:-release/stub}" || exit 1
fail=0
n=0
tmp=$(mktemp -d)
for f in nvgt_ios*.bin nvgt_mac*.bin; do
	[ -f "$f" ] || continue
	n=$((n + 1))
	cp "$f" "$tmp/s"
	b=$(head -c 4 "$tmp/s" | xxd -p)
	case "$b" in
		4e56babe) printf '\xca\xfe' | dd of="$tmp/s" bs=1 count=2 conv=notrunc 2>/dev/null ;;
		4e56edfe) printf '\xcf\xfa' | dd of="$tmp/s" bs=1 count=2 conv=notrunc 2>/dev/null ;;
		cafebabe|cffaedfe) ;;
		*) echo "::error::$f: unknown header $b"; fail=1; continue ;;
	esac
	libs=$(otool -L "$tmp/s" 2>&1) || { echo "::error::$f: otool failed: $libs"; fail=1; continue; }
	has_midi=0; echo "$libs" | grep -q "CoreMIDI.framework" && has_midi=1
	has_sk=0; echo "$libs" | grep -q "StoreKit.framework" && has_sk=1
	want_midi=0; case "$f" in *_midi.bin) want_midi=1 ;; esac
	if [ "$has_midi" != "$want_midi" ]; then echo "::error::$f: CoreMIDI linked=$has_midi, expected $want_midi"; fail=1; fi
	case "$f" in
		nvgt_ios*)
			want_sk=0; case "$f" in *_iap.bin|*_iap_midi.bin) want_sk=1 ;; esac
			if [ "$has_sk" != "$want_sk" ]; then echo "::warning::$f: StoreKit linked=$has_sk, expected $want_sk"; fi ;;
	esac
	echo "$f: CoreMIDI=$has_midi StoreKit=$has_sk"
done
rm -rf "$tmp"
[ "$n" -gt 0 ] || { echo "::error::no Apple stubs found"; exit 1; }
exit $fail
