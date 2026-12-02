#!/usr/bin/env bash
# Generate the headers upstream's (unpublished) CMake build would configure, into $1.
# Options mirror the stack's documented defaults with MRP/IR/SR/redundancy/vendor blocks enabled so
# their parsers are compiled in; SNMP stays off (its agent lives in the absent port layer).
set -euo pipefail
src="$(cd "$(dirname "$0")/.." && pwd)"
out="$1"; mkdir -p "$out"
on="PARAMETER_SERVER IR SR REDUNDANCY AR_VENDOR_BLOCKS MC_CR MRP SHARED_DEVICE"
sedargs=()
for o in $on; do sedargs+=(-e "s/#cmakedefine01 PNET_OPTION_$o\$/#define PNET_OPTION_$o 1/"); done
sedargs+=(-e 's/#cmakedefine01 \([A-Z_0-9]*\)$/#define \1 0/')
declare -A v=(
  [PNET_MAX_IO_AR]=2 [PNET_MAX_DA_AR]=1 [PNET_MAX_AR_SET]=1 [PNET_MAX_AR_SET_SIZE]=2 [PNET_MAX_API]=1
  [PNET_MAX_CR]=2 [PNET_MAX_SLOTS]=5 [PNET_MAX_SUBSLOTS]=3 [PNET_MAX_DFP_IOCR]=2
  [PNET_MAX_PHYSICAL_PORTS]=1 [PNET_MAX_LOG_BOOK_ENTRIES]=16 [PNET_MAX_ALARMS]=6
  [PNET_MAX_ALARM_PAYLOAD_DATA_SIZE]=28 [PNET_MAX_DIAG_ITEMS]=200 [PNET_MAX_DIAG_MANUF_DATA_SIZE]=16
  [PNET_MAX_MC_CR]=1 [PNET_MAX_AR_VENDOR_BLOCKS]=1 [PNET_MAX_AR_VENDOR_BLOCK_DATA_LENGTH]=512
  [PNET_MAX_SESSION_BUFFER_SIZE]=4500 [PNET_MAX_DIRECTORYPATH_SIZE]=240 [PNET_MAX_FILENAME_SIZE]=30
  [PNET_MAX_PORT_DESCRIPTION_SIZE]=60 [PNET_MIN_RDHT]=200 [LOG_LEVEL]=FATAL
  [PNET_VERSION_MAJOR]=0 [PNET_VERSION_MINOR]=0 [PNET_VERSION_PATCH]=0 [PNET_GIT_REVISION]=mayhem)
for k in "${!v[@]}"; do sedargs+=(-e "s/@$k@/${v[$k]}/g"); done
sedargs+=(-e 's/LOG_STATE_@[A-Z_]*@/LOG_STATE_ON/')
sed "${sedargs[@]}" "$src/pnet_options.h.in" > "$out/pnet_options.h.tmp"
sed -e 's/#cmakedefine PNET_GIT_REVISION/#define PNET_GIT_REVISION/' "${sedargs[@]}" \
  "$src/pnet_version.h.in" > "$out/pnet_version.h.tmp"
printf '#ifndef PNET_EXPORT_H\n#define PNET_EXPORT_H\n#define PNET_EXPORT\n#endif\n' > "$out/pnet_export.h.tmp"
for f in pnet_options.h pnet_version.h pnet_export.h; do
  # keep mtimes stable on a re-run so nothing recompiles needlessly
  if cmp -s "$out/$f.tmp" "$out/$f"; then rm "$out/$f.tmp"; else mv "$out/$f.tmp" "$out/$f"; fi
done
if grep -q '@\|cmakedefine' "$out/pnet_options.h" "$out/pnet_version.h"; then
  echo "gen_headers: unsubstituted template variables remain" >&2
  grep -n '@\|cmakedefine' "$out/pnet_options.h" "$out/pnet_version.h" >&2; exit 1
fi
