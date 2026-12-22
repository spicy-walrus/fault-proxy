#!/bin/sh
# A stand-in for adb: one file per device holding its global proxy ("" = none), every call logged.
d=$(dirname "$0")/adb-state
echo "$*" >> "$d/../adb-calls"
if [ "$1" = devices ]; then echo "List of devices attached"; for f in "$d"/*; do printf '%s\tdevice\n' "$(basename "$f")"; done; exit; fi
[ "$1" = -s ] && [ -f "$d/$2" ] || { echo "error: device '$2' not found" >&2; exit 1; }
s="$d/$2"; shift 2
case "$*" in
  "shell settings get global http_proxy") cat "$s" ;;
  "shell settings put global http_proxy "*) shift 5; echo "$1" > "$s" ;;
  "shell dumpsys connectivity") p=$(cat "$s"); case "$p" in ""|:0) echo "  Global proxy: none" ;; *) echo "  Global proxy: [${p%:*}] ${p##*:} xl=" ;; esac ;;
  "reverse "*|"shell sync") ;;
  *) echo "unknown: $*" >&2; exit 5 ;;
esac
