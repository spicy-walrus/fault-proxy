#!/bin/sh
# A stand-in for adb: one file per device holding its global proxy ("" = none), and one in adb-reverse holding its reversed
# ports, which `unplug` is to delete. Every call logged.
d=$(dirname "$0")/adb-state
echo "$*" >> "$d/../adb-calls"
if [ "$1" = devices ]; then echo "List of devices attached"; for f in "$d"/*; do printf '%s\tdevice\n' "$(basename "$f")"; done; exit; fi
[ "$1" = -s ] && [ -f "$d/$2" ] || { echo "error: device '$2' not found" >&2; exit 1; }
s="$d/$2"; r="$d/../adb-reverse/$2"; shift 2
case "$*" in
  "shell settings get global http_proxy") cat "$s" ;;
  "shell settings put global http_proxy "*) shift 5; echo "$1" > "$s" ;;
  "shell dumpsys connectivity") p=$(cat "$s"); case "$p" in ""|:0) echo "  Global proxy: none" ;; *) echo "  Global proxy: [${p%:*}] ${p##*:} xl=" ;; esac ;;
  "reverse --list") cat "$r" 2>/dev/null || true ;;
  "reverse --remove "*) rm -f "$r" ;;
  "reverse "*) mkdir -p "$d/../adb-reverse"; echo "UsbFfs $2 $3" > "$r" ;;
  "shell sync") ;;
  *) echo "unknown: $*" >&2; exit 5 ;;
esac
