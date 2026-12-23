#!/bin/sh
# A stand-in for adb: one file per device holding its global proxy ("" = none), and one in adb-reverse holding its reversed
# ports, which `unplug` is to delete. Every call logged. `adb-dump/SERIAL`, when there, is its whole connectivity dump.
# The serial in `adb-hangs` never answers.
# Its files are real ones under adb-files, with `chown` only noted (in OWNER.txt) and `stat` telling both.
d=$(dirname "$0")/adb-state
echo "$*" >> "$d/../adb-calls"
if [ "$1" = devices ]; then echo "List of devices attached"; for f in "$d"/*; do printf '%s\tdevice\n' "$(basename "$f")"; done; exit; fi
[ "$1" = -s ] && [ -f "$d/$2" ] || { echo "error: device '$2' not found" >&2; exit 1; }
[ "$(cat "$d/../adb-hangs" 2>/dev/null)" = "$2" ] && exec sleep 60
n=$2; s="$d/$2"; r="$d/../adb-reverse/$2"; shift 2
case "$*" in "shell ln "*) if [ -f "$d/../adb-ln-fails" ]; then [ "$(cat "$d/../adb-ln-fails")" = dead ] && : > "$d/../adb-dead"; echo "error: closed" >&2; exit 1; fi ;; esac
if [ -f "$d/../adb-dead" ]; then echo "error: device offline" >&2; exit 1; fi
case "$*" in
  "shell settings get global http_proxy") cat "$s" ;;
  "shell settings put global http_proxy "*) shift 5; echo "$1" > "$s"; date +%s > "$d/../adb-put-at" ;;
  "shell dumpsys connectivity") [ -f "$d/../adb-dump/$n" ] && exec cat "$d/../adb-dump/$n"; p=$(cat "$s"); case "$p" in ""|:0) echo "  Global proxy: none" ;; *) echo "  Global proxy: [${p%:*}] ${p##*:} xl=" ;; esac; echo "  Default proxy: none" ;;
  # The proxy in effect (host, port), which `settings delete` leaves behind, then the setting: adb-effect holds the first two.
  "shell for k in "*) p=$(cat "$s"); if [ -f "$d/../adb-effect" ]; then cat "$d/../adb-effect"; else case "$p" in ""|null|:0) printf '\n0\n' ;; *) printf '%s\n%s\n' "${p%:*}" "${p##*:}" ;; esac; fi; echo "$p" ;;
  "reverse --list") cat "$r" 2>/dev/null || true ;;
  "reverse --remove "*) rm -f "$r" ;;
  "reverse "*) mkdir -p "$d/../adb-reverse"; echo "UsbFfs $2 $3" > "$r" ;;
  # As Android: a setting is written up to 2 seconds later, and only what is written then gets to the disk (adb-saved).
  "shell sync") [ -d "$d/../adb-saved" ] && [ $(($(date +%s) - $(cat "$d/../adb-put-at"))) -ge 2 ] && cp "$s" "$d/../adb-saved/$n"; true ;;
  # adb-names/SERIAL: what its settings say; adb-models/SERIAL: its model. Neither there: as on a device that says nothing.
  "shell settings get global device_name") cat "$d/../adb-names/$n" 2>/dev/null || echo null ;;
  "shell getprop ro.product.model") cat "$d/../adb-models/$n" 2>/dev/null || echo ;;
  "emu avd name") printf '%s\r\nOK\r\n' "$(cat "$d/../adb-names/$n" 2>/dev/null)" ;;
  root|wait-for-device) ;;
  "shell id -u") echo 0 ;;
  "push "*) # as the real one: a missing folder is made too, 1771 system:misc
    [ -f "$d/../adb-push-fails" ] && { echo "error: device offline" >&2; exit 1; }
    f="$d/../adb-files$3"; if [ ! -d "$(dirname "$f")" ]; then mkdir -m 1771 "$(dirname "$f")"; echo system:misc > "$(dirname "$f").owner"; fi; cp "$2" "$f" ;;
  "shell "*) shift; PATH="$d/../adb-tools:$PATH" exec sh -c "$(echo "$*" | sed "s#/data/misc#$d/../adb-files/data/misc#g")" ;;
  *) echo "unknown: $*" >&2; exit 5 ;;
esac
