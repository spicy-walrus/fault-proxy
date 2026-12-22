#!/bin/sh
# A stand-in for xcrun simctl: `booted` holds the list of running Simulators, `trusted/UDID` the certificate that one was
# given, and `untrusting` the UDID of one that refuses it.
d=$(dirname "$0")
case "$*" in
  "simctl keychain "*" add-root-cert "*)
    [ "$(cat "$d/untrusting" 2>/dev/null)" = "$3" ] && { echo "An error was encountered processing the command" >&2; exit 1; }
    mkdir -p "$d/trusted" && cp "$5" "$d/trusted/$3" ;;
  *) cat "$d/booted" ;;
esac
