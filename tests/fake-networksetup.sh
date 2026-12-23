#!/bin/sh
# A stand-in for macOS's networksetup: one folder per service, every call logged. `plan` picks what goes wrong at the
# n-th change: "fail N", "fail all", "ignore N" (exits 0 and does nothing, as the real one can), "crash-before N", "crash-after N",
# "slow N" (takes 1.5 s), "hang N".
d=$(dirname "$0")
cmd=$1
s="$d/state/$2"
echo "$*" >> "$d/calls"
if [ "$cmd" = -listnetworkserviceorder ]; then cat "$d/order"; exit; fi
if [ "$cmd" = -getcurrentlocation ]; then cat "$d/location"; exit; fi
if [ ! -d "$s" ]; then echo "** Error: The parameters were not valid."; exit 4; fi
get() { cat "$s/$1" 2>/dev/null || echo "$2"; }
case "$cmd" in
  -getautoproxyurl) echo "URL: $(get url '(null)')"; echo "Enabled: $(get pac No)"; exit ;;
  -getproxyautodiscovery) echo "Auto Proxy Discovery: $(get discovery Off)"; exit ;;
  -get*) echo "Enabled: $(get "${cmd#-get}" No)"; echo "Server: $(get "${cmd#-get}.server" 10.0.0.1)"; echo "Port: $(get "${cmd#-get}.port" 3128)"; echo "Authenticated Proxy Enabled: 0"; exit ;;
esac
n=$(($(cat "$d/changes" 2>/dev/null || echo 0) + 1))
echo "$n" > "$d/changes"
plan=$(cat "$d/plan" 2>/dev/null)
case "$plan" in
  "fail $n" | "fail all") echo "** Error: refused"; exit 4 ;;
  "ignore $n") exit 0 ;;
  "crash-before $n") kill -9 $PPID; exit ;;
  "slow $n") sleep 1.5 ;;
  "hang $n") exec sleep 60 ;;
esac
case "$cmd" in
  -setautoproxyurl) echo "$3" > "$s/url"; echo Yes > "$s/pac" ;;
  -setautoproxystate) [ "$3" = on ] && echo Yes > "$s/pac" || echo No > "$s/pac" ;;
  -setproxyautodiscovery) [ "$3" = on ] && echo On > "$s/discovery" || echo Off > "$s/discovery" ;;
  -set*state) f=${cmd#-set}; [ "$3" = on ] && echo Yes > "$s/${f%state}" || echo No > "$s/${f%state}" ;;
  *) echo "** Error: unknown $cmd"; exit 5 ;;
esac
if [ "$plan" = "crash-after $n" ]; then kill -9 $PPID; fi
