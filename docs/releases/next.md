# Next release

Collected while merging. Short and for people; what only we notice doesn't go in.

## Before you update

**From 0.5.1:** end your sessions, stop the daemon and [replace the program](../install.md#updating). **Stop your apps first, or start it again with your hosts:** `fault-proxy start --target api.example.com`.
After a restart fault-proxy has forgotten them, and the writes of an app that keeps trying are real from the moment it runs. `start` is new and takes the options that you gave to `serve`.
Phones, devices and rule files stay as they are. Restart any agent that uses `fault-proxy mcp`. If you built the app, build it again.

**From an older one:** do what [0.5.1](0.5.1.md#upgrading) asks for as well.

## New

- **`fault-proxy start` and `stop`: the daemon in the background,** without a terminal kept open. `start` ends with what is read now, so a script or an agent
  sees at once whether writes are blocked. Start it with `--target api.example.com` when an app may still be trying: a plain start lets its writes through.
- **The app starts fault-proxy with a button,** with the hosts that were read before, so that nothing slips past while an app keeps trying. After a restart by
  somebody else it warns of each host that nobody reads any more.
- The app says "beta" beside its name, until 1.0: commands, options and rule files can still change.
- "Pause" above the app's list is called "Hold the list" now: only the list stands still, requests go on.
- When nothing answers at the address you use, every command says if another fault-proxy answers at the usual one. `start` says when the one that runs is of another version than the program, as after an update.
- **The app's first screen says what fault-proxy has seen of your device,** and when an app hung up before anything could be read: which host, when, and the usual causes. Such a connection makes no row, so the app only went on waiting before.
- **The app's steps are for somebody who has never done it:** where a command goes, WireGuard from its first step, and a Chrome of its own that has the proxy and takes the certificate.
- **Runs in the app:** what a test, an agent or the command line saved with `save_run`. Its checks, what was armed, its requests, and a text to copy into a ticket, without hosts. Read that text before you share it: a rule's path can be that of a real request.
  - It says how many connections fault-proxy didn't read. "Passed" says nothing about a write in one of those.
- **A phone that lost this computer after it got a new address:** `doctor` and the app's first screen name the address to put into the phone's WireGuard app. Only the `Endpoint` changes, no key has to be typed. `device list` has it as `old_address`.

## What a script may notice

- **`serve --started-by start` is refused:** `fault-proxy stop` goes by that word. Take another one.
- **`doctor` is fine with a WireGuard phone that is connected,** also when the settings saved here have an old address. That was a FAIL.
- **A saved run counts what wasn't read:** `unread` in its header, a part of `total`. Runs saved before don't have it. A rule with a `sequence` has no `status` there any more.
- **A write changed to a status of 400 or more, without a body, is answered with `{}`.** It got the kept answer of the success before, or an empty one when none was kept.

## Fixed

- `doctor` keeps the port of `--wg-port` in the command it gives for a phone. It left it out.
- A write can be changed to an error by its status alone, also when its kept answer holds a hidden value. That was a 422.
- After a restart, the app says nothing about which hosts are read until fault-proxy has answered. For a moment it could say that a host is read when its writes were real.
