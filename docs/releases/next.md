# Next release

Collected while merging. Short and for people; what only we notice doesn't go in.

## Before you update

Nothing so far.

## New

- **`fault-proxy start` and `stop`: the daemon in the background,** without a terminal kept open. `start` ends with what is read now, so a script or an agent
  sees at once whether writes are blocked. Start it with `--target api.example.com` when an app may still be trying: a plain start lets its writes through.
- **The app starts fault-proxy with a button,** with the hosts that were read before, so that nothing slips past while an app keeps trying. After a restart by
  somebody else it warns of each host that nobody reads any more.
- When nothing answers at the address you use, every command says if another fault-proxy answers at the usual one.
- **The app's first screen says what fault-proxy has seen of your device,** and when an app hung up before anything could be read: which host, when, and the usual causes. Such a connection makes no row, so the app only went on waiting before.
- **The app's steps are for somebody who has never done it:** where a command goes, WireGuard from its first step, and a Chrome of its own that has the proxy and takes the certificate.

## What a script may notice

- **A write changed to a status of 400 or more, without a body, is answered with `{}`.** It got the kept answer of the success before, or an empty one when none was kept.

## Fixed

- A write can be changed to an error by its status alone, also when its kept answer holds a hidden value. That was a 422.
- After a restart, the app says nothing about which hosts are read until fault-proxy has answered. For a moment it could say that a host is read when its writes were real.
