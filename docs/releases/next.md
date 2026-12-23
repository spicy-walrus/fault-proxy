# Next release

Collected while merging. Short and for people; what only we notice doesn't go in.

## Before you update

Nothing so far.

## New

- **The app's first screen says what fault-proxy has seen of your device,** and when an app hung up before anything could be read: which host, when, and the usual causes. Such a connection makes no row, so the app only went on waiting before.
- **The app's steps are for somebody who has never done it:** where a command goes, WireGuard from its first step, and a Chrome of its own that has the proxy and takes the certificate.

- **Runs in the app:** what a test, an agent or the command line saved with `save_run`. Its checks, what was armed, its requests, and a text to copy into a ticket, without hosts. Read that text before you share it: a rule's path can be that of a real request.
  - It says how many connections fault-proxy didn't read. "Passed" says nothing about a write in one of those.

## What a script may notice

- **A saved run counts what wasn't read:** `unread` in its header, a part of `total`. Runs saved before don't have it. A rule with a `sequence` has no `status` there any more.
- **A write changed to a status of 400 or more, without a body, is answered with `{}`.** It got the kept answer of the success before, or an empty one when none was kept.

## Fixed

- A write can be changed to an error by its status alone, also when its kept answer holds a hidden value. That was a 422.
- After a restart, the app says nothing about which hosts are read until fault-proxy has answered. For a moment it could say that a host is read when its writes were real.
