# Next release

Collected while merging. Short and for people; what only we notice doesn't go in.

## Before you update

Nothing so far.

## New

- **Name the hosts to read without a file:** `fault-proxy serve --target api.example.com`, also on `session new`. Repeat it for more. In a session with hosts of its own that lets no writes through, undoing a rule lets none out, so nothing asks.
- **The app** undoes all used-up faults of its window with one question, and a request's details give zesty's own reason, such as why a write was blocked.

## What a script may notice

## Fixed

- The npm client gives back the warning when undoing a rule may let a write out.
- A session that ran out of time says so to whoever asks for it next, and whether a write may be real since. It stood only in the daemon's log.
