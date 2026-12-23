# Next release

Collected while merging. Short and for people; what only we notice doesn't go in.

## Before you update

Nothing so far.

## New

- **Name your API while zesty runs:** `fault-proxy read api.example.com`, for the session `default` too, and `read --stop` to end it. One host at a time. Or at the start, without a file:
  `serve --target api.example.com`, also on `session new`, repeated for more. Then its requests can fail, and its writes are blocked unless the session allows them. Every program that uses any of fault-proxy's ports
  needs the certificate for that host then, in other sessions too. In a session with hosts of its own that lets no writes through, undoing a rule lets none out, so nothing asks.
- **The app asks which address your app talks to,** or offers those it saw go past unread. From a fresh start to the first failed request takes no command line any more.
- **The app** undoes all used-up faults of its window with one question, and a request's details give zesty's own reason, such as why a write was blocked.

## What a script may notice

## Fixed

- `fail` says how many of the newest requests "would have matched". "Were like this" sounded as if they had failed.
- The npm client gives back the warning when undoing a rule may let a write out.
- A session that ran out of time says so to whoever asks for it next, and whether a write may be real since. It stood only in the daemon's log.
