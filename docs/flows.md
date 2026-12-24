# How it works, in diagrams

One picture for each flow, as built today. The details are in the [spec](spec/00-overview.md).

- [A test, step by step](#a-test-step-by-step)
- [What happens to a request](#what-happens-to-a-request)
- [How a request finds its session](#how-a-request-finds-its-session)
- [A session's life](#a-sessions-life)
- [Getting a device ready](#getting-a-device-ready)
- [Before stopping a daemon](#before-stopping-a-daemon)

## A test, step by step

The rule fails one request, so the retry reaches the real API. Each mark is taken right before an action, so that an
earlier request can't be mistaken for the one that action caused.

```mermaid
sequenceDiagram
  participant T as Test
  participant A as App
  participant F as zesty-fault-proxy
  participant B as Real API
  T->>F: arm a rule: 503, times: 1
  T->>F: mark
  T->>A: open the screen
  A->>F: GET /bills
  F-->>A: 503, from the rule
  T->>F: wait_for_flow: this rule,<br/>status 503, after the mark
  F-->>T: it was served
  T->>A: check the error screen
  T->>F: mark again
  T->>A: tap Retry
  A->>F: GET /bills
  F->>B: forward: rule used up
  B-->>F: 200
  F-->>A: 200
  T->>F: wait_for_flow: forwarded,<br/>status 200, after the new mark
  F-->>T: it got through
  T->>A: check the recovered screen
  T->>F: verify the expectations
  F-->>T: passed, or which failed
  T->>F: disarm the rule
```

## What happens to a request

### First, is it decrypted?

A session can only apply rules to its own targets. The write block applies to every decrypted request.
A silent tunnel counts toward `open_connections` but has no flow row until the first byte passes or either side closes.
An unread tunnel can carry writes. If a session later targets its host, the flow changes to
`tunnelled-closed` with the elapsed time. A write may already have reached the API.

```mermaid
flowchart TD
  C[A connection<br/>to a host] --> T{{Does any session<br/>target the host?}}
  T -->|no| P{{Does its name<br/>lead to a public<br/>address?}}
  P -->|no| R[refused]
  P -->|yes| U{{Can it be<br/>reached?}}
  U -->|no| X[upstream-error]
  U -->|yes| A{{Targeted before<br/>data passes?}}
  A -->|yes| D
  A -->|no| N[tunnelled,<br/>unread]
  N -->|host targeted later| Z[tunnelled-closed]
  T -->|yes| D[Decrypt it and<br/>find the session]
  D --> S{{Does this session<br/>target the host?}}
  S -->|yes| E[Try its rules]
  S -->|no| B{{Is it a write that<br/>this session does<br/>not allow?}}
  B -->|yes| K[blocked, 403]
  B -->|no| F[forwarded,<br/>unchanged]
```

### Then, which rule handles it?

The first rule that passes every check handles the request. A blocked write is a method other than GET, HEAD or OPTIONS
that `allow_writes` doesn't allow: only a rule that answers it without the real API can still handle it.

```mermaid
flowchart TD
  Q[A request<br/>to a target] --> N{{Another rule<br/>to try?}}
  N -->|yes| M{{Does it<br/>match?}}
  M -->|no| N
  M -->|yes| W{{Would it send on<br/>a blocked write?}}
  W -->|yes| N
  W -->|no| L{{Within its limits?<br/>1. window_ms<br/>2. times<br/>3. after<br/>4. probability}}
  L -->|no| N
  L -->|yes| A[This rule<br/>handles it]
  N -->|no| B{{Is it a<br/>blocked write?}}
  B -->|yes| X[blocked, 403]
  B -->|no| F[forwarded,<br/>unchanged]
```

### Last, what does the rule do?

If the app leaves before it has an answer, the outcome is [`abandoned`](spec/01-rules.md#identity-and-evidence), whatever the rule.
If the real API is needed but can't be reached, the app gets a 502 and the outcome is `upstream-error` instead. The faults
`truncate` and `slow_body` need it too, because they spoil a real response.

```mermaid
flowchart LR
  R[respond] --> R1[served]
  R -->|its file is gone| R2[answer-failed, 500]
  K[block] --> K1[blocked]
  F[fail] --> F1[failed:reset,<br/>failed:hang, ...]
  P[pass] --> P1[forwarded]
  W[forward] -->|no rewrite applies| W2[forwarded, or<br/>rerouted with to]
  W -->|rewrite done| W4[rewritten]
  W -->|rewrite not possible| W5[rewrite-skipped<br/>or rewrite-failed]
  T[throttle] -->|body not slowed| T2[throttled]
  T -->|body slowed| T3[throttled-pending]
  T3 -->|all sent| T4[throttled]
  T3 -->|cut short| T5[throttled-<br/>incomplete]
```

## How a request finds its session

The header is `X-Fault-Session`, and a name that doesn't exist counts as no. It can only be read in a decrypted request, so a
tunnelled connection skips that question. A port or a phone with a session of its own can't use another: a request there whose
header names one gets a 403, isn't sent on, and is `blocked` in its own session's flows, with the reason.

```mermaid
flowchart TD
  P{{Is it on a<br/>session's port?}} -->|no| W{{Is it a session's<br/>WireGuard peer?}}
  W -->|no| H{{Does its header<br/>name a session?}}
  H -->|no| S{{Is it a session's<br/>source address?}}
  S -->|no| D[default session]
  P -->|yes| U[That session]
  W -->|yes| U
  H -->|yes| U
  S -->|yes| U
```

## A session's life

### From create to end

The idle limit is 30 minutes unless you set another (0 means never), and a session with an open flow stream is never idle.
The `default` session is always there: it has no idle limit and can't be ended.

```mermaid
stateDiagram-v2
  state "Open" as Open
  state "Watched" as Watched
  state "Ended" as Ended
  [*] --> Open: create
  Open --> Open: a request or API call<br/>restarts the idle time
  Open --> Watched: a stream opens
  Watched --> Open: the last stream closes,<br/>idle time starts again
  Open --> Ended: ended, or idle too long
  Watched --> Ended: ended
```

### What a stream client sees

Every `flows` event has an id, and sending the last one back resumes the stream after it. A new session with the same name is
never streamed as the old one: the open stream ends, and resuming with an old id gets `reset`.

```mermaid
sequenceDiagram
  participant C as Client
  participant D as zesty-fault-proxy
  C->>D: open the stream
  D-->>C: flows: those still kept
  D-->>C: flows: new and changed ones
  opt the session is reset
    D-->>C: reset: drop your rows
    D-->>C: flows, with a new id
  end
  opt rows were dropped unsent
    D-->>C: gap: some are missing
    D-->>C: flows: what is left
  end
  opt the connection breaks
    C->>D: reconnect with Last-Event-ID
    D-->>C: flows: changes since that id
  end
  opt the session ends
    D-->>C: flows: the last ones, if any
    D-->>C: end
  end
```

## Getting a device ready

The [device guide](testable-apps.md) has the full steps.

### A device that uses a session's own port

`device attach` sets the device's proxy and records what it changed, so `device detach` can undo it. It installs the CA
only on a rooted emulator (such as Google APIs); on a phone, open `http://fault-proxy.test/` in its browser.

```mermaid
flowchart TD
  S[session new S<br/>#45;#45;port 0] --> Q{{Which device?}}
  Q -->|Android emulator| E[device attach<br/>SERIAL<br/>#45;#45;session S #45;#45;ca]
  Q -->|Android on USB| U[device attach<br/>SERIAL<br/>#45;#45;session S]
  Q -->|BrowserStack| B[Point its Local<br/>app at the port]
  U --> U1[Install the CA<br/>by hand]
  B --> B1[Pass the CA as<br/>a custom<br/>certificate]
  E --> R[Routed,<br/>CA installed]
  U1 --> R
  B1 --> R
```

### A phone on Wi-Fi, or the iOS Simulator

WireGuard carries everything the phone sends, even from apps that ignore a proxy setting. The Simulator shares the Mac's
network: `simulator attach` sets a PAC on the Mac for the target hosts only, and `simulator detach` puts the settings back.

```mermaid
flowchart TD
  Q{{Which device?}} -->|Phone on Wi-Fi| W[wg peer add<br/>NAME #45;#45;endpoint<br/>MAC_IP]
  W --> W1[serve<br/>#45;#45;wireguard]
  W1 --> W2[session new S<br/>#45;#45;peer NAME]
  W2 --> W3[Scan the code,<br/>turn on the<br/>tunnel]
  W3 --> W4[Install the CA:<br/>10.66.0.1/ca.crt]
  Q -->|iOS Simulator| I[Trust the CA<br/>with simctl]
  I --> I0[session new S<br/>#45;#45;port 0]
  I0 --> I1[#45;#45;session S<br/>simulator attach]
  W4 --> R[Routed,<br/>CA installed]
  I1 --> R
```

### Up to the first decrypted request

An installed CA is not always a trusted one. An app that pins its certificates never gets past the last step.

```mermaid
flowchart TD
  R[Routed,<br/>CA installed] --> P{{Which system?}}
  P -->|Android| A[Use a debug<br/>build that trusts<br/>user CAs]
  P -->|Your own iPhone| I[Turn on full<br/>trust for the CA]
  P -->|Others| O
  A --> O[Open a screen<br/>that calls<br/>the API]
  I --> O
  O --> F{{What do the<br/>flows show?}}
  F -->|the request's path| Y[Ready: it was<br/>decrypted]
  F -->|only tunnelled| T[Not a target:<br/>add it, make a<br/>new session]
  F -->|nothing| N[Run doctor,<br/>check the route<br/>and CA trust]
```

## Before stopping a daemon

`started_by` in `/v1/health` is only a label, so it doesn't answer the first question. Even when all is quiet, someone may be
only watching, or a device may be set to use the proxy and quiet for now.

```mermaid
flowchart TD
  S{{Did this program<br/>start the process?}} -->|no| L[Leave it running]
  S -->|yes| M{{Does health have<br/>open_connections?}}
  M -->|no: an older daemon| K[Ask the user]
  M -->|yes| O{{Is that 0,<br/>active_sessions<br/>empty, and only<br/>default listed<br/>in sessions?}}
  O -->|no| K
  O -->|yes| Z[No sign of use,<br/>but no proof]
```
