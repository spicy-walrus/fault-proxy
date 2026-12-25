# The desktop app: design

**Status:** 23 Dec 2026. Four steps are built: [a window that finds the daemon, lists a session's requests as they happen, makes one fail, and changes a real answer](#what-is-built).
Everything else here is design only. This page records what is decided and why, and [what is still open](#still-open). Some of it needs daemon work that [doesn't exist yet](#what-the-daemon-must-offer-first).

- [What is built](#what-is-built) · [Purpose](#purpose) · [Who it is for](#who-it-is-for) · [Places](#places)
- [Main flows](#main-flows)
- [What the app may and may not do](#what-the-app-may-and-may-not-do) · [Privacy](#privacy)
- [Outcomes](#outcomes) · [The mark, and when it moves](#the-mark-and-when-it-moves) · [Colour tokens](#colour-tokens)
- [Decisions](#decisions) · [What the daemon must offer first](#what-the-daemon-must-offer-first) · [Still open](#still-open)

## What is built

**Finding the daemon.** The window reads `/v1/health` every two seconds. It says when no daemon is running, when it can't use what answers (a
refused secret, or another program on that port), and when the daemon is older than 0.4.0. A button starts it
with [`zesty-fault-proxy start`](../spec/04-cli.md#start-and-stop), with the hosts that were read when it was last seen, and the card says before what that blocks or
lets out. After a restart the window names each host that no session reads any more.

**The status line,** on every page, says in a few words what the daemon does now and who can come in: "Running, this Mac, iPhone". Three states have a shape of
their own: open to the network, stopped, no answer. All of it is asked every two seconds, and nothing is remembered. A press opens a place to set things: what
is armed in every session, with Undo; whether agents may show things; an address to read; the proxy's address to copy; a check of the setup; and Stop. Stop
names what would be lost, asks again if that has grown meanwhile, and ends only a daemon that `zesty-fault-proxy start` started.

**The list.** Pick a session and its requests appear as they happen, newest last: time of day, outcome, method, host, path, status and how long it
took. With one host, that is said once, in the column's head. A path that doesn't fit loses its middle, not its end. The list follows the newest until you scroll up, press “Hold the list” or select a row, and then stays where it is. Enter or a click opens what is known about a request,
and Escape closes it. The window says when a session was reset or has ended, when requests are missing, and when the connection is lost, which it
then tries again. It holds the 10,000 requests the daemon keeps, and up to 20,000 while you have scrolled up. It opens on `default`, which never
expires, so looking keeps no other session alive.

- **Search** looks for every word in the path, method, status and outcome. "zesty did it" and "Went wrong" narrow the list too. Neither hides that a fault
  is armed or was served: that has its own strip.
- **Connections that passed by unread** are folded into one line with their number, and "Show" lists them.
- **A session that never had a request** shows how to point an emulator, a phone or a browser at it, with the commands for this session and this Mac.
  Copy copies one; the app runs none of them. A session that nothing can be pointed at says why.

**Fail this next time.** From a request, pick what goes wrong: an error (503 first), a slow answer, or no connection. The sheet says in words
what will happen, to which requests, and whether the real API is called, which matters most for a write. Parts of the path that look like
ids become `{id}`, and the path can be changed. It happens once, or every time until you undo it.

- It arms an ordinary rule, ahead of the others, with an id that starts with `studio-`. Rows it handled are marked "yours", and those another window or an earlier opening armed "Studio".
- Before arming, the daemon says what its rules do with that request now ([dry run](../spec/02-control-api.md#dry-run-of-a-flow)), so the sheet can say
  what the request after that will get. A slow answer isn't offered for a write that the session blocks: there is no real answer to slow.
- A request that changes something is never failed or cut off just once: that goes on until undone. A browser sends it again by itself when its
  connection breaks, a tap on Try again does so after an error, and that one could be real.
- While it is armed the mark listens and Undo is in reach, whichever session is on screen. The window asks the daemon every second, and at once
  when a row arrives, and says when it was served, when something else gets the request first, and when the rule, the session or the daemon is gone.
- Once served, it follows the next request with the same method, host and exact path: when it came, and what it got. It says "asked again", never
  "recovered", because zesty sees requests and not the screen. One that was already under way when the fault was served doesn't count.
- "Do it again" arms the same fault. "Copy for a ticket" copies what was armed, served and asked next as plain text, with `{id}` for the parts of the path that look like ids and without the host.
- One at a time.

**WebSockets.** One row for each, from open to close: who ended it, and how many messages went each way. A blocked one says that its opening did reach the server,
and has the entry for `allow_writes` to copy; the app allows nothing by itself. What the app sent over an allowed one is counted and called real, as no check sees it.
An open one is called open only for as long as the daemon is heard. "Cut this next time" arms a cut behind the rules that are there, and then says whether the app
came back. "Cut it now" cuts an open one and asks nothing, as nothing gets out by it.

**Change this answer.** Open a real answer, edit it as text, and the app under test gets the next real answer with only those edits, once. The daemon does the work
([Changing an answer](../spec/02-control-api.md#changing-an-answer)); the app lists each edit under the text (where, from, to) and says on which line it
stops being JSON.

- **A session keeps no answers by default.** The app asks before it turns that on, because it is on for everyone who uses the session. The next answer
  like it then opens by itself. When the app closes it is done with them, and the daemon keeps them only while somebody else has asked for them too.
- Values that the daemon hides stay hidden here. In a read they can be left alone, and the app under test still gets the real ones. A request that changes
  something on the server is answered by zesty and not sent, so there the sheet names the ones to fill in.
- Such a request changed to an error stays so until it is undone, because an app may try again by itself. The sheet says so. An error alone is sent with
  an empty answer, so that nothing hidden has to be filled in.
- A request that a rule sends to another server gets that server's answer changed, and the sheet says which server is called. It doesn't say that the real API isn't: it may be the same one.
- An edit is dropped only after a question, quitting included; closing the window keeps it; Cancel, beside Arm, doesn't ask. It stays when the session is reset or
  zesty is restarted, but can't be armed then: flow numbers begin again, so its number may be another request's. Before it arms an edit the app
  checks that the flow still has the edit's method, host and path.
- An answer that no longer looks like the edited one is passed on as it is. The window says where they differ, and waits for a newer one to edit.
- It has an id of the app's own, so nobody else's change takes its place, and it takes nobody else's.

**Quitting undoes it, closing the window doesn't.** With its window closed the app goes on in the menu bar, where the icon shows what is armed; the first time it says so. Quit
takes back every fault this copy of the app armed, and asks first if one is still waiting, or if others have one armed: nothing would show that any more, so it names them and offers
to undo all. Without an icon closing is quitting. Choosing Quit again while it asks counts as a yes, for the faults it asked about and no other. Quit from the Dock and logging out can't be asked
about: they undo it straight away, except a fault that keeps a write from the real API, or may. That one stays armed, and the next start asks.
**What the app doesn't know, it doesn't undo unasked.** If zesty doesn't answer in time or gives an error or something that isn't zesty's, or is too old to say what undoing lets out
(before `says`), the app asks with a general sentence, "Undone, a write may reach the real API.", and says why it can't tell more. If nothing listens
there any more, no rule is left, and the app just quits.
**A phone on a bad line holds changes up.** While any phone's line is bad on purpose, zesty first finishes what that phone had begun, up to 15 seconds for each change. The app waits as long as
the command line does, a minute, and after two seconds says what it waits for. A refusal with `busy` is no question about a write: nothing was changed. What the app takes away by itself, used-up faults, waits until no line is bad,
as any change ends a `lift` early. Quitting takes up to 25 seconds then, stops at the first fault that is held up, and names what is still armed; quitting again leaves at once. Quit from the Dock sends all its undos at the same time, and
zesty finishes them without the app. Not where a phone holds them up for longer than 15 seconds, as one that fell asleep does: they are refused, nobody hears it, and the faults stay armed. The next start shows them.
**A phone's line is made bad only after what that means was read.** "Bad line…" stands at the head of a session with a phone in WireGuard, if this zesty can do it. The sheet offers *slow* for 1, 5 or 10 minutes, or *stopped, as in a lift*, and above its
button stand zesty's own sentences: leave WireGuard on, keep mobile data off, the whole phone has it. In a session that lets writes through it says too that more of them can become real. If the person wasn't told that, because the session has
let them through only since, zesty refuses. A phone without a session of its own gets the command for one, not a session: a new one reads no hosts, and what isn't read is real.
**Quitting ends the lines that this copy made bad, before any undo.** Only that frees what a sleeping phone still holds. From the Dock too: "off" first, then up to 0.3 seconds until zesty says that the line is off, then all undos at once. A line that got no answer
isn't this copy's. It is named on quitting like anybody's. No line is kept on disk: each ends by itself within 10 minutes.
**A bad line is seen wherever a fault is, and can be ended there.** A strip above Traffic names each phone whose line is bad on purpose, whoever made it so: which phone, slow or stopped, who, and how long still. It is there
whichever session is open; the row of the session has a mark, and the icon and the menu count it like an armed fault. "End it" ends that very line, by its number, and never one that was switched on since. A line that is off but not done says so
and has no button. If zesty stops answering, the time is no longer counted down: it isn't known then how the line is. Closing and quitting name each line that stays; "Undo all and quit" ends the lines first, as every undo would wait for them.
The app learns all this without naming a session, so looking keeps none from expiring. There is one exception: after a `lift` that it saw, it asks that session once whether somebody's change ended it early, as such a lift proves nothing.
**A request says that its phone's line was bad, not that it was slowed by it.** zesty knows only that both were at the same time. The row has a mark beside its outcome, "slow line" or "line stopped", and a search finds it. The sheet, the story after a fault and its
ticket say it in a sentence. A saved run says for how long the line was bad and how many requests met it, also in its ticket and also without checks: an app that gave up before zesty saw it made no request, and then "no payment was sent" may only be the line.
**An undo without that warning is zesty's decision.** Two rules may keep a write in only together, and two copies of the app may undo one each at the same
moment. So wherever nobody was told that a write may get out, on quitting, tidying up or an Undo without a question, the app sends `if_safe=1`: refused
if undoing it could let a write reach the real API, as far as the session shows, and looked at and undone in one step. A refused one stays armed and in the
list; Undo in the window then asks with zesty's reason, otherwise quitting or the next start does. The app first looks for `disarm_if_safe` in zesty's
features and never sends it without. There the rule stays armed. (0.4.0 and 0.4.1 would refuse it with a 400; the app doesn't rely on that.) What is done with goes one after another.
**A rule is this window's only by session, id and arm together.** The same id in another session, or armed again by somebody else, is not its own: it is
shown and undone as somebody's, and closing leaves it. A request tells only the rule's id, so "yours" in the list goes by session and id.
If that isn't possible, because the app crashed or zesty didn't answer in time, the next opening shows what was left, with Undo. A fault still
on its way to zesty is waited for. **One whose arming got no answer isn't this window's:** without the arm from zesty's own reply it can't be told from another rule
with its id. The sheet says that it may be armed, and it stands in the list of what is armed like anybody's, with an Undo that asks. No undo is ever sent without an arm.

To know its own faults from anyone else's, each open copy keeps a private list of what it armed (session, rule id, host, method, path, never what was typed into an answer) in
`~/Library/Application Support/dev.zesty.studio/armed`, and holds a lock on it. A list that is locked belongs to a copy that is still open, and
is left alone. A list is deleted once its faults are undone.

The page can ask for these three faults, a cut WebSocket and one changed answer only. It can't send a rule of its own, or undo one that its copy of the app didn't arm. It can arm them for any host and path of any
session, not only for the request on screen: that would take hostile code in the page, and nothing in the app loads any.

To build and open it on a Mac with macOS 14 or later, Rust, CMake and Node 24:

```sh
cd apps/studio
npm ci --ignore-scripts
npm run app
open "src-tauri/target/release/bundle/macos/zesty Studio.app"
```

## Purpose

zesty Studio is a window on the zesty-fault-proxy daemon. It helps a person break one request on purpose, see that the fault was really
served, and prove that the app under test recovered. It has two targets:

- the first served fault within 2 minutes of opening the app;
- every later fault in 3 clicks: pick, arm, mark.

macOS comes first, 14 or later: the app's page needs the WebKit of Safari 17. `zesty-fault-proxy` itself runs on macOS 11. Windows and Linux follow only if people ask.

## Who it is for

| User | Wants to | Mostly uses |
|---|---|---|
| QA tester, daily, on devices | Make the error screen appear on a real phone, prove the retry, file it | Menu bar, Devices, Runs |
| App developer, weekly, at a desk | Reproduce a 503 or a timeout, then check the fix | Traffic, Rules |
| Test automation, headless | Run the same faults in CI | The CLI and npm client; the app only to write rules and read runs |
| AI agent, over MCP | Arm faults and read flows for someone | Nothing visual; its person uses Agents to oversee it |

The app is designed for the first two.

## Places

One window with six places. It opens on **Traffic**.

| Place | Its job |
|---|---|
| **Traffic** | The flow list with a timing waterfall and a strip of armed rules. A flow's detail shows the request, the response, real against served, timing and the rule. "Fail this next time" and "Change this answer". Also a timeline view, and "What would the rules do now?" |
| **Overview** | The dashboard: what is ready, what needs you, the last 15 minutes by outcome, armed faults, devices, latest runs |
| **Rules** | Armed and saved rules, a builder, and an explanation of why a rule would or wouldn't fire |
| **Runs** | Saved runs: a row for each, its checks and verdict, and text to paste into a ticket |
| **Devices** | Each device with its route and checks, a setup guide for each kind, and Doctor |
| **Agents** | Connected MCP clients and what they did. Hidden until one connects |

Outside the window:

- **Menu bar:** a glance while another app is in front: is that zesty, undo it, does it still run? It has the window, which zesty it shows and how it stands, the last request that
  zesty answered, changed or blocked, three armed faults with Undo, the app's switches, an address to read, Stop and Quit. A line of macOS is one text, so each says what a press does. What
  has to be asked is asked in the window. Each phone's bad line can be ended here too, with the time that is left in whole minutes. No list of the newest requests: most aren't zesty's doing. The app asks a session for its rules or requests only when they have moved, as asking
  keeps it from expiring, and never lets the page feed the icon: its clock runs slowly while the window is hidden.
- **Run HUD:** a small window that stays on top during a run, with the last outcome, the last 16 as a strip, what is armed, and
  Mark. Off by default.
- **Settings:** a sheet for appearance, agents, privacy and updates.

They are built in order of value: menu bar, Traffic, Devices, Rules, Runs, Settings, Agents, then the extra Traffic views.
Overview needs Devices and Runs to feed it, so it comes after them. First run comes last, because it is built from the device guides.

## Main flows

### The core loop

The two places where people are left guessing each get an answer on screen: an explanation when a fault didn't fire, and a mark to
tell the retry from other requests.

```mermaid
flowchart TD
  D{{Device ready?}} -->|no| S[Set it up<br/>in Devices]
  S --> D
  D -->|yes| P[Pick a fault]
  P --> A[Arm it, once]
  A --> M[Mark, then act<br/>on the device]
  M --> F{{Was it served?}}
  F -->|no| X[Explain why,<br/>fix, try again]
  X --> A
  F -->|yes| C[Check the<br/>error screen]
  C --> R[Mark, then<br/>tap Retry]
  R --> G{{Did the retry<br/>get through?}}
  G -->|yes| Y[Recovered]
  G -->|no| N[The app didn't<br/>recover: write<br/>the defect]
```

A run is saved only if that was asked for when its session was created. After the fact is too late.

### Opening the app

The app attaches to a daemon that is already running, or starts the one it ships with. It never runs a second one beside the first.

```mermaid
flowchart TD
  O[Open the app] --> H{{Does the control<br/>address answer?}}
  H -->|no| B[Start the bundled<br/>daemon, which<br/>the app owns]
  H -->|yes| K{{Is the secret<br/>accepted?}}
  K -->|no| E[Say so, and<br/>start nothing]
  K -->|yes| V{{Does it have the<br/>features the<br/>app needs?}}
  V -->|no| L[Read-only, and<br/>suggest an update]
  V -->|yes| T[Attach: the app<br/>doesn't own it]
```

### Closing and quitting

zesty goes on either way: only "Stop…" ends it, which says first what would be lost.

```mermaid
flowchart TD
  C[Close the window] --> I{{Is the icon<br/>in the menu bar?}}
  I -->|yes| H[Hide it: the app and<br/>its faults go on]
  I -->|no| Q[Quit]
  Q --> A{{Anything armed, by<br/>anybody, or an edit?}}
  A -->|no| E[The app ends]
  A -->|yes| S{{Undo the app's own<br/>and quit?}}
  S -->|yes| E
  S -->|undo all| U[Those of others too, but for<br/>what keeps a write in] --> E
  S -->|stay| H2[Nothing changes]
```

### Adding a device

One question, "Where does your app run?", picks the guide ("What are you testing?" with a zesty that can't be told what to read). Setup ends on proof, a decrypted request from that device, and never on a
Done button.

```mermaid
flowchart TD
  Q{{What are you<br/>testing?}} -->|Android Emulator| E[Set the proxy<br/>and CA]
  Q -->|iOS Simulator| I[Scoped PAC on<br/>the Mac, CA in<br/>the Simulator]
  Q -->|Browser or tests| B[Its own profile<br/>or test fixture]
  Q -->|BrowserStack| K[Its Local program,<br/>CA uploaded once]
  Q -->|Real phone| W[WireGuard, or<br/>the Wi-Fi proxy<br/>if you pick it]
  W --> C[Install and<br/>trust the CA]
  E --> R{{Decrypted<br/>request seen?}}
  I --> R
  B --> R
  K --> R
  C --> R
  R -->|yes| Y[Ready: suggest<br/>a first fault]
  R -->|not yet| N[Show which step<br/>has no evidence]
  N --> R
```

**Built:** the first screen of a session that has had no request yet. It has the six choices, the steps with their commands and what is good to know,
with the session's own name, port, phone and address filled in. What this session can't do is faded, and says why and what to do instead. A phone's own session opens on
its phone. The page only shows commands and runs none. A BrowserStack access key is never asked for: the command says `YOUR_ACCESS_KEY`.

The Simulator's route changes a Mac setting, on the terms of [0006](../decisions/0006-scoped-pac-for-the-simulator.md). The guide must
say that macOS sends requests straight to the real API if the daemon dies, with no faults and no write block.

### Live flows

```mermaid
sequenceDiagram
  participant P as Page
  participant R as App's Rust side
  participant D as Daemon
  P->>R: show this session
  R->>D: open its flow stream,<br/>with the secret
  D-->>R: flows, in batches
  R-->>P: flows, without the secret
  opt the connection breaks
    R->>D: reconnect with Last-Event-ID
    D-->>R: changes since then
  end
  P->>R: show another session
  R->>D: close the first stream,<br/>open the other
```

Only the session on screen is streamed, because an open stream stops its session from expiring. The page handles `reset`, `gap` and `end`
as [the API describes](../spec/02-control-api.md#following-flows), and tells the user when rows were lost.

## What the app may and may not do

**It may:**
- talk to the daemon through the [control API](../spec/02-control-api.md), with the same rights as the CLI;
- run the `zesty-fault-proxy` command it ships with, for Doctor and for attaching or detaching a device;
- read the control secret the way the CLI does, and keep it on its Rust side;
- start the daemon it ships with, and stop that one only;
- remember its own settings, such as mood and edition, and the faults it armed.

**It may not:**
- have a second rule engine, proxy or flow log, or read the daemon's own files apart from the secret;
- give the page the secret, or let the page call the daemon directly;
- stop, restart or replace a daemon it didn't start;
- change a device or the Mac with code of its own: zesty-fault-proxy does that, and journals each change first so that it can be undone;
- turn off the write block, which has no switch, or widen `allow_writes` without the user writing the entry;
- count a run in which an answer was changed by hand as a pass or a fail. Such a run is marked exploratory.

Agreed for later: starting a load script or a passive security scan with a tool the user already has. The app will name the target
hosts and ask first, run only scripts the user picked, and not offer active scanning.

## Privacy

- The app shows what the daemon keeps and nothing more. Today a flow has a method, host, path, status, outcome, rule and timing. It
  has no query, header values or request body. A response body exists only if its session captures bodies, and is redacted.
- Paths can hold account numbers. A screenshot or a shared screen shows them, so ticket text and shared HARs use the share-safe form.
- Runs are saved only when asked for. They hold what the tester wrote (rule names, check names, patterns, an optional label), with
  aliases for real hosts and paths. They have no headers, bodies, screenshots, marks or HAR.
- Runs stay on this computer, never in a repository.
- The app writes down the faults it armed and the sessions it asked to keep answers, until they are undone, so that a crash can't leave one behind unseen. Parts of a path that look
  like ids are already `{id}` there, unless the tester put them back.
- The app sends the control secret to whatever answers at the control address, every two seconds, as the CLI does when it is run. A program
  on this computer that takes the port while no daemon runs would get it.
- No analytics, and the fonts ship inside the app. It talks only to the daemon, with one exception, decided but **not built**: a check for a newer
  version, once a day, against this repository's releases on GitHub. It sends nothing about the user. GitHub sees the address it comes from, as any site does.
  A switch turns it off.

## Outcomes

Each outcome has a shape that can be named without its colour, and the word is always beside it. **Solid: zesty did it.
Outline: it didn't.** The shapes and words are the same in every mood and edition. Every solid shape also has a thin edge in the mood's
text colour, so it stands out on any background. An outcome the app doesn't know keeps the API's word and gets no shape, never the nearest one. The details of a request also give zesty's own reason, where it has one.

| Shown as | API outcome | Meaning | Shape | Colour |
|---|---|---|---|---|
| forwarded | `forwarded` | It went to the real API and back, untouched | Plain arrow, outline | `--fwd` |
| served | `served` | zesty answered. The real API was never called | Citrus wedge | `--srv` |
| answer failed | `answer-failed` | zesty couldn't make the answer that its rule describes, so the app got a 500. The real API was not called | Page, crossed out | `--srv` |
| rewritten | `rewritten` | A real answer, changed on the way back | Two halves, slipped | `--srv` |
| rewrite skipped | `rewrite-skipped` | The change could not be made, so the app got the real answer, untouched | Two halves, not slipped, outline | `--srv` |
| rewrite failed | `rewrite-failed` | The change could not be made, and the rule says to fail then: the app got a 502 | One half left, the other crossed out | `--srv` |
| rerouted | `rerouted` | A rule sent it to the server that it names | Turning arrow | `--srv` |
| slowed | `throttled` | A real answer, sent slowly | Drop | `--thr` |
| slowing | `throttled-pending` | A real answer, being sent slowly now | Drop, dripping | `--thr` |
| slowed, cut short | `throttled-incomplete` | The slow answer ended early: the app left, or the server broke off | Drop, sliced off above a dotted outline | `--thr` |
| blocked | `blocked` | zesty refused to send it on | Stop sign with a bar | `--blk` |
| refused | `refused` | zesty would not connect to that address | Shield with a cross | `--blk` |
| failed | `failed:<kind>` | zesty broke this one on purpose | Diamond, cracked in two | `--fal` |
| API error | `upstream-error` | The real API could not be reached, or the server that a rule sends it to: then that one is named | Warning triangle, outline | `--muted` |
| tunnelled | `tunnelled` | Not a host this session tests, so it passed by unread | Pipe, outline | `--muted` |
| tunnel closed | `tunnelled-closed` | zesty cut an unread connection, so that it can read the next one | Capped pipe | `--muted` |
| app gave up | `abandoned` | The app stopped waiting before it had an answer | Hourglass, outline | `--muted` |
| connection dropped | `dropped` | A fault on another request closed the connection they shared | Line with a cross, outline | `--muted` |
| pending | none yet | No answer yet | Broken ring, outline | `--muted` |

Only what is still happening moves:

| When | Motion |
|---|---|
| A rule is armed and waiting | A slow pulse, until it is used up |
| A response is being slowed | Drips, until the last byte is sent |
| A request has no answer yet | The ring turns |
| A row has just arrived | One pop and one ring, then still. In a burst, only the newest row |

## Switching devices

A list at the side, one row for each session: the kind of device, its own name, the session's name (commands need it), whether it is connected or when it last was, and how many
rules still wait there. `default` comes last, and only if it is open or something uses it. Rows never change places: a new one joins at the end. A small square on the icon says
that a session that isn't open has new requests. ⌘1 to ⌘9 and the arrow keys switch, and an edit that isn't armed is asked about first. "Connect a device" opens the
first screen again, with a way back. Below 760 px, folded by hand, or beside an open sheet in a window under 1120 px, only the icons are left.
All of it comes from three requests every two seconds, however many sessions there are, and none of them keeps a session from expiring.

## Which API is tested

Without a host to read, zesty lets everything pass by, and there is nothing to fail or change. So the first screen asks "Which address does your app talk to?" above
the six choices. A pasted link will do. zesty forgets its hosts when it is started again, so the app remembers the last five, on this Mac only, and offers each with
one press; none is added by itself, and one taken away is forgotten. It can be skipped, as many testers don't know the
address: once the app is connected, the empty list shows the hosts it didn't read, each with **Read it** (also those it refused: unread, zesty connects to no private address), and the details of an unread request have "Read this host".
Both say that what an app changed at a host that passed by really happened. In all three places the host goes to the session that is open, `default` too, and the app says what follows:
"zesty reads api.example.com now, and blocks every write there that this session doesn't allow."

- **Nothing is asked if no write can get out by it.** If the session allows some writes, a further host can let one out (it may use up a one-time fault), and zesty
  refuses until the person has said yes. "Stop reading", under "Connect a device", always asks. A yes is for the hosts as they were on screen (`targets_rev`).
- **What is said of reading is never kept.** zesty forgets its hosts when it is started again, and anybody may take one away. So every such sentence is made from what the
  session reads now, asked for each second, and none is shown while zesty doesn't answer. If a host that this window has seen read isn't any more, that comes first, above
  everything: "zesty doesn't read api.example.com any more, so a write there may reach the real API", with "Read it again". After a restart the question stands there again.
- The daemon doesn't tell whether a session allows some writes, so no sentence claims that all are blocked. The end of a session is told with zesty's own words about what it lets out.
- **It ends the question at Undo.** In a session without hosts of its own, that question offers "Undo, and go on reading": zesty takes in the hosts that the rules name,
  and then undoes without a warning, as their writes stay blocked.
- A zesty that can't change its hosts while it runs (no `targets_rev`) gets none of this.
- **A host is opened for everything that goes through zesty,** not for this session's app alone. So the app adds: "Every program that goes through zesty has to trust zesty's
  certificate for that."

### What a guide says of the device

A guide says at its connecting step what zesty has seen: "Seen: jos-iphone", "Seen: something on port 8899", "Attached: Pixel 9. Nothing has come from it yet." **It ticks the step
only for a phone's own tunnel over WireGuard,** and only if its name says that it is an iPhone, or runs Android. An attached emulator, phone or Simulator is its port for zesty, and any program of this
computer can use a port: there it says "Seen: something over Pixel 9's connection". A device that only an earlier run attached isn't mentioned until something comes from it.

**A hang-up is told, with its usual causes.** An app that connects and ends before zesty could read anything makes no row, and the window used to go on waiting. Tried with
a real iOS: without the certificate, with an app that takes only its own, and with one that gave up, zesty sees exactly the same, and no reason. So the app names them all and
says for certain only what an app said itself in a TLS alert. What was read before says little more: on Android a browser may accept what an app doesn't, Simulators share one
route, and programs of a computer one port. Only an iPhone's own tunnel shows that the phone trusts the certificate. The condition is the one of `zesty-fault-proxy doctor`: a spare connection to a
host that was read is no problem. It says when it was, stands first on the first screen and as one line with "Why?" in the list, and goes after ten minutes.

**A phone that never came** may be looking for this computer at an address it no longer has. If the settings saved here name such an address, the first screen says so, with the one to put there. It says "if its WireGuard
app says that too": the phone may have been mended since, and nobody here can see it.

**The steps are for somebody who has never done it:** commands go into the Terminal app, and the guide says so. WireGuard begins with `start --wireguard`, with the hosts that are read now, and the app for the phone. The browser guide
starts a Chrome of its own that has the proxy and takes the certificate.

## What is armed

"4 armed" at the top (it is there while the session has any rule, used-up ones too) opens a list of every rule in the session, whoever armed it: one plain sentence, the same that `fail`, the MCP server and `rules armed` say, who armed it, how
often it was used, and which request used it last. Rules that do nothing any more, used up or out of time, stand below. **Undo** works at once for a rule of this window. It asks first, and says why, for one from a rules file or from somebody
else, and for any rule that keeps a write from the real API, with the daemon's own reason (`if_undone`). The Undo that stands there right after arming asks the same way for such a rule, and for one that couldn't be looked at. Quitting, which undoes its own, says it too. A used-up rule of the app's own is taken away by itself, but not one that still keeps writes in: that one stays until the app is quit, or until **Undo the used-up ones** is pressed ("Undo yours", if others have some too): one question for all, and not for one whose request still waits. It takes in what the app's list has from an earlier start. **When the app can't ask,** as it is quit from the Dock, by logging out or by a crash, such a rule, or one it couldn't look at, stays armed and the next start asks about it; until then `rules armed` shows it, armed by zesty Studio. The others are undone; after a crash the next start shows them, with Undo. It undoes only the arming that was on screen. Who armed a rule is what a program calls itself: a label, no proof.

A request that has no answer yet stands above the list, with how long it has waited and the rule that holds it.

## Saved runs

**Runs,** beside Requests at the top, shows what a test, an agent or the command line saved, and says how one is made: the window can't, as a run is a session of its own and the default one can't be
saved. Read only. A run has its checks, the failed ones first ("wanted 1, was 3"), what was armed in a sentence each, its requests, and the text for a ticket, which stands there to be read before it is
copied: title, verdict, checks, rules, the first 20 requests that a rule handled, and the others as a number. It names no host, and an id in a path becomes `{id}`; the title and the names are as somebody
typed them, and a line says so. zesty keeps no real path of the traffic in a run: a request has the path of the rule that handled it, the others are "path 2".

"Passed" without a single request is said to be just that. Runs takes only the place of the requests: a warning, such as a host that isn't read any more, stays above it.

## Buttons

All have one style, in `App.svelte`. Under the pointer orange rises from below and the button's icon makes one small move; pressed, the button gives. A list to pick from fills the
same way. With Reduce Motion only the colours change. The keyboard ring stands 2 px off the button, so it is seen on an orange one too. A button that can't be used is faded
and doesn't move. Icons are hidden from screen readers: a button that is only an icon has a name. **In the list of requests nothing moves:** a row changes its ground, no more.

## The mark, and when it moves

The mark is half an orange and half a network, in a ring ([still](../assets/mark.svg), [listening](../assets/mark-listening.svg)). In
the app, its network half takes the mood's text colour, its citrus half and ring take the edition's, and the dots stay teal.

| State | When | What moves |
|---|---|---|
| Still | Nothing is armed: most of the day | Nothing |
| Hello | The app opens, once | The ring draws itself, the halves meet, the dots light. Just over a second |
| Listening | A fault is armed | A signal runs from the citrus along the network, every 3.6 seconds |
| Served | A fault goes out, once | The segments squeeze in turn and one ring goes out. A green tick stays |

In the menu bar the icon is the logo, drawn simpler, and says what is so now by a shape of its own for each (`picture.rs`): the logo when nothing is
armed; the full orange disc with the logo dark in it, and a count, when something is; its ring open when anybody on the network can use zesty; grey and
struck through when it isn't running; and a broken ring with "?" when a write may be real: zesty doesn't answer, reads nothing yet, or lost a host by a restart.

What just happened is drawn into that shape for 4 seconds, never over it: a fault was served (a thick ring; on the full disc the wires run out to the edge), a
write was blocked (a red bar before the wires). A red point at the corner says that an agent, or another program with a label of its own, armed something or let writes through, and stays until the
menu is opened or the window is in front. That an agent *undid* something isn't told: zesty doesn't say who did. A burst of requests changes the picture
once in 4 seconds at most, and nothing is drawn into "not running" or "?". The menu and the icon's tooltip say the same in words.

**Its shape is black or white, as the menu bar needs, and colour only fills it:** the bar lets the picture behind it through, and no other colour is seen on all of them. Each screen's bar is light or dark by itself, so macOS asks for the picture
for each bar when it draws it, and there is no answer for all. The half of the orange has the edition's colour; what is armed is orange in
every edition, with the logo dark in it. "Icon like macOS's own" makes it one colour, the menu bar's, but for the armed one: that is the same in both. Nothing in it moves, and the Dock icon doesn't either.

**Reduce Motion**, or motion turned off in Settings, stops every animation on this page. Each state is then a still picture, and no
information is lost: the words, shapes, fills and counts still tell the states apart.

## Colour tokens

A **mood** colours the whole window and an **edition** colours the brand, which makes 48 combinations. Both are CSS variables, shared by
every window. Zest dark and Orange are the defaults.

### Editions

`--brand` is used for the mark, a 3 px stripe across the top of the window and buttons under the pointer. It never means an outcome.
Edges, focus rings and signs have `--edge`: the brand in dark moods, the text colour in light ones, where no edition reaches 3:1. No word
has the brand's colour. The badge that counts what is armed has `--armed`, orange in every edition, as it is a meaning. What warns has
`--danger`, a text field an edge of `--muted`. Every colour stands once, in `src/look.css`, and `test/look.test.ts` does the sums: 4.5:1 for
words, 3:1 for edges and signs, also on the tinted grounds, for all 48.

"Appearance…" in the status sheet opens a sheet with a tile for each mood, painted in its own colours, and one for each edition. **A choice is worn and kept at once,** as any setting of a Mac, and the window beside the sheet
shows what it does. For as long as the sheet is open, a button leads back to the look from before. The choice is one small file in the app's folder, `look`, and not the page's own, as the menu bar is there without a window. The page asks for it
before it draws anything. A file that says nothing known counts as Zest dark and Orange. The mark at the top is drawn in the colours that are worn; the one beside an armed fault stays orange.

| Edition | `--brand` |
|---|---|
| Orange | `#FF9F1C` |
| Lemon | `#FFD43B` |
| Lime | `#8BD12F` |
| Grapefruit | `#FF6248` |

### Outcome colours

| Token | Dark moods | Light moods (Cream, Citrus, Paper, Sunset) |
|---|---|---|
| `--fwd` | `#21B5A0` | `#0F9C89` |
| `--srv` | `#E67E06` | `#D07B00` |
| `--thr` | `#2E8FF0` | `#2476C7` |
| `--blk` | `#D62839` | `#A8102C` |
| `--fal` | `#C04FB0` | `#86268C` |

### Moods: surfaces

| Mood | `--bg` | `--win` | `--panel` | `--side` | `--line` | `--field` | `--sel` |
|---|---|---|---|---|---|---|---|
| Zest dark | `#0B0E12` | `#12161C` | `#171C24` | `#10141A` | `#263140` | `#0F1318` | `#1B2531` |
| Cream | `#E9E1CC` | `#FFF8E8` | `#FFFFFF` | `#F7EDD3` | `#E2D6B8` | `#F1E8D2` | `#FFEBC8` |
| Night navy | `#0C1826` | `#132840` | `#102238` | `#0F1F33` | `#2B4462` | `#0F1F33` | `#1A3555` |
| Citrus | `#EFE8B8` | `#FFFDF0` | `#FFFFFF` | `#FBF6D6` | `#E0D795` | `#F3EDC4` | `#EAF5B0` |
| Terminal | `#020402` | `#070C07` | `#0C140C` | `#050A05` | `#1F361F` | `#0A120A` | `#132613` |
| Paper | `#E4E4E1` | `#FFFFFF` | `#FFFFFF` | `#F5F5F3` | `#CFCFCB` | `#F0F0ED` | `#FFF3C4` |
| Dusk | `#120D1C` | `#1D1530` | `#251B3D` | `#181128` | `#3A2D57` | `#160F25` | `#2E2249` |
| High contrast | `#000000` | `#000000` | `#000000` | `#000000` | `#FFFFFF` | `#000000` | `#262626` |
| Tokyo night | `#13131A` | `#1A1B26` | `#1F2335` | `#16161E` | `#2F334D` | `#14141B` | `#283457` |
| Graphite | `#26282B` | `#323438` | `#3A3D42` | `#2C2E31` | `#4A4E54` | `#2A2C2F` | `#464A50` |
| Rust | `#1A110D` | `#251813` | `#2E1F19` | `#20150F` | `#4A3226` | `#1C130E` | `#3A271F` |
| Sunset | `#F1CFC3` | `#FFF4EF` | `#FFFFFF` | `#FCE6DD` | `#EBC3B4` | `#FBE3D9` | `#F9D6E6` |

### Moods: text and controls

`--accent` fills the main button and `--on` is the text on it.

| Mood | `--text` | `--muted` | `--accent` | `--on` | `--link` |
|---|---|---|---|---|---|
| Zest dark | `#E9EEF3` | `#9FAAB6` | `#FFF5D8` | `#182C42` | `#7FE3D4` |
| Cream | `#182C42` | `#4A5A6B` | `#182C42` | `#FFF8E8` | `#0E6B5E` |
| Night navy | `#FFF5D8` | `#A9B8C8` | `#FFF5D8` | `#182C42` | `#7FE3D4` |
| Citrus | `#1E2A12` | `#55603F` | `#1E2A12` | `#FFFDF0` | `#2F6B10` |
| Terminal | `#D2F5CF` | `#8DB58A` | `#D2F5CF` | `#030603` | `#9BE89A` |
| Paper | `#111111` | `#555555` | `#111111` | `#FFFFFF` | `#111111` |
| Dusk | `#F3E9FF` | `#B7A6D1` | `#F3E9FF` | `#1D1530` | `#C9B2FF` |
| High contrast | `#FFFFFF` | `#E6E6E6` | `#FFFFFF` | `#000000` | `#FFFFFF` |
| Tokyo night | `#C0CAF5` | `#9AA5CE` | `#7AA2F7` | `#16161E` | `#7DCFFF` |
| Graphite | `#ECEDEE` | `#B8BCC1` | `#ECEDEE` | `#26282B` | `#D3D9E0` |
| Rust | `#F6E7DA` | `#CDB3A1` | `#F6E7DA` | `#251813` | `#E9C9A8` |
| Sunset | `#3A1838` | `#6E4A66` | `#3A1838` | `#FFF4EF` | `#8A2B6A` |

### Type

Space Grotesk for titles, Inter for reading, and JetBrains Mono for paths, ids and status codes. Terminal uses JetBrains Mono throughout.

## Decisions

| Decision | Reason |
|---|---|
| "Change this answer" instead of pausing a request while the tester edits it | The app under test gives up on a paused request after a while, perhaps before the edit is done. Edited first and armed once, the change is ready when the request comes |
| The app is a client of the control API, like the CLI, MCP server and npm client ([0003](../decisions/0003-cli-api-mcp.md)) | One engine: a fault behaves the same however it was armed |
| Tauri: a Rust shell with a web page | An empty window used about 160 MB and opened in half a second. The alternative tried uses the same web view and cost much the same |
| Svelte 5 with strict TypeScript | Three frameworks were tried on the same screen. Speed and memory were a tie, and Svelte needed the least code |
| The daemon's types are generated from Rust, the same ones the npm client uses | A changed reply fails the type check instead of the window |
| Flows arrive as server-sent events, relayed by the app's Rust side | About 9 ms typical delay against 125 ms for polling four times a second, close to no work when idle, and the secret stays out of the page |
| Attach to a running daemon, or start the bundled one | Tests and agents may already be using one. Starting it for a new user saves a step |
| The code lives in `apps/studio` in this repository, and every pull request checks it, on the same Mac as the program | One commit can change the API, the types and the app, and there is one Mac to wait for, not three |
| It opens on Traffic | It is useful from the first request. A dashboard is empty until devices and runs exist |
| "What would the rules do now?" sends nothing | Sign-in values are never kept, so a request sent again would rarely be the same one, and a write could happen twice |
| Forwarding to another host never falls back to the real API, and a write needs an `allow_writes` entry naming the new host | A test must not pass against the wrong server, and one rule must not redirect a permission |
| Editions colour only the brand, never an outcome | The data reads the same in all 48 combinations |
| The app runs its bundled `zesty-fault-proxy` command for Doctor and for attaching a device | Both use other tools, such as adb, and Doctor must work when no daemon is running. One implementation keeps the app and the CLI in agreement |
| Every solid outcome shape gets an edge in the mood's text colour, and the colours stay as they are | In nine of the twelve moods at least one outcome colour falls short of 3:1 on some surface (the lowest is blocked in Graphite, 1.8:1). Text passes 4.5:1 in all of them. One rule fixes every mood, and a colour keeps its meaning |
| Five MPL-2.0 crates that Tauri needs are allowed, by name, in the app's own `deny.toml` only | The app doesn't change them, and the daemon keeps its permissive-only rule |
| A Developer ID signs the app before its first download, not before | Local builds don't need it, and macOS blocks unsigned downloads |
| **Updates (not built):** a button, never silent. The app checks once a day, on by default, with a switch and "Check now" | An old version misses fixes, and an app that changes by itself in the middle of a test can't be trusted |
| An update waits while a fault is armed or a run is going on (not built) | Installing one restarts the app, and closing it undoes the fault |
| Updates are signed with a key of their own (not built) | The app can then refuse a download that isn't ours, wherever it came from |
| No updates from inside the app when Homebrew installed it (not built) | `brew upgrade` does that, and two updaters would get in each other's way |

## What the daemon must offer first

The app can't do these through the control API on `main` today. Each is daemon work of its own, and useful to the CLI too.

| Needed for | Missing |
|---|---|
| Pending rows | A flow is recorded once it is answered or fails, so a request being held isn't visible |
| Agents | The daemon can't tell an MCP client from any other, and keeps no log of its calls |

## Still open

1. **Telling colours apart.** Forwarded and slowed look close to someone with tritanopia. Shape and word cover it. The charts in Overview
   need more than colour too.
2. **Real against served** needs a real response to compare with. It exists only if the session captures bodies, and only for JSON up to 256 KB.
   What the tab shows otherwise is not decided.
3. **Retry timeline in Runs.** A saved run has no marks, so it can show the order of requests but not when the tester acted.
4. **Rules files.** Whether the app may write a rules file in the user's project, and how it keeps one in step with the armed rules.
5. **After a crash of the app,** the daemon it started may still be running. The app would then attach to it as one it doesn't own, and
   nothing would stop it.
6. **Quitting with a device attached.** The device would keep pointing at a stopped proxy. Undoing it first is the likely answer.
7. **A daemon on another control port** isn't found. The CLI has `FAULT_PROXY_CONTROL`, which an app opened from the Dock doesn't see.
8. **Read-only mode:** what exactly still works with an older daemon.
9. **The key that signs updates:** where it lives, and how it is backed up. If it is lost, installed copies can't be updated any more. The rest is [decided](#decisions), and not built.
10. **Following the system's light and dark setting,** and which two moods that would use. Not in 0.7.
