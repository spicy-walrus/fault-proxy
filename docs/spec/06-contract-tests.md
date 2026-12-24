# 06 · Contract tests

Behaviour every build must keep. Each case runs the real binary against a local fake upstream (an HTTPS
server with a test CA) and a client that trusts zesty-fault-proxy's CA. Device lanes are separate and optional.

The cases are written fresh for this project. They describe generic behaviour, not any one app. Where they
live: tests/proxy.rs (the binary's proxy against a local upstream), tests/engine.rs (rules and decisions; case
numbers in brackets), tests/cli.rs (the CLI against the real binary or a stand-in daemon), the unit tests in
src/, and adapters/npm/test. A case marked **planned** describes something not built yet.

## Routing and TLS

1. CONNECT to a target host is decrypted; the client sees a leaf certificate for that host signed by the CA. A target may be an
   IPv4 or IPv6 address, for which a client names no server.
2. CONNECT to a non-target host is tunnelled without decryption (the client sees the upstream certificate). After a crash
   inside zesty-fault-proxy that leaves it unable to say which hosts are targets, nothing is, and the Simulator's route stays.
3. CONNECT to loopback, link-local or private addresses, or to this machine by its public one, is refused unless allowed; a hostname that resolves to
   one is refused too (DNS rebinding).
4. A plain-HTTP request to the proxy port that is not CONNECT gets 400.
5. HTTP/2 is negotiated with clients that offer it; HTTP/1.1 clients still work.
115. A client that comes by a session's own port or WireGuard peer can't pick another session with `X-Fault-Session`: a 403, a `blocked`
    flow with the reason in its own session, and nothing sent. By the main port the header picks.

## Rules

6. First match wins; an API-armed rule placed `first` overrides a file rule.
7. `{id}` matches exactly one segment; `**` only at the end; query ignored unless matched.
8. `limits.times: 1` serves once, then the next rule (or forward) applies.
9. `sequence` answers in order and repeats the last entry.
10. `probability` with the same seed gives the same hit pattern.
11. A body rewrite works whatever encoding the app asked for. With an unparseable body it passes the original through and marks
    `rewrite-skipped`, with the reason; with `on_error: fail` it returns 502.

## Faults

12. `reset`, `close`, `hang` (bounded by `for_ms`), `truncate`, `slow_body`, `malformed`
    each produce the documented client-side error.
13. `delay_ms` delays without changing the response.

## Safety

14. Non-safe methods to target hosts get the write block unless a rule answers them or `allow_writes` matches.
15. **Planned** (no `allow_write` tool or agent policy yet): `allow_write` through MCP is refused when the agent
    policy says `never`.
16. Logs and summaries never contain `Authorization`, `Cookie`, `Set-Cookie` values or redacted JSON keys.
17. The control API refuses requests without the secret and is not reachable on non-loopback addresses.
18. Every device change is journaled before it happens; `restore` undoes it and reads back the result. Tested
    without a device where it can be (journal, owner records, slot decisions, the slot shell against real folders);
    the adb steps on an emulator, by hand ([verification](../verification.md)). tests/devices.rs has a fake `adb` for the proxy
    setting; the CA steps have none yet.

## Evidence

19. The session summary counts every outcome per rule; the counts match the flows list.
20. Expectations report counts and pass/fail only; values never appear.
21. `wait` returns as soon as the match happens and times out with 408 otherwise.
22. HAR export is valid HAR 1.2 and redacted.

## Flow stream

26. A paced flow is sent when it starts and again when it finishes.
27. Resuming after the last event id sends every change since, once, in order, across pages.
28. Changes dropped before they were sent are reported with `gap`, once per loss, however far behind the client is.
29. A reset sends `reset`, to open and resuming streams, and the stream goes on.
30. When the session ends, the stream sends its last flows, then `end`, and closes.
31. A new session of the same name is never streamed as the old one: the open stream ends, and a resume says `reset`.
32. A stream whose client left is dropped; until then it keeps the session from expiring, without making the daemon look
    in use in health.
33. Under steady traffic, a stream sends at most one event per `batch_ms`.

## Saved runs

34. A run holds what the tester named (rule ids, check names, patterns, label), and real traffic only behind aliases.
35. Each flow points at the arming that answered it, also after the same rule id is armed again.
36. Saving is opt-in and never for `default`; the verdict comes from the final expectations, null without any.
37. A store that is busy or unsafe, or has a file in its place, is refused with the reason and leaves no half-made
    session. One moved away during the wait is not written to: the run goes to the new folder.
38. A save that fails still returns the end summary, with `failed`.

## The Simulator's route

Against a stand-in `networksetup`; the real one is out of the tests' reach.

39. From every starting point (nothing, an address stored, a PAC or proxies on), detaching puts the settings back exactly.
40. A step that fails, or that macOS silently ignores, is undone at once while attaching, and can be retried while detaching.
41. A crash at any step is undone by the next start, or by `restore`. A route a running daemon holds is not, nor one
    attached in another network location: the journal stays.
42. A clean exit, or the end of the session, detaches.
43. A setting that something else changed meanwhile is left alone and reported. A proxy that is gone or was pointed
    elsewhere is not switched on again.
44. The PAC sends exactly the hosts the engine would decrypt, and shows them to no web page.
45. A `networksetup` that hangs holds up neither the PAC nor the daemon's exit, and one that outlives a killed daemon is
    undone too.
46. Attaching names the apps in running Simulators whose web pages remember an HTTP/3 route to a target, and says when it can't look.
    `doctor` also warns until the session has seen a decrypted request since attaching.
111. `simulator attach --ca` gives each running Simulator the certificate, never the key, before the Mac is changed. When none runs or none takes it, nothing is
    changed.
47. A forwarded reply never carries the backend's `Alt-Svc`, whatever a rule does with it; one a rule sets itself stays.

## Devices and doctor

48. Traffic is shown for a device only while its port is its own: not when two share it, and not on a
    connection opened before it was attached or its port was opened.
49. A client that refuses the certificate shows its TLS alert; one that just hangs up shows none. An unused connection and
    a fault of ours are not failed handshakes.
50. `doctor` is content with a device in use, and its fix for one left behind detaches that one alone. While it can't ask the daemon,
    or for a device another home attached, it says it can't tell and advises no undoing. It offers to run nothing
    that would change a setting something else made. No text from a device is put in a command to
    paste unless it is harmless to a shell.
51. Serials and peer names are in no flow, HAR, saved run or log line.
112. An emulator that got the serial of an attached one is not changed by detaching, and the attached one stays in the journal until it is back.
113. A device that never answers keeps `restore` from no other device, and from nothing on the Mac.
114. An emulator killed right after `device detach` starts again without our proxy. (The other device tests skip the 2.5 seconds
     this takes. Only a debug build lets a test set a wait: a released one doesn't look.)
97. The user CA folder is made as Android makes it, or repaired when it is one `adb push` made, and what others keep in it stays. One
    that attaching made goes when detaching, unless another CA is in it.
98. A device whose proxy can't be read is never `ok`. A connection kept open unused for 5 seconds is no failed handshake,
    unless it ends with an alert.

## Another server (`forward.to`)

52. A matching request reaches that server with its path, query and body as sent and the server's own `Host`, over HTTP/1.1
    and HTTP/2 from the app; the real host sees nothing. Loopback and private addresses are allowed.
53. A write reaches it only with an `allow_writes` entry that names its host: not one for the real host, nor one without a host
    or with a wildcard.
54. A write without that entry stops at the rule with a 403 and reaches neither server.
55. Credential headers go to a loopback address and to no other host, and not there through an upstream proxy elsewhere.
56. Its certificate is checked against its own name, and an upstream proxy carries these requests too.
57. A redirect to it names the real host instead; other redirects and its cookies are passed on.
58. When it is down the app gets a 502; the request never goes to the real host instead.
59. Each request uses a connection of its own, through an upstream proxy too.
60. The flow, summary and HAR say `rerouted` and where to. A saved run and a share-safe HAR leave the address out.

## A reply cut short, or not rewritten

61. `truncate` gives the client the headers and exactly `after_bytes` before the reply breaks off, over HTTP/1.1 and HTTP/2, also to a
    slow reader and beside other streams. A reply that ends before the cut arrives whole and is `forwarded`, with a `reason`.
62. A `reason` never holds text from the backend: an encoding is named only if it is a well-known one.
63. A HEAD or a `Range` request is not asked for differently because of a rule that works on the body.

## Changing an answer

64. An edited answer reaches the app once, on the API's next answer. The one after it is untouched, and so is another path's.
65. Values masked in the kept copy stay real in the app, and are never in the rule.
66. A changed write is answered here and does not reach the API. A copy with a masked value left in it is refused.
67. A change can be returned as a rule to keep, with `{id}` in its path and nothing armed. The two can be armed side by side.
68. A saved run holds neither the host nor the path of a change.
69. A session that keeps answers asks for uncompressed ones and keeps them, late ones too, whatever the app asked for. Others ask as the app did, and so does an answer sent at a set speed, which isn't kept.
70. An edit in a list lands on the item that was edited, or the answer passes unchanged with a reason. Rows with hidden values
    can't be reordered.
71. Numbers that an editor in JavaScript rounds are not edits, and reach the app as the API sent them.
72. An app that revalidates gets the change, not a 304. A request for a range keeps its `Accept-Encoding`.
73. A write changed to a status of 400 or more is never sent, however often the app retries, until it is undone. With only the status given it is
    answered with `{}`, so that a hidden value in the kept answer is no obstacle.
133. A slowed answer can be changed. A changed answer keeps the order of its keys.
134. An answer asked for before capture was turned off is never kept, also when it is on again by the time it comes.
74. A change that no rule of its session could make is refused.
75. A later change for the same request replaces the earlier one if neither has an id of its own, and says so. A new field whose parent is gone is not added.

## Requests the app gives up on

76. An app that leaves before its answer leaves one `abandoned` flow, over HTTP/1.1 and HTTP/2, with how long it waited and whether
    the request was sent, may have been received, or was answered.
77. It uses up the rule, counts for expectations as any request does, and ends a wait that doesn't ask for a status.
78. An unused connection leaves none. A cancelled upload leaves one too, without a rule, and counts for no expectation. A connection closed by a fault on another request is `dropped`, never `abandoned`.
79. A changed answer the app gave up on is used up. Its row reads `abandoned` and names the change, and the next answer is unchanged.
80. A write changed to an error stays changed when the app leaves, and none is sent.
81. A `truncate` that cut nothing leaves one row when the app leaves meanwhile: `forwarded` with a `reason`, or `abandoned`. One whose API
    breaks off before the cut is an `upstream-error`.
82. A request made while a change is being compared came before it: a wait doesn't count it.
93. A change with an id of its own is replaced only by one with that id. Any other for the same request is a 409 that names it,
    and changes nothing. A trailing dot or capitals in the host don't make it another request.
94. A change with an id doesn't replace one without.
95. A change refused because another rule has its id leaves the one that was there armed.
96. A used-up change goes when another for the same request or with its id is armed: a reset doesn't bring it back, and its id is free.
101. An edit in a row with hidden values lands only on a row with the same fields and no more, and a field that was null must still be.
102. Answers are kept until everyone who asked has given its turn back, whoever asked last. Turned off without one, they stop for all.

## Following on the command line

83. `flows --follow` prints what is kept, then each request as it happens; a slowed one again when it ends. It exits 0 when the session ends.
84. It takes the filters of `flows`, says where requests are missing, and prints with `--json` what `flows` prints.
85. Ctrl+C ends it with 0, also while its reader has stalled. So does a reader that left, at the next line.
86. After a lost connection it goes on with nothing missed or repeated, and asks the session for nothing but its stream. A session gone meanwhile is an error.

## Nothing passes by mistake

87. A target, `match.host` or `allow_writes.host` that is no host name is refused, with the right form, in a document, a rule and an expectation.
    The daemon and the JSON Schema accept and refuse the same documents (`tests/rules-corpus/`).
88. `verify` and `session end` give no pass without an expectation, and say how many requests they rest on.
132. Adding a host to a running session warns if the session lets any write through, and else lets none out, in sessions made at random (`tests/says.rs`).
131. A session that runs is given hosts to read, `default` too. The first takes in those that its rules name; taking one away warns, and a yes holds only for the targets and rules as they were. An open connection or upload to it is left to `allow_writes`.
130. `serve` and `session new` take the hosts to read as `--target HOST`, not beside a rules file.
129. Whoever asks for a session that has run out is told if a write may be real since.
128. Undoing with `if_safe` is refused, and changes nothing, in a session that has `allow_writes` or no `targets`, for every rule: also one for a read, a used-up and an expired one.
127. Ending a session, by hand or by its ttl, warns if a host of its own is read by no other session, in whatever spelling, or if any other session has `allow_writes`.
126. A rule with `to` says only where it goes, not whose API is there.
125. Undoing a rule warns by its session alone, and without a warning no undoing and no ending lets a write out, in sessions made at random (`tests/says.rs`).
124. The list of sessions names the hosts that each one reads.
123. An ended or expired session leaves a note when a write may be real from then on.
122. In many sessions made at random, no sentence about a rule says something the engine doesn't do
     (`tests/says.rs`).
121. `rules_rev` and `flows_rev` move with every change to rules and rows, and with nothing else. Another session of the same name has others.
120. A wait keeps its session from ending when idle for as long as it runs, but not once its caller has gone.
89. A `wait` for 0 requests, with an unknown field or with a `since` that is no number is refused.
90. A request over 8 MB gets a 413 and a flow, is not sent on, and counts for expectations.
135. A connection passed on unread ends when nothing has moved on it for 30 minutes in either direction, also when the app has closed its side. A late answer before that arrives, and starts the time again.
136. While 256 requests of one address are still sending their body, one more with a body gets a 503 and a `blocked` flow. A request without a body, another address and this machine's own are served.

## Late first bytes over WireGuard

91. A phone that says nothing for a while, or stops half-way through a TLS hello or a CONNECT, has a target recognised as if it had come at once:
    decrypted, or closed when it is plain `http`. The server gets none of it. Half of one is closed after 30 s, with the reason. A whole CONNECT that
    comes late, or inside another, is closed at once, with the reason.
92. A server that speaks first is heard, and what the phone then says is still looked at. A slow connection to any other host arrives whole.

156. Each host that a phone looks up has an address that no other host has, before it becomes a target, while it is one and after. A connection to it is that host's, also when it doesn't say so.
     After a restart, a connection to an address from before is `refused`, whatever host it names: nobody knows any more where the app pointed.
157. A connection goes where the app pointed, read or not: the host of its CONNECT, the host that the phone looked up, or an address of the app's own choice. The name in its TLS hello decides only whether it is read, and the
     certificate that the server has to show. An address that a tunnel may not reach is `refused`, unless it is a target too, or the one that the target's own name has.

## Rules files as written

103. An unquoted value in a YAML rules file reaches the app as it was written, or the file is refused with its line. One that only loses zeros at its end is sent,
    with a warning. It is the same from the command line
    and through the API. JSON, whole or pasted into a file with its quoted keys, is read as JSON.

## One fault from a few words

104. A failed payment, an ended login and no connection hold until undone, for every method they name, and none of it reaches the API, ahead of any rule
    that was there. A read fails once.
105. For a write the session lets through, a number of times is refused unless the caller says that the next one is real.
106. It still holds with a delay armed after or before it, or a rule by hand: whatever would let a request go on, read or write, goes behind the fault, and the
    sentence names what stays ahead. Only `position=first` changes that, with a warning.
107. What is missing is an error that names what it could be. A guess is shown and can't be armed.
108. The sentence says what the app gets, whether the API is called, how long it holds, and what comes after, other rules included.

## Web pages

109. Our own answers name the page that asked (`Origin`) and allow its cookies, unless the rule names one itself. Real answers, changed ones included, the 502
    for a server that can't be reached, and requests without an `Origin` get nothing added. The `OPTIONS` a browser sends before a request is answered here if that
    request would be, and by the server if not. A rule that can run out
    leaves it to the server. It uses up no rule and counts only where `OPTIONS` is named.

## Phones that come and go

110. A running daemon lets a peer in, and puts a removed one out, within a second. The removed one's open connections end, its keys open nothing, and no new phone gets
     its address before the others have had their turn. The other phones keep their tunnels, also when a peer file or the folder can't be read.
137. A phone that is connected is fine for `doctor`, whatever address its settings name as saved here. One that never came, and whose saved settings lead to an address this
     machine doesn't have, is told with the address to put there, its port kept.

## WebSockets

137. An opening is judged as a read: it reaches the server without an entry, and a rule for it is no rule for writes.
138. Whatever counts leaves an opening alone, unless it names `WEBSOCKET`: `times`, `after`, `probability`, a `sequence`, expectations, `wait`.
139. Without leave the app's first message closes the socket (1008) and reaches nobody, whatever rule its opening met. An entry for another method, path or host is none. The row has an entry to copy that lets just this path, or says that none can.
140. With leave both ways are carried, and the socket is one row from open to close, without a word of what was said. `verify` and `session end` say that no expectation checks what the app sent.
141. A session that ends or is reset closes its sockets, and nothing sent afterwards arrives.
142. One that a rule sends to another server needs an entry with that server, and keeps it when the rule is gone. Another machine gets no login of the app's; a protocol name goes along, and the row says so.
143. An open socket keeps its session, until nothing has moved for 30 minutes.
144. A host that is no longer read keeps its open sockets, and what they may send.
145. A 101 that can't go through the relay opens nothing: one of a rule's own, with an extension, or to another protocol.
146. An ordinary request with the method `WEBSOCKET` is a write that no entry for WebSockets covers.
147. The `requests` of a verdict count openings only for an expectation that names `WEBSOCKET`.
148. Openings push no request out of the history behind `wait` and `explain`, and each keeps its own time.
149. A blocked socket that comes back is one row with `tries` and the latest time. One that only listens gets its own, also when its session ends before.
150. What comes in one packet with an opening gets out by neither way: a message is blocked, and if the socket doesn't open, a write is judged as one.
151. `cut` takes only WebSockets, whatever its rule leaves out, and is used up when it cuts. A one-time fault for `/**` outlasts a socket that comes back 100 times.
152. A rule cuts a socket after its time, without a word or with a code, and the row says so. While one waits, the rule says that one is open.
153. Undone while it waits, a rule doesn't cut. A socket that ends by itself uses up nothing, and `times: 1` never cuts two.
154. An open socket can be cut now: that one only, with no rule used up.
155. `fail … cut` cuts one socket with a path, or every one until undone, and goes behind each rule that keeps an opening from its real server.

## MCP

23. Every tool in [03](03-mcp.md)'s tables (not its planned list) is listed with the documented annotations.
24. Shortcut tools arm exactly the rule they describe in their summary (match, action, status, limits).
99. An agent keeps answers, reads one, changes the next and sees it served; what it sent isn't sent back. A run it starts is saved when it
    ends it with the run's id, and read back without its flows. A daemon that can't save runs is not asked to. An argument a tool doesn't have is refused, and so are two that exclude each other. A fault that can never fire comes
    back with a warning, from arming it or from the session made with it: its host is no target, or it needs the backend for a write that isn't allowed.
    A daemon of another version is named.
116. An agent sees which requests have no answer yet and which rule they met, gets the rows it waited for, and on a time-out what came instead. A
    reset or a cut connection leaves nothing waiting. No header value or body of a rule is in `rule_list`.
119. Each armed rule says what it still does and who armed it, whether it is spent, and whether undoing it, or all of them, lets a write out. It promises nothing that another rule, the write block or an entry of
    `allow_writes` can change, and stays on one line whatever is in the rule. The first sentence of `fail` is the
    same one. No value of a header, query or body is in it, and the name of who armed it is in no flow or HAR.
117. An expectation can be taken back by its name, but not in a session that records a saved run.
118. The format that `rules_lint` shows is a document that works.
100. Every command and argument has a help text. The skill and the page on the MCP server name no command, flag or tool that doesn't exist, and the page lists every tool.
25. **Planned**: outputs over the size cap are truncated with `truncated: true`.
