# 06 · Contract tests

Behaviour every build must keep. Each case runs the real binary against a local fake upstream (an HTTPS
server with a test CA) and a client that trusts fault-proxy's CA. Device lanes are separate and optional.

The cases are written fresh for this project. They describe generic behaviour, not any one app. Where they
live: tests/proxy.rs (the binary's proxy against a local upstream), tests/engine.rs (rules and decisions; case
numbers in brackets), tests/cli.rs (the CLI against the real binary or a stand-in daemon), the unit tests in
src/, and adapters/npm/test. A case marked **planned** describes something not built yet.

## Routing and TLS

1. CONNECT to a target host is decrypted; the client sees a leaf certificate for that host signed by the CA.
2. CONNECT to a non-target host is tunnelled without decryption (the client sees the upstream certificate).
3. CONNECT to loopback, link-local or private addresses is refused unless allowed; a hostname that resolves to
   one is refused too (DNS rebinding).
4. A plain-HTTP request to the proxy port that is not CONNECT gets 400.
5. HTTP/2 is negotiated with clients that offer it; HTTP/1.1 clients still work.

## Rules

6. First match wins; an API-armed rule placed `first` overrides a file rule.
7. `{id}` matches exactly one segment; `**` only at the end; query ignored unless matched.
8. `limits.times: 1` serves once, then the next rule (or forward) applies.
9. `sequence` answers in order and repeats the last entry.
10. `probability` with the same seed gives the same hit pattern.
11. `rewrite` with an unparseable body passes the original through and marks `rewrite-skipped`;
    with `on_error: fail` it returns 502.

## Faults

12. `reset`, `close`, `hang` (bounded by `for_ms`), `truncate`, `slow_body`, `malformed`, `tls_alert`,
    `h2_rst_stream` each produce the documented client-side error.
13. `delay_ms` delays without changing the response.

## Safety

14. Non-safe methods to target hosts get the write block unless a rule answers them or `allow_writes` matches.
15. **Planned** (no `allow_write` tool or agent policy yet): `allow_write` through MCP is refused when the agent
    policy says `never`.
16. Logs and summaries never contain `Authorization`, `Cookie`, `Set-Cookie` values or redacted JSON keys.
17. The control API refuses requests without the secret and is not reachable on non-loopback addresses.
18. Every device change is journaled before it happens; `restore` undoes it and reads back the result. Tested
    without a device where it can be (journal, owner records, slot decisions, the slot shell against real folders);
    the adb steps on an emulator, by hand ([verification](../verification.md)). A fake `adb` is planned.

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

## Another server (`forward.to`)

39. A matching request reaches that server with its path, query and body as sent and the server's own `Host`, over HTTP/1.1
    and HTTP/2 from the app; the real host sees nothing. Loopback and private addresses are allowed.
40. A write reaches it only with an `allow_writes` entry that names its host: not one for the real host, nor one without a host
    or with a wildcard.
41. A write without that entry stops at the rule with a 403 and reaches neither server.
42. Credential headers go to a loopback address and to no other host, and not there through an upstream proxy elsewhere.
43. Its certificate is checked against its own name, and an upstream proxy carries these requests too.
44. A redirect to it names the real host instead; other redirects and its cookies are passed on.
45. When it is down the app gets a 502; the request never goes to the real host instead.
46. Each request uses a connection of its own, through an upstream proxy too.
47. The flow, summary and HAR say `rerouted` and where to. A saved run and a share-safe HAR leave the address out.

## MCP

23. Every tool in [03](03-mcp.md)'s tables (not its planned list) is listed with the documented annotations.
24. Shortcut tools arm exactly the rule they describe in their summary (match, action, status, limits).
25. **Planned**: outputs over the size cap are truncated with `truncated: true`.
