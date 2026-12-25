import type { Count, RunHeader, SavedFlow, SavedRule, SavedRun } from "../../../adapters/npm/src/contract.ts";
import { template } from "./fault.ts";
import { mark } from "./line.ts";

const n = (count: number, what: string, more = `${what}s`) => `${count.toLocaleString("en")} ${count === 1 ? what : more}`;

export const title = (h: RunHeader) => h.label ?? "Without a title";

/** How many of its connections zesty didn't read. A write in one is in no check. undefined: the run is from before 0.5.2, and doesn't say it by its head alone. */
const unread = (h: RunHeader, flows?: SavedFlow[]) => h.unread ?? (flows?.length === h.total ? flows.filter(f => f.method === null).length : undefined);

const sockets = (h: RunHeader) => `messages over ${n(h.talked ?? 0, "WebSocket")}`;

/** What the verdict says nothing of, though it may be the payment that a check is for. Empty: there is nothing. */
export const talked = (h: RunHeader) => h.talked ? `The app sent ${sockets(h).replace("WebSocket", "allowed WebSocket")}, and no check sees those.` : "";

/** That the phone's line was bad, which no verdict says. Empty: it wasn't, or the run is from before 0.7, and doesn't say. */
export const onBadLine = (h: RunHeader) =>
  h.bad_line_secs === undefined ? "" : `The phone’s line was bad on purpose for ${h.bad_line_secs} s of this run, and ${n(h.on_bad_line ?? 0, "request")} met it. What the app gave up on before it reached zesty is in no check.`;

/** What there was: only what zesty read is a request. */
export function counted(h: RunHeader, flows?: SavedFlow[]): string {
  const passed = unread(h, flows);
  if (passed === undefined) return n(h.total, "request or connection", "requests or connections");
  const read = h.total - passed;
  return `${read ? n(read, "request") : "no request"}${h.talked ? `, ${sockets(h)}` : ""}${passed ? `, ${n(passed, "connection")} not read` : ""}`;
}

/** The verdict in a word, and its sign. Checks for 0 of something also pass when zesty read nothing. */
export function verdict(h: RunHeader, flows?: SavedFlow[]): { word: string; sign: "yes" | "no" | "none" } {
  if (h.verdict === "fail") return { word: "failed", sign: "no" };
  if (h.verdict === null) return { word: "no checks", sign: "none" };
  const passed = unread(h, flows);
  if (h.total === (passed ?? 0)) return { word: "passed, but zesty read no request", sign: "none" };
  return { word: "passed", sign: passed === undefined ? "none" : "yes" };
}

/** What an empty list says. `skipped`: files that zesty couldn't read. */
export const none = (skipped: number) =>
  skipped
    ? { title: "No run could be read", why: `${skipped === 1 ? "One file" : `${skipped.toLocaleString("en")} files`} couldn’t be read. ${skipped === 1 ? "It" : "They"} may be damaged, or from a newer zesty.` }
    : { title: "No saved runs yet", why: "" };

/** "1 or more within 5 s" */
export function wanted(count: Count, within: number | null): string {
  const words = typeof count === "number" ? String(count) : count.max === null ? `${count.min ?? 0} or more` : count.min === null ? `at most ${count.max}` : `${count.min} to ${count.max}`;
  return words + (within === null ? "" : ` within ${within / 1000} s`);
}

/** What a rule did, from the little that a run keeps of it. `names`: with the host, and the path as somebody wrote it. */
export function armed(rule: SavedRule, names: boolean): string {
  const { match: m, action, status, times, after, probability, window_ms } = rule;
  const many = times !== null && times > 1;
  const where = m.path ?? m.path_regex;
  const what = [
    times === null ? "Every" : many ? `The next ${times}` : "The next",
    m.methods.length ? m.methods.join(" or ") : many ? "requests" : "request",
    where !== null && `to ${m.path === null ? "a path like " : ""}${names ? where : template(where)}`,
    names && m.host && `on ${m.host}`,
    (m.headers || m.query || m.body) && `with certain ${[m.headers && "headers", m.query && "query values", m.body && "content"].filter(Boolean).join(" and ")}`,
  ].filter(Boolean).join(" ");
  const does: Record<string, [one: string, more: string]> = {
    // Only a row of answers has no status.
    respond: status === null ? ["gets one answer after another from zesty", "get one answer after another from zesty"] : [`gets a ${status} from zesty`, `get a ${status} from zesty`],
    fail: ["is broken off on purpose", "are broken off on purpose"],
    block: ["is blocked", "are blocked"],
    pass: ["goes on as it is", "go on as they are"],
    forward: ["goes on to the API, as the rule changes or delays it", "go on to the API, as the rule changes or delays them"],
    reroute: ["goes to another server", "go to another server"],
    throttle: ["gets its answer late or slowly", "get their answers late or slowly"],
  };
  const [one, more] = Object.hasOwn(does, action) ? does[action]! : [`is handled by the rule (${action})`, `are handled by the rule (${action})`];
  const limits = [
    probability !== null && probability < 1 && `, in ${Number((probability * 100).toPrecision(10))} % of cases, by chance`,
    window_ms !== null && `, until ${window_ms / 1000} s after it was armed`,
  ].filter(Boolean).join("");
  const first = after ? `After the first ${after === 1 ? "one" : after}, ${what[0]!.toLowerCase()}${what.slice(1)}` : what;
  return `${first} ${many ? more : one}${limits}.`;
}

/** The path of `flow`: that of its rule, as somebody wrote it, or of a rule that handled the same path in `flows`. zesty keeps no real paths in a run, only which are the same. */
export function path(flow: SavedFlow, rules: SavedRule[], flows: SavedFlow[]): string {
  const named = (f: SavedFlow) => (f.rule === null ? null : rules[f.rule - 1]?.match.path);
  const known = named(flow) ?? (flow.path && flows.filter(f => f.path === flow.path).map(named).find(Boolean));
  return known ?? flow.path?.replace(/^\/p(\d+)$/, "path $1") ?? "—";
}

/** "1:02.5": since the run began. */
export const since = (ms: number) => `${Math.floor(ms / 60_000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, "0")}.${Math.floor(ms / 100) % 10}`;

/** So many requests in a ticket at most. */
const LINES = 20;

/** The run as plain text, for a ticket: no host, and what looks like an id left out of the paths. The title and the names are as somebody typed them. */
export function ticket(run: SavedRun): string {
  const { header: h, checks, rules, flows } = run;
  const failed = checks.filter(c => !c.passed);
  const at = new Date(h.started_ms);
  const day = `${at.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" })}, ${at.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;
  // What a rule handled, the same request again without it, and what was blocked or failed.
  const again = new Set(flows.filter(f => f.rule !== null).map(f => f.path));
  const telling = (f: SavedFlow) => f.rule !== null || again.has(f.path) || f.outcome === "blocked" || f.status === null || f.status >= 400;
  const handled = flows.filter(f => f.method !== null && telling(f));
  const shown = handled.slice(0, LINES);
  const more = handled.length - shown.length;
  const others = flows.filter(f => f.method !== null && !telling(f)).length;
  const passed = unread(h, flows);
  // zesty keeps the newest 10,000 of them.
  const gone = h.total - flows.length;
  const rest = [more && `${more.toLocaleString("en")} more like these`, others && (handled.length ? n(others, "other request") : `${n(others, "request")} that no rule handled`), gone > 0 && `${n(gone, "earlier one")} that the run doesn't keep`].filter(Boolean).join(", and ");
  const blocks = [
    [`${h.label ?? "Run without a title"}: ${!checks.length ? "no checks" : failed.length ? `${failed.length} of ${n(checks.length, "check")} failed` : `${n(checks.length, "check")} ${verdict({ ...h, verdict: "pass" }, flows).word}`}`, `${day}, zesty ${h.daemon_version}, ${counted(h, flows)}`],
    [
      ...[...failed, ...checks.filter(c => c.passed)].map(c => `${c.passed ? "passed" : "FAILED"}  ${c.name.replace(/\s+/g, " ")}: wanted ${wanted(c.expected, c.within_ms)}, was ${c.count}`),
      ...(checks.length && h.talked ? [talked(h)] : []),
      ...(onBadLine(h) ? [onBadLine(h)] : []),
      ...(checks.length && passed !== 0 ? ["The checks know nothing of what zesty didn't read."] : []),
    ],
    rules.map(r => `${armed(r, false)} Used ${n(r.hits, "time")}.`),
    [...shown.map(f => `${since(f.at_ms)}  ${f.method ?? "—"} ${template(path(f, rules, flows))}  ${f.status ?? "no answer"}  ${f.outcome}${f.network ? `, ${mark(f.network)}` : ""}`), ...(rest ? [`${shown.length ? "and " : ""}${rest}`] : [])],
    ["What went over the network, as zesty saw it. It can't tell what the screen showed."],
  ];
  return blocks.filter(b => b.length).map(b => b.join("\n")).join("\n\n");
}
