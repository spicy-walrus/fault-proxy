import type { Count, RunHeader, SavedFlow, SavedRule, SavedRun } from "../../../adapters/npm/src/contract.ts";
import { template } from "./fault.ts";

const n = (count: number, what: string) => `${count.toLocaleString("en")} ${what}${count === 1 ? "" : "s"}`;

export const title = (h: RunHeader) => h.label ?? "Without a title";

/** The verdict in a word, and its sign. Checks for 0 of something also pass when the app never used zesty. */
export function verdict(h: RunHeader): { word: string; sign: "yes" | "no" | "none" } {
  if (h.verdict === "fail") return { word: "failed", sign: "no" };
  if (h.verdict === null) return { word: "no checks", sign: "none" };
  return h.total ? { word: "passed", sign: "yes" } : { word: "passed, but without a single request", sign: "none" };
}

/** "1 or more within 5 s" */
export function wanted(count: Count, within: number | null): string {
  const words = typeof count === "number" ? String(count) : count.max === null ? `${count.min ?? 0} or more` : count.min === null ? `at most ${count.max}` : `${count.min} to ${count.max}`;
  return words + (within === null ? "" : ` within ${within / 1000} s`);
}

/** What a rule did, from the little that a run keeps of it. `names`: with the host, and the path as somebody wrote it. */
export function armed(rule: SavedRule, names: boolean): string {
  const { match: m, action, status, times } = rule;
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
    respond: [`gets a ${status} from zesty`, `get a ${status} from zesty`],
    fail: ["is broken off on purpose", "are broken off on purpose"],
    block: ["is blocked", "are blocked"],
    pass: ["goes on as it is", "go on as they are"],
    forward: ["goes on to the API, as the rule changes or delays it", "go on to the API, as the rule changes or delays them"],
    reroute: ["goes to another server", "go to another server"],
    throttle: ["gets its answer late or slowly", "get their answers late or slowly"],
  };
  const [one, more] = Object.hasOwn(does, action) ? does[action]! : [`is handled by the rule (${action})`, `are handled by the rule (${action})`];
  return `${what} ${many ? more : one}.`;
}

/** The path of `flow`: that of its rule, as somebody wrote it. zesty keeps no real paths in a run, only which are the same. */
export function path(flow: SavedFlow, rules: SavedRule[]): string {
  const known = flow.rule === null ? null : rules[flow.rule - 1]?.match.path;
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
  const shown = flows.filter(f => f.rule !== null).slice(0, LINES);
  const others = h.total - shown.length;
  const blocks = [
    [`${h.label ?? "Run without a title"}: ${!checks.length ? "no checks" : failed.length ? `${failed.length} of ${n(checks.length, "check")} failed` : `${n(checks.length, "check")} passed${h.total ? "" : ", but without a single request"}`}`, `${day}, zesty ${h.daemon_version}, ${n(h.total, "request")}`],
    [...failed, ...checks.filter(c => c.passed)].map(c => `${c.passed ? "passed" : "FAILED"}  ${c.name}: wanted ${wanted(c.expected, c.within_ms)}, was ${c.count}`),
    rules.map(r => `${armed(r, false)} Used ${n(r.hits, "time")}.`),
    [...shown.map(f => `${since(f.at_ms)}  ${f.method ?? "—"} ${template(path(f, rules))}  ${f.status ?? "no answer"}  ${f.outcome}`), ...(others > 0 ? [`${shown.length ? "and " : ""}${n(others, shown.length ? "other request" : "request")}`] : [])],
    ["What went over the network, as zesty saw it. It can't tell what the screen showed."],
  ];
  return blocks.filter(b => b.length).map(b => b.join("\n")).join("\n\n");
}
