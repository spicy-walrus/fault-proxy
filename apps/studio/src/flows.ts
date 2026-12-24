import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { ended, isOpen } from "./socket.ts";

/** As many as the daemon keeps of a session. */
export const KEEP = 10_000;

/** Where flow `id` is in `rows`, or where it would go. */
export function find(rows: Flow[], id: number): number {
  let low = 0;
  for (let high = rows.length; low < high; ) {
    const middle = (low + high) >> 1;
    if (rows[middle]!.id < id) low = middle + 1;
    else high = middle;
  }
  return low;
}

/** Where an arrow goes from flow `id`, which a filter may hide. */
export function step(rows: Flow[], id: number, down: boolean): number {
  const at = find(rows, id);
  return down ? (rows[at]?.id === id ? at + 1 : at) : at - 1;
}

/** `rows` (oldest first) with `changes` made to it: a flow already there is replaced, a new one takes its place by id.
 * The oldest go once there are more than `keep`. */
export function merge(rows: Flow[], changes: Flow[], keep = KEEP): Flow[] {
  const merged = rows.slice();
  for (const flow of changes) {
    const at = find(merged, flow.id);
    merged.splice(at, merged[at]?.id === flow.id ? 1 : 0, flow);
  }
  return merged.slice(-keep);
}

/** "42 ms", "1.4 s". */
export const took = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);

/** How long it took. An open WebSocket still does, and of one that was open nobody knows. */
export const spent = (f: Flow) => (isOpen(f) ? "open" : f.outcome === "websocket-was-open" ? "—" : took(f.duration_ms));

export const host = (flow: Flow) => (flow.port ? `${flow.host}:${flow.port}` : flow.host);

/** The statuses offered, with the most wanted first. */
export const STATUSES: [number, string][] = [
  [503, "Service Unavailable"], [500, "Internal Server Error"], [502, "Bad Gateway"], [504, "Gateway Timeout"],
  [429, "Too Many Requests"], [401, "Unauthorized"], [403, "Forbidden"], [404, "Not Found"],
];

export interface Outcome {
  word: string;
  /** What happened, for someone new to the word. */
  means?: string;
  shape?: "arrow" | "wedge" | "halves" | "drop" | "stop" | "diamond" | "warning" | "pipe" | "turn" | "shield" | "cap" | "unslipped" | "hourglass" | "cross" | "sliced" | "halved" | "page" | "socket" | "parted";
}

const OUTCOMES: Record<string, Outcome> = {
  forwarded: { word: "forwarded", means: "It went to the real API and back, untouched.", shape: "arrow" },
  served: { word: "served", means: "zesty answered. The real API was never called.", shape: "wedge" },
  "answer-failed": { word: "answer failed", means: "zesty couldn’t make the answer that its rule describes, so the app got a 500. The real API was not called.", shape: "page" },
  rewritten: { word: "rewritten", means: "A real answer, changed on the way back.", shape: "halves" },
  throttled: { word: "slowed", means: "A real answer, sent slowly.", shape: "drop" },
  "throttled-pending": { word: "slowing", means: "A real answer, being sent slowly now.", shape: "drop" },
  "throttled-incomplete": { word: "slowed, cut short", means: "The slow answer ended early: the app left, or the server broke off.", shape: "sliced" },
  blocked: { word: "blocked", means: "zesty refused to send it on.", shape: "stop" },
  "upstream-error": { word: "API error", means: "The real API could not be reached. zesty did not cause this.", shape: "warning" },
  tunnelled: { word: "tunnelled", means: "Not a host this session tests, so it passed by unread.", shape: "pipe" },
  rerouted: { word: "rerouted", means: "A rule sent it to the server that it names.", shape: "turn" },
  refused: { word: "refused", means: "zesty would not connect to that address.", shape: "shield" },
  "tunnelled-closed": { word: "tunnel closed", means: "zesty cut this unread connection, so that it can read the next one.", shape: "cap" },
  "rewrite-skipped": { word: "rewrite skipped", means: "The change could not be made, so the app got the real answer, untouched.", shape: "unslipped" },
  "rewrite-failed": { word: "rewrite failed", means: "The change could not be made, and the rule says to fail then: the app got a 502.", shape: "halved" },
  abandoned: { word: "app gave up", means: "The app stopped waiting before it had an answer.", shape: "hourglass" },
  "websocket-open": { word: "open", shape: "socket" },
  "websocket-closed": { word: "closed", shape: "parted" },
  "websocket-was-open": { word: "was open", shape: "parted" },
  dropped: { word: "connection dropped", means: "A fault on another request closed the connection they shared.", shape: "cross" },
};

/** How to show an outcome. One with no shape yet keeps the daemon's own word. */
export function outcome(name: string): Outcome {
  if (name.startsWith("failed:")) {
    const slow = /^slow_body(-pending|-incomplete)?$/.exec(name.slice(7));
    const means = slow?.[1] === "-pending" ? "zesty is sending its answer very slowly, on purpose." : slow?.[1] ? "zesty sent its answer very slowly, on purpose, and it ended early: the app left, or the server broke off." : "zesty broke this one on purpose.";
    return { word: `failed · ${slow ? "slow body" : name.slice(7)}`, means, shape: "diamond" };
  }
  return Object.hasOwn(OUTCOMES, name) ? OUTCOMES[name]! : { word: name };
}

/** Which server an `upstream-error` was about. `names`: with the address in a rule that somebody wrote. */
export const unreachable = (f: Flow, names = true) => `${f.to ? `${names ? f.to : "Another server"}, where a rule sends it,` : "The real API"} could not be reached.`;

/** What happened to `f`, for someone new to its word. */
export const means = (f: Flow) => (f.outcome === "upstream-error" && f.to ? unreachable(f) : (ended(f) ?? outcome(f.outcome).means));
