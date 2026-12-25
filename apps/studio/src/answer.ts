import { isSocket } from "./socket.ts";
import type { Flow, FlowExplained } from "../../../adapters/npm/src/contract.ts";
import { BUSY, MAYBE, after, isWrite, short } from "./fault.ts";

// `Answer`, `Compared`, `NotJson`, `Change` and `NotChanged` in src-tauri/src/answer.rs.
export type Answer = { state: "kept"; text: string } | { state: "none" } | { state: "off" };
export interface Compared {
  count: number;
  edits: { place: string; was: string | null; now: string | null }[];
  hidden: string[];
}
export interface NotJson {
  line: number;
  column: number;
}
export interface Change {
  host: string;
  method: string;
  path: string;
  was: number;
  status: number | null;
  text: string | null;
  /** A rule sent the request to this server instead of the real one. The next one goes there too. */
  to: string | null;
}
export type NotChanged = { why: "ended" | "gone" | "rows" | "refused" | "busy" | "unsure" } | { why: "held"; by: string } | { why: "hidden"; places: string[] };

/** Whether closing the sheet would lose something the person did there. */
export const begun = (edits: number, notJson: boolean, status: number | null) => edits > 0 || notJson || status !== null;

/** Whether the daemon can change the next answer to a request like this one: a read needs one that the API gave. */
export const changeable = (f: Flow) => !!f.method && !isSocket(f) && !!f.path && f.status !== null && (isWrite(f.method) || ["forwarded", "rerouted", "throttled"].includes(f.outcome));

/** The newest answer to the same request after `flow`, if there is one that can be changed. */
export const newer = (rows: Flow[], flow: Flow) => rows.findLast(f => f.id > flow.id && f.method === flow.method && f.host === flow.host && f.path === flow.path && changeable(f));

export const times = (n: number, what: string) => `${n.toLocaleString("en")} ${what}${n === 1 ? "" : "s"}`;

/** Some names, and how many more. */
export const some = (names: string[]) => (names.length > 3 ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more` : names.join(", "));

/** What is sent with an error when nothing was edited: the real answer isn't, as values in it may be hidden. */
export const EMPTY = "{}";

/** What to send of the edited `text` of a kept answer. A read only needs the edits. A write is answered with the whole of it. */
export function sends(f: Flow, text: string, edits: number, status: number | null): string | null {
  if (!isWrite(f.method!)) return edits || status === null ? text : null;
  return !edits && (status ?? 0) >= 400 ? EMPTY : text;
}

/** What arming `c` with `edits` changes will do, in words. `needs`: what is still missing. */
export function promise(c: Change, edits: number, hidden: string[], now: FlowExplained | null): { text: string; after: string; write?: string; needs?: string; possible: boolean } {
  const which = `${c.method} ${short(c.path)} on ${c.host}`;
  const status = c.status !== null && c.status !== c.was ? c.status : undefined;
  if (!isWrite(c.method)) {
    const what = [edits && times(edits, "change"), status && `status ${status}`].filter(Boolean).join(" and ");
    if (!what) return { text: "Nothing is changed yet.", after: "", possible: false };
    const text = c.to ? `The next ${which} gets the answer of ${c.to} with ${what}. That server is called.` : `The next ${which} gets the real answer with ${what}. The real API is called.`;
    return { text, after: after(c.method, now), possible: true };
  }
  const error = (status ?? c.was) >= 400;
  return {
    write: "This would change something on the server. It doesn’t reach the real API, so nothing changes there.",
    text: `${error ? "Every" : "The next"} ${which} gets ${c.text === null ? `a ${status ?? c.was}` : c.text === EMPTY ? `a ${status ?? c.was} with an empty answer, {},` : "this answer"} from zesty.`,
    after: error ? "This goes on until you undo it: an app may try again after an error, and that would really happen." : after(c.method, now),
    needs: c.text !== null && hidden.length ? `zesty has to send this answer itself, so it needs a value for ${some(hidden)}. The real one is hidden. Type one that is safe to show.` : undefined,
    possible: c.text === null || !hidden.length,
  };
}

/** Why it was not armed. */
export function refusal(n: NotChanged): string {
  switch (n.why) {
    case "ended": return "This session has ended, so nothing can be armed in it.";
    case "gone": return "zesty no longer has this answer to compare with. Do the same thing in your app again, then change the new one.";
    case "held": return `Another change is waiting for this request: ${n.by}. Someone else may have made it. It has to be used or undone first.`;
    case "hidden": return `zesty would have to send hidden values as if they were real. Type a value for ${some(n.places)}, or leave that part as it was.`;
    case "rows": return "Rows with hidden values can’t be moved or copied: each would show another one’s. Change one row at a time.";
    case "refused": return "zesty refused this, so nothing was armed.";
    case "busy": return BUSY;
    case "unsure": return MAYBE;
  }
}
