import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { template } from "./fault.ts";
import { outcome } from "./flows.ts";
import { mark } from "./line.ts";

/** A connection that passed by unread: it has no method, path or status. */
export const unread = (f: Flow) => f.outcome === "tunnelled" || f.outcome === "tunnelled-closed";

/** zesty answered it, changed it, slowed it, broke it or stopped it. */
export const byZesty = (f: Flow) => /^(served|answer-failed|rewritten|rewrite-failed|rerouted|throttled|blocked|refused|tunnelled-closed|failed:)/.test(f.outcome);

/** The app got an error, or no whole answer. */
export const wentWrong = (f: Flow) => (f.status ?? 0) >= 400 || /^(upstream-error|failed:|abandoned|dropped|refused|blocked|throttled-incomplete|rewrite-failed)/.test(f.outcome);

export type Kind = "all" | "zesty" | "wrong";

/** Whether `f` has every word of `query` in its path, method, status, outcome or its phone's line, as shown or as the API says it. A word with a dot in it may be
 * of its host: "api" alone would find them all. */
export function matches(f: Flow, words: string[], kind: Kind): boolean {
  if (kind === "zesty" ? !byZesty(f) : kind === "wrong" && !wentWrong(f)) return false;
  if (!words.length) return true;
  const text = `${f.path ?? ""} ${f.method ?? ""} ${f.status ?? ""} ${outcome(f.outcome).word} ${f.outcome} ${mark(f.network)}`.toLowerCase();
  return words.every(w => text.includes(w) || (w.includes(".") && f.host.toLowerCase().includes(w)));
}

export const words = (query: string) => query.toLowerCase().split(/\s+/).filter(Boolean);

/** The host of all of `rows`, if they have one in common. */
export function oneHost(rows: Flow[]): string | undefined {
  const first = rows[0];
  return first && rows.every(f => f.host === first.host && f.port === first.port) ? (first.port ? `${first.host}:${first.port}` : first.host) : undefined;
}

/** `path` in at most `room` characters. Its ids are cut first, and only then its middle, with more left of its end than of
 * its start: the end says what was asked for. */
export function middle(path: string, room: number): string {
  let over = path.length - Math.max(room, 5);
  if (over <= 0) return path;
  const ids = template(path).split("/");
  const cut = path.split("/").map((part, i) => {
    if (ids[i] !== "{id}" || over <= 0 || part.length < 4) return part;
    const kept = Math.max(2, part.length - 1 - over);
    over -= part.length - 1 - kept;
    return `…${part.slice(-kept)}`;
  }).join("/");
  if (over <= 0) return cut;
  const left = cut.length - over - 1;
  const start = Math.floor(left * 0.4);
  return `${cut.slice(0, start)}…${cut.slice(cut.length - (left - start))}`.replace(/……+/, "…");
}

/** The time of day of a moment `at` ms into a session that began at `started` (Unix ms). */
export const clock = (started: number, at: number) => new Date(started + at).toLocaleTimeString("en-GB");
