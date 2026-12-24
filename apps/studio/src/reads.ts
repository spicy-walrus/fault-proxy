import type { Flow } from "../../../adapters/npm/src/contract.ts";
import type { Count } from "./devices.ts";
import { unread } from "./list.ts";

/** What came of asking zesty to read a host, or to stop. `Read` in src-tauri/src/main.rs. */
export type Read =
  /** `added`: also those that came along, as rules name them. */
  | { state: "done"; targets: string[]; rev: number; added: string[] }
  /** A write may get out by it, and the person hasn't been told: `why` says so. */
  | { state: "ask"; why: string }
  /** The session's hosts aren't those that the person saw. */
  | { state: "changed" };

/** The host in what somebody typed or pasted: an address, a link, with or without a port. null: there is none, and zesty takes no wildcard. */
export function hostOf(text: string): string | null {
  const rest = text.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/[/?#].*$/, "").replace(/^.*@/, "");
  const six = rest.replace(/^\[(.*)\](:\d*)?$/, "$1");
  if (/^[0-9a-f.]*:[0-9a-f.]*:[0-9a-f:.]*$/.test(six) && (six.includes("::") || six.split(":").length > 6)) return six;
  const host = rest.replace(/:\d*$/, "");
  return /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/.test(host) ? host : null;
}

/** A connection that zesty didn't read, and would if it was told to. One to a private address, or to a name it can't find, it refuses unread. */
export const readable = (f: Flow) => unread(f) || (f.outcome === "refused" && !f.method);

export interface Missed {
  host: string;
  times: number;
  /** None got through, so nothing was changed there. */
  refused: boolean;
}

/** The hosts of connections that weren't read, and aren't by now, the most used first. */
export function passedBy(rows: Flow[], targets: string[]): Missed[] {
  const all = new Map<string, Missed>();
  for (const f of rows)
    if (readable(f) && !targets.includes(f.host)) {
      const { times, refused } = all.get(f.host) ?? { times: 0, refused: true };
      all.set(f.host, { host: f.host, times: times + 1, refused: refused && !unread(f) });
    }
  return [...all.values()].sort((a, b) => b.times - a.times);
}

/** `hosts` with `host` as the newest of the few that are remembered. */
export const remember = (hosts: string[], host: string) => [host, ...hosts.filter(h => h !== host)].slice(0, 5);

const KEPT = "apis";
/** The addresses that somebody typed or picked on this Mac: only offered again, never sent by themselves. A restarted zesty has forgotten them. */
export function remembered(): string[] {
  try {
    const hosts: unknown = JSON.parse(localStorage.getItem(KEPT) ?? "[]");
    return Array.isArray(hosts) ? hosts.filter(h => typeof h === "string" && hostOf(h) === h) : [];
  } catch {
    return [];
  }
}
export const keep = (hosts: string[]) => localStorage.setItem(KEPT, JSON.stringify(hosts));

export const and = (names: string[]) => (names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`);

/**
 * What may be said of `targets`, made anew each time from what the session reads now, and never kept: zesty forgets them when it is started again, and
 * anybody may take one away. Whether a session allows some writes isn't known here, so this is true for either.
 */
export const readsNow = (targets: string[]) => (targets.length ? `zesty reads ${and(targets)} now, and blocks every write there that this session doesn’t allow.` : "");

/** Those of `was` that aren't read any more. `hosts`: what the session reads, as counted every two seconds. Without targets of its own it reads those that its rules name. */
export const gone = (was: string[], targets: string[], hosts: string[]) => was.filter(h => !targets.includes(h) && (targets.length > 0 || !hosts.includes(h)));

/** zesty reads https only, and refuses plain http to a host that it reads. */
export const plain = (text: string) => /^\s*http:\/\//i.test(text);

/** What to say in the details of a request that zesty didn't read. `trouble`: what went wrong with "Read this host". */
export function afterReading(flow: Flow, targets: string[], trouble: string): string | undefined {
  if (!readable(flow)) return trouble || undefined;
  if (targets.includes(flow.host)) return `${readsNow([flow.host])} Do the same in your app again: the request shows up here then.`;
  const real = unread(flow) ? `zesty can’t tell what it was. If it changed something, that really happened: writes to ${flow.host} aren’t blocked.` : "";
  return [trouble, real].filter(Boolean).join(" ") || undefined;
}

/** What the end of a session lets out: in zesty's words, or, when it was started again and can't know, by what this window had seen it read. `others`: the sessions that are left. Where one still reads a host, writes there stay blocked, unless one lets some through, or doesn't say. */
export function over(ending: string, hosts: string[], others: Pick<Count, "hosts" | "allow_writes">[]): string {
  const out = hosts.filter(h => others.some(o => o.allow_writes?.length !== 0) || !others.some(o => o.hosts?.includes(h)));
  return ending || (out.length ? `zesty read ${and(out)} for it. Now a write there may reach the real API.` : "");
}

/** It is opened for everything that goes through zesty, not for this session's app alone. */
export const FOR_ALL = "Every program that goes through zesty has to trust zesty’s certificate for that.";
