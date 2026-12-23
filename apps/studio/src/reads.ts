import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { unread } from "./list.ts";

/** What came of asking zesty to read a host, or to stop. `Read` in src-tauri/src/main.rs. */
export type Read =
  /** `hosts`: what the session reads now. `grants`: it allows some writes. */
  | { state: "done"; targets: string[]; rev: number; hosts: string[]; grants: boolean }
  /** A write may get out by it, and the person hasn't been told: `why` says so. */
  | { state: "ask"; why: string }
  /** The session's hosts aren't those that the person saw. */
  | { state: "changed" };

/** The host in what somebody typed or pasted: an address, a link, with or without a port. null: there is none. */
export function hostOf(text: string): string | null {
  const host = text.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/[/?#].*$/, "").replace(/^.*@/, "").replace(/:\d*$/, "");
  return /^(\*\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/.test(host) ? host : null;
}

/** The hosts of connections that passed by unread and aren't read by now, the most used first. */
export function passedBy(rows: Flow[], targets: string[]): [host: string, times: number][] {
  const times = new Map<string, number>();
  for (const f of rows) if (unread(f) && !targets.includes(f.host)) times.set(f.host, (times.get(f.host) ?? 0) + 1);
  return [...times].sort((a, b) => b[1] - a[1]);
}

export const and = (names: string[]) => (names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`);

export const reading = (host: string, grants: boolean) => `zesty reads ${host} from now on, and blocks its writes${grants ? ", except those that this session allows" : ""}.`;
