import type { SessionInfo } from "../../../adapters/npm/src/contract.ts";
import { and } from "./reads.ts";
import type { IconName } from "./icons.ts";

/** A device as the app's Rust side passes it on (`find` in src-tauri/src/main.rs): no serial, and no address but this computer's own. */
export interface Place {
  /** Where its next connection goes. None: nowhere. */
  session: string | null;
  /** What it calls itself. Several: Simulators that share one route. */
  names: string[];
  kind: "wireguard" | "android" | "emulator" | "simulator" | "address" | "port";
  /** It has a connection open, or its tunnel is up. */
  on: boolean;
  /** How long ago it last connected. None: not since zesty started. */
  seen_ms: number | null;
  /** How long ago zesty last read a request from it. None: not one. */
  read_ms: number | null;
  /** Attached by an earlier run, so perhaps it isn't there any more. */
  attached_earlier: boolean;
  /** Its newest connection that ended before anything could be read, if that may be a problem. `refused`: it said that it was the certificate. */
  hung: { host: string; ms: number; refused: boolean } | null;
  /** A phone that has not connected since zesty started, whose settings as saved here lead to an address this computer doesn't have. */
  old_address: { was: string; now: string } | null;
  /** This phone's line is bad on purpose, or was until just now. null: it isn't, or this zesty knows no such thing. */
  network: { line: "slow" | "lift" | "ending"; id: number; left_secs?: number; by?: string } | null;
}

/** A phone's line that is bad on purpose now, whoever made it so. */
export interface BadLine {
  session: string;
  name: string;
  /** null: zesty says only that it is bad. */
  on: NonNullable<Place["network"]> | null;
}

/** All of them. `sessions`: those whose phone has one, by zesty's own count. The devices say more, but when they gave no answer that isn't "none". */
export function badLines(sessions: string[], devices: Place[]): BadLine[] {
  const known = devices.flatMap(d => (d.network && d.session !== null ? [{ session: d.session, name: d.names[0] ?? d.session, on: d.network }] : []));
  return [...known, ...sessions.filter(s => !known.some(l => l.session === s)).map(s => ({ session: s, name: called(s, devices) || s, on: null }))];
}

/** Without those that are off already, and only being finished. */
export const stillBad = (lines: BadLine[]) => lines.filter(l => l.on?.line !== "ending");

export const lasts = (secs: number) => (secs < 60 ? `${secs} s` : `${Math.floor(secs / 60)} min${secs % 60 ? ` ${secs % 60} s` : ""}`);

const from = (by: string | undefined) => (!by ? "" : by === "command line" ? ", switched on from the command line" : by === "zesty Studio" ? ", switched on in zesty Studio" : `, switched on by ${by}`);

/** How a bad line is, and what to know of it. The time that is left stands beside it, as it moves. */
export function says({ name, on }: BadLine): { what: string; more: string } {
  if (!on) return { what: `${name}’s line is bad on purpose.`, more: "zesty didn’t say how, or for how long." };
  if (on.line === "ending") return { what: `${name}’s line is off again.`, more: "zesty still finishes what the phone had begun, and a change waits for that." };
  if (on.line === "lift") return { what: `${name}’s line is stopped on purpose, as in a lift${from(on.by)}.`, more: "Arming or undoing something now ends that early." };
  return { what: `${name}’s line is slow on purpose${from(on.by)}.`, more: "While it is, a change to rules or sessions can take 15 seconds or more." };
}

/** What a change waits for that has had no answer for a while. */
export function waiting(devices: Place[]): string {
  const bad = devices.filter(d => d.network).map(d => d.names[0] ?? "a phone");
  if (!bad.length) return "zesty hasn’t answered yet.";
  return `zesty first finishes what ${and(bad)} began while ${bad.length > 1 ? "their lines were" : "its line was"} bad on purpose. That can take 15 seconds, and longer if other changes wait too.`;
}

/** What zesty counts for a session, whoever looks. */
export type Count = Pick<SessionInfo, "name" | "armed" | "flows"> & {
  /** What it reads. Absent: this zesty doesn't say (one before 0.5). */
  hosts?: string[];
  /** Another number: its rules have changed. */
  rules_rev?: number;
  started_ms?: number;
  /** The writes that it lets through. Absent: this zesty is too old to say. */
  allow_writes?: string[];
  /** Who made the session, as they call themselves. */
  allowed_by?: string;
};

/** Whether a phone in WireGuard is an iPhone. Only the name it was given there can say. */
export const apple = (peer: string) => /iphone|ipad|ios/i.test(peer);

/** What to call `session` after the devices in it: one's own name, or how many there are. "" when nothing better than the session's name is known. */
export function called(session: string, devices: Place[]): string {
  const here = devices.filter(d => d.session === session);
  // One without a name counts too: the others' requests may be its.
  const count = here.reduce((n, d) => n + Math.max(d.names.length, 1), 0);
  const name = count > 1 ? `${count} devices` : (here[0]?.names[0] ?? "");
  return name === session ? "" : name;
}

export interface Row {
  session: string;
  name: string;
  icon: IconName;
  /** The session's name, when `name` is another, and what is known of the device. */
  below: string;
  on: boolean;
  /** Rules that can still handle a request. */
  armed: number;
  /** Its phone's line is bad on purpose, in a word. "": it isn't. */
  bad: string;
}

const KINDS: Record<Place["kind"], [IconName, string]> = {
  simulator: ["sim", "iOS Simulator"], emulator: ["emu", "Android Emulator"], android: ["droid", "Native Android, ADB"], wireguard: ["droid", "Over Wi-Fi"], address: ["web", "From the network"], port: ["web", "On this Mac"],
};

const BAD = { off: "", slow: "slow line", lift: "line stopped", ending: "line off again" };

const ago = (ms: number) => (ms < 60_000 ? "just now" : ms < 3_600_000 ? `${Math.floor(ms / 60_000)} min ago` : `${Math.floor(ms / 3_600_000)} h ago`);

/** How `session` looks in the list. `ended`: it is gone, but still on screen. */
export function row(session: string, devices: Place[], counts: Count[], ended = false): Row {
  const here = devices.filter(d => d.session === session);
  const other = called(session, devices);
  const one = here[0];
  const on = !ended && here.some(d => d.on);
  const seen = here.flatMap(d => d.seen_ms ?? []);
  const kind = one && (one.kind === "wireguard" && apple(one.names[0] ?? "") ? (["apple", "Over Wi-Fi"] as const) : KINDS[one.kind]);
  const flows = counts.find(c => c.name === session)?.flows ?? 0;
  const never = flows ? `${flows.toLocaleString("en")} request${flows === 1 ? "" : "s"}` : "not connected yet"; // zesty forgets who sent them
  const state = ended ? "ended" : !one ? never : !on ? (seen.length ? ago(Math.min(...seen)) : never) : new Set(here.map(d => d.kind)).size > 1 ? "connected" : kind![1];
  return { session, name: other || session, icon: kind?.[0] ?? "web", below: other ? `${session} · ${state}` : state[0]!.toUpperCase() + state.slice(1), on, armed: ended ? 0 : (counts.find(c => c.name === session)?.armed ?? 0), bad: ended ? "" : BAD[here.find(d => d.network)?.network?.line ?? "off"] };
}

/** The sessions to list, in the order they were in: new ones join at the end. `default` is last, and only there if it is open or used. */
export function order(was: string[], sessions: string[], open: string, used: boolean): string[] {
  const all = new Set([...sessions, open]);
  const rest = [...was.filter(s => all.has(s)), ...[...all].filter(s => !was.includes(s))].filter(s => s !== "default");
  return open === "default" || (used && all.has("default")) ? [...rest, "default"] : rest;
}

/** How many requests of each session have been seen. The open one's are, all of them: when it is left, the next count is where new ones begin. */
export function met(was: Record<string, number>, counts: Count[], open: string): Record<string, number> {
  return Object.fromEntries(counts.map(c => [c.name, c.name === open ? Infinity : Math.min(was[c.name] ?? c.flows, c.flows)]));
}
