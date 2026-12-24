import type { SessionInfo } from "../../../adapters/npm/src/contract.ts";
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
}

const KINDS: Record<Place["kind"], [IconName, string]> = {
  simulator: ["sim", "iOS Simulator"], emulator: ["emu", "Android Emulator"], android: ["droid", "Native Android, ADB"], wireguard: ["droid", "Over Wi-Fi"], address: ["web", "From the network"], port: ["web", "On this Mac"],
};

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
  return { session, name: other || session, icon: kind?.[0] ?? "web", below: other ? `${session} · ${state}` : state[0]!.toUpperCase() + state.slice(1), on, armed: ended ? 0 : (counts.find(c => c.name === session)?.armed ?? 0) };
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
