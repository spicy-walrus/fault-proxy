import type { Count } from "./devices.ts";
import { and } from "./reads.ts";

/** `Begin` in src-tauri/src/begin.rs. */
export interface Begin {
  program: string | null;
  named: string | null;
  command: string;
  another: string | null;
  phones: boolean;
  simulator: boolean;
}
/** `Pressed` there. */
export type Pressed = { state: "done"; said: string } | { state: "old" | "unsure" | "no_program" };

/** Every host that some session reads. */
export const reads = (counts: Count[]) => [...new Set(counts.flatMap(c => c.hosts ?? []))].sort();

/** Whether zesty has said what it reads, of every session. */
export const saysHosts = (counts: Count[]) => counts.length > 0 && counts.every(c => c.hosts);

/** What was read when zesty was last seen. No counts are no answer: `default` is always there. It may have died between two questions. */
export const lastRead = (was: string[], counts: Count[]) => (saysHosts(counts) ? reads(counts) : was);

/** `last`: what was read when zesty was last seen. `before`: what was read before it was started again, and isn't since. */
export interface Memory {
  before: string[];
  last: string[];
}

/** `was`, now that `now` has answered; `known` is the one that answered before it. A host that is read again is settled: taken away later, it was meant so. */
export function remember(was: Memory, known: { address: string; pid: number | null } | undefined, now: { address: string; pid: number | null; counts: Count[] }, gap: boolean): Memory {
  if (known && known.address !== now.address) was = { before: [], last: [] };
  const before = known && startedAgain(known, now, gap) ? [...new Set([...was.before, ...was.last])] : was.before;
  return { before: saysHosts(now.counts) ? dropped(before, now.counts) : before, last: lastRead(was.last, now.counts) };
}

/** Whether `rule`, a host or `*.host`, takes in `host`. As zesty has it: `*.host` isn't the bare name. */
const covers = (rule: string, host: string) => rule === host || (rule.startsWith("*.") && host.endsWith(rule.slice(1)));

/** Those of `before` that no session reads now. One that does is enough: a write to it is blocked in all of them. No counts: nobody knows. */
export const dropped = (before: string[], counts: Count[]) => (saysHosts(counts) ? before.filter(h => !reads(counts).some(r => covers(r, h))) : []);

/** Whether the zesty that answers is another one than `was`, started since. One from before 0.5.2 doesn't tell its `pid`: then a gap counts. */
export const startedAgain = (was: { address: string; pid: number | null }, now: { address: string; pid: number | null }, gap: boolean) =>
  was.address === now.address && (was.pid !== null && now.pid !== null ? was.pid !== now.pid : gap);

/** What the start lets out, or blocks. It stands above the button. */
export const before = (hosts: string[]) =>
  hosts.length
    ? `It will read ${and(hosts)} again, and nothing else. Every write there is blocked then, also one that a session allowed.`
    : "It reads no API until you name one. Until then, what gets through it is real, also what they have been trying all the while.";

/** `command` for a terminal, reading what the button would. `phones`: with the tunnel, which the button doesn't open, and never without a host. */
export function typed(command: string, hosts: string[], phones = false): string {
  const read = hosts.length || !phones ? hosts : ["YOUR.API"];
  return [command, ...(phones ? ["--wireguard"] : []), ...read.map(h => `--target ${h.includes("*") ? `'${h}'` : h}`)].join(" ");
}

/** Hosts that “Read again” didn't bring back. zesty takes in no wildcard while it runs. */
export const stuck = (hosts: string[]) =>
  hosts.length ? `zesty still doesn’t read ${and(hosts)}. ${hosts.some(h => h.includes("*")) ? "It takes no * while it runs: name each address" : "Name it"} under “Connect a device”.` : "";

/** What to say when the other zesty isn't used. `Turned` in begin.rs. */
export const notUsed = (turned: "refused" | "silent", address: string) =>
  `${turned === "refused" ? `The one at ${address} doesn’t take the secret in ~/.config/fault-proxy` : `The one at ${address} gave no clear answer`}, so this window stays with its own.${turned === "silent" ? " Try it once more." : ""}`;

/** What came of the button. "": nothing to say. */
export function came(p: Pressed): string {
  switch (p.state) {
    case "done":
      return p.said;
    case "old":
      return "This zesty-fault-proxy is from before 0.5.2 and can’t be started from here. Update it.";
    case "unsure":
      return "It may still be starting. This window goes on looking.";
    case "no_program":
      return "It couldn’t be run: it is gone, or macOS doesn’t let it.";
  }
}
