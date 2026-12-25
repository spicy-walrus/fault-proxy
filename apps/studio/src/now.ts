import type { Place } from "./devices.ts";

/** What zesty says of itself, asked every two seconds. */
export interface Ways {
  proxy: string;
  /** Its tunnel is open: that port is always open to the network, for phones with a key. */
  wireguard: boolean;
  /** The other proxy that everything goes on through. */
  upstream: string | null;
  /** It can make a phone's line bad: none before 0.7 can. */
  slows: boolean;
  /** The sessions whose phone has a bad line, on purpose. */
  bad_lines: string[];
}
export type State = "connected" | "missing" | "refused" | "silent" | "old";

/** What the icon in the menu bar shows, and why (icon.rs). It decides for both: it knows also what a restart lost, and the Simulator's route. */
export interface Seen {
  shows: "calm" | "armed" | "open" | "off" | "unknown";
  words: string;
}

/** `look`: each has a shape of its own, not only a colour. Only "calm" says that writes are held back as usual. */
export interface Line {
  look: "calm" | "open" | "stopped" | "unknown";
  word: string;
  who: string;
}

const port = (proxy: string) => proxy.slice(proxy.lastIndexOf(":") + 1);

/** The address for this Mac: 0.0.0.0 is no place to connect to. */
export const forThisMac = (proxy: string) => (/^(0\.0\.0\.0|\[::\]):/.test(proxy) ? `127.0.0.1:${port(proxy)}` : proxy);

/** zesty now, in a few words: who can come in, or what is wrong. `seen`: undefined until the icon has looked. `through`: a session lets writes through. */
export function line(state: State | undefined, seen: Seen | null | undefined, ways: Ways, devices: Place[], through = false): Line {
  if (state === "missing" && seen?.shows !== "unknown") return { look: "stopped", word: "Stopped", who: "" };
  if (state !== "connected" || !seen || seen.shows === "off" || seen.shows === "unknown") {
    const word = state === "connected" ? "Running" : state === "missing" ? "Stopped" : "No answer";
    return { look: "unknown", word, who: seen?.shows === "unknown" ? seen.words : "" };
  }
  const too = through ? ", writes let through" : "";
  if (seen.shows === "open") return { look: "open", word: `Open to the network${too}`, who: "anybody on it can use this Mac" };
  const phones = devices.filter(d => d.on && d.kind !== "emulator" && d.kind !== "simulator").flatMap(d => d.names[0] ?? []);
  const named = [...new Set(phones)];
  const who = ["this Mac", ...named.slice(0, 2), ...(named.length > 2 ? [`${named.length - 2} more`] : !named.length && ways.wireguard ? ["phones with a key"] : [])];
  return { look: "calm", word: `Running${too}`, who: who.join(", ") };
}

/** What is read, in one line. */
export function readsLine(hosts: string[]): string {
  if (!hosts.length) return "Reads nothing yet: what gets through is real, writes too";
  return `Reads ${hosts.slice(0, 2).join(", ")}${hosts.length > 2 ? ` and ${hosts.length - 2} more` : ""} now`;
}
