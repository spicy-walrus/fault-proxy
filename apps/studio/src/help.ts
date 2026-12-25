import { apple, type Place } from "./devices.ts";
import { and } from "./reads.ts";
import type { Guide } from "./setup.ts";

/** What zesty has seen of the device a guide is for. `tick`: it was that very one, and no other could be meant. */
export function seen(guide: Guide, places: Place[], port: number | null): { text: string; tick: boolean } | undefined {
  const here = places.filter(p => guide.kinds?.includes(p.kind));
  const came = here.filter(p => p.on || p.seen_ms !== null);
  const name = (of: Place[]) => of.flatMap(p => p.names).join(" or ") || "a device without a name";
  if (came.length) {
    if (came.some(p => p.kind === "port" || p.kind === "address")) return { text: `Seen: something on port ${port}`, tick: false };
    // For zesty an attached device is its port, and any program of this computer can use that. Only a tunnel belongs to one phone.
    if (came.some(p => p.kind !== "wireguard")) return { text: `Seen: something over ${came.flatMap(p => p.names).map(n => `${n}’s`).join(" or ") || "its"} connection`, tick: false };
    return { text: `Seen: ${name(came)}`, tick: came.length === 1 && !!guide.sure?.(came[0]!) };
  }
  const attached = here.filter(p => ["simulator", "emulator", "android"].includes(p.kind) && !p.attached_earlier);
  return attached.length ? { text: `Attached: ${name(attached)}. Nothing has come from it yet.`, tick: false } : undefined;
}

/** Whether the name of a phone in WireGuard says that it runs Android. */
export const android = (peer: string) => /android|pixel|samsung|galaxy/i.test(peer);

export interface HangUp {
  host: string;
  what: string;
  why: string;
}

/** After that it is old news: the person has long done something else. */
const STALE = 10 * 60_000;
const when = (ms: number) => (ms < 60_000 ? "just now" : ms < 120_000 ? "a minute ago" : `${Math.floor(ms / 60_000)} minutes ago`);

/**
 * The newest connection that ended before anything could be read, and why that may be. It makes no row in the list of requests. Most apps give
 * no reason: on iOS a missing certificate, an app that takes only its own, and one that gave up look exactly the same. So the usual causes are
 * all named, and none as certain.
 */
export function hangUp(places: Place[]): HangUp | undefined {
  const place = places.filter(p => p.hung && p.hung.ms < STALE).sort((a, b) => a.hung!.ms - b.hung!.ms)[0];
  if (!place) return;
  const { host, refused, ms } = place.hung!;
  return {
    host,
    what: refused ? `An app refused zesty’s certificate for ${host}, ${when(ms)}.` : `An app connected and hung up on ${host} before zesty could read anything, ${when(ms)}.`,
    why: [
      trust(place),
      "This app may take only its own certificate: then ask who builds it for a test version that takes others.",
      refused ? "" : "Or it ended this connection for another reason, which looks the same: try once more.",
    ].filter(Boolean).join(" "),
  };
}

/** The phones that never came, perhaps because this computer has another address now. Only the settings saved here are known: the phone's may have been changed since. */
export const strayed = (places: Place[]) => places.flatMap(p => p.old_address ? [{
  what: `${p.names[0] ?? "A phone"} hasn’t connected since zesty started.`,
  why: `The settings saved for it on this Mac lead to ${p.old_address.was}, an address that this Mac doesn’t have. If its WireGuard app says that too, change only the Endpoint there to ${p.old_address.now}, or to the port of --wg-port if zesty runs with another one now. No key has to be typed. With a VPN on, use this Mac’s Wi-Fi address instead. If it is already right there, or the phone is just off, nothing is wrong: this goes away once it connects.`,
}] : []);

/** The same in one line, for beside the devices, and the session whose page says more. */
export function astray(places: Place[]): { says: string; session: string } | undefined {
  const lost = places.filter(p => p.old_address);
  const session = lost.find(p => p.session !== null)?.session;
  return session ? { says: `${and(lost.map(p => p.names[0] ?? "A phone"))} ${lost.length > 1 ? "haven’t" : "hasn’t"} connected since zesty started, and may look for this Mac at an old address.`, session } : undefined;
}

/** What can be said of the certificate, and what to do about it. */
function trust({ kind, names, read_ms }: Place): string {
  const shared = kind === "port" || kind === "address";
  const again = kind === "simulator" || kind === "emulator" ? "Run the last command of its steps, then the first one again, with --ca at the end: that puts the certificate in." : shared ? "Start it again as in the steps for a browser or for BrowserStack, whichever it is." : "Trust the certificate again, as in the steps below.";
  if (read_ms === null || shared) return `Most likely it doesn’t trust zesty’s certificate yet. ${again}`;
  if (kind === "simulator") return `zesty has read other requests from there, but it can’t tell from which Simulator. Each Simulator has to have the certificate for itself. ${again}`;
  if (kind === "wireguard" && apple(names[0] ?? "")) return "zesty has read other requests from it, so this iPhone trusts the certificate.";
  return "zesty has read other requests from this device. On Android a browser may accept what an app doesn’t: its debug build has to allow it.";
}
