/** A device as the app's Rust side passes it on (`find` in src-tauri/src/main.rs). */
export interface Place {
  /** Where its next connection goes. None: nowhere. */
  session: string | null;
  /** What it calls itself. Several: Simulators that share one route. */
  names: string[];
}

/** What to call `session` after the devices in it: one's own name, or how many there are. "" when nothing better than the session's name is known. */
export function called(session: string, devices: Place[]): string {
  const here = devices.filter(d => d.session === session);
  // One without a name counts too: the others' requests may be its.
  const count = here.reduce((n, d) => n + Math.max(d.names.length, 1), 0);
  const name = count > 1 ? `${count} devices` : (here[0]?.names[0] ?? "");
  return name === session ? "" : name;
}
