import type { ShowEvent } from "../../../adapters/npm/src/contract.ts";

/** How long a window counts as in use after the last press, key or scroll. */
const USED = 10_000;

/** Whether an agent may change what is on screen: nobody uses the window, and nothing is open that a person opened. */
export const free = (now: number, touched: number, open: boolean) => !open && now - touched > USED;

/** What an agent showed last. `on`: it is on screen, or on its way there. `gone`: its session is no more. */
export interface Shown {
  show: ShowEvent;
  on: boolean;
  gone?: boolean;
  /** The person picked it in the menu bar: no agent has a part in it. */
  own?: boolean;
}

/** What to do about `show` at this moment. `started`: when the session on screen began, 0 if that isn't known yet. `here`: its row
 * has come. `may`: moving the window now takes nothing from the person. */
export function turn(show: ShowEvent, started: number, here: boolean, may: boolean): "wait" | "move" | "offer" | "gone" {
  if (started && started !== show.started_ms) return "gone"; // another session of that name: its flow of that number is another
  if (!started || (show.flow !== undefined && !here)) return "wait";
  return may ? "move" : "offer";
}

/** In the app's own words: an agent can't write here. */
export function says({ show, on, gone, own }: Shown): string {
  if (own) return gone ? `The request you picked is gone: the session ${show.session} started afresh.` : `You picked request ${show.flow} in the session ${show.session}.`;
  if (gone) return `What an agent wanted to show you is gone: the session ${show.session} started afresh.`;
  const what = show.flow !== undefined ? `request ${show.flow} in the session ${show.session}` : show.search !== undefined ? `a search in the session ${show.session}: “${show.search}”` : `the session ${show.session}`;
  return `An agent ${on ? "is showing you" : "wants to show you"} ${what}.`;
}
