import type { Show } from "../../../adapters/npm/src/contract.ts";

/** How long a window counts as in use after the last press, key or scroll. */
const USED = 10_000;

/** Whether an agent may change what is on screen: nobody uses the window, and nothing is open that a person opened. */
export const free = (now: number, touched: number, open: boolean) => !open && now - touched > USED;

/** What an agent shows, in the app's own words: an agent can't write here. */
export function says(show: Show, on: boolean): string {
  const what = show.flow !== undefined ? `request ${show.flow} in the session ${show.session}` : show.search !== undefined ? `a search in the session ${show.session}: “${show.search}”` : `the session ${show.session}`;
  return `An agent ${on ? "is showing you" : "wants to show you"} ${what}.`;
}
