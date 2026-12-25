import type { BadLine } from "../../../adapters/npm/src/contract.ts";

// zesty's own words (src/network.rs), told before a phone's line is made bad. line.test.ts compares them.
export const HEED = [
  "Leave WireGuard on, even if the phone seems broken: without it nothing is blocked.",
  "Keep mobile data off while this lasts: a phone that changes over to it loses zesty-fault-proxy.",
  "The whole phone has this line. Don't pay or send anything with its other apps meanwhile: what an app sends again can arrive twice.",
];
export const LIFT_SHOWS =
  "Nothing passes for 10 seconds, then all of it. That shows how the app bears those 10 seconds, not how slowly a transfer gets going after a real lift: nothing is lost here.";
export const GRANTED =
  "This session lets some writes through, and the line can make more of them real than you mean. A rule that answers one here can run out while the line holds it, by its time or by another request. And an app that gives up on one and sends it again may do it twice.";

/** A request's mark in a list. "": its phone's line was as usual, or zesty doesn't say. */
export const mark = (line: BadLine | null | undefined) => (line === "lift" ? "line stopped" : line === "slow" ? "slow line" : line ? `line: ${line}` : "");

/** What requests say of their phone's line. zesty knows only that both were at the same time. */
export function meanwhile(...lines: (BadLine | null | undefined)[]): string {
  const HOW = { slow: "slow", lift: "stopped" };
  const how = [...new Set(lines.filter(l => !!l))].sort().reverse().map(l => HOW[l!] ?? `bad (${l})`).join(" and ");
  return how && `The phone’s line was ${how} on purpose meanwhile. That doesn’t say that it made a request slower.`;
}
