import type { Count } from "./devices.ts";

/** What a session lets through to the real API. */
export interface Leave {
  /** Of this one: another session of the same name is another. */
  key: string;
  says: string;
}

/** `WEBSOCKET` is zesty's own word. */
const plain = (entry: string) => entry.replace(/^WEBSOCKET /, "all that the app sends over the WebSocket ");
const some = (all: string[]) => (all.length > 3 ? `${all.slice(0, 3).join("; ")}; and ${all.length - 3} more` : all.join("; "));

/** Every session that lets writes through, in a sentence. `by` is only what somebody called itself. */
export const leaves = (counts: Count[]): Leave[] =>
  counts.filter(c => c.allow_writes?.length).map(c => ({
    key: `${c.name} ${c.started_ms}`,
    says: `${some(c.allow_writes!.map(plain))}, in ${c.name}, until ${c.name === "default" ? "zesty stops" : "that session ends"}. ${c.allowed_by ? `Allowed by ${c.allowed_by}.` : "zesty doesn’t know who allowed it."}`,
  }));

/** Whether zesty didn't say it: it is too old, or gave no list, where at least `default` would be. Then nothing said isn't "nothing". */
export const cannotSay = (counts: Count[]) => !counts.length || counts.some(c => c.allow_writes === undefined);

/** What agents may do that can do harm. Off until a person allows it. */
export interface Agents {
  id: "allow_writes" | "read_answers" | "slow_phones";
  on: boolean;
}

const TERMINAL = "An agent with a terminal can still use your commands.";

/** `on`, `off`: what holds then. `ask`: before it is allowed. */
export const MAY = {
  allow_writes: {
    name: "Agents may let writes through",
    on: "zesty’s tools for agents let writes reach the real API, and undo what holds one back.",
    off: `Off: zesty’s tools for agents refuse to let a write reach the real API, or to undo what holds one back. Sessions that let one through already go on. ${TERMINAL}`,
    missing: "let writes through",
    ask: "Agents can then let writes reach the real API, and undo what holds one back. A payment that such a test makes is real.",
    words: { title: "Let agents allow writes?", no: "Keep it off", yes: "Let them" },
  },
  read_answers: {
    name: "Agents may read whole answers",
    on: "zesty’s tools for agents show what your API answered. It leaves this computer with them.",
    off: `Off: zesty’s tools for agents show paths, statuses and the names of fields, not what is in them. ${TERMINAL}`,
    missing: "read whole answers",
    ask: "Agents can then read what your API answered, with the names and amounts in it. It leaves this computer with them. Only fields with a private-sounding name stay hidden.",
    words: { title: "Let agents read answers?", no: "Keep it off", yes: "Let them" },
  },
  slow_phones: {
    name: "Agents may make a phone’s line bad",
    on: "zesty’s tools for agents can make a phone slow, or stop its line for 10 seconds. The whole phone has it: what its other apps send again can arrive twice, such as a payment.",
    off: `Off: zesty’s tools for agents refuse to make a phone’s line bad. ${TERMINAL}`,
    missing: "", // one that doesn't say can't do it for anybody
    ask: "Agents can then make a phone slow, or stop its line for 10 seconds. The whole phone has it: what its other apps send again can arrive twice, such as a payment.",
    words: { title: "Let agents make a line bad?", no: "Keep it off", yes: "Let them" },
  },
};

/** What this zesty didn't say that agents may. "" when it said it all. The MCP server says it in the same words (src/mcp.rs). */
export function unsaid(agents: Agents[]): string {
  const missing = Object.entries(MAY).filter(([id, may]) => may.missing && !agents.some(a => a.id === id)).map(([, may]) => may.missing);
  return missing.length ? `This zesty didn’t say whether agents may ${missing.join(" or ")}. One before 0.6 has no switch for it, and tools for agents of that age ask nobody.` : "";
}
