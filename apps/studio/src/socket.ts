import type { Flow } from "../../../adapters/npm/src/contract.ts";

/** What zesty calls an app's WebSocket, in the place of a method. */
export const WEBSOCKET = "WEBSOCKET";
export const isSocket = (f: Pick<Flow, "method">) => f.method === WEBSOCKET;
export const isOpen = (f: Pick<Flow, "outcome">) => f.outcome === "websocket-open";

/** One that was open when zesty was last heard: whether it still is, nobody knows. A session's end may leave it so. */
const WAS_OPEN = "websocket-was-open";
export const settled = <T extends Pick<Flow, "outcome">>(f: T): T => (isOpen(f) ? { ...f, outcome: WAS_OPEN } : f);

const ENDED: Record<string, string> = {
  app: "The app closed this WebSocket.",
  server: "The server closed this WebSocket.",
  rule: "A rule cut this WebSocket on purpose. The app saw its connection break.",
  hand: "Somebody cut this WebSocket by hand. The app saw its connection break.",
  block: "The app sent a message that this session doesn’t allow, so zesty closed the WebSocket. The message did not reach the server. The opening did.",
  silence: "zesty closed this WebSocket, as nothing had moved on it for 30 minutes.",
  session: "zesty closed this WebSocket at the end of its session.",
  daemon: "zesty closed this WebSocket when it stopped.",
};

/** What became of a WebSocket, for someone new to it. undefined: it never was one, as its opening got another answer. */
export function ended(f: Flow): string | undefined {
  if (!isSocket(f)) return undefined;
  if (isOpen(f)) return "This WebSocket is open. What the server sends reaches the app. Unless this session allows it, what the app sends is blocked, and its first message ends this WebSocket.";
  if (f.outcome === WAS_OPEN) return "This WebSocket was open when zesty was last heard from. How it ended isn’t known.";
  const by = f.websocket?.closed_by;
  if (!by) return undefined;
  // A rule with a code closes it properly.
  if (by === "rule" && f.websocket!.code !== undefined) return `A rule closed this WebSocket on purpose, with the code ${f.websocket!.code}.`;
  return Object.hasOwn(ENDED, by) ? ENDED[by] : `This WebSocket is over. In zesty’s words, it was closed by: ${by}.`;
}

/** What went through it. Known only once it is over. */
export function talk(f: Flow): string | undefined {
  const t = f.websocket;
  if (!t) return undefined;
  const n = (count: number) => `${count.toLocaleString("en")} message${count === 1 ? "" : "s"}`;
  const sent = t.up ? ` What the app sent went on to the server: zesty doesn’t know what was in it, and no check sees it.` : "";
  return `${t.up ? n(t.up) : "No message"} went from the app to the server, ${t.down ? n(t.down) : "none"} from the server to the app.${sent}`;
}

/** How often the app tried and was blocked, all in one row. */
export const tries = (f: Flow) => (f.websocket?.tries ? `${f.websocket.tries.toLocaleString("en")}×` : "");
