import type { Page } from "@playwright/test";

/** What the made-up zesty says. A test changes it on the page's `window.zesty`, and reads there how often each command was called. */
export interface Zesty {
  address: string;
  hosts: string[];
  flows: object[];
  calls: Record<string, number>;
  agents: { id: string; on: boolean }[];
  /** What its one session lets through. */
  through: string[];
  /** It isn't running. */
  missing?: boolean;
  /** What a cut would do isn't answered for now. */
  slow?: boolean;
  devices: object[];
  /** The rules of its session. */
  rules: object[];
  /** What becomes of an undo: it fails for this reason, or "never" gets an answer. */
  undo?: string;
  /** The sessions whose phone has a bad line, by zesty's own count. */
  bad_lines: string[];
  /** It doesn't answer now. */
  silent?: boolean;
  /** The phone whose own session this is. */
  peer?: string;
  /** This zesty knows no bad line. */
  old?: boolean;
  /** What a line was made bad with, and why it wasn't. */
  made: object[];
  not_bad?: object;
  /** So many faults wait in each session of a phone with a bad line. */
  armed_too?: number;
  /** What a line is ended with: session and number. */
  ended: object[];
  /** What is worn, and whether a choice can be kept. */
  look?: object;
  full?: boolean;
  /** Why ending a line fails. */
  not_ended?: string;
  /** How the last lift was ended early. */
  cut?: string;
}
declare global {
  interface Window {
    zesty: Zesty;
  }
}

/** Opens the page with a Rust half that answers as the real one does, for one session with these hosts and requests. */
export async function open(page: Page, hosts: string[], flows: object[] = []) {
  await page.addInitScript(({ hosts, flows }) => {
    const z: Zesty = (window.zesty = { address: "127.0.0.1:8790", hosts, flows, agents: [], through: [], calls: {}, devices: [], rules: [], bad_lines: [], made: [], ended: [] });
    const heard: Record<number, (said: { index: number; message: object }) => void> = {};
    let last = 0;
    const answers: Record<string, (args: never) => unknown> = {
      daemon: () => z.silent ? { state: "silent", address: z.address } : z.missing ? { state: "missing", address: z.address, begin: { program: "/x/zesty-fault-proxy", named: null, command: "zesty-fault-proxy start", another: null, simulator: false, phones: false } } : ({ state: "connected", address: z.address, pid: 5, version: "0.6.0", proxy: "127.0.0.1:8899", wireguard: false, upstream: null, sessions: ["default", ...z.bad_lines], slows: !z.old, bad_lines: z.bad_lines, devices: z.devices, agents: z.agents, counts: [{ name: "default", allow_writes: z.through, allowed_by: "claude-code", started_ms: 1000, armed: z.rules.length, flows: z.flows.length, hosts: z.hosts, rules_rev: 1 }, ...z.bad_lines.map(name => ({ name, allow_writes: [], started_ms: 1000, armed: z.armed_too ?? 0, flows: 0, hosts: z.hosts, rules_rev: 1 }))] }),
      about: () => [1000, { port: null, peer: z.peer ?? null, address: null, targets: z.hosts, rev: z.hosts.length }],
      let_agents: ({ id, on }: { id: string; on: boolean }) => {
        z.agents = z.agents.map(a => (a.id === id ? { id, on } : a));
        return "";
      },
      look_kept: () => (window as { kept?: object }).kept ?? null,
      look_keep: ({ look }: { look: object }) => !z.full && ((z.look = look), true),
      make_bad: (which: object) => (z.made.push(which), z.not_bad ? Promise.reject(z.not_bad) : null),
      end_line: (which: object) => (z.ended.push(which), z.not_ended ? Promise.reject(z.not_ended) : true),
      cut_short: () => z.cut ?? null,
      armed: () => z.rules,
      rules: () => z.rules,
      disarm: () => (z.undo === "never" ? new Promise(() => {}) : z.undo ? Promise.reject(z.undo) : null),
      settings: () => [{ id: "agents", name: "Agents may show things", on: true }],
      look: () => ({ shows: "calm", words: "Nothing is armed" }),
      preview: ({ wanted }: { wanted: { path: string; once: boolean; fault: { ms: number } } }) => {
        if (z.slow) return new Promise(() => {});
        if (!wanted.path.startsWith("/")) return { says: "a path starts with /", possible: false };
        return { says: `Cut after ${wanted.fault.ms / 1000} s, ${wanted.once ? "once" : "always"}.`, possible: true };
      },
      watch: ({ to }: { to: { id: number } }) => {
        [{ event: "open" }, { event: "flows", data: { flows: z.flows } }].forEach((message, index) => setTimeout(() => heard[to.id]!({ index, message })));
        return null;
      },
    };
    const lists = ["armed", "rules", "held", "left", "own", "earlier"];
    Object.assign(window, {
      __TAURI_INTERNALS__: {
        transformCallback: (f: (typeof heard)[number]) => ((heard[++last] = f), last),
        unregisterCallback() {},
        invoke: async (command: string, args: never) => {
          z.calls[command] = (z.calls[command] ?? 0) + 1;
          return answers[command]?.(args) ?? (lists.includes(command) ? [] : null);
        },
      },
    });
  }, { hosts, flows });
  await page.goto("/");
}

export const calls = (page: Page, command: string) => page.evaluate(c => window.zesty.calls[c] ?? 0, command);
