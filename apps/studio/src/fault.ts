import type { Flow, FlowExplained, RuleStatus } from "../../../adapters/npm/src/contract.ts";
import { took, unreachable } from "./flows.ts";
import { WEBSOCKET, isSocket } from "./socket.ts";

// `Fault`, `Wanted`, `Check` and `Problem` in src-tauri/src/main.rs.
export type Fault = { kind: "error"; status: number } | { kind: "slow"; ms: number } | { kind: "no_connection" } | { kind: "cut"; ms: number } | { kind: "answer"; edits: number; status: number | null; instead: boolean };
export interface Wanted {
  host: string;
  method: string;
  path: string;
  fault: Fault;
  once: boolean;
}
export interface Check {
  explained: FlowExplained | null;
  rule: RuleStatus | null;
  served: Flow | null;
  /** The first request like the served one that began after it had ended. */
  next: Flow | null;
  /** When its session began, in Unix ms: a flow's `at_ms` counts from it. */
  started_ms: number;
}
export type Problem = "ended" | "refused" | "busy" | "unsure";

/** Arming got no answer. The rule can't be told from another with its id, so it isn't this window's. */
export const MAYBE = "zesty didn’t answer, so this may be armed or not. Look under “armed” at the top before you try again: it stands there as armed in zesty Studio, and you can undo it.";

/** zesty changed nothing, and it wasn't about what was asked for. */
export const BUSY = "Nothing was changed: a phone whose line is bad on purpose still has something under way. Try again in a moment, or end that line first.";

/** Why an undo did nothing. */
export const notUndone = (why: Problem) => (why === "busy" ? BUSY : "zesty didn’t answer, so this may still be armed. Try again.");

/** A fault this copy of the app armed (`Entry` in journal.rs), and what was last heard of it. */
export interface Armed {
  id: string;
  /** Which arming of its id it is, by zesty's own reply. */
  arm: number;
  session: string;
  /** The request it was made from. */
  flow: number;
  wanted: Wanted;
  check?: Check;
  problem?: Problem;
  undone?: boolean;
  /** Why undoing it did nothing. */
  stuck?: Problem | undefined;
  /** Armed before this page was opened. */
  left?: boolean;
}

/** `faults` with those the app says are still waiting. One the window has already stays as it is. */
export const join = (faults: Armed[], left: Armed[]) => [...left.filter(l => !faults.some(a => a.id === l.id)).map(l => ({ ...l, left: true })), ...faults];

/** Whether a rule was armed in this app, by any copy of it (`OURS` in main.rs). */
export const fromStudio = (rule: string | null) => rule?.startsWith("studio-") ?? false;

/** `path` with the parts that look like ids as `{id}`: the rules of the daemon's own share-safe HAR (`share_path`). */
export function template(path: string): string {
  const idLike = (part: string) => {
    const digits = part.replace(/[^0-9]/g, "").length;
    return (
      /[@%]/.test(part) ||
      /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(part) ||
      (digits > 0 && (digits === part.length || /^[A-Za-z0-9_-]{16,}$/.test(part))) ||
      (digits >= 2 && part.length >= 6)
    );
  };
  return path.split("/").map(part => (idLike(part) ? "{id}" : part)).join("/");
}

/** A path short enough to read in a sentence: a long one keeps both ends. */
export const short = (path: string) => (path.length > 90 ? `${path.slice(0, 50)}…${path.slice(-35)}` : path);

const seconds = (ms: number) => `${ms / 1000} seconds`;
export const isWrite = (method: string) => !["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase());

/** What the request after the next one gets, given what the rules do with it `now` (null: zesty can't say). */
export const after = (method: string, now: FlowExplained | null) =>
  !now
    ? "zesty can’t say what the one after that gets."
    : now.result.startsWith("forwarded unchanged")
      ? isWrite(method) ? "The one after that is sent to the real API, because this session allows it." : "The one after that gets the real answer."
      : now.result.startsWith("blocked:")
        ? `The one after that is blocked, as it is now: this session lets no such ${method} through.`
        : `The one after that is up to the rules already armed. In zesty’s words: ${now.result}`;

/** Whether this fault has to go on until it is undone. A write that is sent again for real is what a tester must not cause:
 * a browser repeats one by itself when its connection breaks, and a tap on Try again repeats one that got an error. */
export const holds = (w: Pick<Wanted, "method" | "fault">) => isWrite(w.method) && w.fault.kind !== "slow" && w.fault.kind !== "cut";

/** What arming `w` will do, in words, given what the rules do `now` with the request it was made from (null: zesty
 * can't say). With `edited`, the path may match others, of which nothing is known. `possible` is false when it would do
 * nothing. */
export function promise(w: Wanted, picked: FlowExplained | null, edited = false): { text: string; after: string; write?: string; possible: boolean } {
  const now = edited ? null : picked;
  const which = `${w.once ? "The next" : "Every"} ${w.method} ${short(w.path)} on ${w.host}`;
  const text = {
    error: () => `${which} gets a ${(w.fault as { status: number }).status} from zesty. The real API is not called.`,
    slow: () => `${which} waits ${seconds((w.fault as { ms: number }).ms)}. Then the real API is called, and its answer goes back.`,
    no_connection: () => `${which} is cut off without an answer. The real API is not called.`,
    answer: () => "", // answer.ts has its own words
    cut: () => "", // zesty says it itself
  }[w.fault.kind]();
  const next = !w.once ? "This goes on until you undo it." : edited ? "The one after that is up to the other rules." : after(w.method, now);

  if (!isWrite(w.method)) return { text, after: next, possible: true };
  if (w.fault.kind !== "slow") return { text, after: next, possible: true, write: "This would change something on the server. It doesn’t reach the real API, so nothing changes there." };
  if (now?.write_blocked) {
    return { text: `This session lets no such ${w.method} through to the real API, so there is no real answer to slow down.`, after: "Pick an error or no connection instead.", possible: false };
  }
  return {
    text,
    after: next,
    possible: true,
    write: now ? "This changes something on the server, and the real API will be called: it really happens there." : "This changes something on the server. If this session doesn’t let it through, zesty blocks it instead of slowing it.",
  };
}

/** `plan` as a sentence. */
export const inWords = (fault: Armed) => plan(fault).replace(/^./, first => first.toUpperCase()) + ".";

/** What is armed, for the sheet, the strip and a ticket: "the next GET /bills gets a 503, once". */
export function plan(a: Pick<Armed, "wanted">, path = a.wanted.path, host: string | null = a.wanted.host): string {
  const w = a.wanted;
  const does: Record<Fault["kind"], () => string> = {
    error: () => `gets a ${(w.fault as { status: number }).status}`,
    slow: () => `waits ${(w.fault as { ms: number }).ms / 1000} seconds`,
    no_connection: () => "is cut off",
    cut: () => ((w.fault as { ms: number }).ms ? `is cut ${(w.fault as { ms: number }).ms / 1000} seconds after it opens` : "is cut as soon as it opens"),
    answer: () => ((w.fault as { instead: boolean }).instead ? "gets your answer from zesty" : "gets the real answer with your changes"),
  };
  return `${w.once ? "the next" : "every"} ${w.method === WEBSOCKET ? "WebSocket to" : w.method} ${path}${host ? ` on ${host}` : ""} ${does[w.fault.kind]()}, ${w.once ? "once" : "until you undo it"}`;
}

/** What a rule armed here did to a request, in words. `fault`: what it was armed to do, if that is known. */
export function served(flow: Flow, fault?: Fault): string {
  const edits = fault?.kind === "answer" ? fault.edits : 0;
  const whose = flow.to ? `the answer of ${flow.to}` : "the real answer";
  if (flow.outcome === "rewritten") {
    const what = [edits && `your ${edits === 1 ? "change" : `${edits.toLocaleString("en")} changes`}`, fault?.kind === "answer" && fault.status !== null && `status ${flow.status}`].filter(Boolean).join(" and ");
    return `Served: your app got ${whose}${what ? ` with ${what}` : ", changed"}.`;
  }
  if (flow.outcome === "rewrite-skipped") return `Your app got ${whose}, unchanged.`;
  if (flow.outcome === "forwarded" || flow.outcome === "rerouted") return `Your app got ${whose}, unchanged: its status was ${flow.status}, not that of the one you edited.`;
  if (flow.outcome === "served" && fault?.kind === "answer") return `Served: your app got your answer (${flow.status}) from zesty.`;
  if (flow.outcome === "served") return `Served: your app got a ${flow.status}.`;
  if (isSocket(flow) && flow.outcome === "failed:cut") return `Served: your app’s WebSocket was cut ${took(flow.duration_ms)} after it opened.`;
  if (flow.outcome.startsWith("failed:")) return "Served: your app’s connection was cut.";
  if (flow.outcome === "throttled") return `Served: your app waited ${took(flow.duration_ms)} for the real answer (${flow.status}).`;
  if (flow.outcome === "abandoned") return `Served: your app gave up after ${took(flow.duration_ms)}.`;
  if (flow.outcome === "upstream-error") return `Your app got a ${flow.status}. ${unreachable(flow)}`;
  return `Your fault handled it. zesty’s word for it: ${flow.outcome}.`;
}

/** Why an answer was passed on as it was: a flow's `reason`, with items counted from 1. */
export function skipped(flow: Flow): string | undefined {
  if (flow.outcome !== "rewrite-skipped") return;
  const at = /(?:expects at|pointer) (\/\S*)/.exec(flow.reason ?? "")?.[1];
  if (!at) return `In zesty’s words: ${flow.reason ?? "no reason given"}`;
  const place = at.split("/").slice(1).map(step => (/^\d+$/.test(step) ? String(Number(step) + 1) : step.replaceAll("~1", "/").replaceAll("~0", "~"))).join(" › ");
  return `It isn’t like the one you edited any more, at ${place}, so zesty couldn’t tell where your change belongs.`;
}

/** `next`, still knowing the served request once the daemon has dropped it. A rule with no hits was reset: it starts again. */
export function settle(last: Check | undefined, next: Check): Check {
  const served = next.served ?? (next.rule?.hits === 0 ? null : (last?.served ?? null));
  return { ...next, served, next: next.next ?? (served && served.id === last?.served?.id ? last.next : null) };
}

/** `a` after a check. */
export const checked = (a: Armed, check: Check): Armed => ({ ...a, check: settle(a.check, check), problem: undefined });

export interface Standing {
  /** It can still handle a request. */
  live: boolean;
  text: string;
  /** Why that may not happen. */
  but?: string;
}

/** Whether the fault did what it was armed to do. */
export const worked = (a: Armed) => !!a.check?.served && served(a.check.served, a.wanted.fault).startsWith("Served");

/** How an armed fault stands. */
export function standing(a: Armed): Standing {
  const { wanted: w, check, problem } = a;
  const rule = check?.rule;
  const live = !a.undone && problem !== "ended" && (!check || (!!rule && rule.remaining !== 0));
  const done = check?.served && served(check.served, w.fault);

  if (a.undone) return { live, text: done ? `${done} Undone since.` : "Undone. It fails nothing more." };
  if (problem === "ended") return { live, text: done ? `${done} The session has ended since.` : "The session ended before this was served, so it is gone." };
  if (check && !rule) return { live, text: done ? (w.once ? done : `${done} It isn’t armed any more.`) : "This isn’t armed any more: someone removed it, or the session was started afresh." };
  const text = done
    ? live
      ? `${done} ${rule!.hits} ${rule!.hits === 1 ? "time" : "times"} so far, and still armed.`
      : done
    : rule?.hits
      ? w.fault.kind === "slow" ? "Your app’s request is here, and waiting." : "Your app’s request is here."
      : `Armed: ${plan(a, short(w.path))}.`;
  const why = check?.served && skipped(check.served);
  if (why) return { live, text, but: why };
  if (problem) return { live, text, but: "zesty doesn’t answer now, so this may be out of date." };
  if (!live || !check?.explained) return { live, text };

  const { decrypted, result, rules } = check.explained;
  const but = !decrypted
    ? `This session doesn’t read what goes to ${w.host}, so this can’t be served.`
    : rules.find(r => r.id === a.id)?.verdict.startsWith("no match")
      ? "This path doesn’t match the request you picked, so it waits for another one."
      : result !== `handled by ${a.id}`
        ? `But something else gets it first. In zesty’s words: ${result}`
        : undefined;
  return but ? { live, text, but } : { live, text };
}
