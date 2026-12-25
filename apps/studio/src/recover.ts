import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { fromStudio, isWrite, plan, served, standing, template, worked, type Armed, type Fault } from "./fault.ts";
import { took, unreachable } from "./flows.ts";
import { meanwhile } from "./line.ts";
import { clock } from "./list.ts";
import { ended, isSocket } from "./socket.ts";

export interface Step {
  title: string;
  detail: string;
  /** The request it is about. None: it hasn't come. */
  flow?: Flow;
}
export interface Story {
  title: string;
  steps: Step[];
  /** What may have slowed them besides. "": nothing that zesty knows of. */
  line: string;
  /** What to look at, or what happens next. */
  note: string;
}

const called = (f: Flow, fault: Fault) => (fault.kind === "cut" || f.outcome === "throttled" || f.outcome === "rewritten" || (f.outcome === "abandoned" && fault.kind === "slow") ? "" : " The real API was not called.");

/** What became of the fault `a` and what the app did next, at `now` (Unix ms). None while it can still be served, or when
 * it did nothing. */
export function story(a: Armed, now: number, names = true): Story | undefined {
  const { check, wanted } = a;
  const first = check?.served;
  if (!check || !first || !worked(a) || standing(a).live) return;
  const at = (ms: number) => clock(check.started_ms, ms);
  const end = first.at_ms + first.duration_ms;
  const error = wanted.fault.kind === "error" || wanted.fault.kind === "no_connection" || wanted.fault.kind === "cut" || (first.status ?? 0) >= 400;
  // Of a fault that goes on, `first` is the last that it handled, and nobody here knows how many came before.
  const many = !wanted.once;
  const steps: Step[] = [{ title: (many ? "Last, y" : "Y") + served(names || !first.to ? first : { ...first, to: "another server" }, wanted.fault).replace(/^(Served: )?y/i, "").replace(/\.$/, ""), detail: `${at(first.at_ms)}.${called(first, wanted.fault)}`, flow: first }];
  const socket = wanted.fault.kind === "cut";
  const next = check.next;
  if (next) {
    const after = took(Math.max(0, next.at_ms - end));
    const [got, detail] = answered(next, names);
    const back = next.status === 101; // any other answer opened nothing
    steps.push({ title: socket ? (back ? `It came back after ${after}` : `It tried again after ${after}, and ${got}`) : `It asked again after ${after}, and ${got}`, detail: `${at(next.at_ms)}. ${detail}`, flow: next });
  } else if (a.problem === "ended") {
    steps.push({ title: socket ? "It hadn’t come back" : "It hadn’t asked again", detail: "The session has ended, so nothing more can be seen." });
  } else {
    const waited = Math.max(0, now - check.started_ms - end);
    steps.push({ title: `It hasn’t ${socket ? "come back" : "asked again"} ${many ? "since" : "yet"}`, detail: `${long(waited)} so far.${error ? " If the app has a Try again button, tap it now." : ""}${socket ? "" : " A request that is still under way shows once it has an answer."}` });
  }
  const again = next || a.problem === "ended";
  return {
    title: socket ? "Did your app come back?" : error ? "Did your app recover?" : "What did your app do next?",
    steps,
    line: meanwhile(first.network, next?.network),
    note: again
      ? socket ? (next && next.status !== 101 ? `It isn’t back yet, as far as zesty sees.${a.problem === "ended" ? "" : " A later try shows here once it opens."}` : "zesty sees the connections, not the screen. Check that it shows what is new again.") : error ? "zesty sees the requests, not the screen. Check that the error showed, and that it went away." : "zesty sees the requests, not the screen. Check what it showed."
      : isWrite(wanted.method) ? "Nothing of yours is armed any more. Whether the next one reaches the real API is up to the session." : "Nothing of yours is armed any more, so the next one gets what it usually gets.",
  };
}

/** What the next request got, and whose answer it was. `names`: with the name of a rule that somebody wrote. */
function answered(f: Flow, names: boolean): [string, string] {
  if (isSocket(f) && f.status === 101) return ["opened a new WebSocket", ended(f) ?? ""];
  if (f.outcome === "abandoned") return [`gave up after ${took(f.duration_ms)}`, "It had no answer by then."];
  if (f.outcome === "dropped") return ["lost its connection", "A fault on another request closed the connection they shared."];
  if (f.outcome === "upstream-error") return [`got a ${f.status}`, unreachable(f, names)];
  if (f.outcome.startsWith("failed:")) return ["was cut off", by(f, names)];
  if (f.outcome === "blocked") return [`got a ${f.status}`, "zesty stopped it: this session doesn’t let it through."];
  if (["forwarded", "rewrite-skipped"].includes(f.outcome)) return [`got a ${f.status}`, "The real answer this time."];
  if (f.outcome === "rerouted") return [`got a ${f.status}`, names ? `From ${f.to}, where a rule sends it.` : "From another server, where a rule sends it."];
  return [f.status === null ? "got no answer" : `got a ${f.status}`, by(f, names)];
}

const by = (f: Flow, names: boolean) => (fromStudio(f.rule) ? "From zesty again: another fault armed in zesty Studio." : `From zesty again: ${names ? `the rule ${f.rule}` : "another rule"}.`);

const long = (ms: number) => (ms < 60_000 ? `${Math.floor(ms / 1000)} s` : `${Math.floor(ms / 60_000)} min ${Math.floor(ms / 1000) % 60} s`);

/** The same as plain text, for a ticket: no host, and no ids in the path. */
export function ticket(a: Armed, now: number): string | undefined {
  const told = story(a, now, false);
  if (!told || !a.check) return;
  const day = new Date(a.check.started_ms + told.steps[0]!.flow!.at_ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
  return [
    `Tested with zesty Studio, ${day}`,
    `Armed: ${plan(a, template(a.wanted.path), null)}`,
    `Request: ${told.steps[0]!.flow!.method} ${template(told.steps[0]!.flow!.path ?? "")}`,
    ...told.steps.map(s => `- ${s.title}. ${s.detail}`),
    ...(told.line ? [told.line] : []),
  ].join("\n");
}
