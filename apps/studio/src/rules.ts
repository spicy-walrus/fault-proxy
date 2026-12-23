import type { Flow, RuleStatus } from "../../../adapters/npm/src/contract.ts";
import type { Armed } from "./fault.ts";

/** An armed rule: what it still does, who armed it (a label, no proof), and what undoing it lets out. */
export type Rule = RuleStatus;

/** A rule that an earlier run of the app left armed, as it could not ask. `Earlier` in src-tauri/src/main.rs. */
export interface Earlier {
  id: string;
  session: string;
  says: string;
  why: string;
  /** From a daemon that can't say more. */
  older: boolean;
}

/** Said where the daemon has no sentence of its own. What the app doesn't know, it doesn't undo unasked. */
const MAY = "Undone, a write may reach the real API.";
/** Why no more is known. */
export const SILENT = "zesty didn’t answer in time, so this app can’t tell more.";
export const OLDER = "This zesty is older than the app and can’t say more.";

/** Whether this window armed `rule` of `session`. Another session can have the same id, and so can another arming. */
export const isOwn = (own: Pick<Armed, "session" | "id" | "arm">[], session: string, rule: Pick<Rule, "id" | "arm">) =>
  own.some(a => a.session === session && a.id === rule.id && a.arm === rule.arm);

/** The rule `id` as `armed` tells it now, if it is still that `arm`. null: it isn't there any more. undefined: nobody knows, as no answer came within `limit` ms. */
export function known(armed: Promise<Rule[]>, id: string, arm: number, limit = 1500): Promise<Rule | null | undefined> {
  const answer = armed.then(rules => rules.find(r => r.id === id && r.arm === arm) ?? null, problem => (problem === "ended" ? null : undefined));
  return Promise.race([answer, new Promise<undefined>(done => setTimeout(done, limit))]);
}

const FILE = "rules file";

/** Who armed `rule`. `mine`: this window did. */
export function who(rule: Rule, mine: boolean): string {
  if (mine) return "Armed by you, in this window";
  if (!rule.by) return "It isn’t known who armed it";
  if (rule.by === FILE) return "From a rules file";
  return `Armed ${rule.by === "command line" ? "on the command line" : rule.by === "zesty Studio" ? "in zesty Studio, not in this window" : `by ${rule.by}`}`;
}

export const used = (rule: Rule) => (rule.hits === 0 ? "not used yet" : rule.hits === 1 ? "used once" : `used ${rule.hits.toLocaleString("en")} times`);

/** What undoing `rule` lets out, or may. Nothing: no write, as far as zesty said. No rule: how it stands isn't known. */
export function letsOut(rule: Rule | undefined): string[] {
  if (!rule) return [MAY, SILENT];
  if (rule.if_undone) return [rule.if_undone]; // the daemon's own words: the reason differs
  return rule.says ? [] : [MAY, OLDER]; // from before it said such things
}

/** What to say before `rule` is undone. Nothing: undo it at once. */
export function before(rule: Rule | undefined, mine: boolean): string[] {
  const whose = mine ? [] : [!rule ? "Whoever armed it may still count on it." : rule.by === FILE ? "It comes from a rules file, so it stays away until the file is loaded again." : `${who(rule, false)}. Whoever did may still count on it.`];
  return [...whose, ...letsOut(rule)];
}

/** Whether there is a rule to show, used-up ones included. `armed`: how many zesty counts that still do something. */
export const listed = (armed: number, rules: Rule[] | undefined) => armed > 0 || !!rules?.length;

/** This window's used-up faults among `rules`, without one whose request still waits for its answer. */
export const usedUp = (rules: Rule[], own: Pick<Armed, "session" | "id" | "arm">[], session: string, held: Held[]) =>
  rules.filter(r => r.spent && isOwn(own, session, r) && !held.some(h => h.rule === r.id));

/** Each sentence once, however many rules it is about. */
export const once = (whys: string[]) => [...new Set(whys)];

/** The newest request that each rule handled. */
export function handled(rows: Flow[]): Map<string, Flow> {
  return new Map(rows.flatMap(f => (f.rule ? [[f.rule, f] as const] : [])));
}

/** A request that has no answer yet. */
export interface Held {
  method: string;
  host: string;
  path: string;
  /** The rule it met. None: only the server is slow. */
  rule?: string;
  waiting_ms: number;
}

/** "GET /v1/bills has waited 5 s for its answer, held by slow-1." */
export const waits = (h: Held) => `${h.method} ${h.path} has waited ${Math.floor(h.waiting_ms / 1000)} s for its answer${h.rule ? `, held by the rule ${h.rule}` : ""}.`;
