<script lang="ts">
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { tick } from "svelte";
  import { SvelteMap } from "svelte/reactivity";
  import type { Snippet } from "svelte";
  import type { Flow, FlowEvent, ShowEvent } from "../../../adapters/npm/src/contract.ts";
  import { free, says, turn, type Shown } from "./agent.ts";
  import { newer, type NotChanged } from "./answer.ts";
  import Appearance from "./Appearance.svelte";
  import ChangeAnswer from "./ChangeAnswer.svelte";
  import Detail from "./Detail.svelte";
  import { badLines, called, stillBad, waiting as waitsFor, type Count, type Place } from "./devices.ts";
  import FailNext from "./FailNext.svelte";
  import { BUSY, MAYBE, checked, inWords, join, notUndone, standing, type Armed, type Check, type Problem } from "./fault.ts";
  import { alter, late } from "./waits.svelte.ts";
  import { hangUp } from "./help.ts";
  import Icon from "./Icon.svelte";
  import { MAY, type Agents } from "./leave.ts";
  import FlowList from "./FlowList.svelte";
  import MakeBad from "./MakeBad.svelte";
  import { KEEP, find, merge } from "./flows.ts";
  import { matches, unread, words, type Kind } from "./list.ts";
  import { story } from "./recover.ts";
  import { afterReading, and, gone, keep, over, passedBy, readable, readsNow, remember, remembered, type Read } from "./reads.ts";
  import type { About } from "./setup.ts";
  import Rules from "./Rules.svelte";
  import Now, { type Setting } from "./Now.svelte";
  import type { Seen, State, Ways } from "./now.ts";
  import Runs from "./Runs.svelte";
  import { handled, isOwn, known, letsOut, listed, once, usedUp, waits, type Earlier, type Held, type Rule } from "./rules.ts";
  import Sessions from "./Sessions.svelte";
  import { isSocket, settled } from "./socket.ts";
  import Setup from "./Setup.svelte";
  import Story from "./Story.svelte";
  import Panel from "./Panel.svelte";
  import Standing from "./Standing.svelte";
  import StillArmed from "./StillArmed.svelte";
  import UndoAsk from "./UndoAsk.svelte";

  /** `sessions` as last heard; `refresh` asks again. `dropped`: hosts that nobody reads since a restart, which the window says itself. */
  let { sessions, devices, counts, proxy, refresh, name, version, dropped, settings, set, agentsMay, state: is, seen: icon, ways, address }: { sessions: string[]; devices: Place[]; counts: Count[]; proxy: string; refresh: () => void; name: Snippet; version: string; dropped: string[]; settings: Setting[]; set: (id: string, on: boolean) => void; agentsMay: Agents[]; state: State | undefined; seen: Seen | null | undefined; ways: Ways; address: string } = $props();

  // `Event` in src-tauri/src/main.rs.
  type Message = FlowEvent | { event: "open" | "lost" | "missing" };

  const agents = $derived(settings.find(s => s.id === "agents")?.on ?? false);

  let session = $state("");
  const device = $derived(called(session, devices));
  // Only a phone in WireGuard has a line that can be made bad.
  const phone = $derived(ways.slows ? devices.find(d => d.session === session && d.kind === "wireguard") : undefined);
  const lines = $derived(stillBad(badLines(ways.bad_lines, devices)));
  let link = $state<"opening" | "open" | "lost" | "end" | "missing">("opening");
  let note = $state<"" | "gap" | "reset">("");
  let rows = $state.raw<Flow[]>([]);
  let selected = $state.raw<Flow>();
  let panel = $state<"" | "detail" | "fail" | "change" | "rules" | "line" | "look">("");
  const sheet = $derived(panel === "fail" || panel === "change");
  // The change sheet then waits for an answer after this one.
  let past = $state.raw<Flow>();
  // One is armed at a time, but more may be left from before. They outlive the sheet, and their session's place on screen.
  let faults = $state.raw<Armed[]>([]);
  // Every rule armed or found here, so that a row can say whose it was after the fault is done with.
  const mine = new SvelteMap<string, Armed>();
  // A request tells the rule's id only.
  const mineHere = $derived(new Set([...mine.values()].filter(a => a.session === session).map(a => a.id)));
  // The one the sheet shows.
  const last = $derived(faults.at(-1));
  let follow = $state(true);
  let list: ReturnType<typeof FlowList>;
  let current: Channel<Message>;

  // What is shown of `rows`.
  let query = $state("");
  let kind = $state<Kind>("all");
  let all = $state(false);
  const passed = $derived(rows.filter(unread));
  const wanted = $derived(words(query));
  // Not one request was read: then the hosts are offered instead of the rows.
  const nothing = $derived(rows.length > 0 && !all && rows.every(readable));
  const read = $derived(nothing ? [] : passed.length && !all ? rows.filter(f => !unread(f)) : rows);
  const shown = $derived(wanted.length || kind !== "all" ? read.filter(f => matches(f, wanted, kind)) : read);
  // An open WebSocket is open only as far as zesty is heard.
  const onScreen = $derived(link === "open" ? shown : shown.map(settled));
  const searching = $derived(shown.length !== read.length || !!wanted.length || kind !== "all");
  // How many hosts, only when it is said.
  const elsewhere = $derived(new Set(passed.map(f => f.host)).size);
  const plural = (n: number, what: string) => `${n.toLocaleString("en")} ${what}${n === 1 ? "" : "s"}`;

  // When the session began, and how something can be pointed at it. None until zesty has said.
  let started = $state(0);
  let about = $state.raw<About>();
  async function learn() {
    const [asked, turn] = [session, changes];
    const [ms, found] = await invoke<[number, About]>("about", { session }).catch(() => [0, undefined] as const);
    if (asked !== session || !ms || !found || turn !== changes) return; // an answer from before a change of ours is an old one
    [started, about, fresh] = [ms, found, true];
    seen(found.targets);
    lastRead = found.targets.length ? found.targets : named;
    reach();
  }

  // What the session reads is asked for every second. Nothing that is said of it is kept: while zesty doesn't answer, nobody knows.
  let fresh = $state(false); // asked since the connection was made
  const targets = $derived(link === "open" && fresh ? (about?.targets ?? []) : []);
  const named = $derived(counts.find(c => c.name === session)?.hosts ?? []);
  const canRead = $derived(link === "open" && fresh && about?.rev != null);
  let changes = 0;
  // What the end of this session lets out, in zesty's words.
  let ending = $state("");
  // What this session read when it was last seen, also by its rules alone.
  let lastRead = $state.raw<string[]>([]);
  const ended = $derived(over(ending, lastRead, counts.filter(c => c.name !== session)));
  // Every host that this window has seen read here, but for those that the person took away.
  const wasIn = new SvelteMap<string, string[]>();
  // Values of their own: read straight from the props, an effect runs with each look at zesty, though nothing has changed.
  const where = $derived(address);
  const which = $derived(version);
  // Another zesty never read them.
  $effect(() => {
    void where;
    return () => wasIn.clear();
  });
  const was = $derived(wasIn.get(session) ?? []);
  const lost = $derived(canRead ? gone(was, targets, named).filter(h => !dropped.includes(h)) : []);
  // Hosts that the first one brought along, as rules name them.
  let came = $state.raw<string[]>([]);
  const along = $derived(came.filter(h => targets.includes(h)));
  // It makes no row, so the list has to say it.
  const hung = $derived(hangUp(devices.filter(d => d.session === session)));
  const missed = $derived(passedBy(rows, targets));
  // What went wrong with the last host. Never what is read.
  let news = $state("");
  // This session allows some writes: then a host doesn't end the question.
  let grants = $state(false);
  const UNREAD: Record<Problem, string> = { ended: "This session has ended.", refused: "zesty doesn’t take that address.", busy: BUSY, unsure: "zesty didn’t answer. Ask it once more with the button." };

  /** Have zesty read `host` in this session, or stop. `rev`: the person said yes to what may come of it, with the hosts as they were then. Whether it was done. */
  async function readHost(host: string, stop: boolean, rev: number | null): Promise<boolean> {
    const at = session;
    news = "";
    try {
      const got = await alter<Read>("read_host", { session: at, host, stop, rev });
      if (at !== session) return got.state === "done";
      if (got.state === "ask") {
        grants = true;
        const seen = await latest();
        askUndo.ask(`zesty would read ${host} in this session as well.`, [got.why], () => void readHost(host, false, seen), { title: `Read ${host}?`, no: "Leave it", yes: "Read it" });
        return false;
      }
      if (got.state === "changed") {
        await learn();
        news = "The hosts or rules of this session have changed in the meantime. Look again.";
        return false;
      }
      keep(stop ? remembered().filter(h => h !== host) : remember(remembered(), host));
      changes += 1;
      if (stop) wasIn.set(session, was.filter(h => h !== host));
      else seen(got.targets);
      came = got.added.filter(h => h !== host);
      about = { ...about!, targets: got.targets, rev: got.rev };
      refresh();
      return true;
    } catch (why) {
      if (at === session) news = UNREAD[why as Problem];
      return false;
    }
  }

  function seen(hosts: string[]) {
    if (hosts.some(h => !was.includes(h))) wasIn.set(session, [...new Set([...was, ...hosts])]);
  }

  async function readAgain() {
    const at = session;
    for (const host of lost) if (at !== session || !(await readHost(host, false, null))) return;
  }

  /** `targets_rev` as it is now: a yes is for what stands on screen, and every rule armed or undone moves it. */
  async function latest(): Promise<number | null> {
    await learn();
    return about?.rev ?? null;
  }

  async function stopHost(host: string) {
    const at = session;
    const seen = await latest();
    if (at !== session || seen === null) return;
    askUndo.ask(targets.length > 1 ? `zesty no longer reads ${host} for this session, and its rules don’t touch it any more.` : `zesty then reads ${host} for this session only while a rule names it, also a used-up one.`, ["Stopped, a write may reach the real API."], () => void readHost(host, true, seen), { title: `Stop reading ${host}?`, no: "Go on reading", yes: "Stop reading" });
  }

  /** The way out of the question at an Undo: a session that was told what to read keeps blocking its writes. */
  function forGood(then: () => void) {
    const hosts = named;
    if (!about || about.rev === null || targets.length || !hosts.length || grants) return;
    const host = hosts.find(h => !h.includes("*")); // zesty takes in all that the rules name with the first, but none with a wildcard by itself
    if (!host) return;
    return {
      text: `Or let zesty go on reading ${and(hosts)} in this session. Then ${hosts.length > 1 ? "their" : "its"} writes stay blocked, but for what this session allows, and no undo has to ask about them again.`,
      button: "Undo, and go on reading",
      then: () => void readHost(host, false, null).then(done => done && then()),
    };
  }

  // The saved runs, over all of a session.
  let runs = $state(false);
  // The first screen again, over the requests.
  let connecting = $state(false);
  // Of the page itself: larger text leaves it less, and the window doesn't tell.
  let width = $state(innerWidth);

  let agent = $state.raw<Shown>();
  // What an agent shows and isn't there yet. `asked`: the person pressed Show me.
  let aim = $state.raw<{ show: ShowEvent; asked: boolean; own?: boolean }>();
  let touched = 0;
  // On screen until the person goes somewhere else.
  const showing = $derived(agent && (!agent.on || (aim?.show === agent.show || (agent.show.session === session && query === (agent.show.search ?? "") && selected?.id === agent.show.flow))) ? agent : undefined);
  const forget = () => ([agent, aim] = [undefined, undefined]);
  // What an agent opened itself may give way to its next.
  const mayMove = () => free(Date.now(), touched, sheet || dirty || connecting || panel === "rules" || (!showing?.on && (!!panel || !!query)));
  $effect(() => {
    void which; // another daemon may have come: the last one may have had no such stream
    const to = new Channel<{ event: string; data: ShowEvent }>();
    to.onmessage = ({ event, data }) => {
      if (event === "request") return void leave(() => bring(data, true, true));
      if (event !== "show" || !agents) return;
      if (mayMove()) bring(data, false);
      else [agent, aim] = [{ show: data, on: false }, undefined];
    };
    void invoke("agents", { to });
  });
  $effect(() => {
    if (!agents) forget();
  });

  /** `own`: picked by the person outside the window, so there is nothing to say while it is on screen. */
  function bring(show: ShowEvent, asked: boolean, own = false) {
    if (show.session !== session || started !== show.started_ms || (link !== "open" && link !== "lost")) watch(show.session);
    if (!sessions.includes(show.session)) refresh();
    [query, kind, selected, panel, connecting, runs] = ["", "all", undefined, "", false, false];
    [agent, aim] = [own ? undefined : { show, on: true }, { show, asked, own }];
    reach();
  }

  /** Go on with what an agent shows, if it is here by now and that still takes nothing from the person. */
  function reach() {
    if (!aim) return;
    const { show, asked, own } = aim;
    const flow = show.flow === undefined ? undefined : rows[find(rows, show.flow)];
    const next = turn(show, started, !!flow && flow.id === show.flow, asked ? !sheet && !dirty : mayMove());
    if (next === "wait") return;
    aim = undefined;
    if (next !== "move") return void (agent = { show, on: false, gone: next === "gone", own });
    query = show.search ?? ""; // not before: in another session it would only hide rows
    if (!flow) return;
    if (unread(flow)) all = true;
    [selected, panel] = [flow, "detail"];
    void tick().then(() => list.bring(flow.id));
  }

  // What waits in this session, whoever armed it, and the requests without an answer.
  let rules = $state.raw<Rule[]>();
  let held = $state.raw<Held[]>([]);
  // undefined: zesty gave no list. That isn't 0.
  const waiting = $derived(counts.length ? (counts.find(c => c.name === session)?.armed ?? 0) : undefined);
  async function review() {
    const asked = session;
    if (link === "open") void learn();
    if (link !== "open") {
      held = [];
      if (link !== "lost") rules = undefined; // they went with the session
      return;
    }
    const [now, all, own] = await Promise.all([
      invoke<Held[] | null>("held", { session }).catch(() => null),
      invoke<Rule[]>("rules", { session }).catch(() => undefined),
      invoke<Armed[]>("own"),
    ]);
    for (const a of own) if (!mine.has(a.id)) mine.set(a.id, a);
    if (asked !== session) return;
    held = now ?? [];
    if (all) rules = all;
  }
  /** Undo this window's used-up faults, those left from an earlier run too, after one question for all. */
  async function undoUsedUp() {
    const seen = usedUp(rules ?? [], [...mine.values()], session, held);
    const asked = invoke<Rule[]>("armed", { session });
    // null: gone. One that a reset has armed again isn't used up any more.
    const now = (await Promise.all(seen.map(r => known(asked, r.id, r.arm)))).map((r, i) => ({ id: seen[i]!.id, rule: r })).filter(({ rule }) => rule === undefined || rule?.spent);
    const why = once(now.flatMap(({ rule }) => letsOut(rule ?? undefined)));
    const ids = now.map(({ id }) => id);
    if (why.length) askUndo.ask(ofThem(ids.length), why, () => void undoAll(ids, true), manyWords(ids.length), forGood(() => void undoAll(ids, false)));
    else await undoAll(ids, false);
  }

  const manyWords = (n: number) => (n > 1 ? { title: "Undo them?", no: "Keep them", yes: "Undo them" } : undefined);
  const ofThem = (n: number) => (n === 1 ? "A used-up fault of this window. It fails nothing any more." : `${n} used-up faults of this window. They fail nothing any more.`);

  async function undoAll(ids: string[], said: boolean) {
    const refused: [string, string][] = [];
    silent = undefined;
    for (const id of ids) {
      try {
        const why = await alter<string | null>("undo", { id, said });
        if (why) refused.push([id, why]);
        else change(id, { undone: true });
      } catch (why) {
        silent = why as Problem;
        if (silent === "busy") break; // each of the others would wait as long for the same answer
      }
    }
    await review();
    if (refused.length) askUndo.ask(ofThem(refused.length), once(refused.map(([, why]) => why)), () => void undoAll(refused.map(([id]) => id), true), manyWords(refused.length));
  }
  // Why undoing the used-up ones did nothing, for one at least.
  let silent = $state<Problem>();

  /** Undo a rule of any session, after the question it needs. */
  const undoIn = (at: string, rule: Rule) => askFirst(at, rule, isOwn([...mine.values()], at, rule), rule.says ?? `The rule ${rule.id}.`, async said => {
    const why = await takeBack(rule, said, at);
    unkept = why ? notUndone(why) : "";
  });

  const askStop = (lost: string[], then: () => void) =>
    askUndo.ask("Its sessions, its rules and the requests in the list are forgotten. Apps that use it as their proxy have no connection until it runs again.", lost.map(l => `${l[0]!.toUpperCase()}${l.slice(1)}.`), then, { title: "Stop zesty?", no: "Let it run", yes: "Stop it" });

  /** Whether agents may do `id` from now on. Letting them is asked first. */
  async function letAgents(id: Agents["id"], on: boolean, said = false) {
    if (on && !said) return askUndo.ask(MAY[id].ask, [], () => void letAgents(id, true, true), MAY[id].words);
    unkept = await invoke<string>("let_agents", { id, on }).catch(() => "zesty didn’t answer, so it may or may not have changed. Look here again in a moment.");
    refresh();
  }

  /** Undo one of them. An own one is on the strip as well. Why it did nothing, if so. */
  async function takeBack(rule: Rule, said: boolean, at = session): Promise<Problem | undefined> {
    const own = isOwn(faults, at, rule);
    const why = own ? await undo(rule.id, said) : await disarm(at, rule, said);
    await review();
    refresh();
    return why;
  }

  async function disarm(session: string, rule: Rule, said: boolean): Promise<Problem | undefined> {
    try {
      const why = await alter<string | null>("disarm", { session, id: rule.id, arm: rule.arm, said });
      if (why) askUndo.ask(rule.says ?? `The rule ${rule.id}.`, [why], () => void disarm(session, rule, true).then(review));
      return undefined;
    } catch (why) {
      return why as Problem;
    }
  }

  /** The person did something: what an agent has under way moves nothing any more, and is only offered. */
  function acted() {
    touched = Date.now();
    if (aim) [agent, aim] = [{ show: aim.show, own: aim.own, on: false }, undefined];
  }

  // The clock that the story of a fault runs on.
  let now = $state(Date.now());

  const told = $derived(last && story(last, now));

  function watch(name: string) {
    session = name;
    started = 0;
    about = undefined;
    [news, grants, came, ending, lastRead] = ["", false, [], "", []];
    link = "opening";
    follow = true;
    connecting = false;
    aim = undefined;
    [rules, held] = [undefined, []];
    clear("");
    const to = (current = new Channel<Message>());
    to.onmessage = message => {
      if (to === current) receive(message); // one last event of the session before
    };
    void invoke("watch", { session: name, to });
  }

  function clear(why: typeof note) {
    note = why;
    rows = [];
    selected = undefined;
    panel = "";
  }

  function receive(message: Message) {
    if (message.event !== "flows" || message.data.flows.some(f => faults.some(a => a.id === f.rule))) void look();
    if (message.event === "flows") {
      // Dropping old rows moves the list under someone who has scrolled up, so then it is done rarely, and many at once.
      rows = merge(rows, message.data.flows, follow || rows.length > 2 * KEEP ? KEEP : Infinity);
      if (selected) {
        const now = rows[find(rows, selected.id)];
        if (now?.id === selected.id) selected = now;
      }
      reach();
    } else if (message.event === "reset") {
      // Somebody else may have done it: an edit stays, though the answer it was made from is gone.
      const editing = panel === "change" && dirty ? selected : undefined;
      clear("reset");
      fresh = false;
      forget();
      void learn();
      refresh();
      if (editing) [selected, panel, stale] = [editing, "change", true];
    } else if (message.event === "gap") note = "gap";
    else {
      link = message.event;
      fresh = false;
      if (link === "open") {
        void findLeft();
        void learn();
        refresh();
      } else {
        if (link !== "lost") {
          forget();
          const at = session;
          void invoke<string | null>("ended", { session: at }).then(said => at === session && (ending = said ?? ""));
        }
        refresh();
      }
    }
  }

  // An edit is dropped only when the person says so.
  let dirty = $state(false);
  let stale = $state(false);
  // Closing the window asks too.
  $effect(() => void invoke("editing", { on: dirty }));
  let drop: () => void = () => {};
  let ask: HTMLDialogElement;
  function leave(then: () => void) {
    if (panel !== "change" || !dirty) return then();
    drop = then;
    ask.showModal();
  }

  async function close() {
    panel = "";
    await tick(); // the sheet may have covered the list
    list.focus();
  }

  const change = (id: string, to: Partial<Armed>) => (faults = faults.map(a => (a.id === id ? { ...a, ...to } : a)));

  /** Ask how each fault stands. Nothing is guessed from the rows: it may be in a session that isn't on screen. */
  async function look() {
    now = Date.now();
    await Promise.all(faults.map(async asked => {
      const change = await invoke<Check>("check", { session: asked.session, flow: asked.flow, rule: [asked.id, asked.arm] }).then(
        check => (a: Armed) => checked(a, check),
        (problem: Problem) => (a: Armed) => ({ ...a, problem }),
      );
      faults = faults.map(a => (a.id === asked.id ? change(a) : a));
    }));
  }
  $effect(() => {
    const timers = [setInterval(look, 1000), setInterval(findLeft, 10_000), setInterval(review, 1000)];
    return () => timers.forEach(clearInterval);
  });

  /** What is armed and not on screen: left by a crash or by a page that was loaded again, or armed after all, long after
   * it was sent. */
  async function findLeft() {
    void invoke<Earlier[]>("earlier").then(found => still.ask(found)); // again while zesty gives no answer
    add(...(await invoke<Armed[]>("left")));
  }

  function add(...armed: Armed[]) {
    faults = join(faults, armed);
    for (const a of armed) mine.set(a.id, a);
    void look();
  }

  let askUndo: ReturnType<typeof UndoAsk>;
  // Why the last switch did nothing.
  let unkept = $state("");
  let still: ReturnType<typeof StillArmed>;
  /** Every Undo: looks at the rule once more first, as undoing it may let a write out by now. */
  async function askFirst(at: string, rule: Pick<Armed, "id" | "arm">, own: boolean, what: string, then: (said: boolean) => void) {
    askUndo.undo(await known(invoke<Rule[]>("armed", { session: at }), rule.id, rule.arm), own, what, then, at === session ? forGood(() => then(false)) : undefined);
  }

  /** The strip's and the sheet's. */
  function undoOwn(fault: Armed) {
    void askFirst(fault.session, fault, true, inWords(fault), said => void undo(fault.id, said));
  }

  /** `said`: the person knows that a write may get out by it. If not, zesty may refuse, and then they are asked. Why it did nothing, if so. */
  async function undo(id: string, said: boolean): Promise<Problem | undefined> {
    change(id, { stuck: undefined });
    try {
      const why = await alter<string | null>("undo", { id, said });
      const fault = faults.find(a => a.id === id);
      if (!why) change(id, { undone: true });
      else if (fault) askUndo.ask(inWords(fault), [why], () => void undo(id, true));
      return undefined;
    } catch (why) {
      change(id, { stuck: why as Problem });
      return why as Problem;
    }
  }

  function dismiss(id: string) {
    // A used-up rule stays in its session, and a reset would arm it again.
    void invoke("tidy", { id }).catch(() => {});
    faults = faults.filter(a => a.id !== id);
    repeat.delete(id); // it may hold a whole edited answer
  }

  /** Open a sheet for the request selected. Whatever is done with goes first. */
  function open(which: "fail" | "change", after?: Flow) {
    for (const a of faults) if (!standing(a).live) dismiss(a.id);
    past = after;
    stale = false;
    panel = which;
  }

  /** Edit the answer after the one that `fault` left as it was, whatever is selected now. */
  function newerThan(fault: Armed) {
    const served = fault.check!.served!;
    const from = rows[find(rows, fault.flow)];
    selected = from?.id === fault.flow ? from : served;
    open("change", served);
  }

  // How to arm the same again, for what was armed here since the page was opened. A changed answer is only in memory.
  const repeat = new Map<string, () => Promise<Armed>>();

  /** Arm the same as `fault`. Gives what went wrong, in words. */
  async function again(fault: Armed): Promise<string> {
    const arm = repeat.get(fault.id) ?? (() => alter<Armed>("arm", { session: fault.session, flow: fault.flow, wanted: fault.wanted }));
    try {
      const next = await arm();
      dismiss(fault.id);
      armed(next, arm);
      return "";
    } catch (why) {
      if (why === "unsure" || (why as NotChanged)?.why === "unsure") return MAYBE;
      if (why === "busy" || (why as NotChanged)?.why === "busy") return BUSY;
      return why === "ended" ? "This session has ended, so nothing can be armed in it." : "zesty didn’t arm it again. Pick the request and set it up anew.";
    }
  }

  function armed(fault: Armed, how?: () => Promise<Armed>) {
    if (how) repeat.set(fault.id, how);
    faults = [...faults.filter(a => a.id !== fault.id), fault];
    add(fault);
  }

  // The default session never expires, so watching it unasked keeps nothing alive.
  watch("default");
</script>

<!-- A press is told by its click: what changes before that could move a button away from under it. -->
<svelte:window onpointerdown={() => (touched = Date.now())} onclickcapture={acted} oninputcapture={acted} onwheel={acted} onkeydown={e => {
  acted();
  if (e.key === "Escape" && connecting && !document.querySelector("dialog[open], :popover-open")) return void (connecting = false);
  if (e.key !== "Escape" || !panel || document.querySelector("dialog[open], :popover-open")) return; // what stands in front goes first
  e.preventDefault(); // or the same press would answer the question it opens
  leave(close);
}} />

<UndoAsk bind:this={askUndo} />
<StillArmed bind:this={still} onundo={id => void undo(id, true)} />
<dialog bind:this={ask} aria-labelledby="drop">
  <h2 id="drop">Drop your edit?</h2>
  <p>What you changed in this answer isn’t armed, and isn’t kept anywhere.</p>
  <form method="dialog">
    <button class="main">Keep editing</button>
    <button onclick={() => drop()}>Drop it</button>
  </form>
</dialog>

<div class="tools">
  {@render name()}
  <Now {lines} state={is} seen={icon} {ways} {version} {address} {devices} {counts} {settings} {session} told={news || unkept} onset={set} agents={agentsMay} onagents={(id, on) => void letAgents(id, on)} onread={host => void readHost(host, false, null)} onundo={undoIn} onask={askStop} onlook={() => leave(() => { runs = false; panel = "look"; })} {refresh} />
  <div class="places" role="group" aria-label="Show">
    <button aria-pressed={!runs} onclick={() => (runs = false)}>Requests</button>
    <button aria-pressed={runs} onclick={() => leave(() => (runs = true))}>Runs</button>
  </div>
  {#if !runs}
  <div class="find">
  <p class="session"><b title={device || session}>{device || session}</b>{#if device}<small>{session}</small>{/if}</p>
  <input type="search" bind:value={query} placeholder="Find a request" title="Words in its path, method, status or outcome" aria-label="Find a request" spellcheck="false" autocomplete="off" autocapitalize="off" />
  {#if is !== "missing" && (waiting === undefined || listed(waiting, rules) || panel === "rules")}
    <button aria-pressed={panel === "rules"} onclick={() => leave(() => { panel = panel === "rules" ? "" : "rules"; void review(); })}><Icon name="bolt" />{waiting ?? "What is"} armed{counts.some(c => c.armed && c.name !== session) ? " here" : ""}</button>
  {/if}
  {#if phone && is === "connected"}<button aria-pressed={panel === "line"} onclick={() => leave(() => (panel = panel === "line" ? "" : "line"))}>Bad line…</button>{/if}
  <button aria-pressed={!follow} onclick={() => (follow ? list.hold() : (follow = true))}>{follow ? "Hold the list" : "Follow the list"}</button>
  <span class="count">{searching ? `${shown.length.toLocaleString("en")} of ` : ""}{plural(read.length, "request")}</span>
  </div>
  {/if}
</div>
<div role="status">
  {#if showing}
    <p class="agent">
      <span>{says(showing)}</span>
      {#if !showing.on && !showing.gone}<button onclick={() => { const { show, own } = showing; leave(() => bring(show, true, own)); }}>Show me</button>{/if}
      <button onclick={forget}>{showing.on || showing.gone ? "Done" : "Not now"}</button>
      {#if !showing.own}<button onclick={() => set("agents", false)}>Stop agents</button>{/if}
    </p>
  {/if}
</div>
{#if late.changes}<div class="strip" role="status"><p>{waitsFor(devices)}</p></div>{/if}
<!-- Over the whole width: they may be of another session. -->
{#each faults as fault (fault.id)}
  {#if !sheet || fault !== last}
    <div class="strip"><Standing {fault} more={story(fault, now)?.steps[1]?.title} onundo={() => undoOwn(fault)} ondone={() => { dismiss(fault.id); list.focus(); }} /></div>
  {/if}
{/each}
{#if lost.length}
  <div class="strip gone" role="alert">
    <p><strong>zesty doesn’t read {and(lost)} any more, so a write there may reach the real API.</strong> It was started again, or somebody took {lost.length > 1 ? "them" : "it"} away.</p>
    <button class="main" onclick={() => void readAgain()}>Read {lost.length > 1 ? "them" : "it"} again</button>
    <button onclick={() => wasIn.set(session, was.filter(h => !lost.includes(h)))}>Leave it</button>
  </div>
{/if}
{#if runs && ended && (link === "end" || link === "missing")}<div class="strip gone" role="alert"><p>The session {session} has ended. <strong>{ended}</strong></p></div>{/if}
<!-- In the place of the requests: what stands above, such as a warning, stays. -->
<!-- Another zesty has other runs. -->
{#if runs}{#key address}<Runs />{/key}{/if}
<div class="body" hidden={runs} bind:clientWidth={width}>
<Sessions
  {sessions} {devices} {counts} open={session} {connecting} small={width < 760 || (!!panel && width < 1120)}
  onopen={name => { if (name !== session) leave(() => watch(name)); else connecting = false; }} onconnect={() => leave(() => { panel = ""; connecting = !connecting; })}
  onastray={name => leave(() => { if (name !== session) watch(name); panel = ""; connecting = true; })} />
<div class="rest">
{#if rows.length}
  <div class="kinds">
    {#each [["all", "All"], ["zesty", "zesty did it"], ["wrong", "Went wrong"]] as const as [id, label] (id)}
      <button aria-pressed={kind === id} onclick={() => (kind = id)}>{label}</button>
    {/each}
    {#if session !== "default" && (link === "open" || link === "opening")}<span class="kept">Watching it keeps this session open.</span>{/if}
    {#if hung}<span class="kept">An app hung up on {hung.host} · <button class="link" onclick={() => leave(() => { panel = ""; connecting = true; })}>Why?</button></span>{/if}
    {#if passed.length}
      <span class="kept unread">{plural(passed.length, "unread connection")} to {plural(elsewhere, "host")} {all ? "shown" : "hidden"} · <button class="link" onclick={() => (all = !all)}>{all ? "Hide" : "Show"}</button></span>
    {/if}
  </div>
{/if}

{#if along.length}
  <div class="strip" role="status">
    <p>zesty reads {and(along)} as well now, because a rule names {along.length > 1 ? "them" : "it"}. {along.length > 1 ? "They stay" : "It stays"} when the rule is undone, until you stop {along.length > 1 ? "them" : "it"} under “Connect a device”.</p>
    <button onclick={() => (came = [])}>All right</button>
  </div>
{/if}

<div class="notes" role="status">
  {#if link === "lost"}
    <p>Lost the connection to zesty. Trying again…</p>
  {:else if link === "end"}
    <p>This session has ended. These were its last requests.{#if ended}{" "}<strong>{ended}</strong>{/if}</p>
  {:else if link === "missing"}
    <p>There is no session called {session} any more.{#if ended}{" "}<strong>{ended}</strong>{/if}</p>
  {:else if note === "gap"}
    <p>Some requests are missing here: zesty had to drop them before this window could show them.</p>
  {:else if note === "reset"}
    <p>The session or zesty itself was started afresh, so the earlier requests are gone.</p>
  {/if}
</div>
{#if (link === "end" || link === "missing") && sessions.includes(session)}
  <p class="again"><button onclick={() => watch(session)}>Show the new {session}</button></p>
{/if}

{#if held.length}
  <!-- Not read out: it changes each second. -->
  <div class="held">
    {#each held.slice(0, 3) as h, i (i)}<p><Icon name="wait" />{waits(h)}</p>{/each}
    {#if held.length > 3}<p>and {plural(held.length - 3, "more request")}</p>{/if}
  </div>
{/if}

<div class="split">
  {#if about && (connecting || (!rows.length && link === "open" && (note !== "reset" || (canRead && !targets.length))))}<div class={{ cover: true, beside: ["rules", "line", "look"].includes(panel) }}><Setup {session} {proxy} about={{ ...about, targets, rev: canRead ? about.rev : null }} devices={devices.filter(d => d.session === session)} {named} told={news} onread={host => void readHost(host, false, null)} onstop={stopHost} onback={rows.length ? () => { connecting = false; } : undefined} /></div>{/if}
  <FlowList bind:this={list} rows={onScreen} bind:follow {selected} mine={mineHere} narrow={panel === "change" || panel === "look"} tight={!!panel} {started} onselect={(flow, show) => leave(() => { selected = flow; news = ""; if (show || panel) panel = "detail"; })} />
  {#if sheet && last}
    <Panel title={told?.title ?? (last.wanted.fault.kind === "answer" ? "Change this answer" : last.wanted.fault.kind === "cut" ? "Cut this next time" : "Fail this next time")} wide={panel === "change"} onclose={close}>
      {#if told}
        <Story fault={last} story={told} onagain={last.wanted.fault.kind !== "answer" || repeat.has(last.id) ? () => again(last) : undefined} ondone={() => { dismiss(last.id); void close(); }} />
      {:else}
        <Standing fault={last} onundo={() => undoOwn(last)} ondone={() => { dismiss(last.id); void close(); }} focus />
      {/if}
      {#if last.flow !== selected?.id && standing(last).live}<p class="one">One at a time: undo this one to arm another.</p>{/if}
      {#if selected && last.check?.served?.outcome === "rewrite-skipped"}<p class="one"><button class="main" onclick={() => newerThan(last)}><Icon name="pen" />Edit a newer answer</button></p>{/if}
    </Panel>
  {:else if panel === "rules"}
    <Panel title="Armed in {session}" onclose={close}>
      <Rules {rules} {silent} used={usedUp(rules ?? [], [...mine.values()], session, held).length} onclear={undoUsedUp} mine={new Set(rules?.filter(r => isOwn([...mine.values()], session, r)).map(r => r.id))} by={handled(rows)} onask={(rule, then) => askFirst(session, rule, isOwn([...mine.values()], session, rule), rule.says ?? `The rule ${rule.id}.`, then)} onundo={(rule, said) => takeBack(rule, said)} onshow={flow => { selected = flow; panel = "detail"; void tick().then(() => list.bring(flow.id)); }} />
    </Panel>
  {:else if panel === "look"}
    <Panel title="Appearance" wide onclose={close}>
      <Appearance plain={settings.find(s => s.id === "plain-icon")} onplain={on => set("plain-icon", on)} />
    </Panel>
  {:else if panel === "line" && phone && about}
    <Panel title="Make its line bad" onclose={close}>
      <MakeBad {session} phone={phone.names[0] ?? session} own={!!about.peer} bad={ways.bad_lines.includes(session)} lets={!!counts.find(c => c.name === session)?.allow_writes?.length} ended={link === "end" || link === "missing"} onmade={() => { refresh(); void close(); }} onclose={close} />
    </Panel>
  {:else if panel === "fail" && selected}
    <Panel title="{selected && isSocket(selected) ? "Cut" : "Fail"} this next time" onclose={close}>
      <FailNext flow={selected} {session} ended={link === "end" || link === "missing"} onarmed={armed} onclose={close} />
    </Panel>
  {:else if panel === "change" && selected}
    <Panel title="Change this answer" wide onclose={() => leave(close)}>
      <ChangeAnswer flow={selected} next={newer(rows, past ?? selected)} wait={!!past} {session} ended={link === "end" || link === "missing"} {stale} onarmed={armed} ondirty={d => (dirty = d)} onclose={close} />
    </Panel>
  {:else if panel && selected}
    <Detail {session} {about} {counts} {started} flow={link === "open" ? selected : settled(selected)} told={afterReading(selected, targets, news)} onread={readable(selected) && canRead && !targets.includes(selected.host) ? () => void readHost(selected!.host, false, null) : undefined} mine={!!selected.rule && mineHere.has(selected.rule)} onclose={close} onfail={() => open("fail")} onchange={() => open("change")} />
  {/if}
  {#if rows.length && !read.length && !panel}
    <div class="empty">
      <p>zesty has read nothing yet: {[passed.length && `${plural(passed.length, "connection")} passed by unread`, rows.length > passed.length && `${plural(rows.length - passed.length, "connection")} refused`].filter(Boolean).join(", ")}.{!canRead ? " It reads only the hosts that this session’s targets or rules name." : passed.length ? " What an app changed where it passed by really happened." : ""}</p>
      {#if canRead}
        {#if missed.length}
          <h2>Which of these does your app talk to?</h2>
          <ul>
            {#each missed.slice(0, 8) as { host: name, times, refused } (name)}
              <li><code>{name}</code><small>{plural(times, "connection")}{refused ? ", refused" : ""}</small><button onclick={() => void readHost(name, false, null)} aria-label="Read {name}">Read it</button></li>
            {/each}
          </ul>
          <p>Pick only your own API: another service may refuse to work while zesty reads it.</p>
        {/if}
        {#if news}<p role="alert">{news}</p>{/if}
        {#if targets.length && !news}<p role="status"><strong>{readsNow(targets)}</strong> Do the same in your app again, and the request shows up here.</p>{/if}
      {/if}
    </div>
  {:else if read.length && !shown.length}
    <p class="empty">No request here matches. <button onclick={() => ([query, kind] = ["", "all"])}>Show all {read.length.toLocaleString("en")}</button></p>
  {:else if !rows.length && link === "open" && note === "reset"}
    <p class="empty">No requests since then.</p>
  {/if}
</div>
</div>
</div>

<style>
  .body[hidden] {
    display: none;
  }
  .places {
    display: flex;
    gap: 4px;
    border: 1px solid var(--line);
    border-radius: 11px;
    padding: 3px;
  }
  .places button {
    min-height: 30px;
    border-color: transparent;
    padding: 0 12px;
    background: none;
  }
  .places [aria-pressed="true"] {
    background: var(--accent);
    color: var(--on);
  }
  /* The status line stands in its place: the window's title has the name. */
  .tools :global(h1 span) {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
  }
  .tools {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
  }
  /* One group: without room beside the status line it goes below it as a whole. */
  .find {
    display: flex;
    flex: 1 1 500px;
    align-items: center;
    gap: 12px;
  }
  .find input {
    min-width: 120px;
  }
  @media (max-width: 700px) {
    .find {
      flex-wrap: wrap;
    }
  }
  .session {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  b {
    overflow: hidden;
    max-width: 200px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  small {
    overflow: hidden;
    max-width: 130px;
    color: var(--muted);
    font-size: 12px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .body {
    display: flex;
    flex: 1 1 0;
    min-height: 0;
  }
  .rest {
    display: flex;
    flex: 1 1 0;
    flex-direction: column;
    min-width: 0;
  }
  .kept {
    color: var(--muted);
    font-size: 12px;
  }
  input {
    flex: 1 1 120px;
    min-width: 0;
    min-height: 36px;
    border: 1px solid var(--muted);
    border-radius: 8px;
    padding: 0 12px;
    background: var(--win);
    color: var(--text);
    font: inherit;
  }
  .kinds {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    border-top: 1px solid var(--line);
    padding: 7px 14px;
  }
  .kinds > button {
    min-height: 28px;
    border-radius: 14px;
    padding: 0 12px;
    font-size: 13px;
  }
  .kinds > button[aria-pressed="true"] {
    border-color: var(--accent);
    background: var(--accent);
  }
  .kinds > button[aria-pressed="true"]:not(:hover) {
    color: var(--on);
  }
  .unread {
    margin-left: auto;
  }
  .link {
    min-height: 0;
    border: 0;
    padding: 0;
    background: none;
    color: var(--link);
    font: inherit;
    text-decoration: underline;
  }
  .link::before {
    content: none;
  }
  .link:not(:disabled):hover {
    color: var(--text);
  }
  .cover {
    container-type: inline-size;
    position: absolute;
    z-index: 2;
    inset: 0;
    display: flex;
    background: var(--win);
  }
  /* In the list's place, so that the sheet has its own. */
  .beside {
    position: relative;
    flex: 1 1 0;
    min-width: 0;
  }
  .beside + :global(.grid) {
    display: none;
  }
  .count {
    margin-left: auto;
    color: var(--muted);
  }
  .one {
    margin-top: 14px;
    color: var(--muted);
  }
  .held {
    border-top: 1px solid var(--line);
    padding: 6px 14px;
    background: var(--panel);
    font-size: 13px;
  }
  .held p {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    overflow-wrap: anywhere;
  }
  .agent {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    border-left: 3px solid var(--link);
  }
  .agent span {
    flex: 1 1 240px;
    overflow-wrap: anywhere;
  }
  .agent,
  .notes p,
  .again {
    margin: 0;
    border-top: 1px solid var(--line);
    padding: 8px 14px;
    background: var(--panel);
  }
  .split {
    position: relative;
    display: flex;
    flex: 1 1 0;
    min-height: 0;
    border-top: 1px solid var(--line);
  }
  .empty h2 {
    margin: 22px 0 10px;
    color: var(--text);
    font-size: 18px;
  }
  .empty ul {
    display: inline-grid;
    grid-template-columns: auto auto auto;
    gap: 8px 14px;
    margin: 0 0 14px;
    padding: 0;
    list-style: none;
    text-align: left;
  }
  .empty li {
    display: grid;
    grid-column: 1 / -1;
    grid-template-columns: subgrid;
    align-items: center;
  }
  .empty code {
    overflow-wrap: anywhere;
    color: var(--text);
    font-weight: 600;
  }
  .empty:has(h2) {
    top: 16%;
    max-height: 80%;
    overflow-y: auto;
  }
  .empty {
    position: absolute;
    top: 40%;
    left: 0;
    right: 0;
    padding: 0 40px;
    color: var(--muted);
    text-align: center;
  }
</style>
