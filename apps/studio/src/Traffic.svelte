<script lang="ts">
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { tick } from "svelte";
  import { SvelteSet } from "svelte/reactivity";
  import type { Flow, FlowEvent } from "../../../adapters/npm/src/contract.ts";
  import { newer } from "./answer.ts";
  import ChangeAnswer from "./ChangeAnswer.svelte";
  import Detail from "./Detail.svelte";
  import FailNext from "./FailNext.svelte";
  import { checked, join, standing, type Armed, type Check, type Problem } from "./fault.ts";
  import FlowList from "./FlowList.svelte";
  import { KEEP, find, merge } from "./flows.ts";
  import Panel from "./Panel.svelte";
  import Standing from "./Standing.svelte";

  /** `sessions` as last heard; `refresh` asks again. */
  let { sessions, refresh }: { sessions: string[]; refresh: () => void } = $props();

  // `Event` in src-tauri/src/main.rs.
  type Message = FlowEvent | { event: "open" | "lost" | "missing" };

  let session = $state("");
  let link = $state<"opening" | "open" | "lost" | "end" | "missing">("opening");
  let note = $state<"" | "gap" | "reset">("");
  let rows = $state.raw<Flow[]>([]);
  let selected = $state.raw<Flow>();
  let panel = $state<"" | "detail" | "fail" | "change">("");
  const sheet = $derived(panel === "fail" || panel === "change");
  // The change sheet then waits for an answer after this one.
  let past = $state.raw<Flow>();
  // One is armed at a time, but more may be left from before. They outlive the sheet, and their session's place on screen.
  let faults = $state.raw<Armed[]>([]);
  // Every rule armed or found here, so that a row can say whose it was after the fault is done with.
  const mine = new SvelteSet<string>();
  // The one the sheet shows.
  const last = $derived(faults.at(-1));
  let follow = $state(true);
  let list: ReturnType<typeof FlowList>;
  let current: Channel<Message>;

  function watch(name: string) {
    session = name;
    link = "opening";
    follow = true;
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
    } else if (message.event === "reset") {
      // Somebody else may have done it: an edit stays, though the answer it was made from is gone.
      const editing = panel === "change" && dirty ? selected : undefined;
      clear("reset");
      if (editing) [selected, panel, stale] = [editing, "change", true];
    } else if (message.event === "gap") note = "gap";
    else {
      link = message.event;
      if (link === "open") void findLeft();
      else refresh();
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
    await Promise.all(faults.map(async asked => {
      const change = await invoke<Check>("check", { session: asked.session, flow: asked.flow, id: asked.id }).then(
        check => (a: Armed) => checked(a, check),
        (problem: Problem) => (a: Armed) => ({ ...a, problem }),
      );
      faults = faults.map(a => (a.id === asked.id ? change(a) : a));
    }));
  }
  $effect(() => {
    const timers = [setInterval(look, 1000), setInterval(findLeft, 10_000)];
    return () => timers.forEach(clearInterval);
  });

  /** What is armed and not on screen: left by a crash or by a page that was loaded again, or armed after all, long after
   * it was sent. */
  async function findLeft() {
    add(...(await invoke<Armed[]>("left")));
  }

  function add(...armed: Armed[]) {
    faults = join(faults, armed);
    for (const a of armed) mine.add(a.id);
    void look();
  }

  async function undo(id: string) {
    change(id, { stuck: false });
    try {
      await invoke("undo", { id });
      change(id, { undone: true });
    } catch {
      change(id, { stuck: true });
    }
  }

  function dismiss(id: string) {
    // A used-up rule stays in its session, and a reset would arm it again.
    void invoke("undo", { id }).catch(() => {});
    faults = faults.filter(a => a.id !== id);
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

  function armed(fault: Armed) {
    faults = [...faults.filter(a => a.id !== fault.id), fault];
    add(fault);
  }

  // The default session never expires, so watching it unasked keeps nothing alive.
  watch("default");
</script>

<svelte:window onkeydown={e => {
  if (e.key !== "Escape" || !panel || document.querySelector("dialog[open]")) return;
  e.preventDefault(); // or the same press would answer the question it opens
  leave(close);
}} />

<dialog bind:this={ask} aria-labelledby="drop">
  <h2 id="drop">Drop your edit?</h2>
  <p>What you changed in this answer isn’t armed, and isn’t kept anywhere.</p>
  <form method="dialog">
    <button class="main">Keep editing</button>
    <button onclick={() => drop()}>Drop it</button>
  </form>
</dialog>

<div class="tools">
  <label>
    Session
    <select value={session} onchange={e => {
      const name = e.currentTarget.value;
      e.currentTarget.value = session;
      leave(() => watch(name));
    }}>
      {#each sessions as name (name)}<option>{name}</option>{/each}
      {#if !sessions.includes(session)}<option value={session}>{session} (ended)</option>{/if}
    </select>
  </label>
  <button aria-pressed={!follow} onclick={() => (follow ? list.hold() : (follow = true))}>{follow ? "Pause" : "Follow the newest"}</button>
  {#if session !== "default" && (link === "open" || link === "opening")}<span class="kept">Watching it keeps this session open.</span>{/if}
  <span class="count">{rows.length.toLocaleString("en")} {rows.length === 1 ? "request" : "requests"}</span>
</div>

<div class="notes" role="status">
  {#if link === "lost"}
    <p>Lost the connection to zesty. Trying again… If it stopped, start it in a terminal: <code>fault-proxy serve</code></p>
  {:else if link === "end"}
    <p>This session has ended. These were its last requests.</p>
  {:else if link === "missing"}
    <p>There is no session called {session} any more.</p>
  {:else if note === "gap"}
    <p>Some requests are missing here: zesty had to drop them before this window could show them.</p>
  {:else if note === "reset"}
    <p>The session or zesty itself was started afresh, so the earlier requests are gone.</p>
  {/if}
</div>
{#if (link === "end" || link === "missing") && sessions.includes(session)}
  <p class="again"><button onclick={() => watch(session)}>Show the new {session}</button></p>
{/if}

{#each faults as fault (fault.id)}
  {#if !sheet || fault !== last}
    <div class="strip"><Standing {fault} onundo={() => undo(fault.id)} ondone={() => { dismiss(fault.id); list.focus(); }} /></div>
  {/if}
{/each}

<div class="split">
  <FlowList bind:this={list} {rows} bind:follow {selected} {mine} narrow={panel === "change"} onselect={(flow, show) => leave(() => { selected = flow; if (show || panel) panel = "detail"; })} />
  {#if sheet && last}
    <Panel title={last.wanted.fault.kind === "answer" ? "Change this answer" : "Fail this next time"} wide={panel === "change"} onclose={close}>
      <Standing fault={last} onundo={() => undo(last.id)} ondone={() => { dismiss(last.id); close(); }} focus />
      {#if last.flow !== selected?.id && standing(last).live}<p class="one">One at a time: undo this one to arm another.</p>{/if}
      {#if selected && last.check?.served?.outcome === "rewrite-skipped"}<p class="one"><button class="main" onclick={() => newerThan(last)}>Edit a newer answer…</button></p>{/if}
    </Panel>
  {:else if panel === "fail" && selected}
    <Panel title="Fail this next time" onclose={close}>
      <FailNext flow={selected} {session} ended={link === "end" || link === "missing"} onarmed={armed} onclose={close} />
    </Panel>
  {:else if panel === "change" && selected}
    <Panel title="Change this answer" wide onclose={() => leave(close)}>
      <ChangeAnswer flow={selected} next={newer(rows, past ?? selected)} wait={!!past} {session} ended={link === "end" || link === "missing"} {stale} onarmed={armed} ondirty={d => (dirty = d)} onclose={close} />
    </Panel>
  {:else if panel && selected}
    <Detail flow={selected} mine={!!selected.rule && mine.has(selected.rule)} onclose={close} onfail={() => open("fail")} onchange={() => open("change")} />
  {/if}
  {#if !rows.length && link === "open"}
    <p class="empty">No requests yet. Point a device or a test at this session, or pick another one above.</p>
  {/if}
</div>

<style>
  .tools {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding: 0 14px 12px;
  }
  .kept {
    color: var(--muted);
    font-size: 12px;
  }
  .count {
    margin-left: auto;
    color: var(--muted);
  }
  select {
    margin-left: 6px;
  }
  .one {
    margin-top: 14px;
    color: var(--muted);
  }
  .notes p,
  .again,
  .strip {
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
  .empty {
    position: absolute;
    top: 40%;
    left: 0;
    right: 0;
    padding: 0 40px;
    color: var(--muted);
    text-align: center;
    pointer-events: none;
  }
</style>
