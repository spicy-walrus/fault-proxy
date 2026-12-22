<script lang="ts">
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { tick } from "svelte";
  import { SvelteSet } from "svelte/reactivity";
  import type { Flow, FlowEvent } from "../../../adapters/npm/src/contract.ts";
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
  let panel = $state<"" | "detail" | "fail">("");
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
    } else if (message.event === "reset") clear("reset");
    else if (message.event === "gap") note = "gap";
    else {
      link = message.event;
      if (link === "open") void findLeft();
      else refresh();
    }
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

  function fail() {
    for (const a of faults) if (!standing(a).live) dismiss(a.id);
    panel = "fail";
  }

  // The default session never expires, so watching it unasked keeps nothing alive.
  watch("default");
</script>

<svelte:window onkeydown={e => e.key === "Escape" && panel && !document.querySelector("dialog[open]") && void close()} />

<div class="tools">
  <label>
    Session
    <select value={session} onchange={e => watch(e.currentTarget.value)}>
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
  {#if panel !== "fail" || fault !== last}
    <div class="strip"><Standing {fault} onundo={() => undo(fault.id)} ondone={() => { dismiss(fault.id); list.focus(); }} /></div>
  {/if}
{/each}

<div class="split">
  <FlowList bind:this={list} {rows} bind:follow {selected} {mine} onselect={(flow, show) => { selected = flow; if (show || panel) panel = "detail"; }} />
  {#if panel === "fail" && last}
    <Panel title="Fail this next time" onclose={close}>
      <Standing fault={last} onundo={() => undo(last.id)} ondone={() => { dismiss(last.id); close(); }} focus />
      {#if last.flow !== selected?.id && standing(last).live}<p class="one">One at a time: undo this one to fail another.</p>{/if}
    </Panel>
  {:else if panel === "fail" && selected}
    <Panel title="Fail this next time" onclose={close}>
      <FailNext flow={selected} {session} ended={link === "end" || link === "missing"} onarmed={armed => { faults = [...faults.filter(a => a.id !== armed.id), armed]; add(armed); }} onclose={close} />
    </Panel>
  {:else if panel && selected}
    <Detail flow={selected} mine={!!selected.rule && mine.has(selected.rule)} onclose={close} onfail={fail} />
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
