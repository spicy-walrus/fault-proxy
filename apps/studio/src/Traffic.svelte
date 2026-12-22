<script lang="ts">
  import { Channel, invoke } from "@tauri-apps/api/core";
  import type { Flow, FlowEvent } from "../../../adapters/npm/src/contract.ts";
  import Detail from "./Detail.svelte";
  import FailNext from "./FailNext.svelte";
  import { settle, standing, type Armed, type Check, type Problem } from "./fault.ts";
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
  // The one fault armed from this window. It outlives the sheet, and its session's place on screen.
  let fault = $state.raw<Armed>();
  let trouble = $state("");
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
    if (message.event !== "flows" || message.data.flows.some(f => f.rule === fault?.id)) void look();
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
      if (link !== "open") refresh();
    }
  }

  function close() {
    panel = "";
    list.focus();
  }

  /** Ask how the armed fault stands. Nothing is guessed from the rows: it may be in a session that isn't on screen. */
  async function look() {
    const asked = fault;
    if (!asked) return;
    const answer = await invoke<Check>("check", { session: asked.session, flow: asked.flow, id: asked.id }).then(
      check => ({ check: settle(asked.check, check), problem: undefined }),
      (problem: Problem) => ({ problem }),
    );
    if (fault?.id === asked.id) fault = { ...fault, ...answer };
  }
  setInterval(look, 1000);

  async function undo() {
    const { id, arm, session } = fault!;
    trouble = "";
    try {
      await invoke("undo", { session, id, arm });
      if (fault?.id === id) fault = { ...fault, undone: true };
    } catch {
      trouble = "zesty didn’t answer, so this may still be armed. Try again.";
    }
  }

  function dismiss() {
    // A used-up rule stays in its session, and a reset would arm it again.
    if (fault && !fault.undone) void invoke("undo", { session: fault.session, id: fault.id, arm: fault.arm }).catch(() => {});
    fault = undefined;
    trouble = "";
  }

  function fail() {
    if (fault && !standing(fault).live) dismiss();
    panel = "fail";
  }

  // The default session never expires, so watching it unasked keeps nothing alive.
  watch("default");
</script>

<svelte:window onkeydown={e => e.key === "Escape" && panel && close()} />

<div class="tools">
  <label>
    Session
    <select value={session} onchange={e => watch(e.currentTarget.value)}>
      {#each sessions as name (name)}<option>{name}</option>{/each}
      {#if !sessions.includes(session)}<option value={session}>{session} (ended)</option>{/if}
    </select>
  </label>
  <button aria-pressed={!follow} onclick={() => (follow ? list.hold() : (follow = true))}>{follow ? "Pause" : "Follow the newest"}</button>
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

{#if fault && panel !== "fail"}
  <div class="strip"><Standing {fault} {trouble} onundo={undo} ondone={() => { dismiss(); list.focus(); }} /></div>
{/if}

<div class="split">
  <FlowList bind:this={list} {rows} bind:follow {selected} onselect={(flow, show) => { selected = flow; if (show || panel) panel = "detail"; }} />
  {#if panel === "fail" && fault}
    <Panel title="Fail this next time" onclose={close}>
      <Standing {fault} {trouble} onundo={undo} ondone={() => { dismiss(); close(); }} focus />
      {#if fault.flow !== selected?.id && standing(fault).live}<p class="one">One at a time: undo this one to fail another.</p>{/if}
    </Panel>
  {:else if panel === "fail" && selected}
    <Panel title="Fail this next time" onclose={close}>
      <FailNext flow={selected} {session} ended={link === "end" || link === "missing"} onarmed={armed => { fault = armed; void look(); }} onclose={close} />
    </Panel>
  {:else if panel && selected}
    <Detail flow={selected} onclose={close} onfail={fail} />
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
