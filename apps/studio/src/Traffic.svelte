<script lang="ts">
  import { Channel, invoke } from "@tauri-apps/api/core";
  import type { Flow, FlowEvent } from "../../../adapters/npm/src/contract.ts";
  import Detail from "./Detail.svelte";
  import FlowList from "./FlowList.svelte";
  import { KEEP, find, merge } from "./flows.ts";

  /** `sessions` as last heard; `refresh` asks again. */
  let { sessions, refresh }: { sessions: string[]; refresh: () => void } = $props();

  // `Event` in src-tauri/src/main.rs.
  type Message = FlowEvent | { event: "open" | "lost" | "missing" };

  let session = $state("");
  let link = $state<"opening" | "open" | "lost" | "end" | "missing">("opening");
  let note = $state<"" | "gap" | "reset">("");
  let rows = $state.raw<Flow[]>([]);
  let selected = $state.raw<Flow>();
  let open = $state(false);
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
    open = false;
  }

  function receive(message: Message) {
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
    open = false;
    list.focus();
  }

  // The default session never expires, so watching it unasked keeps nothing alive.
  watch("default");
</script>

<svelte:window onkeydown={e => e.key === "Escape" && open && close()} />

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

<div class="split">
  <FlowList bind:this={list} {rows} bind:follow {selected} onselect={(flow, show) => { selected = flow; open ||= show; }} />
  {#if open && selected}<Detail flow={selected} onclose={close} />{/if}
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
    max-width: 260px;
    min-height: 30px;
    margin-left: 6px;
    font: inherit;
  }
  select:focus-visible {
    outline: 3px solid var(--brand);
    outline-offset: 2px;
  }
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
