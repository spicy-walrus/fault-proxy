<script lang="ts">
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { fromStudio } from "./fault.ts";
  import { find, host, outcome, spent, step } from "./flows.ts";
  import { mark } from "./line.ts";
  import { clock, middle, oneHost } from "./list.ts";
  import Outcome from "./Outcome.svelte";
  import { isSocket, tries } from "./socket.ts";

  interface Props {
    rows: Flow[];
    /** Keep the newest row in view. Scrolling up stops it, and scrolling back down to the end starts it again. */
    follow: boolean;
    selected: Flow | undefined;
    /** The rules armed in this window. */
    mine: Set<string>;
    /** A wide sheet is open: only the columns that tell one request from another. */
    narrow: boolean;
    /** Any sheet is open: it says how long the request took, and paths need the room. */
    tight: boolean;
    /** When the session began, in Unix ms. */
    started: number;
    onselect: (flow: Flow, open: boolean) => void;
  }
  let { rows, follow = $bindable(), selected, mine, narrow, tight, started, onselect }: Props = $props();

  const ROW = 28; // also the header's height: `.row` below
  const SPARE = 6; // rows drawn beyond each edge
  // One host is said once, in the header. In a wide sheet's company the column goes too.
  const only = $derived(oneHost(rows));
  const hosts = $derived(!only && !narrow);
  const lines = $derived(rows.some(f => f.network));
  const when = $derived(!narrow && !((hosts || lines) && tight));
  // Room for a long outcome and its tag, once a row has both.
  const long = $derived(rows.some(f => fromStudio(f.rule) && outcome(f.outcome).word.length > 8));
  const PATH = $derived(only ? `Path on ${only}` : "Path");
  const COLUMNS = $derived([...(when ? ["When"] : []), "Outcome", "Method", ...(hosts ? ["Host"] : []), PATH, "Status", ...(tight ? [] : ["Time"])]);
  // How many characters of a path fit: they are all as wide as each other, whichever of the fonts there is.
  const pen = document.createElement("canvas").getContext("2d")!;
  pen.font = '12px "JetBrains Mono", ui-monospace, monospace';
  const wide = pen.measureText("0".repeat(100)).width / 100;
  let pathWidth = $state(0);
  const room = $derived(Math.max(8, Math.floor(pathWidth / wide)));

  let grid: HTMLElement;
  let top = $state(0);
  let height = $state(0);
  // When not following: the row at the top edge, where it is in the list, and how far it is scrolled past.
  let anchor = { id: 0, at: 0, past: 0 };
  // Where we last scrolled to ourselves, to tell that from a person scrolling.
  let ours = 0;

  const start = $derived(Math.max(0, Math.floor(top / ROW) - SPARE));
  const shown = $derived(rows.slice(start, Math.ceil((top + height) / ROW) + SPARE));
  const active = $derived(selected && shown.some(f => f.id === selected.id) ? `flow-${selected.id}` : undefined);

  // One pop for the newest row, and at most two a second, so a busy session doesn't flicker.
  // None in a hidden window: it draws no frames, so the animation never ends and WebKit keeps every one.
  let popped = 0;
  let poppedAt = 0;
  const pop = $derived.by(() => {
    const newest = rows.at(-1)?.id ?? 0;
    if (!document.hidden && newest !== popped && Date.now() - poppedAt > 500) [popped, poppedAt] = [newest, Date.now()];
    return popped;
  });

  function scrollTo(y: number) {
    grid.scrollTop = y;
    ours = top = grid.scrollTop;
  }

  $effect(() => {
    void height;
    if (follow) return scrollTo(rows.length * ROW);
    // It stays where it is on screen. Scrolling only when rows above it changed leaves a scroll under way alone.
    const at = find(rows, anchor.id);
    if (at !== anchor.at) scrollTo(at * ROW + anchor.past);
    anchor.at = at;
  });

  function hang(y: number) {
    const at = Math.floor(y / ROW);
    anchor = { id: rows[at]?.id ?? 0, at, past: y % ROW };
  }

  function onscroll() {
    if (grid.scrollTop === ours) return;
    top = grid.scrollTop;
    hang(top);
    follow = grid.scrollHeight - top - grid.clientHeight < ROW / 2;
  }

  export function focus() {
    grid.focus();
  }

  /** Stop following, with the rows where they are. */
  export function hold() {
    hang(top);
    follow = false;
  }

  /** Bring a row to the middle, and stop following. */
  export function bring(id: number) {
    const y = Math.max(0, find(rows, id) * ROW - height / 2);
    hang(y);
    follow = false;
    scrollTo(y);
  }

  function select(flow: Flow, open: boolean) {
    hold();
    onselect(flow, open);
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.key === "Enter" && selected) return select(selected, true);
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const inView = Math.floor((top + height) / ROW) - 1;
    const next = selected ? step(rows, selected.id, e.key === "ArrowDown") : inView;
    const at = Math.max(0, Math.min(rows.length - 1, next));
    const flow = rows[at];
    if (!flow) return;
    select(flow, false);
    const y = Math.max((at + 1) * ROW - height, Math.min(at * ROW, top));
    if (y !== top) {
      hang(y);
      scrollTo(y);
    }
  }
</script>

<div
  class={{ grid: true, narrow, hosts, tight, long, lines }} role="grid" aria-label="Requests" aria-rowcount={rows.length + 1} aria-colcount={COLUMNS.length} tabindex="0"
  aria-activedescendant={active} bind:this={grid} {onscroll} {onkeydown} onwheel={e => e.deltaY < 0 && follow && hold()}>
  <div class="row head" role="row" aria-rowindex={1}>
    {#each COLUMNS as name (name)}{#if name === PATH}<span role="columnheader" title={name} bind:clientWidth={pathWidth}>{name}</span>{:else}<span role="columnheader" class={{ number: name === "Status" || name === "Time" }}>{name}</span>{/if}{/each}
  </div>
  <div class="view" role="presentation" bind:clientHeight={height}></div>
  <div role="rowgroup" style:height="{rows.length * ROW}px">
    <div role="presentation" style:transform="translateY({start * ROW}px)">
      <!-- No key on purpose: scrolling changes what these rows say instead of making new ones. -->
      {#each shown as flow, i}
        <!-- svelte-ignore a11y_click_events_have_key_events (the grid takes the keys for every row) -->
        <div
          class="row" role="row" id="flow-{flow.id}" tabindex="-1" aria-rowindex={start + i + 2} aria-selected={flow.id === selected?.id}
          onclick={() => { select(flow, true); grid.focus(); }}>
          {#if when}<span role="gridcell" class="when">{started ? clock(started, flow.at_ms) : "—"}</span>{/if}
          <span role="gridcell" class="outcome"><Outcome name={flow.outcome} times={tries(flow)} pop={flow.id === pop} />{#if flow.network}<b class="tag" title="The phone’s line was bad on purpose meanwhile">{mark(flow.network)}</b>{/if}{#if fromStudio(flow.rule)}<b class={{ tag: true, yours: mine.has(flow.rule!) }} title={mine.has(flow.rule!) ? "Armed in this window" : "Armed in zesty Studio, not in this window"}>{mine.has(flow.rule!) ? "yours" : "Studio"}</b>{/if}</span>
          <span role="gridcell" title={isSocket(flow) ? "A WebSocket" : undefined}>{isSocket(flow) ? "WS" : (flow.method ?? "—")}</span>
          {#if hosts}<span role="gridcell" title={host(flow)}>{host(flow)}</span>{/if}
          <span role="gridcell" title={flow.path}>{flow.path ? middle(flow.path, room) : "—"}</span>
          <span role="gridcell" class="number">{flow.status ?? "—"}</span>
          {#if !tight}<span role="gridcell" class="number">{spent(flow)}</span>{/if}
        </div>
      {/each}
    </div>
  </div>
</div>

<style>
  .grid {
    position: relative;
    flex: 1 1 0;
    min-width: 0;
    overflow: auto;
    --outcome: 142px;
  }
  .long {
    --outcome: 200px;
  }
  .lines {
    --outcome: 230px;
  }
  .long.lines {
    --outcome: 290px;
  }
  .grid:focus-visible {
    outline: 2px solid var(--edge);
    outline-offset: -2px;
  }
  /* As tall as the space under the header, and takes none itself. */
  .view {
    position: absolute;
    top: 28px;
    bottom: 0;
    visibility: hidden;
  }
  .row {
    display: grid;
    grid-template-columns: 62px var(--outcome) 52px minmax(150px, 1fr) 40px 58px;
    gap: 10px;
    align-items: center;
    box-sizing: border-box;
    height: 28px;
    min-width: calc(440px + var(--outcome));
    border-bottom: 1px solid var(--line);
    padding: 0 14px;
    font-size: 12px;
  }
  .tight .row {
    grid-template-columns: 62px var(--outcome) 52px minmax(150px, 1fr) 40px;
    min-width: calc(372px + var(--outcome));
  }
  .hosts .row {
    grid-template-columns: 62px var(--outcome) 52px minmax(100px, 0.6fr) minmax(150px, 1fr) 40px 58px;
    min-width: calc(550px + var(--outcome));
  }
  .hosts.tight .row {
    grid-template-columns: var(--outcome) 52px minmax(90px, 0.6fr) minmax(150px, 1fr) 40px;
    min-width: calc(400px + var(--outcome));
  }
  .lines.tight .row {
    grid-template-columns: var(--outcome) 52px minmax(150px, 1fr) 40px;
    min-width: calc(300px + var(--outcome));
  }
  .lines.hosts.tight .row {
    grid-template-columns: var(--outcome) 52px minmax(70px, 0.6fr) minmax(110px, 1fr) 40px;
    min-width: calc(340px + var(--outcome));
  }
  .grid.narrow .row {
    grid-template-columns: var(--outcome) 52px minmax(100px, 1fr) 40px;
    min-width: 0;
  }
  .row > span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .outcome {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .when {
    color: var(--muted);
  }
  .row:not(.head) > span:not(.outcome) {
    font-family: "JetBrains Mono", ui-monospace, monospace;
  }
  .head {
    position: sticky;
    z-index: 1;
    top: 0;
    background: var(--side);
    color: var(--muted);
  }
  .tag {
    flex: none;
    border: 1px solid var(--muted);
    border-radius: 6px;
    padding: 1px 6px;
    font: 600 11px Inter, system-ui, sans-serif;
  }
  .yours {
    border-color: var(--edge);
  }
  .number {
    text-align: right;
  }
  /* Its ground and nothing else: this list takes 200 requests a second. */
  .row:not(.head):hover {
    background: var(--raise);
  }
  .row[aria-selected="true"],
  .row[aria-selected="true"]:hover {
    background: var(--sel);
    box-shadow: inset 3px 0 var(--edge);
  }
</style>
