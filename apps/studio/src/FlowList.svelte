<script lang="ts">
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { fromStudio } from "./fault.ts";
  import { find, host, took } from "./flows.ts";
  import Outcome from "./Outcome.svelte";

  interface Props {
    rows: Flow[];
    /** Keep the newest row in view. Scrolling up stops it, and scrolling back down to the end starts it again. */
    follow: boolean;
    selected: Flow | undefined;
    /** The rules armed in this window. */
    mine: Set<string>;
    /** A wide sheet is open: only the columns that tell one request from another. */
    narrow: boolean;
    onselect: (flow: Flow, open: boolean) => void;
  }
  let { rows, follow = $bindable(), selected, mine, narrow, onselect }: Props = $props();

  const ROW = 28; // also the header's height: `.row` below
  const SPARE = 6; // rows drawn beyond each edge
  const COLUMNS = $derived(["Outcome", "Method", ...(narrow ? [] : ["Host"]), "Path", "Status", ...(narrow ? [] : ["Time"])]);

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

  function select(flow: Flow, open: boolean) {
    hold();
    onselect(flow, open);
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.key === "Enter" && selected) return select(selected, true);
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const inView = Math.floor((top + height) / ROW) - 1;
    const next = selected ? find(rows, selected.id) + (e.key === "ArrowDown" ? 1 : -1) : inView;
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
  class={{ grid: true, narrow }} role="grid" aria-label="Requests" aria-rowcount={rows.length + 1} aria-colcount={COLUMNS.length} tabindex="0"
  aria-activedescendant={active} bind:this={grid} {onscroll} {onkeydown} onwheel={e => e.deltaY < 0 && follow && hold()}>
  <div class="row head" role="row" aria-rowindex={1}>
    {#each COLUMNS as name (name)}<span role="columnheader" class={{ number: name === "Status" || name === "Time" }}>{name}</span>{/each}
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
          <span role="gridcell"><Outcome name={flow.outcome} pop={flow.id === pop} /></span>
          <span role="gridcell">{flow.method ?? "—"}</span>
          {#if !narrow}<span role="gridcell" title={host(flow)}>{host(flow)}</span>{/if}
          <span role="gridcell" title={flow.path}>{#if fromStudio(flow.rule)}<b class={{ tag: true, yours: mine.has(flow.rule!) }} title={mine.has(flow.rule!) ? "Armed in this window" : "Armed in zesty Studio, not in this window"}>{mine.has(flow.rule!) ? "yours" : "Studio"}</b>{/if}{flow.path ?? "—"}</span>
          <span role="gridcell" class="number">{flow.status ?? "—"}</span>
          {#if !narrow}<span role="gridcell" class="number">{took(flow.duration_ms)}</span>{/if}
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
  }
  .grid:focus-visible {
    outline: 2px solid var(--brand);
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
    grid-template-columns: 152px 60px minmax(110px, 1fr) minmax(140px, 2fr) 46px 58px;
    gap: 12px;
    align-items: center;
    box-sizing: border-box;
    height: 28px;
    min-width: 654px;
    border-bottom: 1px solid var(--line);
    padding: 0 14px;
    font-size: 12px;
  }
  .narrow .row {
    grid-template-columns: 152px 48px minmax(120px, 1fr) 46px;
    min-width: 0;
  }
  .row > span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .row:not(.head) > span:not(:first-child) {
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
    border: 1px solid var(--muted);
    border-radius: 6px;
    margin-right: 6px;
    padding: 1px 6px;
    font: 600 11px Inter, system-ui, sans-serif;
  }
  .yours {
    border-color: var(--brand);
  }
  .number {
    text-align: right;
  }
  .row[aria-selected="true"] {
    background: var(--sel);
    box-shadow: inset 3px 0 var(--brand);
  }
</style>
