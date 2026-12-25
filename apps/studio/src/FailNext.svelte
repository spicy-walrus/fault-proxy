<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { Flow, FlowExplained } from "../../../adapters/npm/src/contract.ts";
  import { BUSY, MAYBE, holds, promise, template, type Armed, type Check, type Fault, type Problem, type Wanted } from "./fault.ts";
  import Icon from "./Icon.svelte";
  import { STATUSES } from "./flows.ts";
  import { isSocket } from "./socket.ts";
  import { alter } from "./waits.svelte.ts";

  interface Props {
    /** One with a method and a path. */
    flow: Flow;
    session: string;
    /** The session is gone. */
    ended: boolean;
    onarmed: (fault: Armed) => void;
    onclose: () => void;
  }
  let { flow, session, ended, onarmed, onclose }: Props = $props();

  const WHY: Record<Problem, string> = {
    ended: "This session has ended, so nothing can be armed in it.",
    refused: "zesty refused this, so nothing was armed. Check the path: it starts with /, {id} stands for one part, and ** at the end for the rest.",
    busy: BUSY,
    unsure: MAYBE,
  };

  // svelte-ignore state_referenced_locally (the sheet is made anew for each request)
  const { id, host, method, path: seen } = flow;
  // svelte-ignore state_referenced_locally
  const socket = isSocket(flow);
  let kind = $state<Exclude<Fault["kind"], "answer">>(socket ? "cut" : "error");
  let cut = $state(3000);
  let status = $state(503);
  let ms = $state(5000);
  let path = $state(template(seen!));
  let once = $state(true);
  // Undefined until zesty has said what happens to this request now; null when it can't.
  let now = $state.raw<FlowExplained | null>();
  let problem = $state<Problem>();
  let busy = $state(false);

  const fault = $derived<Fault>(kind === "error" ? { kind, status } : kind === "slow" ? { kind, ms } : kind === "cut" ? { kind, ms: cut } : { kind });
  const edited = $derived(path.trim() !== template(seen!));
  const held = $derived(holds({ method: method!, fault }));
  const wanted = $derived<Wanted>({ host, method: method!, path: path.trim(), once: once && !held, fault });
  const over = $derived(ended || problem === "ended");
  // What a cut does, or why it can't be armed, zesty says itself (`Preview` in main.rs). null: it didn't.
  let said = $state.raw<{ says: string; possible: boolean } | null>();
  $effect(() => {
    if (!socket) return;
    let last = true;
    said = undefined; // what stands there is always of the choice that "Arm it" would arm
    invoke<{ says: string; possible: boolean }>("preview", { session, wanted }).then(note => last && ([said, problem] = [note, undefined]), (why: Problem) => last && ([said, problem] = [null, why]));
    return () => (last = false);
  });
  const will = $derived(socket ? (said === undefined ? undefined : { text: said?.says ?? "zesty can’t say what this would do.", after: "", write: undefined, possible: !!said?.possible }) : now === undefined ? undefined : promise(wanted, now, edited));

  // svelte-ignore state_referenced_locally
  if (!socket) invoke<Check>("check", { session, flow: id, rule: null }).then(
    check => (now = check.explained),
    (why: Problem) => ((now = null), why === "ended" && (problem = why)),
  );

  async function arm(e: SubmitEvent) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    problem = undefined;
    try {
      const armed = await alter<Armed>("arm", { session, flow: id, wanted });
      onarmed(armed);
    } catch (why) {
      problem = why as Problem;
    } finally {
      busy = false;
    }
  }
</script>

<form onsubmit={arm}>
  {#if socket}
    <label class="often">
      It is cut
      <select bind:value={cut} {@attach (first: HTMLSelectElement) => first.focus()}>
        <option value={0}>as soon as it opens</option>
        {#each [3, 10, 60] as s (s)}<option value={s * 1000}>{s} seconds after it opens</option>{/each}
      </select>
    </label>
  {:else}
  <fieldset>
    <legend>What goes wrong</legend>
    <label><input type="radio" bind:group={kind} value="error" {@attach (first: HTMLInputElement) => first.focus()} /> An error</label>
    {#if kind === "error"}
      <select aria-label="Which error" bind:value={status}>
        {#each STATUSES as [code, name] (code)}<option value={code}>{code} {name}</option>{/each}
      </select>
    {/if}
    <label><input type="radio" bind:group={kind} value="slow" /> Slow</label>
    {#if kind === "slow"}
      <select aria-label="How slow" bind:value={ms}>
        {#each [2, 5, 10, 30] as s (s)}<option value={s * 1000}>{s} seconds</option>{/each}
      </select>
    {/if}
    <label><input type="radio" bind:group={kind} value="no_connection" /> No connection</label>
  </fieldset>
  {/if}

  <label class="stack">
    Path on {host}
    <input type="text" bind:value={path} required spellcheck="false" autocomplete="off" autocapitalize="off" />
  </label>
  <label class="often">
    How often
    {#if held}
      <span class="held">Every time, until undone</span>
    {:else}
      <select bind:value={once}>
        <option value={true}>Once</option>
        <option value={false}>Every time, until undone</option>
      </select>
    {/if}
  </label>
  {#if held}
    <p class="why">
      Not once: {kind === "no_connection" ? "a browser sends it again by itself when its connection breaks" : "a tap on Try again would send it again"}, and that one could really change something.
    </p>
  {/if}

  <div class={{ will: !over }} role="status">
    {#if over}
      <p>{WHY.ended}</p>
    {:else if will}
      <p>{will.text}</p>
      {#if will.after}<p>{will.after}</p>{/if}
      {#if flow.outcome === "blocked" && socket}<p>This session blocks what your app sends. If it sends something before the cut, its WebSocket ends there, and nothing is cut. Allow it first.</p>{/if}
    {:else}
      <p>Asking zesty…</p>
    {/if}
  </div>
  <div class="buttons">
    {#if will?.write && !over}<p class="write"><strong>{will.write}</strong></p>{/if}
    {#if problem && !over}<p class="problem" role="alert">{WHY[problem]}</p>{/if}
    <button class="main" type="submit" disabled={!will?.possible || busy || over}><Icon name="bolt" />Arm it</button>
    <button type="button" onclick={onclose}>Cancel</button>
  </div>
</form>

<style>
  form {
    display: grid;
    gap: 12px;
  }
  fieldset {
    display: grid;
    grid-template-columns: max-content 1fr;
    align-items: center;
    gap: 0 8px;
    margin: 0;
    border: 0;
    padding: 0;
  }
  legend,
  .stack {
    color: var(--muted);
  }
  legend {
    margin-bottom: 6px;
    padding: 0;
  }
  .stack {
    display: grid;
    gap: 6px;
    overflow-wrap: anywhere;
  }
  fieldset label {
    grid-column: 1;
    display: flex;
    align-items: center;
    min-height: 30px;
  }
  fieldset label:last-child {
    grid-column: 1 / -1;
  }
  .held {
    color: var(--text);
  }
  .why {
    margin: -6px 0 0;
    color: var(--muted);
    font-size: 13px;
  }
  .often {
    display: flex;
    align-items: center;
    justify-content: space-between;
    color: var(--muted);
  }
  select {
    min-width: 0;
    font-size: 13px;
  }
  /* The system's own is hard to tell from an empty one while another app is in front. */
  input[type="radio"] {
    appearance: none;
    width: 16px;
    height: 16px;
    margin: 0 8px 0 0;
    border: 2px solid var(--muted);
    border-radius: 50%;
  }
  input[type="radio"]:checked {
    border: 5px solid var(--edge);
    background: var(--text);
  }
  input[type="text"] {
    box-sizing: border-box;
    width: 100%;
    min-height: 30px;
    border: 1px solid var(--muted);
    border-radius: 8px;
    padding: 0 10px;
    background: var(--win);
    color: var(--text);
    font: 13px "JetBrains Mono", ui-monospace, monospace;
  }
  .will {
    border-left: 3px solid var(--edge);
    padding-left: 12px;
    overflow-wrap: anywhere;
  }
</style>
