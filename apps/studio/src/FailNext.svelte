<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { Flow, FlowExplained } from "../../../adapters/npm/src/contract.ts";
  import { promise, template, type Armed, type Check, type Fault, type Problem, type Wanted } from "./fault.ts";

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

  const STATUSES: [number, string][] = [
    [503, "Service Unavailable"], [500, "Internal Server Error"], [502, "Bad Gateway"], [504, "Gateway Timeout"],
    [429, "Too Many Requests"], [401, "Unauthorized"], [403, "Forbidden"], [404, "Not Found"],
  ];
  const WHY: Record<Problem, string> = {
    ended: "This session has ended, so nothing can be armed in it.",
    refused: "zesty refused this, so nothing was armed. Check the path: it starts with /, {id} stands for one part, and ** at the end for the rest.",
    unsure: "zesty didn’t answer, so this may or may not be armed. fault-proxy session list counts the armed rules.",
  };

  // svelte-ignore state_referenced_locally (the sheet is made anew for each request)
  const { id, host, method, path: seen } = flow;
  let kind = $state<Fault["kind"]>("error");
  let status = $state(503);
  let ms = $state(5000);
  let path = $state(template(seen!));
  let once = $state(true);
  // Undefined until zesty has said what happens to this request now; null when it can't.
  let now = $state.raw<FlowExplained | null>();
  let problem = $state<Problem>();
  let busy = $state(false);

  const wanted = $derived<Wanted>({
    host, method: method!, path: path.trim(), once,
    fault: kind === "error" ? { kind, status } : kind === "slow" ? { kind, ms } : { kind },
  });
  const over = $derived(ended || problem === "ended");
  const will = $derived(now === undefined ? undefined : promise(wanted, now));

  // svelte-ignore state_referenced_locally
  invoke<Check>("check", { session, flow: id, id: null }).then(
    check => (now = check.explained),
    (why: Problem) => ((now = null), why === "ended" && (problem = why)),
  );

  async function arm(e: SubmitEvent) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    problem = undefined;
    const asked = wanted;
    try {
      const rule = await invoke<Pick<Armed, "id" | "arm">>("arm", { session, wanted: asked });
      onarmed({ ...rule, session, flow: id, wanted: asked });
    } catch (why) {
      problem = why as Problem;
    } finally {
      busy = false;
    }
  }
</script>

<form onsubmit={arm}>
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

  <label class="stack">
    Path on {host}
    <input type="text" bind:value={path} required spellcheck="false" autocomplete="off" autocapitalize="off" />
  </label>
  <label class="often">
    How often
    <select bind:value={once}>
      <option value={true}>Once</option>
      <option value={false}>Every time, until undone</option>
    </select>
  </label>

  <div class={{ will: !over }} role="status">
    {#if over}
      <p>{WHY.ended}</p>
    {:else if will}
      {#if will.write}<p><strong>{will.write}</strong></p>{/if}
      <p>{will.text}</p>
      <p>{will.after}</p>
    {:else}
      <p>Asking zesty…</p>
    {/if}
  </div>
  <div class="buttons">
    {#if problem && !over}<p class="problem" role="alert">{WHY[problem]}</p>{/if}
    <button class="main" type="submit" disabled={!will?.possible || busy || over}>Arm it</button>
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
    border: 5px solid var(--brand);
    background: var(--text);
  }
  input[type="text"] {
    box-sizing: border-box;
    width: 100%;
    min-height: 30px;
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 0 10px;
    background: var(--win);
    color: var(--text);
    font: 13px "JetBrains Mono", ui-monospace, monospace;
  }
  .will {
    border-left: 3px solid var(--brand);
    padding-left: 12px;
    overflow-wrap: anywhere;
  }
  .problem {
    flex: 1 0 100%;
    box-sizing: border-box;
    border: 1px solid var(--text);
    border-radius: 8px;
    padding: 8px 12px;
  }
  /* In reach however long the words above are. */
  .buttons {
    position: sticky;
    bottom: -14px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: -14px;
    padding: 10px 0 14px;
    background: var(--side);
  }
</style>
