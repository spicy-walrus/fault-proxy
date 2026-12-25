<script lang="ts">
  import { BUSY, type Problem } from "./fault.ts";
  import { GRANTED, HEED, LIFT_SHOWS } from "./line.ts";
  import { alter } from "./waits.svelte.ts";

  interface Props {
    session: string;
    /** The phone, by its name in WireGuard. */
    phone: string;
    /** The session is this phone's own. */
    own: boolean;
    /** Its line is bad already. */
    bad: boolean;
    /** The session lets writes through. */
    lets: boolean;
    ended: boolean;
    /** The line is bad now: what shows it is over the whole window. */
    onmade: () => void;
    onclose: () => void;
  }
  let { session, phone, own, bad, lets, ended, onmade, onclose }: Props = $props();

  let how = $state<"slow" | "lift">("slow");
  let minutes = $state(5);
  let busy = $state(false);
  let stuck = $state("");

  const WHY: Record<Problem, string> = {
    ended: "This session has ended.",
    refused: "zesty refused this, so the line is as it was.",
    busy: BUSY,
    unsure: "zesty didn’t answer, so the line may be bad or not. If it is, that stands at the top in a moment.",
  };

  async function make(e: SubmitEvent) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    stuck = "";
    try {
      await alter("make_bad", { session, slowSecs: how === "slow" ? minutes * 60 : null, said: lets });
      onmade();
    } catch (no) {
      const { why, says } = no as { why: Problem; says: string };
      stuck = says ? `zesty refused this: ${says}` : WHY[why];
    } finally {
      busy = false;
    }
  }
</script>

{#if !own}
  <p>{phone} has no session of its own: its requests come to {session}, with whatever else is sent there. zesty can make only the line of a phone with its own session bad.</p>
  <p>Make one with this command in the Terminal app, and then pick it on the left. The file has to name your API under <code>targets</code>: what a session doesn’t read is real.</p>
  <p><code>zesty-fault-proxy session new NAME --peer {phone} --rules FILE</code></p>
  <div class="buttons"><button type="button" onclick={onclose}>Close</button></div>
{:else}
  <form onsubmit={make}>
    <fieldset>
      <legend>The line of {phone}</legend>
      <label><input type="radio" bind:group={how} value="slow" {@attach (first: HTMLInputElement) => first.focus()} /> Slow, like a weak signal</label>
      {#if how === "slow"}
        <select aria-label="For how long" bind:value={minutes}>
          {#each [1, 5, 10] as m (m)}<option value={m}>{m} {m === 1 ? "minute" : "minutes"}</option>{/each}
        </select>
      {/if}
      <label><input type="radio" bind:group={how} value="lift" /> Stopped, as in a lift</label>
    </fieldset>
    {#if how === "lift"}<p>{LIFT_SHOWS}</p>{/if}
    <ul class="heed">
      {#each HEED as sentence (sentence)}<li>{sentence}</li>{/each}
    </ul>
    <div class="buttons">
      {#if lets}<p class="write"><strong>{GRANTED}</strong></p>{/if}
      {#if ended || stuck}<p class="problem" role="alert">{ended ? WHY.ended : stuck}</p>{/if}
      {#if bad}<p role="status">Its line is bad already. End that one first, at the top.</p>{/if}
      <button class="main" type="submit" disabled={busy || bad || ended}>{busy ? "One moment…" : how === "slow" ? "Make it slow" : "Stop it for 10 s"}</button>
      <button type="button" onclick={onclose}>Cancel</button>
    </div>
  </form>
{/if}

<style>
  form {
    display: grid;
    gap: 12px;
  }
  fieldset {
    display: grid;
    gap: 6px;
    margin: 0;
    border: 0;
    padding: 0;
  }
  legend {
    margin-bottom: 6px;
    padding: 0;
    color: var(--muted);
  }
  label {
    display: flex;
    align-items: center;
    min-height: 30px;
  }
  select {
    margin-left: 24px;
    font-size: 13px;
  }
  /* The system's own is hard to tell from an empty one while another app is in front. */
  input {
    appearance: none;
    width: 16px;
    height: 16px;
    margin: 0 8px 0 0;
    border: 2px solid var(--muted);
    border-radius: 50%;
  }
  input:checked {
    border: 5px solid var(--edge);
    background: var(--text);
  }
  .heed {
    display: grid;
    gap: 8px;
    margin: 0;
    border-left: 3px solid var(--edge);
    padding: 0 0 0 12px;
    list-style: none;
  }
  code {
    overflow-wrap: anywhere;
  }
</style>
