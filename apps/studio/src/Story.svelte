<script lang="ts">
  import { ticket, type Story } from "./recover.ts";
  import type { Armed } from "./fault.ts";
  import Icon from "./Icon.svelte";
  import Outcome from "./Outcome.svelte";

  interface Props {
    fault: Armed;
    story: Story;
    /** None: it can't be armed again from here. */
    onagain: (() => Promise<string>) | undefined;
    ondone: () => void;
  }
  let { fault, story, onagain, ondone }: Props = $props();
  let trouble = $state("");
  let copied = $state(false);
  let busy = $state(false);

  async function again() {
    if (busy) return; // a second press would arm a second one
    busy = true;
    trouble = await onagain!();
    busy = false;
  }

  async function copy() {
    trouble = "";
    try {
      await navigator.clipboard.writeText(ticket(fault, Date.now())!);
      copied = true;
      setTimeout(() => (copied = false), 1400);
    } catch {
      trouble = "This couldn’t be copied.";
    }
  }
</script>

<ol>
  {#each story.steps as { title, detail, flow }, i (i)}
    <li>
      <!-- The words say it too. -->
      <span class="shape" aria-hidden="true"><Outcome name={flow?.outcome ?? "abandoned"} bare /></span>
      <div>
        <p><strong>{title}</strong></p>
        <p class="quiet">{detail}</p>
      </div>
    </li>
  {/each}
</ol>
{#if story.line}<p class="note">{story.line}</p>{/if}
<p class="note">{story.note}</p>
<div class="buttons">
  {#if trouble}<p class="problem" role="alert">{trouble}</p>{/if}
  {#if onagain}<button class="main" onclick={again} disabled={busy}><Icon name="again" />Do it again</button>{/if}
  <!-- One word, and the same one when it is done, so that the three stay side by side. -->
  <button class={{ copied }} onclick={copy} title="Copy for a ticket" aria-label={copied ? "Copied for a ticket" : "Copy for a ticket"}><Icon name={copied ? "check" : "ticket"} />Copy</button>
  <button onclick={ondone} {@attach (b: HTMLButtonElement) => { if (document.activeElement === document.body) b.focus(); }}>Done</button>
</div>

<style>
  ol {
    display: grid;
    gap: 16px;
    margin: 0 0 16px;
    padding: 0;
    list-style: none;
  }
  li {
    position: relative;
    display: flex;
    gap: 12px;
  }
  /* From one to the next. */
  li:not(:last-child)::before {
    position: absolute;
    top: 26px;
    bottom: -14px;
    left: 7px;
    width: 2px;
    background: var(--line);
    content: "";
  }
  .shape {
    padding-top: 3px;
  }
  p {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .quiet {
    color: var(--muted);
  }
  .note {
    margin-bottom: 14px;
    border-left: 3px solid var(--edge);
    padding-left: 12px;
  }
</style>
