<script lang="ts">
  import { ways, type About } from "./setup.ts";

  let { session, proxy, about }: { session: string; proxy: string; about: About } = $props();
  let copied = $state("");

  async function copy(command: string) {
    await navigator.clipboard.writeText(command).then(() => (copied = command), () => (copied = ""));
  }
</script>

<section>
  <h2>Nothing has reached zesty yet</h2>
  <p class="quiet">What are you testing? This changes to the list as soon as the first request arrives.</p>
  {#each ways(session, proxy, about) as { name, does, command, trust, then } (name)}
    <div class="card">
      <h3>{name}</h3>
      <p class="quiet">{does}</p>
      {#each [command, trust].filter((c) => c !== undefined) as line (line)}
        <div class="line">
          <code>{line}</code>
          <button onclick={() => copy(line)} aria-label="Copy: {line}">{copied === line ? "Copied" : "Copy"}</button>
        </div>
      {/each}
      {#if then}<p class="quiet small">{then}</p>{/if}
    </div>
  {/each}
</section>

<style>
  section {
    display: grid;
    flex: 1;
    grid-template-columns: minmax(0, 1fr);
    min-width: 0;
    align-content: start;
    gap: 12px;
    overflow: auto;
    padding: 24px max(14px, calc(50% - 440px));
  }
  h2,
  h3,
  p {
    margin: 0;
  }
  h3 {
    font-size: 14px;
  }
  .card {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 6px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 14px 16px;
    background: var(--panel);
  }
  .quiet {
    color: var(--muted);
  }
  .small {
    font-size: 12px;
  }
  .line {
    display: flex;
    gap: 10px;
    margin: 4px 0;
  }
  code {
    flex: 1;
    min-width: 0;
    overflow-x: auto;
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 6px 12px;
    background: var(--win);
    user-select: text;
  }
</style>
