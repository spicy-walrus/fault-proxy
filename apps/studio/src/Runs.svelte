<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { RunHeader, RunsReply, SavedFlow, SavedRun } from "../../../adapters/npm/src/contract.ts";
  import Icon from "./Icon.svelte";
  import Outcome from "./Outcome.svelte";
  import { settled } from "./socket.ts";
  import { mark as line } from "./line.ts";
  import { armed, counted, none, onBadLine, path, since, talked, ticket, title, verdict, wanted } from "./runs.ts";

  let all = $state.raw<RunsReply>();
  let run = $state.raw<SavedRun>();
  let picked = $state("");
  let trouble = $state("");
  let copied = $state(false);
  let away = $state(false);
  /** Deleted by somebody, or by zesty for its age. */
  const gone = $derived(Boolean(run && all && !all.runs.some(h => h.id === run!.header.id)));
  /** So many of a run's requests at most: the ticket and the checks say what matters. */
  const ROWS = 200;

  async function look() {
    const found = await invoke<RunsReply>("runs").catch(() => undefined);
    if (found) all = found;
    away = !found;
    if (!picked && all?.runs[0]) void pick(all.runs[0].id);
  }

  async function pick(id: string) {
    [picked, trouble, copied] = [id, "", false];
    if (run?.header.id !== id) run = undefined;
    try {
      const found = await invoke<SavedRun>("run", { id });
      if (picked === id) run = found;
    } catch (why) {
      if (picked === id) trouble = why === "ended" ? "This run isn’t there any more." : "zesty couldn’t read this run. It may be busy, or the file is damaged.";
    }
  }

  $effect(() => {
    void look();
    const timer = setInterval(look, 5000);
    return () => clearInterval(timer);
  });

  async function copy(text: string) {
    copied = await navigator.clipboard.writeText(text).then(() => true, () => false);
    setTimeout(() => (copied = false), 1400);
  }

  const SIGNS = { yes: "check", no: "x", none: "minus" } as const;
  const text = $derived(run ? ticket(run) : "");
  const day = (h: RunHeader) => new Date(h.started_ms).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
</script>

{#snippet mark(h: RunHeader, flows?: SavedFlow[])}
  <span class="verdict {verdict(h, flows).sign}"><Icon name={SIGNS[verdict(h, flows).sign]} />{verdict(h, flows).word}</span>
{/snippet}

{#snippet how()}
  <h3>Where runs come from</h3>
  <p>A test, an agent or the command line saves them, not this window: a run is a session of its own, from its start to its end.</p>
  <ul class="how">
    <li><strong>In the Terminal app:</strong> <code>zesty-fault-proxy session new my-run --save-run --label "Payment is declined" --port 0 --rules faults.yaml</code>
      Send your app through the port that it shows, then end it with the run_id that it shows: <code>zesty-fault-proxy session end my-run --run-id RUN_ID</code></li>
    <li><strong>In a test:</strong> <code>await fp.createSession("my-run", &#123; port: 0, saveRun: true, label: "Payment is declined" &#125;)</code></li>
    <li><strong>An agent</strong> does it when you ask it to save the run.</li>
  </ul>
{/snippet}

<div class="runs">
  {#if all?.runs.length}
    <nav aria-label="Saved runs">
      <ul>
        {#each all.runs as h (h.id)}
          <li><button aria-current={h.id === picked} onclick={() => void pick(h.id)}><span class="name">{title(h)}</span>{@render mark(h)}<small>{day(h)} · {counted(h)}</small></button></li>
        {/each}
      </ul>
      {#if all.skipped}<p class="quiet">{all.skipped === 1 ? "One more file" : `${all.skipped} more files`} couldn’t be read.</p>{/if}
      <p class="quiet">Kept on this computer only. When a run is saved, zesty removes those that are 30 days old.</p>
    </nav>
  {/if}
  <section aria-label="One run">
    {#if away}<p role="alert">zesty doesn’t answer. It is asked again by itself{all ? ", and this is what it said before" : ""}.</p>{/if}
    {#if trouble}<p role="alert">{trouble}</p>{/if}
    {#if gone && !away}<p role="alert">This run was deleted. Once you pick another, it is gone.</p>{/if}
    {#if all && !all.runs.length && !run}
      <h2>{none(all.skipped).title}</h2>
      {#if all.skipped}<p>{none(all.skipped).why}</p>{/if}
      {@render how()}
    {:else if run}
      <h2>{title(run.header)}</h2>
      <p class="quiet">{@render mark(run.header, run.flows)} {day(run.header)} · {counted(run.header, run.flows)} · zesty {run.header.daemon_version}</p>
      {#if onBadLine(run.header)}<p>{onBadLine(run.header)}</p>{/if}
      {#if run.checks.length}
        <h3>Checks</h3>
        <ul class="checks">
          {#each [...run.checks].sort((a, b) => Number(a.passed) - Number(b.passed)) as c, i (i)}
            <li class={{ bad: !c.passed }}><Icon name={c.passed ? "check" : "x"} /><span>{c.name}<span class="sr">: {c.passed ? "passed" : "failed"}</span></span><small>wanted {wanted(c.expected, c.within_ms)}, was {c.count}</small></li>
          {/each}
        </ul>
        {#if talked(run.header)}<p>{talked(run.header)}</p>{/if}
      {/if}
      {#if run.rules.length}
        <h3>What was armed</h3>
        <ul class="rules">{#each run.rules as r, i (i)}<li>{armed(r, true)} <small>Used {r.hits === 1 ? "once" : `${r.hits} times`}{r.disarmed ? ", undone before the end" : ""}</small></li>{/each}</ul>
      {/if}
      <h3>For a ticket</h3>
      <pre>{text}</pre>
      <p class="quiet">The path of a rule can be that of a real request, and a name or a short number in it stays, as in the title and the names of the checks. Read them before you share this.</p>
      <button class={{ main: true, copied }} onclick={() => void copy(text)}><Icon name={copied ? "check" : "ticket"} />{copied ? "Copied" : "Copy for a ticket"}</button>
      {#if run.flows.length}
        <h3>Requests</h3>
        <table>
          <thead><tr><th>After</th><th>Outcome</th><th>Method</th><th>Path</th><th>Status</th></tr></thead>
          <tbody>{#each run.flows.slice(0, ROWS) as f (f.id)}<tr><td>{since(f.at_ms)}</td><td><Outcome name={settled(f).outcome} />{#if f.network}<small>{line(f.network)}</small>{/if}</td><td>{f.method ?? "—"}</td><td>{path(f, run.rules, run.flows)}</td><td>{f.status ?? "—"}</td></tr>{/each}</tbody>
        </table>
        {#if run.header.total > Math.min(ROWS, run.flows.length)}<p class="quiet">{Math.min(ROWS, run.flows.length)} of {run.header.total.toLocaleString("en")}.</p>{/if}
        <p class="quiet">A path with only a number is one that zesty didn’t keep. The same number is the same path.</p>
      {/if}
      <div class="more">{@render how()}</div>
    {/if}
  </section>
</div>

<style>
  .runs {
    display: flex;
    flex: 1 1 0;
    min-width: 0;
    min-height: 0;
  }
  nav {
    flex: 0 1 300px;
    min-width: 0;
    overflow-y: auto;
    border-right: 1px solid var(--line);
    padding: 10px;
  }
  ul {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  nav button {
    display: grid;
    grid-template-columns: minmax(50%, 1fr) auto;
    justify-items: start;
    gap: 4px 10px;
    width: 100%;
    border-color: transparent;
    padding: 10px 12px;
    background: none;
    line-height: 1.3;
    text-align: left;
    white-space: normal;
  }
  nav button[aria-current="true"] {
    background: var(--sel);
  }
  .name {
    overflow-wrap: anywhere;
  }
  nav small {
    grid-column: 1 / -1;
    font-weight: 400;
  }
  small,
  .quiet {
    color: var(--muted);
    font-size: 13px;
  }
  nav .quiet {
    padding: 4px 12px;
  }
  .verdict {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    vertical-align: bottom;
    color: var(--text);
    font-weight: 600;
    font-size: 13px;
  }
  /* On the orange that rises under the pointer. */
  nav button:hover :is(small, .verdict, .verdict :global(svg)) {
    color: inherit;
    stroke: currentColor;
  }
  .yes :global(svg) {
    stroke: var(--teal);
  }
  .no :global(svg),
  .bad :global(svg) {
    stroke: var(--danger);
  }
  section {
    flex: 1 1 0;
    min-width: 0;
    overflow-y: auto;
    padding: 20px 22px 30px;
    overflow-wrap: anywhere;
    user-select: text;
  }
  h2 {
    margin: 0 0 4px;
    font-size: 20px;
  }
  h3 {
    margin: 22px 0 8px;
    font-size: 15px;
  }
  .checks li {
    display: grid;
    grid-template-columns: 20px minmax(0, 1fr) auto;
    align-items: center;
    gap: 10px;
    border-top: 1px solid var(--line);
    padding: 8px 0;
  }
  .bad {
    font-weight: 600;
  }
  .rules li {
    border-left: 3px solid var(--edge);
    padding-left: 12px;
  }
  .rules li + li,
  .how li + li {
    margin-top: 10px;
  }
  pre {
    margin: 0;
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 12px 14px;
    background: var(--side);
    font: 12.5px/1.55 "JetBrains Mono", ui-monospace, monospace;
    white-space: pre-wrap;
  }
  pre + .quiet {
    margin: 8px 0 12px;
  }
  code {
    white-space: normal;
  }
  .how code {
    display: block;
    margin: 4px 0;
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 8px 12px;
    background: var(--side);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font: 13px "JetBrains Mono", ui-monospace, monospace;
  }
  th {
    color: var(--muted);
    font: 13px Inter, system-ui, sans-serif;
    text-align: left;
  }
  td,
  th {
    border-top: 1px solid var(--line);
    padding: 6px 10px 6px 0;
  }
  .more {
    margin-top: 34px;
    border-top: 1px solid var(--line);
  }
  .sr {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
  }
  @media (max-width: 700px) {
    .runs {
      flex-direction: column;
    }
    nav {
      flex: 0 0 34%;
      border-right: 0;
      border-bottom: 1px solid var(--line);
    }
    .checks small {
      grid-column: 2 / -1;
    }
  }
</style>
