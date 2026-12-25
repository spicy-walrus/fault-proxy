<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { changeable } from "./answer.ts";
  import type { Count } from "./devices.ts";
  import { served, type Problem } from "./fault.ts";
  import { host, means, spent, took } from "./flows.ts";
  import Icon from "./Icon.svelte";
  import { meanwhile } from "./line.ts";
  import { clock } from "./list.ts";
  import Outcome from "./Outcome.svelte";
  import Panel from "./Panel.svelte";
  import { insteadOf, type About } from "./setup.ts";
  import { isOpen, isSocket, talk, tries } from "./socket.ts";

  let { flow, session, about, counts, started, mine, onclose, onfail, onchange, onread, told }: { flow: Flow; session: string; /** None: zesty hasn’t said yet. */ about: About | undefined; counts: Count[]; /** When it began, in Unix ms. 0: not known. */ started: number; mine: boolean; onclose: () => void; onfail: () => void; onchange: () => void; /** It wasn't read, and it can be. */ onread: (() => void) | undefined; told: string | undefined } = $props();
  const said = $derived(mine ? served(flow) : means(flow));

  const fields = $derived<[string, string | number | null | undefined][]>([
    ["Rule", flow.rule],
    ["Status", flow.status],
    ["Method", flow.method],
    ["Host", host(flow)],
    ["Sent to", flow.to],
    ["Path", flow.path],
    ["Started", `${started ? `${clock(started, flow.at_ms)}, ` : ""}${took(flow.at_ms)} into the session`],
    ["Took", isOpen(flow) ? undefined : spent(flow)],
    ["Closed with", flow.websocket?.code],
    ["Sending the body", flow.receive_ms === undefined ? undefined : took(flow.receive_ms)],
    ["zesty’s word for it", flow.outcome],
    ["zesty’s reason", flow.reason],
  ]);
  // What came of "Cut it now", and of which WebSocket. That it was cut, its row says.
  let trouble = $state.raw({ id: 0, text: "" });
  async function cutNow() {
    const id = flow.id;
    const text = await invoke<boolean>("cut_now", { session, flow: id }).then(was => (was ? "" : "It is no open WebSocket any more."), (why: Problem) => (why === "ended" ? "zesty doesn’t have this WebSocket any more." : "zesty didn’t answer, so this may be cut or not. Its row will say."));
    trouble = { id, text };
  }
  // zesty's own. Absent where no entry can name this path alone: its reason says why.
  const instead = $derived(flow.to_allow && about ? insteadOf(session, about, flow.host, counts) : undefined);
  const entry = $derived(instead?.command && flow.to_allow);
  const file = $derived(`version: 1\ntargets: [${JSON.stringify(flow.host)}]\n${entry}`);
  const every = $derived(isSocket(flow) ? "Everything the app sends over this WebSocket" : `Every ${flow.method} to ${flow.path}`);
  let copied = $state(false);
  async function copy() {
    copied = await navigator.clipboard.writeText(file).then(() => true, () => false);
    setTimeout(() => (copied = false), 1400);
  }
</script>

<Panel title="{isSocket(flow) ? "WebSocket" : "Request"} {flow.id}" {onclose}>
  <p><Outcome name={flow.outcome} times={tries(flow)} /></p>
  {#if said}<p>{said}</p>{/if}
  {#if talk(flow)}<p>{talk(flow)}</p>{/if}
  {#if flow.network}<p>{meanwhile(flow.network)}</p>{/if}
  {#if told}<p role="status">{told}</p>{/if}
  {#if instead && !entry}
    <p>{instead.where}</p>
  {:else if entry && instead}
    <p>To allow it, make a new session with this rules file. If you have one, add only what its lists don’t have yet.</p>
    <p><code class="entry">{file}</code></p>
    <p><code class="entry">{instead.command}</code></p>
    <p>{instead.where} <strong>{every} is real then, each time, until <code>zesty-fault-proxy session end real</code>.</strong></p>
  {/if}
  <div class="acts">
    {#if onread}<button class="main" onclick={onread}>Read this host</button>{/if}
    {#if isOpen(flow)}<button onclick={() => void cutNow()}>Cut it now</button>{/if}
    {#if trouble.text && trouble.id === flow.id}<p role="alert">{trouble.text}</p>{/if}
    {#if entry}<button class={{ main: true, copied }} onclick={() => void copy()}><Icon name={copied ? "check" : "copy"} />{copied ? "Copied" : "Copy this file"}</button>{/if}
    {#if flow.method && flow.path}<button class={{ main: !entry }} onclick={onfail}><Icon name="bolt" />{isSocket(flow) ? "Cut" : "Fail"} this next time</button>{/if}
    {#if changeable(flow)}<button onclick={onchange}><Icon name="pen" />Change this answer</button>{/if}
  </div>
  <dl>
    {#each fields as [name, value] (name)}
      {#if value !== undefined && value !== null}<dt>{name}</dt><dd>{value}</dd>{/if}
    {/each}
  </dl>
</Panel>

<style>
  .acts {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
    margin-top: 16px;
  }
  .entry {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    user-select: text;
  }
  dl {
    margin-top: 16px;
  }
</style>
