<script lang="ts">
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { changeable } from "./answer.ts";
  import { served } from "./fault.ts";
  import { host, means, took } from "./flows.ts";
  import Icon from "./Icon.svelte";
  import Outcome from "./Outcome.svelte";
  import { unread } from "./list.ts";
  import Panel from "./Panel.svelte";

  let { flow, mine, onclose, onfail, onchange, onread, told }: { flow: Flow; mine: boolean; onclose: () => void; onfail: () => void; onchange: () => void; /** It wasn't read, and it can be. */ onread: (() => void) | undefined; told: string } = $props();
  const said = $derived(mine ? served(flow) : means(flow));

  const fields = $derived<[string, string | number | null | undefined][]>([
    ["Rule", flow.rule],
    ["Status", flow.status],
    ["Method", flow.method],
    ["Host", host(flow)],
    ["Sent to", flow.to],
    ["Path", flow.path],
    ["Started", `${took(flow.at_ms)} into the session`],
    ["Took", took(flow.duration_ms)],
    ["Sending the body", flow.receive_ms === undefined ? undefined : took(flow.receive_ms)],
    ["zesty’s word for it", flow.outcome],
    ["zesty’s reason", flow.reason],
  ]);
</script>

<Panel title="Request {flow.id}" {onclose}>
  <p><Outcome name={flow.outcome} /></p>
  {#if said}<p>{said}</p>{/if}
  {#if told}<p role="status">{told}{unread(flow) ? " Do the same in your app again: the request shows up here then." : ""}</p>{/if}
  {#if unread(flow) && !told}<p>zesty can’t tell what it was. If it changed something, that really happened: writes to {flow.host} aren’t blocked.</p>{/if}
  <div class="acts">
    {#if onread}<button class="main" onclick={onread}>Read this host</button>{/if}
    {#if flow.method && flow.path}<button class="main" onclick={onfail}><Icon name="bolt" />Fail this next time</button>{/if}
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
  dl {
    margin-top: 16px;
  }
</style>
