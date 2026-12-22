<script lang="ts">
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { armedHere, served } from "./fault.ts";
  import { host, outcome, took } from "./flows.ts";
  import Outcome from "./Outcome.svelte";
  import Panel from "./Panel.svelte";

  let { flow, onclose, onfail }: { flow: Flow; onclose: () => void; onfail: () => void } = $props();
  const means = $derived(armedHere(flow.rule) ? served(flow) : outcome(flow.outcome).means);

  const fields = $derived<[string, string | number | null | undefined][]>([
    ["Rule", flow.rule],
    ["Status", flow.status],
    ["Method", flow.method],
    ["Host", host(flow)],
    ["Path", flow.path],
    ["Started", `${took(flow.at_ms)} into the session`],
    ["Took", took(flow.duration_ms)],
    ["Sending the body", flow.receive_ms === undefined ? undefined : took(flow.receive_ms)],
    ["zesty’s word for it", flow.outcome],
  ]);
</script>

<Panel title="Request {flow.id}" {onclose}>
  <p><Outcome name={flow.outcome} /></p>
  {#if means}<p>{means}</p>{/if}
  {#if flow.method && flow.path}<button class="fail" onclick={onfail}>Fail this next time…</button>{/if}
  <dl>
    {#each fields as [name, value] (name)}
      {#if value !== undefined && value !== null}<dt>{name}</dt><dd>{value}</dd>{/if}
    {/each}
  </dl>
</Panel>

<style>
  .fail {
    margin-top: 16px;
  }
  dl {
    margin-top: 16px;
  }
</style>
