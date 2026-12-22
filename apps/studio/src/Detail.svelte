<script lang="ts">
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { host, outcome, took } from "./flows.ts";
  import Outcome from "./Outcome.svelte";

  let { flow, onclose }: { flow: Flow; onclose: () => void } = $props();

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

<aside aria-label="Request {flow.id}">
  <header>
    <h2>Request {flow.id}</h2>
    <button onclick={onclose}>Close</button>
  </header>
  <p><Outcome name={flow.outcome} /></p>
  {#if outcome(flow.outcome).means}<p>{outcome(flow.outcome).means}</p>{/if}
  <dl>
    {#each fields as [name, value] (name)}
      {#if value !== undefined && value !== null}<dt>{name}</dt><dd>{value}</dd>{/if}
    {/each}
  </dl>
</aside>

<style>
  aside {
    flex: 0 0 300px;
    overflow: auto;
    border-left: 1px solid var(--line);
    padding: 14px 18px;
    background: var(--side);
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
  }
  dl {
    margin-top: 16px;
  }
</style>
