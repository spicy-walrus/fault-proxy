<script lang="ts">
  import type { Flow } from "../../../adapters/npm/src/contract.ts";
  import { BUSY, notUndone, type Problem } from "./fault.ts";
  import Icon from "./Icon.svelte";
  import { OLDER, used, who, type Rule } from "./rules.ts";

  interface Props {
    /** None: zesty hasn't said yet. */
    rules: Rule[] | undefined;
    /** Armed in this window. */
    mine: Set<string>;
    /** The newest request that each handled. */
    by: Map<string, Flow>;
    /** How many of the used-up ones are this window's. */
    used: number;
    /** Undo those. */
    onclear: () => void;
    /** That got no answer, for one at least. */
    /** Why undoing the used-up ones did nothing, for one at least. */
    silent: Problem | undefined;
    /** Undo it by `then`, asking first where there is something to say. */
    onask: (rule: Rule, then: (said: boolean) => void) => void;
    /** `said`: it was said that a write may get out. Whether it worked. */
    /** Why it did nothing, if so. */
    onundo: (rule: Rule, said: boolean) => Promise<Problem | undefined>;
    onshow: (flow: Flow) => void;
  }
  let { rules, mine, by, used: own, onclear, silent, onask, onundo, onshow }: Props = $props();

  let stuck = $state.raw<{ id: string; why: Problem }>();
  const live = $derived(rules?.filter(r => !r.spent) ?? []);
  const spent = $derived(rules?.filter(r => r.spent) ?? []);

  async function undo(rule: Rule, said: boolean) {
    const why = await onundo(rule, said);
    stuck = why && { id: rule.id, why };
  }
</script>

{#snippet item(rule: Rule)}
  <li>
    <p class={{ says: true, done: rule.spent }}>{rule.says ?? `The rule ${rule.id}.`}</p>
    <p class="quiet">{who(rule, mine.has(rule.id))}, {used(rule)}. Its id: {rule.id}</p>
    {#if stuck?.id === rule.id}<p role="alert">{notUndone(stuck.why)}</p>{/if}
    <div class="acts">
      {#if by.has(rule.id)}<button onclick={() => onshow(by.get(rule.id)!)}>{rule.spent ? "Used by" : "Last used by"} request {by.get(rule.id)!.id}</button>{/if}
      <button onclick={() => onask(rule, said => void undo(rule, said))}><Icon name="undo" />Undo</button>
    </div>
  </li>
{/snippet}

{#if !rules}
  <p>Asking zesty…</p>
{:else if !live.length}
  <p>Nothing is armed in this session. A read gets what it usually gets. A write to a host that zesty reads is blocked, unless the session allows it.</p>
{/if}
{#if live.length}
  <p class="quiet">They are tried from the top. The first that fits a request handles it.{rules?.some(r => !r.says) ? ` ${OLDER}` : ""}</p>
  <ol>{#each live as rule (rule.arm)}{@render item(rule)}{/each}</ol>
{/if}
{#if spent.length}
  <h3>These fail nothing any more</h3>
  <p class="quiet">In a session without an address of its own, zesty still reads the hosts that they name, and blocks every write there that this session doesn’t allow.</p>
  {#if own}<div class="acts"><button onclick={onclear}><Icon name="undo" />{own === spent.length ? "Undo the used-up ones" : "Undo yours"}</button></div>{/if}
  {#if own && silent}<p role="alert">{silent === "busy" ? BUSY : "zesty didn’t answer, so some may still be there. Try again."}</p>{/if}
  <ol>{#each spent as rule (rule.arm)}{@render item(rule)}{/each}</ol>
{/if}

<style>
  ol {
    display: grid;
    gap: 14px;
    margin: 12px 0 0;
    padding: 0;
    list-style: none;
  }
  li {
    border-left: 3px solid var(--edge);
    padding-left: 12px;
    overflow-wrap: anywhere;
  }
  li:has(.done) {
    border-color: var(--line);
  }
  li p {
    margin: 0;
  }
  li .says {
    font-weight: 600;
  }
  li .done {
    font-weight: 400;
  }
  .quiet {
    margin: 2px 0 0;
    color: var(--muted);
    font-size: 13px;
  }
  .acts {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 8px;
  }
  .acts button {
    min-height: 30px;
    padding: 0 10px;
    font-size: 13px;
  }
  h3 {
    margin: 20px 0 0;
    font-size: 14px;
  }
</style>
