<script lang="ts">
  import Icon from "./Icon.svelte";
  import { before, type Rule } from "./rules.ts";

  let asked = $state.raw<{ rule: Rule; mine: boolean; then: () => void }>();
  let dialog: HTMLDialogElement;

  /** Undo `rule` by `then`: at once, or after a yes when there is something to say first. */
  export function undo(rule: Rule | null | undefined, mine: boolean, then: () => void) {
    if (!rule || !before(rule, mine).length) return then();
    asked = { rule, mine, then };
    dialog.showModal();
  }
</script>

<dialog bind:this={dialog} aria-labelledby="undo-this">
  <h2 id="undo-this">Undo this rule?</h2>
  {#if asked}
    <p>{asked.rule.says}</p>
    {#each before(asked.rule, asked.mine) as why (why)}<p>{why}</p>{/each}
  {/if}
  <form method="dialog">
    <button class="main">Keep it</button>
    <button onclick={() => asked!.then()}><Icon name="undo" />Undo it</button>
  </form>
</dialog>
