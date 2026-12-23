<script lang="ts">
  import Icon from "./Icon.svelte";
  import { before, type Rule } from "./rules.ts";

  let asked = $state.raw<{ what: string; why: string[]; then: () => void }>();
  let dialog: HTMLDialogElement;

  /** Undo `rule` by `then`: at once, or after a yes when there is something to say first. null: it is gone. undefined: how it stands isn't
   * known, and `what` says what it was. */
  export function undo(rule: Rule | null | undefined, mine: boolean, what: string, then: () => void) {
    const why = rule === null ? [] : before(rule, mine);
    if (!why.length) return then();
    asked = { what: rule?.says ?? what, why, then };
    dialog.showModal();
  }
</script>

<dialog bind:this={dialog} aria-labelledby="undo-this">
  <h2 id="undo-this">Undo this rule?</h2>
  {#if asked}
    <p>{asked.what}</p>
    {#each asked.why as why (why)}<p>{why}</p>{/each}
  {/if}
  <form method="dialog">
    <button class="main">Keep it</button>
    <button onclick={() => asked!.then()}><Icon name="undo" />Undo it</button>
  </form>
</dialog>
