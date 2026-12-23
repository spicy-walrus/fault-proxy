<script lang="ts">
  import Icon from "./Icon.svelte";
  import { before, letsOut, type Rule } from "./rules.ts";

  let asked = $state.raw<{ what: string; why: string[]; then: () => void; many: boolean }>();
  const it = $derived(asked?.many ? "them" : "it");
  let dialog: HTMLDialogElement;

  /** Undo `rule` by `then`: at once, or after a yes when there is something to say first. null: it is gone. undefined: how it stands isn't
   * known, and `what` says what it was. `then` gets whether it was said that a write may get out: if not, zesty may still refuse. */
  export function undo(rule: Rule | null | undefined, mine: boolean, what: string, then: (said: boolean) => void) {
    const why = rule === null ? [] : before(rule, mine);
    const said = rule !== null && letsOut(rule).length > 0;
    if (!why.length) return then(said);
    ask(rule?.says ?? what, why, () => then(said));
  }

  /** Ask in any case. `many`: `what` stands for more than one rule. */
  export function ask(what: string, why: string[], then: () => void, many = false) {
    asked = { what, why, then, many };
    if (!dialog.open) dialog.showModal();
  }
</script>

<dialog bind:this={dialog} aria-labelledby="undo-this">
  <h2 id="undo-this">{asked?.many ? "Undo them?" : "Undo this rule?"}</h2>
  {#if asked}
    <p>{asked.what}</p>
    {#each asked.why as why (why)}<p>{why}</p>{/each}
  {/if}
  <form method="dialog">
    <button class="main">Keep {it}</button>
    <button onclick={() => asked!.then()}><Icon name="undo" />Undo {it}</button>
  </form>
</dialog>
