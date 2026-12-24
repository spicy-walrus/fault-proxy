<script lang="ts">
  import Icon from "./Icon.svelte";
  import { before, letsOut, type Rule } from "./rules.ts";

  interface Words {
    title: string;
    no: string;
    yes: string;
  }
  /** Another way, that ends the question for good. */
  interface Way {
    text: string;
    button: string;
    then: () => void;
  }
  const ONE: Words = { title: "Undo this rule?", no: "Keep it", yes: "Undo it" };
  let asked = $state.raw<{ what: string; why: string[]; then: () => void; words: Words; way: Way | undefined }>();
  let dialog: HTMLDialogElement;

  /** Undo `rule` by `then`: at once, or after a yes when there is something to say first. null: it is gone. undefined: how it stands isn't
   * known, and `what` says what it was. `then` gets whether it was said that a write may get out: if not, zesty may still refuse. */
  export function undo(rule: Rule | null | undefined, mine: boolean, what: string, then: (said: boolean) => void, way?: Way) {
    const why = rule === null ? [] : before(rule, mine);
    const said = rule !== null && letsOut(rule).length > 0;
    if (!why.length) return then(said);
    ask(rule?.says ?? what, why, () => then(said), ONE, rule?.if_undone ? way : undefined);
  }

  /** Ask in any case. */
  export function ask(what: string, why: string[], then: () => void, words = ONE, way?: Way) {
    asked = { what, why, then, words, way };
    document.querySelector<HTMLElement>(":popover-open")?.hidePopover(); // the dialog closes it too, but WebKit doesn't tell it so
    if (!dialog.open) dialog.showModal();
  }
</script>

<dialog bind:this={dialog} aria-labelledby="undo-this">
  {#if asked}
    <h2 id="undo-this">{asked.words.title}</h2>
    <p>{asked.what}</p>
    {#each asked.why as why (why)}<p>{why}</p>{/each}
    {#if asked.way}<p class="way">{asked.way.text}</p>{/if}
    <form method="dialog">
      <button class="main">{asked.words.no}</button>
      <button onclick={() => asked!.then()}>{#if asked.words.yes.startsWith("Undo")}<Icon name="undo" />{/if}{asked.words.yes}</button>
      {#if asked.way}<button onclick={() => asked!.way!.then()}>{asked.way.button}</button>{/if}
    </form>
  {/if}
</dialog>

<style>
  .way {
    color: var(--muted);
  }
</style>
