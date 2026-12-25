<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { lasts } from "./devices.ts";
  import { inWords, type Armed } from "./fault.ts";
  import { OLDER, SILENT } from "./rules.ts";

  // `quit` in src-tauri/src/main.rs sends this when a fault could still be met, others have one armed, or an edit would be lost.
  let count = $state(0);
  let used = $state(0);
  let editing = $state(false);
  // Armed by others, and by whom.
  let others = $state(0);
  let by = $state<string[]>([]);
  // Of those, how many "Undo all" leaves, as they keep a write from the real API.
  let keeps = $state(0);
  // Phones whose line is bad. `own`: this copy of the app made it so, and ends it.
  let lines = $state.raw<{ id: number; name: string; line: string; left_secs: number | null; by: string | null; own: boolean }[]>([]);
  // zesty didn't say what others have armed.
  let unknown = $state(false);
  // What undoing lets out, in the daemon's words.
  let why = $state<string[]>([]);
  // Why no more than that is known.
  let [silent, older] = $state([false, false]);
  let closing = $state(false);
  // A phone's line is bad, so the undos wait for it.
  let waits = $state(false);
  // `Left` in src-tauri/src/main.rs: what is still armed, after all that waiting.
  let left = $state.raw<{ lines: string[]; own: Armed[]; others: number | null }>();
  let dialog: HTMLDialogElement;
  const armed = $derived(!!left && (left.own.length > 0 || left.others !== 0));
  const them = $derived(count === 1 ? "the fault" : "the faults");

  function ask(e: Event) {
    ({ count, used, editing, others, lines, by, keeps, unknown, why, silent, older } = (e as CustomEvent<{ count: number; used: number; editing: boolean; others: number; lines: typeof lines; by: string[]; keeps: number; unknown: boolean; why: string[]; silent: boolean; older: boolean }>).detail);
    left = undefined;
    dialog.showModal();
  }

  function wait() {
    [closing, waits, left] = [true, true, undefined];
    if (!dialog.open) dialog.showModal();
  }

  function stop(e: Event) {
    [closing, waits, left] = [false, false, (e as CustomEvent<NonNullable<typeof left>>).detail];
    if (!dialog.open) dialog.showModal();
  }

  $effect(() => {
    const all = { closing: ask, "closing-waits": wait, "closing-left": stop };
    for (const [event, then] of Object.entries(all)) addEventListener(event, then);
    return () => {
      for (const [event, then] of Object.entries(all)) removeEventListener(event, then);
    };
  });

  function quit(all: boolean, now = false) {
    closing = true;
    void invoke("close", { all, now });
  }
</script>

<dialog bind:this={dialog} aria-labelledby="closing" oncancel={e => closing && e.preventDefault()} onclose={() => closing || invoke("stay")}>
{#if left}
  <h2 id="closing">{armed ? "Something is still armed" : "A phone’s line may still be bad"}</h2>
  {#each left.lines as session (session)}<p>zesty didn’t say that the line of the phone in {session} is over. If not, it ends by itself, after 10 minutes at most.</p>{/each}
  {#if armed}<p>zesty hasn’t undone {left.own.length ? "this" : "all of it"} yet. A phone’s line is bad on purpose, and an undo first waits for what that phone had begun.</p>{/if}
  {#each left.own as fault (fault.id)}<p><strong>{inWords(fault)}</strong> In the session {fault.session}.</p>{/each}
  {#if left.others}<p>{left.others === 1 ? "1 fault" : `${left.others} faults`} of others.</p>{/if}
  {#if left.others === null}<p>zesty didn’t say what is left of others.</p>{/if}
  <p>If you quit now, nothing on the screen shows {left.own.length ? "it. The next start of zesty Studio shows yours again" : "it"}.</p>
  <form method="dialog">
    <button class="main">Keep it open</button>
    <button type="button" onclick={() => quit(false, true)}>Quit all the same</button>
  </form>
{:else}
  <h2 id="closing">{!count ? (editing ? "Drop your edit?" : "Quit zesty Studio?") : `${count === 1 ? "A fault is" : `${count} faults are`} still waiting`}</h2>
  {#if count}<p>Quitting undoes {count === 1 ? "it" : "them"}, so the app you are testing gets its usual answers again.</p>{/if}
  {#if used}<p>{used === 1 ? "A fault that is used up is still there, and quitting takes it away." : `${used} faults that are used up are still there, and quitting takes them away.`}</p>{/if}
  {#each why as line (line)}<p><strong>{line}</strong></p>{/each}
  {#if silent}<p>{SILENT}</p>{:else if older}<p>{OLDER}</p>{/if}
  {#if editing}<p>What you changed in an answer isn’t armed, and quitting drops it.</p>{/if}
  {#if others}<p>{others === 1 ? "1 fault" : `${others} faults`} of others {others === 1 ? "stays" : "stay"} armed, by {by.join(", ")}. Nothing on the screen shows that then.</p>{/if}
  {#each lines.filter(l => l.own) as l (l.id)}<p>{l.name}’s line is still {l.line === "lift" ? "stopped" : "slow"}. Quitting ends it.</p>{/each}
  {#each lines.filter(l => !l.own) as l (l.id)}<p>{l.name}’s line stays {l.line === "lift" ? "stopped" : "slow"}{l.left_secs === null ? "" : ` for ${lasts(l.left_secs)} more`}{l.by ? `, by ${l.by}` : ""}. Nothing on the screen shows that then.</p>{/each}
  {#if unknown}<p>zesty didn’t say whether others have a fault armed, or a phone’s line bad. If so it stays, and nothing on the screen shows it then.</p>{/if}
  {#if keeps}<p><strong>{keeps === others ? (others === 1 ? "It keeps" : "They keep") : `${keeps} of them ${keeps === 1 ? "keeps" : "keep"}`} a write from the real API, or may, so “Undo all” leaves {keeps === 1 ? "it" : "them"} armed.</strong> Undo {keeps === 1 ? "it" : "them"} in the window first, if that is all right.</p>{/if}
  {#if waits}<p role="status">zesty first finishes what a phone began while its line was bad on purpose. That can take 25 seconds. Choosing Quit again leaves at once: what is still armed then, the next start of zesty Studio shows.</p>{/if}
  <form method="dialog">
    <button class="main" type="button" onclick={() => quit(false)} disabled={closing}>{closing ? "Quitting…" : count ? `Undo ${them} and quit` : editing ? "Drop it and quit" : "Quit"}</button>
    {#if others > keeps || lines.some(l => !l.own)}<button type="button" onclick={() => quit(true)} disabled={closing}>Undo all and quit</button>{/if}
    <button disabled={closing}>Keep it open</button>
  </form>
{/if}
</dialog>
