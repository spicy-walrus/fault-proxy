<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { Flow, FlowExplained } from "../../../adapters/npm/src/contract.ts";
  import { EMPTY, begun, changeable, promise, refusal, sends, times, type Answer, type Change, type Compared, type NotChanged, type NotJson } from "./answer.ts";
  import type { Armed, Check, Problem } from "./fault.ts";
  import Icon from "./Icon.svelte";
  import { STATUSES } from "./flows.ts";
  import { alter } from "./waits.svelte.ts";

  interface Props {
    /** One that can be changed. It gives way to a newer one while there is nothing to edit. */
    flow: Flow;
    /** The newest one after it like it. */
    next: Flow | undefined;
    session: string;
    /** The session is gone. */
    ended: boolean;
    /** The answer edited here is gone: the session or zesty started afresh, and its number may be another request's now. */
    stale: boolean;
    /** Don't open this answer: wait for the next. */
    wait: boolean;
    /** `how`: arm the same again. */
    onarmed: (change: Armed, how: () => Promise<Armed>) => void;
    /** There is an edit that closing would drop. */
    ondirty: (dirty: boolean) => void;
    onclose: () => void;
  }
  let { flow, next, session, ended, stale, wait, onarmed, ondirty, onclose }: Props = $props();

  // svelte-ignore state_referenced_locally (the sheet is made anew for each request)
  let target = $state.raw(flow);
  // Undefined until zesty has said.
  let found = $state.raw<Answer>();
  let text = $state("");
  let status = $state<number | null>(null);
  let compared = $state.raw<Compared>();
  let wrong = $state.raw<NotJson>();
  let now = $state.raw<FlowExplained | null>(null);
  let trouble = $state("");
  let busy = $state(false);
  let cancel: HTMLButtonElement;

  const editing = $derived(found?.state === "kept");
  const edits = $derived(compared?.count ?? 0);
  const wanted = $derived<Change>({
    host: target.host, method: target.method!, path: target.path!, was: target.status!, status,
    text: found?.state === "kept" ? sends(target, text, edits, status) : null, to: target.to ?? null,
  });
  const will = $derived(promise(wanted, edits, wanted.text === EMPTY ? [] : (compared?.hidden ?? []), now));

  $effect(() => {
    ondirty(begun(edits, !!wrong, status));
    return () => ondirty(false); // armed or dropped, there is no edit any more
  });

  /** Read what zesty has of `f`. One that has only just arrived is stored a moment after its row is. */
  async function read(f: Flow, tries: number) {
    target = f;
    try {
      const [answer, check] = await Promise.all([
        invoke<Answer>("answer", { session, flow: f.id }),
        invoke<Check>("check", { session, flow: f.id, rule: null }),
      ]);
      if (target.id !== f.id) return;
      now = check.explained;
      if (answer.state === "none" && tries > 1) return void setTimeout(() => target.id === f.id && read(f, tries - 1), 250);
      found = answer;
      if (answer.state === "kept") {
        // A status that was picked meanwhile stays.
        text = answer.text;
        void compare();
      }
    } catch (why) {
      found = { state: "none" };
      trouble = (why as Problem) === "ended" ? refusal({ why: "ended" }) : "zesty didn’t answer. Close this and try again.";
    }
  }
  // svelte-ignore state_referenced_locally
  if (wait) found = { state: "none" };
  else void read(target, 1);

  $effect(() => {
    if (next && next.id > target.id && found && !editing) void read(next, 12);
  });

  function startAgain() {
    if (found?.state !== "kept") return;
    text = found.text;
    status = null;
    trouble = "";
    void compare();
  }

  async function compare() {
    if (found?.state !== "kept") return;
    const edited = text;
    const [ok, bad] = await invoke<Compared>("compare", { kept: found.text, edited }).then(c => [c, undefined] as const, (e: NotJson) => [undefined, e] as const);
    if (edited === text) [compared, wrong] = [ok, bad];
  }

  async function keep() {
    busy = true;
    trouble = "";
    try {
      await invoke("keep", { session });
      found = { state: "none" };
    } catch (why) {
      trouble = (why as Problem) === "ended" ? refusal({ why: "ended" }) : "zesty didn’t answer, so it may or may not keep them. Try again.";
    } finally {
      busy = false;
    }
  }

  async function arm(e: SubmitEvent) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    trouble = "";
    try {
      const [flow, change] = [target.id, $state.snapshot(wanted)];
      const arm = () => alter<Armed>("change", { session, flow, change });
      onarmed(await arm(), arm);
    } catch (why) {
      trouble = refusal((why as NotChanged)?.why ? (why as NotChanged) : { why: "refused" });
    } finally {
      busy = false;
    }
  }

  /** Escape closes the sheet, but first leaves the text, so that one key can't throw an edit away. */
  function leave(e: KeyboardEvent) {
    if (e.key !== "Escape" || (!edits && !wrong)) return;
    e.stopPropagation();
    cancel.focus();
  }
</script>

<form onsubmit={arm}>
  {#if found && !editing && !ended}
    <div class="note" role="status">
      {#if found.state === "off"}
        <p><strong>zesty doesn’t keep answers in this session yet,</strong> so there is nothing to edit.</p>
        <p>Turn it on, then do the same thing in your app again. The new answer opens here.</p>
        <p class="quiet">It keeps the last 50 JSON answers of this session, on this computer and only while zesty runs. Values with a private-sounding name are hidden. It is on for everyone who uses this session, until this app closes.</p>
        <button class="main" type="button" onclick={keep} disabled={busy} {@attach (b: HTMLButtonElement) => b.focus()}>Keep answers</button>
      {:else}
        <p><strong>Do the same thing in your app again</strong> ({target.method} {target.path}). The new answer opens here.</p>
        <p class="quiet">zesty has no copy of this one. It keeps JSON answers up to 256 KB, the last 50.</p>
      {/if}
    </div>
    {#if changeable(target)}<p class="quiet">Or change the status only: that needs no answer.</p>{/if}
  {/if}

  {#if changeable(target)}
  <label class="line">
    Status
    <select bind:value={status}>
      <option value={null}>{target.status}, as it was</option>
      {#each STATUSES.filter(([code]) => code !== target.status) as [code, name] (code)}<option value={code}>{code} {name}</option>{/each}
    </select>
  </label>
  {/if}

  {#if editing}
    <textarea aria-label="The answer" aria-describedby="hidden" bind:value={text} oninput={compare} onkeydown={leave} wrap="off" spellcheck="false" autocomplete="off" autocapitalize="off" {@attach (t: HTMLTextAreaElement) => { t.focus(); t.setSelectionRange(0, 0); }}></textarea>
    {#if compared?.hidden.length && !will.write}
      <p class="quiet" id="hidden">{times(compared.hidden.length, "value")} {compared.hidden.length === 1 ? "is" : "are"} hidden here. Leave {compared.hidden.length === 1 ? "it" : "them"}: your app still gets the real {compared.hidden.length === 1 ? "one" : "ones"}.</p>
    {/if}
  {/if}

  <div class="will" role="status">
    {#if wrong}
      <p>This isn’t JSON any more: look at line {wrong.line}, near character {wrong.column}.</p>
    {:else if stale}
      <p>The session or zesty started afresh, so this answer is gone and your edit can’t be armed. Copy what you need from the text, do the same thing in your app again, and change the new answer.</p>
    {:else if found && !ended}
      <p>{will.text}</p>
      {#if compared?.edits.length}
        <ul>
          {#each compared.edits as { place, was, now }, i (i)}<li><b>{place}</b> {was ?? "(new)"} → {now ?? "(removed)"}</li>{/each}
          {#if edits > compared.edits.length}<li>and {times(edits - compared.edits.length, "more change")}</li>{/if}
        </ul>
      {/if}
      {#if will.after}<p>{will.after}</p>{/if}
    {:else if !ended}
      <p>Asking zesty…</p>
    {/if}
  </div>

  <div class="buttons">
    {#if will.write && !wrong && !ended && !stale}<p><strong>{will.write}</strong></p>{/if}
    {#if will.needs && !wrong && !stale}<p>{will.needs}</p>{/if}
    {#if trouble || ended}<p class="problem" role="alert">{ended ? refusal({ why: "ended" }) : trouble}</p>{/if}
    <button class="main" type="submit" disabled={!found || !!wrong || !will.possible || busy || ended || stale || (!editing && status === null)}><Icon name="bolt" />Arm it</button>
    <button type="button" onclick={onclose} bind:this={cancel}>Cancel</button>
    {#if editing}<button type="button" onclick={startAgain} disabled={!edits && !wrong && status === null}><Icon name="undo" />Start again</button>{/if}
  </div>
</form>

<style>
  form {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 12px;
  }
  .note {
    display: grid;
    gap: 10px;
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 14px 16px;
    background: var(--panel);
  }
  .note button {
    justify-self: start;
  }
  p {
    margin: 0;
  }
  .quiet,
  .line {
    color: var(--muted);
  }
  .line {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  select {
    font-size: 13px;
  }
  textarea {
    flex: 1 1 200px;
    min-height: 110px;
    box-sizing: border-box;
    width: 100%;
    border: 1px solid var(--muted);
    border-radius: 8px;
    padding: 8px 12px;
    resize: none;
    background: var(--win);
    color: var(--text);
    font: 12.5px/1.55 "JetBrains Mono", ui-monospace, monospace;
    tab-size: 2;
  }
  .will {
    display: grid;
    gap: 8px;
    border-left: 3px solid var(--edge);
    padding-left: 12px;
    overflow-wrap: anywhere;
  }
  ul {
    max-height: 120px;
    margin: 0;
    overflow: auto;
    padding: 0;
    list-style: none;
    font: 12.5px/1.5 "JetBrains Mono", ui-monospace, monospace;
  }
</style>
