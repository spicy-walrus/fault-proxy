import { invoke } from "@tauri-apps/api/core";

/** How many changes have had no answer for two seconds. */
export const late = $state({ changes: 0 });

/** Have zesty change something. While a phone's line is bad that can take long, so after two seconds the window says what it waits for (Traffic.svelte). */
export async function alter<T>(command: string, args: Record<string, unknown>): Promise<T> {
  let counted = false;
  const soon = setTimeout(() => ((counted = true), late.changes++), 2000);
  try {
    return await invoke<T>(command, args);
  } finally {
    clearTimeout(soon);
    if (counted) late.changes--;
  }
}
