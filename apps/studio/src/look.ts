/** What the window wears. src-tauri/src/worn.rs keeps it, as the menu bar needs it with the window closed. */
export interface Look {
  mood: string;
  edition: string;
}

/** By their names in look.css. The first of each is worn until another is chosen. */
export const DARK = { dark: "Zest dark", navy: "Night navy", terminal: "Terminal", dusk: "Dusk", contrast: "High contrast", tokyo: "Tokyo night", graphite: "Graphite", rust: "Rust" };
export const LIGHT = { cream: "Cream", citrus: "Citrus", paper: "Paper", sunset: "Sunset" };
export const EDITIONS = { orange: "Orange", lemon: "Lemon", lime: "Lime", grapefruit: "Grapefruit" };

const NAMES: Record<string, string> = { ...DARK, ...LIGHT, ...EDITIONS };
export const called = (look: Look) => `${NAMES[look.mood]}, ${NAMES[look.edition]}`;

export function wear(look: Look) {
  Object.assign(document.documentElement.dataset, look);
}

/** What it wears now. */
export const worn = (): Look => ({ mood: document.documentElement.dataset.mood ?? "dark", edition: document.documentElement.dataset.edition ?? "orange" });
