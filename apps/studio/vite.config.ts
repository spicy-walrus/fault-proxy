import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

// Safari 17 comes with macOS 14, the oldest that the app runs on (tauri.conf.json).
// No inlined images: the page's content policy allows files only, no data: addresses.
export default defineConfig({ plugins: [svelte()], build: { target: "safari17", assetsInlineLimit: 0 } });
