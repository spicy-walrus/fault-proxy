import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

// No inlined images: the page's content policy allows files only, no data: addresses.
export default defineConfig({ plugins: [svelte()], build: { target: "safari16", assetsInlineLimit: 0 } });
