import { defineConfig } from "@playwright/test";

// The built page in the engine that the app runs in, with a made-up Rust half (test/page/half.ts). Few checks: what only a page that goes on running can
// show, and that guards a promise. Everything else belongs into test/*.test.ts.
const at = "http://127.0.0.1:4179";
export default defineConfig({
  testDir: "test/page",
  forbidOnly: !!process.env.CI,
  timeout: 40_000,
  use: { browserName: "webkit", baseURL: at, viewport: { width: 1000, height: 700 } },
  webServer: { command: "npm run build && npx vite preview --host 127.0.0.1 --port 4179 --strictPort", url: at },
});
