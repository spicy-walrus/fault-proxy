import { execSync } from "node:child_process";
import { defineConfig } from "@playwright/test";

// Chromium on Linux ignores the system's CAs. Trust the one public key of this daemon's CA, not every bad certificate.
const caKey = execSync(
  "curl -fsS --noproxy '' -x http://127.0.0.1:8899 http://fault-proxy.test/ca.crt | openssl x509 -inform der -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64",
  { encoding: "utf8", shell: "/bin/bash" },
).trim();

export default defineConfig({
  testDir: "tests",
  reporter: "list",
  use: { launchOptions: { args: [`--ignore-certificate-errors-spki-list=${caKey}`] } },
});
