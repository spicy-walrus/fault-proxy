// Compile-only checks for the public API.
import type { Health, Session } from "../src/index.ts";
declare const session: Session;
declare const health: Health;

session.arm({ match: { method: ["GET"] }, fail: { kind: "slow_body", bytes_per_sec: 512 } });
// @ts-expect-error A rule needs an action.
session.arm({ match: {} });
// @ts-expect-error A rule has one action.
session.arm({ match: { path: "/x" }, respond: { status: 503 }, fail: { kind: "reset" } });
// @ts-expect-error The wire name is snake_case.
session.arm({ match: {}, fail: { kind: "SlowBody" } });
// @ts-expect-error Session names are outside the matcher.
session.wait({ session: "default" });
// @ts-expect-error An older daemon does not send it.
health.active_sessions.includes("default");
// A body check takes any JSON value.
session.arm({ match: { body: [{ pointer: "/n", equals: 5 }, { pointer: "/s", equals: "open" }, { pointer: "/gone", equals: null }, { pointer: "/o", equals: { a: 1 } }, { pointer: "/o", fields: 3 }] }, respond: { status: 503 } });
