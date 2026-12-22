// Compile-only checks for the public API.
import type { Session } from "../src/index.ts";
declare const session: Session;

session.arm({ match: { method: ["GET"] }, fail: { kind: "slow_body", bytes_per_sec: 512 } });
// @ts-expect-error A rule needs an action.
session.arm({ match: {} });
// @ts-expect-error A rule has one action.
session.arm({ match: { path: "/x" }, respond: { status: 503 }, fail: { kind: "reset" } });
// @ts-expect-error The wire name is snake_case.
session.arm({ match: {}, fail: { kind: "SlowBody" } });
// @ts-expect-error Session names are outside the matcher.
session.wait({ session: "default" });
