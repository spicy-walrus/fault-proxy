import { apple } from "./devices.ts";
import type { IconName } from "./icons.ts";

/** What is known about a session's way in. `About` in src-tauri/src/main.rs. */
export interface About {
  /** Its own proxy port, if it has one. */
  port: number | null;
  /** The phone it is bound to over WireGuard. */
  peer: string | null;
  /** The address this Mac sends from now. With a VPN on, that is the VPN's. */
  address: string | null;
  /** The hosts it was told to read. Without any it reads those that its rules name. */
  targets: string[];
  /** Which state of them this is. null: this zesty can't change them while it runs. */
  rev: number | null;
}

export interface Step {
  title: string;
  does?: string;
  command?: string;
}

export interface Guide {
  /** How, where one thing can be done in two ways. */
  how?: string;
  steps: Step[];
  /** Good to know. */
  know: string[];
  /** This session can't be reached that way: why, and what to do. There are no steps then. */
  no?: string;
}

export interface Way {
  id: IconName;
  name: string;
  sub: string;
  guides: Guide[];
}

const OPEN = "Its requests show up here.";

/** The ways to send something through `session`. `proxy` is zesty's main one. */
export function ways(session: string, proxy: string, about: About): Way[] {
  const main = session === "default";
  const port = main ? Number(proxy.slice(proxy.lastIndexOf(":") + 1)) : about.port;
  const of = main ? "" : ` --session ${session}`;
  const refused = (no: string): Guide => ({ steps: [], know: [], no });
  /** `guide`, if this session has a port that something can be pointed at. */
  const byPort = (how: string | undefined, guide: () => Guide): Guide => ({
    ...(port ? guide() : refused("This session has no proxy port of its own, so nothing can be pointed at it. Make one that has: fault-proxy session new NAME --port 0")),
    ...(how && { how }),
  });
  const address = about.address ?? "ADDRESS";
  const byWifi = (how: string | undefined, peer: string, trust: string, know: string[]): Guide => ({
    ...(main || about.peer
      ? {
          steps: [
            {
              title: "Show the code for the WireGuard app",
              does: "Scan it with the phone, then switch the tunnel on.",
              command: about.peer ? `fault-proxy wg peer config ${about.peer} --endpoint ${address}` : `fault-proxy wg peer add ${peer} --endpoint ${address}`,
            },
            { title: "Trust the certificate", does: trust, command: "http://10.66.0.1/ca.crt" },
            { title: "Open your app on the phone", does: OPEN },
          ],
          know: [
            `zesty has to be started with fault-proxy serve --wireguard. If --wg-port was used there, add that port to the address, as in ${address}:51821.`,
            about.address ? `${about.address} is the address this Mac uses now. With a VPN on, put its Wi-Fi address there instead.` : "ADDRESS is this Mac’s address on the Wi-Fi.",
            "While the tunnel is on, the phone has internet only as long as zesty runs.",
            ...know,
          ],
        }
      : refused("This session isn’t bound to a phone. Make one that is, with the phone’s name in WireGuard: fault-proxy session new NAME --peer PHONE")),
    ...(how && { how }),
  });
  const DEBUG = "An app accepts the certificate only if its debug build allows user certificates.";
  const INSTALL = "Open this in the phone’s browser, then install it in the security settings. The phone asks for its lock password.";
  return [
    {
      id: "sim", name: "iOS Simulator", sub: "On this Mac",
      guides: [byPort(undefined, () => ({
        steps: [
          {
            title: "Connect it",
            does: "Start the Simulator first. This trusts the certificate in it and sends the hosts that this session reads to zesty. Everything else goes on as before.",
            command: `fault-proxy${of} simulator attach --ca`,
          },
          { title: "Open your app in the Simulator", does: OPEN },
          { title: "When you are done", does: "Puts your Mac’s network settings back. The certificate stays in the Simulator.", command: "fault-proxy simulator detach" },
        ],
        know: [
          "If zesty stops, these hosts go straight to the real API: no faults, and writes are real.",
          "Safari can find a way past zesty. Trust a test only when its requests show up here.",
          "It works through an automatic proxy (PAC) on this Mac’s network service, so the Mac’s own apps follow it too.",
        ],
      }))],
    },
    {
      id: "emu", name: "Android Emulator", sub: "On this Mac",
      guides: [byPort(undefined, () => ({
        steps: [
          { title: "Connect it", does: "Sets its proxy and trusts the certificate. “adb devices” shows the name of yours.", command: `fault-proxy device attach emulator-5554${of} --ca` },
          { title: "Open your app in the Emulator", does: OPEN },
          { title: "When you are done", does: "Undoes both.", command: "fault-proxy device detach emulator-5554" },
        ],
        know: [DEBUG, "It needs an image without Google Play, such as Google APIs."],
      }))],
    },
    {
      id: "apple", name: "Native iOS", sub: "Over Wi-Fi",
      guides: [byWifi(undefined, "my-iphone", "Open this address on the phone and install the profile. Then switch it on in Settings, General, About, Certificate Trust Settings.", ["ADB is for Android only. An iPhone connects over Wi-Fi, also when it is plugged in."])],
    },
    {
      id: "droid", name: "Native Android", sub: "Over Wi-Fi or ADB",
      guides: [
        byPort("ADB (USB)", () => ({
          steps: [
            { title: "Connect it", does: "Sets its proxy. “adb devices” shows what to write for SERIAL.", command: `fault-proxy device attach SERIAL${of}` },
            { title: "Trust the certificate", does: INSTALL, command: "http://fault-proxy.test/" },
            { title: "Open your app on the phone", does: OPEN },
            { title: "When you are done", does: "Puts the phone’s proxy back.", command: "fault-proxy device detach SERIAL" },
          ],
          know: ["An app that ignores the phone’s proxy goes past zesty. Use Wi-Fi for that one.", DEBUG],
        })),
        byWifi("Wi-Fi", "my-android", INSTALL, [DEBUG]),
      ],
    },
    {
      id: "web", name: "Browser", sub: "By hand or in a test",
      guides: [
        byPort("By hand", () => ({
          steps: [
            { title: "Use this as the browser’s proxy", command: `http://127.0.0.1:${port}` },
            { title: "Trust the certificate", does: "Save it, then add it where the browser asks.", command: "fault-proxy ca export --pem zesty-ca.pem" },
            { title: "Open your page", does: OPEN },
          ],
          know: ["Use a browser profile of its own, so that your everyday browsing doesn’t go through zesty."],
        })),
        {
          how: "Playwright",
          steps: [
            { title: "Add the client to your project", command: "npm install --save-dev @spicy-walrus/fault-proxy" },
            { title: "Give each test a session of its own", does: "The test fails if what you expected didn’t happen.", command: "const test = base.extend(faultProxyFixtures);" },
            { title: "Run your tests", does: "Each one shows up as a session of its own, at the top of this window." },
          ],
          know: ["The browser your test starts has to trust the certificate too, and use the session’s proxy."],
        },
      ],
    },
    {
      id: "cloud", name: "BrowserStack", sub: "Apps on its real devices",
      guides: [byPort(undefined, () => ({
        steps: [
          {
            title: "Send its devices through zesty", does: "With BrowserStack’s own Local program and your access key.",
            command: `BrowserStackLocal --key YOUR_ACCESS_KEY --local-identifier ${session} --force-local --force-proxy --local-proxy-host 127.0.0.1 --local-proxy-port ${port}`,
          },
          {
            title: "Upload the certificate, once", does: "The reply has an address that starts with media://",
            command: 'fault-proxy ca export zesty.cer\ncurl -u "USERNAME:YOUR_ACCESS_KEY" -F "file=@zesty.cer" https://api-cloud.browserstack.com/app-automate/upload-media',
          },
          { title: "Add this to your test’s capabilities", command: `"bstack:options": {\n  "local": true,\n  "localIdentifier": "${session}",\n  "customCertificates": [{ "certificateId": "media://…" }]\n}` },
          { title: "Start your test", does: OPEN },
        ],
        know: [
          "For several devices at once: one session, one port and one Local program for each.",
          "Tried with Android devices there. iPhones and browsers on BrowserStack have not been tried yet.",
        ],
      }))],
    },
  ];
}

export const possible = (way: Way) => way.guides.some(g => !g.no);

/** The guide to show first: one that works in this session. */
export const first = (way: Way) => Math.max(0, way.guides.findIndex(g => !g.no));

/** The choice to open on. A phone's own session opens on its phone; only its name in WireGuard says which kind that is. */
export function start(all: Way[], about: About): IconName {
  if (about.peer) return apple(about.peer) ? "apple" : "droid";
  return (all.find(possible) ?? all[0]!).id;
}
