import { apple, type Count, type Place } from "./devices.ts";
import { android } from "./help.ts";
import type { IconName } from "./icons.ts";
import { and } from "./reads.ts";
import { typed } from "./start.ts";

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
  /** What zesty has seen of the device is said here. */
  seen?: true;
  /** The command goes into the Terminal app. */
  terminal?: true;
}

export interface Guide {
  /** How, where one thing can be done in two ways. */
  how?: string;
  steps: Step[];
  /** What such a device is for zesty. None: zesty can't see it here. */
  kinds?: Place["kind"][];
  /** Whether it surely is such a device: over WireGuard only its name can say. */
  sure?: (place: Place) => boolean;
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

/** How a new session, `real`, gets the requests to `host` that come in `session` now, or why there is no safe way. A port and a phone count before an address. */
export function insteadOf(session: string, about: About, host: string, counts: Count[]): { command: string; where: string } | { command?: undefined; where: string } {
  const make = (from: string, where: string) => ({ command: `zesty-fault-proxy session new real ${from} --rules FILE`, where });
  if (!about.peer)
    return session === "default"
      ? make("--source 127.0.0.1", "This is for what comes from this Mac, with its Simulators and emulators, to zesty’s common port. All of that goes to the new session meanwhile, so what is armed in default doesn’t meet it. For a phone over WireGuard, write --peer and its name instead.")
      : make("--port 0", `It prints a port of its own: your app has to use that one as its proxy${about.port ? "" : ", without the header X-Fault-Session, which names another session"}.`);
  // Its old session ends first, and until the new one is there the phone is in default: that one has to read all of it, and to let nothing through.
  const reads = counts.find(c => c.name === session)?.hosts;
  const lets = counts.find(c => c.name === "default")?.allow_writes;
  const no = (why: string) => ({ where: `It can be let through for this phone, but not safely by a command: ${session} has to end for it, and ${why}` });
  if (!reads || !lets) return no("zesty didn’t say what is read and let through until the new session is there.");
  const hosts = [...new Set([host, ...reads])];
  const odd = hosts.filter(h => !/^[\w:][\w.:-]*$/.test(h)); // nor may it be more than a name on a command line: with a star, the app chose it
  if (odd.length) return no(`no command has zesty go on reading ${and(odd)}. Every write there would be real.`);
  if (lets.length) return no(`until the new session is there, default lets this through: ${lets.join(", ")}.`);
  const { command, where } = make(`--peer ${about.peer}`, `Take all of them, in this order. A phone is in one session at a time, so ${session} ends, with what is armed there. First zesty reads its addresses in default: without that, what the phone sends in between is real, and to its other addresses afterwards too.`);
  // Each only if the one before it worked.
  return { command: [...hosts.map(h => `zesty-fault-proxy read ${h}`), `zesty-fault-proxy session end ${session}`, command].join(" &&\n"), where };
}

/** The ways to send something through `session`. `proxy` is zesty's main one. */
export function ways(session: string, proxy: string, about: About): Way[] {
  const main = session === "default";
  const port = main ? Number(proxy.slice(proxy.lastIndexOf(":") + 1)) : about.port;
  const of = main ? "" : ` --session ${session}`;
  const refused = (no: string): Guide => ({ steps: [], know: [], no });
  /** `guide`, if this session has a port that something can be pointed at. */
  const byPort = (how: string | undefined, guide: () => Guide): Guide => ({
    ...(port ? guide() : refused("This session has no proxy port of its own, so nothing can be pointed at it. Make one that has, with this command in the Terminal app, and then pick it on the left: zesty-fault-proxy session new NAME --port 0")),
    ...(how && { how }),
  });
  const address = about.address ?? "ADDRESS";
  const byWifi = (how: string | undefined, peer: string, store: string, trust: string, know: string[]): Guide => ({
    ...(main || about.peer
      ? {
          kinds: ["wireguard"],
          sure: p => (peer === "my-iphone" ? apple : android)(p.names[0] ?? ""),
          steps: [
            {
              title: "Start zesty so that phones can connect",
              does: `Not needed if it was started like this already. Otherwise end it first: with “zesty-fault-proxy stop”, or with Control and C in the Terminal window where it runs. It then forgets ${main ? "its rules: arm them" : "this session and its rules: make them"} again afterwards.`,
              terminal: true, command: typed("zesty-fault-proxy start --wireguard", about.targets),
            },
            { title: "Install the WireGuard app on the phone", does: store },
            {
              title: "Show the code for the WireGuard app", seen: true,
              does: "In a second Terminal window. On the phone tap + in the WireGuard app, scan the code, then switch the tunnel on.",
              terminal: true, command: about.peer ? `zesty-fault-proxy wg peer config ${about.peer} --endpoint ${address}` : `zesty-fault-proxy wg peer add ${peer} --endpoint ${address}`,
            },
            { title: "Trust the certificate", does: trust, command: "http://10.66.0.1/ca.crt" },
            { title: "Open your app on the phone", does: OPEN },
          ],
          know: [
            `If zesty was started with --wg-port, add that port to the address, as in ${address}:51821.`,
            about.address ? `${about.address} is the address this Mac uses now. With a VPN on, put its Wi-Fi address there instead.` : "ADDRESS is this Mac’s address on the Wi-Fi.",
            "While the tunnel is on, the phone has internet only as long as zesty runs.",
            ...know,
          ],
        }
      : refused("This session isn’t bound to a phone. Make one that is, with this command in the Terminal app and the phone’s name in WireGuard, and then pick it on the left: zesty-fault-proxy session new NAME --peer PHONE")),
    ...(how && { how }),
  });
  const DEBUG = "An app accepts the certificate only if its debug build allows user certificates.";
  const INSTALL = "Open this in the phone’s browser, then install it in the security settings. The phone asks for its lock password.";
  return [
    {
      id: "sim", name: "iOS Simulator", sub: "On this Mac",
      guides: [byPort(undefined, () => ({
        kinds: ["simulator"],
        steps: [
          {
            title: "Connect it", seen: true,
            does: "Start the Simulator first. This trusts the certificate in it and sends the hosts that this session reads to zesty. Everything else goes on as before.",
            terminal: true, command: `zesty-fault-proxy${of} simulator attach --ca`,
          },
          { title: "Open your app in the Simulator", does: OPEN },
          { title: "When you are done", does: "Puts your Mac’s network settings back. The certificate stays in the Simulator.", terminal: true, command: "zesty-fault-proxy simulator detach" },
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
        kinds: ["emulator"],
        steps: [
          { title: "Connect it", seen: true, does: "Sets its proxy and trusts the certificate. Start it first. The command “adb devices” shows the name of yours.", terminal: true, command: `zesty-fault-proxy device attach emulator-5554${of} --ca` },
          { title: "Open your app in the Emulator", does: OPEN },
          { title: "When you are done", does: "Undoes both.", terminal: true, command: "zesty-fault-proxy device detach emulator-5554" },
        ],
        know: [DEBUG, "It needs an image without Google Play, such as Google APIs."],
      }))],
    },
    {
      id: "apple", name: "Native iOS", sub: "Over Wi-Fi",
      guides: [byWifi(undefined, "my-iphone", "It is free, in the App Store.", "Open this address in Safari on the phone and install the profile. Then switch it on in Settings, General, About, Certificate Trust Settings.", ["ADB is for Android only. An iPhone connects over Wi-Fi, also when it is plugged in."])],
    },
    {
      id: "droid", name: "Native Android", sub: "Over Wi-Fi or ADB",
      guides: [
        byPort("ADB (USB)", () => ({
          kinds: ["android"],
          steps: [
            { title: "Connect it", seen: true, does: "Plug the phone in, with USB debugging switched on in its developer options. This sets its proxy. The command “adb devices” shows what to write for SERIAL.", terminal: true, command: `zesty-fault-proxy device attach SERIAL${of}` },
            { title: "Trust the certificate", does: INSTALL, command: "http://fault-proxy.test/" },
            { title: "Open your app on the phone", does: OPEN },
            { title: "When you are done", does: "Puts the phone’s proxy back.", terminal: true, command: "zesty-fault-proxy device detach SERIAL" },
          ],
          know: ["An app that ignores the phone’s proxy goes past zesty. Use Wi-Fi for that one.", DEBUG],
        })),
        byWifi("Wi-Fi", "my-android", "It is free, in Google Play.", INSTALL, [DEBUG]),
      ],
    },
    {
      id: "web", name: "Browser", sub: "By hand or in a test",
      guides: [
        byPort("By hand", () => ({
          kinds: ["port", "address"],
          steps: [
            { title: "Save zesty’s certificate", does: "Into your home folder. If it says that the file exists, you have it from before: go on.", terminal: true, command: "zesty-fault-proxy ca export --pem ~/zesty-ca.pem" },
            {
              title: "Start a Chrome of its own", seen: true, does: "It has zesty as its proxy, takes its certificate, and leaves your everyday Chrome alone.",
              terminal: true, command: `"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --user-data-dir="$HOME/zesty-chrome" --proxy-server=http://127.0.0.1:${port} --proxy-bypass-list="<-loopback>" --ignore-certificate-errors-spki-list="$(openssl x509 -in ~/zesty-ca.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"`,
            },
            { title: "Open your page in it", does: OPEN },
          ],
          know: [`Another browser works too: set http://127.0.0.1:${port} as its proxy for HTTPS, and have it trust the certificate. Firefox has both in its own settings.`, "Use a profile of its own there as well, so that your everyday browsing doesn’t go through zesty."],
        })),
        {
          how: "Playwright",
          steps: [
            { title: "Add the client to your project", does: "In the folder of your project.", terminal: true, command: "npm install --save-dev @spicy-walrus/zesty-fault-proxy" },
            { title: "Give each test a session of its own", does: "This goes into your test file. The test fails if what you expected didn’t happen.", command: "const test = base.extend(faultProxyFixtures);" },
            { title: "Run your tests", does: "Each one shows up as a session of its own, at the top of this window." },
          ],
          know: ["The browser your test starts has to trust the certificate too, and use the session’s proxy."],
        },
      ],
    },
    {
      id: "cloud", name: "BrowserStack", sub: "Apps on its real devices",
      guides: [byPort(undefined, () => ({
        kinds: ["port", "address"],
        steps: [
          {
            title: "Send its devices through zesty", seen: true, does: "In the Terminal app, with BrowserStack’s own Local program and your access key.",
            terminal: true, command: `BrowserStackLocal --key YOUR_ACCESS_KEY --local-identifier ${session} --force-local --force-proxy --local-proxy-host 127.0.0.1 --local-proxy-port ${port}`,
          },
          {
            title: "Upload the certificate, once", does: "The reply has an address that starts with media://",
            terminal: true, command: 'zesty-fault-proxy ca export zesty.cer\ncurl -u "USERNAME:YOUR_ACCESS_KEY" -F "file=@zesty.cer" https://api-cloud.browserstack.com/app-automate/upload-media',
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
