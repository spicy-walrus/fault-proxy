/** What is known about a session's way in. `About` in src-tauri/src/main.rs. */
export interface About {
  /** Its own proxy port, if it has one. */
  port: number | null;
  /** The phone it is bound to over WireGuard. */
  peer: string | null;
  /** The address this Mac sends from now. With a VPN on, that is the VPN's. */
  address: string | null;
}

export interface Way {
  name: string;
  does: string;
  /** None: this session can't be reached that way, and `does` says why. */
  command?: string;
  /** The command that trusts the certificate there, where the first one doesn't. */
  trust?: string;
  then?: string;
}

/** The ways to send something through `session`. `proxy` is zesty's main one. */
export function ways(session: string, proxy: string, about: About): Way[] {
  const main = session === "default";
  const port = main ? Number(proxy.slice(proxy.lastIndexOf(":") + 1)) : about.port;
  const none = `This session has no proxy port of its own, so nothing can be pointed at it. One made with --port 0 has.`;
  const address = about.address ?? "ADDRESS";
  const phone: Way =
    main || about.peer
      ? {
          name: "An iPhone or Android phone on your Wi-Fi",
          does: about.peer ? "Shows the QR code of this session’s phone again, for the WireGuard app." : "Shows a QR code for the WireGuard app.",
          command: about.peer ? `fault-proxy wg peer config ${about.peer} --endpoint ${address}` : `fault-proxy wg peer add my-phone --endpoint ${address}`,
          then: `zesty has to be started with fault-proxy serve --wireguard. If --wg-port was used there, add that port to the address, as in ${address}:51821. Then trust the certificate on the phone.${about.address ? ` ${about.address} is the address this Mac uses now. With a VPN on, put its Wi-Fi address there instead.` : " ADDRESS is this Mac’s address on the Wi-Fi."}`,
        }
      : { name: "An iPhone or Android phone on your Wi-Fi", does: "This session isn’t bound to a phone. One made with --peer and the phone’s name is." };
  return [
    port
      ? {
          name: "Android emulator",
          does: "Sets its proxy and installs the certificate. Detach undoes both.",
          command: `fault-proxy device attach emulator-5554${main ? "" : ` --session ${session}`} --ca`,
          then: "emulator-5554 is the first emulator that was started. adb devices lists yours.",
        }
      : { name: "Android emulator", does: none },
    port
      ? {
          name: "iOS Simulator",
          does: "Sets an automatic proxy (PAC) on this Mac’s network service. It sends only this session’s target hosts to zesty, and the Mac’s own apps follow it too.",
          command: `fault-proxy${main ? "" : ` --session ${session}`} simulator attach`,
          // A file of its own each time: an export never overwrites one, and ca.pem in zesty's folder also holds the key.
          trust: "ca=$(mktemp -d)/ca.pem; fault-proxy ca export $ca --pem && xcrun simctl keychain booted add-root-cert $ca",
          then: "The second command trusts the certificate in the running Simulator. The session’s rules have to name the target hosts. fault-proxy simulator detach puts the Mac’s setting back. If zesty stops, those hosts go straight to the real API, with no faults and no write block. Safari can go past the proxy over HTTP/3.",
        }
      : { name: "iOS Simulator", does: none },
    phone,
    port ? { name: "A browser or a test", does: "Use this as its proxy, and trust the certificate there.", command: `http://127.0.0.1:${port}` } : { name: "A browser or a test", does: none },
  ];
}
