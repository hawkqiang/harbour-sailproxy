# Sailproxy (development build)

Native Qt 5.6 / Sailfish Silica client. Build using the OnePlus 6's native Sailfish development tools. The following assumes the verified dependency archive from the project `deps` directory is copied into the app directory:

```sh
printf '%s  %s\n' fa240dbf262be053f3898006d502d514936c818e422afdcf33921c63bed9bf2e libyaml-0.2.5.tar.gz | sha256sum -c -
mkdir -p third_party
tar -xzf libyaml-0.2.5.tar.gz -C third_party
qmake
make -j2
./harbour-sailproxy --self-test /absolute/path/to/verified/mihomo
QT_QPA_PLATFORM=minimal ./harbour-sailproxy --ui-check qml/harbour-sailproxy.qml
```

The YAML parser is [libyaml 0.2.5](https://github.com/yaml/libyaml/tree/0.2.5); include its upstream `License` when packaging. No upstream panel or Flutter code is built into this app. The default executable location for Mihomo is `/usr/libexec/harbour-sailproxy/mihomo`.

One active profile is kept in the app's private data directory, with owner-only file permissions and atomic replacement. The active HTTPS subscription URL is stored alongside the sanitized YAML (not encrypted, and not displayed after import). Updates use direct, certificate-verified TLS 1.2 or later, with a 20-second deadline and 2 MiB payload limit; a failed download or parse preserves the previous profile. Import/update requires stopping the core. The controlled TLS import and refresh test uses a temporary test CA in the test process only.

Node-link import creates an active URI profile and appends subsequent links to it (one link at a time, up to 500 distinct links and 1 MiB of UTF-8 data). An HTTPS subscription may instead return a Clash YAML file, a line-separated URI list, or a Base64-encoded URI list. The active list stays linked to its subscription source for updates unless manually changed. URI-only groups reject traffic if empty; startup only reports ready after at least one node has loaded. Importing another YAML or subscription replaces it. Links are stored privately, and Mihomo's file provider performs actual parsing. SS, Trojan, VLESS and Hysteria2 parsing were verified with synthetic data. Proxy groups can be opened while the core is running; long-press a node to select it if the group is a selector, or run a delay test (the normal build requests the displayed gstatic.com endpoint only on demand).

The Traffic and logs page reads authenticated HTTP streams only while it is active in the foreground. It displays upload/download rates and at most 100 recent, in-memory event summaries. It deliberately does not present or persist raw core messages, destinations, or connection addresses.

Optional Local DNS is off by default. Pick Cloudflare or Google DoH with the core stopped, then manually use the displayed loopback DNS address and port in compatible apps. This does not change ConnMan, `/etc/resolv.conf`, the global resolver, or system routes, and it does not intercept DNS. When enabled, Mihomo can also use that upstream to resolve proxy destinations. `--dns-test` exercises the listener and UDP forwarding using a controlled local resolver, not either public provider.

## QR scanning

0.4.1 adds a **Scan subscription QR** button. It uses the Sailfish camera and the device's `Amber/QrFilter` (zxing-cpp) plugin. The desktop file requests the Sailjail `Camera` permission, so you may need to approve a permission prompt the first time you open the app after upgrading. Scanning a QR code that contains an `http(s)` subscription URL fills the subscription field and starts the import. Actual camera capture/decode has not been verified remotely; please try it on the phone.

## Subscriptions

Sailproxy now follows the Clash Mi subscription approach for the parts that matter here: the full URL (including `?token=…` query parameters) is used verbatim, `http` and `https` are accepted, and the request uses a ClashMeta/Mihomo-style User-Agent. Credentials in the URL authority (`https://user:pass@host/…`) are rejected deliberately so secrets do not leak into status text. If a provider redirects to another host, the previous profile is kept.

If a subscription is encrypted with the Clash Mi scheme, enter the password in the "Decryption password" field. The scheme is AES-128-CBC with PKCS7, where the key is the 16 raw bytes of `MD5(password)` expressed as hex and the first 16 bytes of the base64-decoded body are the IV. After decryption, the YAML is passed through the same local sanitizer. `profile-title` and `subscription-userinfo` in the YAML are displayed (not stored in plaintext logs). Encrypted subscriptions are re-downloaded and decrypted on refresh using the saved password.

## Importing profiles

**Import YAML** opens *Profiles on device*, which lists every readable `.yaml`/`.yml` in `Downloads` and `Documents` and imports on tap. This does not depend on the platform file picker. A pull-down menu on that page still offers the native file picker for other locations.

Failure reasons are reported in the status line (missing file, symlink, empty file, too large, unreadable, invalid YAML). The first start of a profile that uses `GEOIP`/`GEOSITE` rules can take up to ~20 seconds because Mihomo downloads its geo databases; the client now waits for that instead of killing the core after three seconds.

## Node latency

Latency is measured **automatically as soon as the core becomes ready**: Sailproxy fetches the groups and probes every unique node (6 in parallel, 5 s budget each). A progress bar on the main page shows `Measuring nodes: n of m tested`, and by the time you open **Proxy groups** the rows already carry numbers.

Each row shows the measured latency, colour-coded, or `timeout` when the node did not answer. The **Test all nodes** button re-runs the sweep for the current group and can be cancelled; long-press a node to select it or to test only that node.

Each row always states its state — `not tested`, `timeout`, or `NNN ms` — so an empty-looking column is no longer ambiguous. Opening a group that has no measurements yet starts a sweep for that group automatically.

If another instance or the headless background service already holds the runtime lease, the window opens with that explanation and refuses to start a second core; stop the service first with `systemctl --user stop harbour-sailproxy.service`.

The automatic sweep is skipped in headless/background mode to avoid using mobile data on service restarts.

The figure comes from Mihomo's `/proxies/<name>/delay` against `https://www.gstatic.com/generate_204`, i.e. a real connection attempt. Many providers in this region serve Hysteria2 (UDP/QUIC) nodes; if the mobile network blocks UDP those nodes will always time out while TCP-based ones still work.

## Geo databases

Profiles that use `GEOIP` / `GEOSITE` rules normally make Mihomo download `geoip.metadb` and `geosite.dat` from GitHub at first start. On a censored network that download fails and the core refuses the whole configuration. Sailproxy ships both databases in `/usr/share/harbour-sailproxy/geodata/` and links them into the core's working directory, so such profiles start offline. To override them, place replacements in `<app data>/geodata/`.

## Starting the core

`Start core` never fails because the TUN helper is missing. If Global TUN is switched on but the helper service is not running, Sailproxy starts in ordinary local-proxy mode and reports `Running: rule - TUN helper off, local proxy only`. The switch description also states whether the helper was found.

## Global TUN (experimental)

The RPM installs `/usr/bin/sailproxy-tund` and a **root systemd service**. The service is not enabled by default. The GUI never runs as root and never receives elevated capabilities. To use Global TUN, first enable the helper as administrator on the device:

```sh
devel-su -c 'systemctl enable --now sailproxy-tund.service'
```

Then enable the Global TUN switch in Sailproxy and start the core. The client writes a sanitized configuration with `tun.file-descriptor: 9` and asks the helper over a local Unix socket. The helper validates the peer UID and all paths, opens the TUN, reserves an unused table in 200–299, snapshots IPv4/IPv6 rules and routes, bypasses loopback/RFC1918/connected subnets/current SSH peers, and excludes the core UID from proxy routing. It passes FD 9 to the unprivileged core and removes only the objects it created on stop or service shutdown. It never replaces the main default route.

In a disposable `unshare --net` namespace on the OnePlus 6, socket-controlled start/stop was verified with peer UID validation, real DNS forwarding through gVisor, and byte-identical route/rule snapshots after rollback. Host network remained unchanged. Main-network end-to-end TUN browsing, Wi-Fi/mobile handover, and Sailjail access to the helper socket are still unverified. TUN stays off unless the switch is enabled.

## Optional background mode

The package supplies a systemd **user** service. It is not enabled on install. Exit the GUI before starting the service; the GUI and service share one profile/runtime lease. Once started, the service provides the mixed proxy at `127.0.0.1:17890`, without a GUI or root privileges. It does not change the system proxy, routing or DNS.

```sh
# Start now, without changing autostart:
systemctl --user start harbour-sailproxy.service
# Opt in to automatic start when your Sailfish user session starts:
systemctl --user enable --now harbour-sailproxy.service
# Stop and disable autostart:
systemctl --user disable --now harbour-sailproxy.service
```

Stop the service before opening the GUI to change profiles or installing an independent core update. Optional autostart is tied to the Sailfish user manager, not a pre-login/root boot service. A transient equivalent user service was tested on the OnePlus 6; physical lock/suspend and a full reboot have not yet been tested.

## Independent core update

Close Sailproxy. Download the stable Linux ARM64 `.gz` asset from [official Mihomo releases](https://github.com/MetaCubeX/mihomo/releases), then as the ordinary Sailfish user run:

```sh
harbour-sailproxy --core-install v1.19.34 /path/to/mihomo-linux-arm64-v1.19.34.gz
harbour-sailproxy --core-info
# To discard the override and use the copy inside the RPM:
harbour-sailproxy --core-reset
```

The version above is an example. Installation requires HTTPS access to GitHub's official release metadata, a matching stable asset size and SHA-256, the correct ELF architecture, and an on-device version check. It is an atomic, owner-only override and does not change the package's embedded core. The core update command does not run while the app holds the runtime lease. The updater is currently command line only; GUI/Sailjail override execution from a real desktop installation is not yet verified.

## Profile compatibility

Tap Import YAML to open the native Sailfish file chooser. Select a `.yaml` or `.yml` regular file in a location accessible to the application, such as Downloads or Documents. Symlinks and oversized files are not imported.

Top-level `proxies`, `proxy-groups`, and `rules` are retained; user-supplied listener, controller, DNS and TUN settings never reach the core. Profiles defining proxy/rule providers, YAML anchors/aliases, explicit tags, duplicate keys, multiple documents, or excessive size/depth are rejected at this stage. Semantic compatibility is not guaranteed by structural parsing; unsupported Mihomo proxy/rule options may fail on startup. Do not use the prototype as a production system proxy yet.

## Source encoding rules (mandatory)

All sources are UTF-8 **without BOM**, and must be read and written with an explicit encoding:

```powershell
$c = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
[IO.File]::WriteAllText($path, $c, (New-Object Text.UTF8Encoding($false)))
```

Never use encoding-less `Get-Content -Raw`, `Set-Content` or `Out-File` on source files. On a zh-CN Windows host
the default code page mangles UTF-8 (e.g. `…` `E2 80 A6` becomes `鈥?`), and `Out-File` additionally converts
line endings to CRLF, which breaks shell scripts shipped to the device. Re-saving mangled text as UTF-8 does
**not** restore the original characters — the bytes must be replaced explicitly.

Before packaging, scan the tree for mojibake (`[\uFFFD]|鈥|锟|路|銆|鍜|鎴|瀵|鏄|閿|缁|鍦`) and fail the build if any
hit remains in `app/` or `packaging/`.