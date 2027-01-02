# ObstacleBridge
ObstacleBridge is a cross-platform overlay and channel-multiplexing toolkit for barrier-resilient networking, with actively maintained Python and Swift implementations. It can run over multiple overlay transports (`myudp`, `tcp`, `quic`, `ws`), expose local TCP/UDP listener services through a reliable overlay, provide an HTTP(S)/SOCKS5 proxy server, host an admin UI for monitoring active channels, and provide TUN/full-tunnel paths on the supported operating systems.

The project currently targets seven platform families:

- **Linux Python CLI/runtime**: A Linux command-line app for securely connecting services and networks through ObstacleBridge, designed for servers and automated tasks.
- **Linux native CLI**: A ready-to-run Linux command-line app for securely connecting services and networks through ObstacleBridge, with a local dashboard for setup and status.

- **Windows Python CLI/runtime**: A Windows command-line app for securely connecting services and networks through ObstacleBridge, designed for servers and automated tasks.
- **macOS Python CLI/runtime**: A macOS command-line app for securely connecting services and networks through ObstacleBridge, designed for servers and automated tasks.
- **macOS native app**: A native macOS app for securely connecting services and networks through ObstacleBridge, with a simple local interface for setup and status.
- **iOS Swift app/extension**: A native iPhone and iPad app for securely connecting services and networks through ObstacleBridge.
- **Synology DSM Python package/runtime**: A packaged app for Synology NAS devices that securely connects services and networks through ObstacleBridge.

## Reader guide

- User: start with `Why this project was developed` and `Quick start (Setup Wizard)`
- Contributor: start with `Contributor guidance`

## For Users

### Whitepaper
The complete whitepaper is available as a rendered preview at [`docs/WHITEPAPER.html`](https://htmlpreview.github.io/?https://raw.githubusercontent.com/ohnoohweh/briidge_lossy/main/docs/WHITEPAPER.html). It covers:
- Internet barriers such as NAT, DPI, protocol blocking, traffic shaping, and TLS interception.
- Transport-level behavior for IP, ICMP, UDP, TCP, QUIC, DNS, HTTP/HTTPS, and WebSockets.
- The layered overlay architecture used here: RTT/liveness, reliable DATA/CONTROL framing, and ChannelMux OPEN/DATA/CLOSE multiplexing.
- Why UDP overlays can outperform TCP-over-TCP tunnels on hostile paths.
- Development-process lessons from AI-supported programming.

#### Whitepaper abstract
> This whitepaper presents a detailed technical explanation of Internet communication mechanisms and a Python-based UDP overlay protocol designed to work across restrictive network environments. The report explains how modern Internet barriers such as NAT, IPv4/IPv6 asymmetry, deep packet inspection, protocol blocking, traffic shaping, and throttling affect connectivity, and how a layered UDP overlay can reconstruct connection detection, round-trip-time measurement, loss recovery, retransmission, and multi-channel multiplexing in user space.

### Similar projects
- [chisel](https://github.com/jpillora/chisel) — a well-known TCP/UDP tunnel over HTTP/WebSocket implemented in Go.
- [WireGuard](https://www.wireguard.com/) — a modern VPN protocol and implementation with strong kernel/native platform integration.
- [pproxy](https://github.com/qwj/python-proxy) — a Python proxy server and forwarding toolkit supporting HTTP, SOCKS, and related proxy modes.

### Why this project was developed
- `chisel` is implemented in Go, and using/building it on Synology NAS environments can be difficult in practice.
- ObstacleBridge adds the `myudp` transport to better handle network obstacles and traffic degradation conditions seen in large-scale Asian network environments.

### Quick start (Setup Wizard)
For new users, the simplest path is to download the project from GitHub, install it into a local Python virtual environment, and start the Setup Wizard.

1. Download the source from GitHub:

```bash
git clone https://github.com/ohnoohweh/briidge_lossy.git
cd briidge_lossy
```

If you do not use `git`, download the ZIP from `https://github.com/ohnoohweh/briidge_lossy`, extract it, and open a terminal in the extracted project directory.

2. Create and activate a local Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell, use:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

3. Install ObstacleBridge and its runtime dependencies:

```bash
python -m pip install -e .
```

4. Start ObstacleBridge for the first time:

```bash
python -m obstacle_bridge
```

5. Click the startup link printed in the console, for example `Open WebAdmin interface http://127.0.0.1:18080/`
6. Run the Setup Wizard from the Home tab
7. Choose Admin Web exposure (`local` or `global`) and optional credentials
8. Paste an invite token from your peer/server admin, or paste a configuration snippet for the initial setup
9. Review, finish, and let the runtime restart

If you start from a source checkout before installing dependencies, `python -m obstacle_bridge` detects missing runtime packages and asks whether it should run the editable install for you. The virtual-environment path above is still recommended on every platform because it keeps ObstacleBridge dependencies isolated from the rest of your system Python.

On first start, missing or empty default config is treated as a valid bootstrap state. The wizard can populate the runtime config from invite-token data or from a pasted configuration snippet and save a durable JSON config automatically.

In that empty-config bootstrap state, Admin Web binds to `127.0.0.1` by default. That is convenient for local installation, but it also means a fresh install on a remote VPS is not reachable from another machine until you intentionally change the Admin Web bind setting.

If you are installing on a VPS and need to reach WebAdmin remotely for the first setup, start it with an explicit global bind plus credentials, for example:

```bash
python -m obstacle_bridge --admin-web-bind 0.0.0.0 --admin-web-username admin --admin-web-password "change-me-now"
```

Use placeholder credentials only as a starting point. Replace them with deployment-specific values and apply the usual firewall or security-group restrictions for the exposed Admin Web port.

When startup can identify a more useful Admin Web entrypoint for the configured exposure mode, it prints additional clickable hints in the console so the user can reach WebAdmin with less manual work. This behavior is part of the default `python -m obstacle_bridge` startup flow and is covered by focused launcher unit tests in the repository.

Typical startup output is described generically like this:

```text
Open WebAdmin interface http://127.0.0.1:<admin-web-port>/
Open WebAdmin from local network http://<local-network-address>:<admin-web-port>/
Public WebAdmin candidate http://<public-address>:<admin-web-port>/ (requires inbound routing/firewall access)
Public DNS candidate http://<public-dns-name>:<admin-web-port>/ (if that name resolves externally)
```

The placeholders above describe the feature only. Project documentation should not publish any actual machine-local or public address discovered on a specific system.

### Invite-token onboarding flow
The wizard is designed for typical peer onboarding:

- Step 1: Welcome
- Step 2: Admin Web access scope and optional username/password
- Step 3: Invite token or configuration snippet paste/preview
- Step 4: Review
- Step 5: Apply + restart

The onboarding flow accepts either an invite token or a paste-ready configuration snippet for the initial setup. Both paths can carry transport and service-definition onboarding data (`own_servers`, `remote_servers`, secure-link mode/PSK envelope, peer endpoint settings, MyUDP/TCP/QUIC/WebSocket client transport options including WebSocket peer-address overrides and the selected existing client's bind/port, TUN routing, compression, admin web port, mux TCP backpressure knobs, and proxy-provider settings). Admin credentials are entered locally in the wizard and are not sourced from the invite token.

Invite-derived apply updates use the same grouped config shape as persisted runtime config, including grouped `TUN_routing` sections, so Python and Swift runtimes accept the same onboarding payload structure. On Linux native, the receiving configuration store seals an invited PSK with that machine's local identity when it persists the update; it does not reuse the sender's machine key.

### Manual/advanced startup (optional)
If you prefer file-based bootstrap from the command line, use JSON config files:

```bash
python -m obstacle_bridge --config bridge_server.json
python -m obstacle_bridge --config bridge_client.json
```

### iOS deployment note
The maintained iOS deployment path should be treated as iOS 15 or newer when you plan to distribute through TestFlight.

Lower deployment targets may still build locally in some environments, but they are not the supported TestFlight deployment path for this project.

### iOS full-tunnel test profile against a Fedora server
The current iOS packet-tunnel bring-up is intended to pair an iPhone client with a Linux server that can host the remote TUN endpoint and perform internet egress/NAT.

The maintained test profile uses:

- public server endpoint: `198.51.100.5:4433`
- inner TUN subnet: `192.168.105.0/30`
- iPhone TUN address: `192.168.105.1/30`
- Fedora `obtun1` address: `192.168.105.2/30`
- MTU: `1280`

The canonical sample in [ObstacleBridge.cfg](ObstacleBridge.cfg) already includes:

- an iOS-side TUN service `iOS FullTunnel`
- a Fedora-side remote TUN service `Fedora FullTunnel`
- listener lifecycle hooks that call [scripts/server-tun-hook.sh](scripts/server-tun-hook.sh) on the Linux server

Required Fedora-side settings before using that profile:

- replace `WAN_IF=eth0` in the TUN hook environment with the server's real outbound interface name
- ensure `iptables` is installed, because the hook enables IPv4 forwarding and adds NAT/FORWARD rules
- run ObstacleBridge with sufficient privilege to create `/dev/net/tun` devices and apply the hook's `ip`/`sysctl`/`iptables` changes

What the server hook does on `obtun1`:

- assigns `192.168.105.2/30`
- brings the interface up with MTU `1280`
- enables `net.ipv4.ip_forward=1`
- installs MASQUERADE/FORWARD rules for `192.168.105.0/30`

What the iPhone side does:

- iOS `NEPacketTunnelNetworkSettings` owns the full-route device traffic capture
- `TUN_routing.enabled_on_startup` controls the included route masks without stopping the Network Extension, packet processing, or TUN verification; enabling the extension restores those masks when startup tunneling is enabled
- the iOS foreground app presents native Network Extension and Network Tunneling controls; when the extension is inactive it replaces the embedded WebAdmin view with an enablement card, while an active extension and Safari use the same configured extension Admin API and shared page
- loopback remains excluded from the tunnel
- the iOS tunnel address is derived from the local `own_servers` TUN service hook env `lifecycle_hooks.listener.on_created.env.TUN_ADDR` when present
- for transition compatibility with older profiles, iOS can also infer its tunnel address from the matching remote TUN listener hook `PEER_ADDR`
- no shell hook is expected on iOS for the local TUN side; the hook env acts as tunnel-profile metadata for the native packet-tunnel configuration

If the public server IP changes, update at least these config fields together:

- `udp_session.udp_peer`
- `ws_session.ws_peer`
- any firewall or route-preservation rules that refer to the overlay peer

### Paste-ready configuration snippets
The JSON blocks in the setup examples below are intentionally formatted so they can be pasted directly into the Setup Wizard or Configuration import flow in WebAdmin.

Parsing rules for these samples:

- paste only the JSON content from the code block
- each sample is a strict JSON object with runtime config keys at the top level
- no comments, no trailing commas, and no Markdown markers belong in the pasted text
- if a sample later includes `own_servers` or `remote_servers`, keep those nested objects exactly as shown
- the transport samples intentionally omit unrelated `admin_web*` and `log*` settings so the examples stay focused on function; configure WebAdmin exposure, credentials, and logging separately in the Setup Wizard or Configuration tab

Use the sample that best matches your role and transport, then adjust host names, ports, bindings, credentials, and service definitions for your environment.

### 1) NAS behind outbound-only internet, reached through a public server
This setup fits a NAS or home server that can make outgoing connections but cannot accept incoming internet traffic directly.

Assumptions:

- a public VPS or similar reachable listener host is available
- the NAS can open outbound connections to that listener
- Python and the required runtime dependencies are available on both sides
- the services you want to expose actually exist on the NAS and are reachable locally

Use a small VPS listener config first, then finish the published service mapping in WebAdmin:

Issue before ObstacleBridge:

![NAS issue example](docs/refered_docs/NAS_Issue.svg)

Solution with a public ObstacleBridge server:

![NAS solution example](docs/refered_docs/NAS_solution.svg)

**Paste-ready sample: Public VPS server (`myudp`)**
```json
{
  "overlay_transport": "myudp",
  "udp_bind": "::",
  "udp_own_port": 4443
}
```

**Paste-ready sample: NAS peer client (`myudp`)**
```json
{
  "overlay_transport": "myudp",
  "udp_peer": "bridge.example.com",
  "udp_peer_port": 4443,
  "udp_own_port": 0
}
```

Then use WebAdmin to add the service exposure you want, for example:

- VPS listener publishes NAS SSH as TCP `18022 -> 127.0.0.1:22`
- VPS listener publishes NAS HTTP/HTTPS as TCP `80` and `443`
- NAS peer publishes its admin UI back to the VPS on a separate TCP port such as `18081`

### 2) WireGuard bridge through inspected internet access
This fits environments where raw VPN UDP is blocked or degraded, but HTTP(S)-shaped traffic still survives.

Assumptions:

- the surrounding network still permits the chosen fallback transport, for example WebSocket
- both sides can run ObstacleBridge with the required dependencies
- the local WireGuard or UDP OpenVPN service already exists and listens on the configured endpoint

Start with a WebSocket-based config and then use WebAdmin to define the local UDP service recreation:

Issue before ObstacleBridge:

![Client issue example](docs/refered_docs/Client_issue.svg)

Solution with an ObstacleBridge WebSocket bridge:

![Client solution example](docs/refered_docs/Client_solution.svg)

**Paste-ready sample: Public bridge server (`ws`)**
```json
{
  "overlay_transport": "ws",
  "ws_bind": "0.0.0.0",
  "ws_own_port": 443
}
```

**Paste-ready sample: Restricted-side peer client (`ws`)**
```json
{
  "overlay_transport": "ws",
  "ws_peer": "ohnoohweh.synology.me",
  "ws_peer_addresses": ["203.0.113.20", "2001:db8::20"],
  "ws_peer_port": 443,
  "ws_tls": true,
  "ws_own_port": 0
}
```

`ws_peer_addresses` is optional. When it contains addresses, every entry
must be an IPv4 or IPv6 literal. ObstacleBridge tries those addresses directly
without resolving `ws_peer`, while retaining `ws_peer` as the WebSocket URL host,
HTTP `Host`, TLS SNI name, and certificate-verification name. The equivalent CLI
form is `--ws-peer-addresses 203.0.113.20 2001:db8::20`; Python and the native
iOS/macOS runtime use the same `list[str]` configuration shape. If the field is
omitted or an empty list, ObstacleBridge resolves `ws_peer` through DNS exactly
as before. Comma-delimited legacy input is normalized to the same list shape.

Then use WebAdmin to add an `own_servers` entry that recreates the local WireGuard or UDP OpenVPN endpoint, for example:

```json
{
  "listen": {
    "protocol": "udp",
    "bind": "127.0.0.1",
    "port": 16666
  },
  "target": {
    "protocol": "udp",
    "host": "127.0.0.1",
    "port": 16666
  }
}
```

### 3) WireGuard bridge for high-loss obstacle conditions
This fits paths where UDP still passes, but loss and retransmission pressure make conventional transports perform badly.

Assumptions:

- the network still passes enough UDP for `myudp` to operate
- both peers can run the selected config and local UDP service recreation
- the local VPN endpoint or other UDP application already exists on the configured address and port

Start with `myudp` in the config file and use WebAdmin to finish the local service mapping:

Issue before ObstacleBridge:

![Client2 issue example](docs/refered_docs/Client2_issue.svg)

Solution with an ObstacleBridge `myudp` bridge:

![Client2 solution example](docs/refered_docs/Client2_solution.svg)

**Paste-ready sample: Public bridge server (`myudp`)**
```json
{
  "overlay_transport": "myudp",
  "udp_bind": "0.0.0.0",
  "udp_own_port": 4433
}
```

**Paste-ready sample: Restricted-side peer client (`myudp`)**
```json
{
  "overlay_transport": "myudp",
  "udp_peer": "bridge.example.com",
  "udp_peer_port": 4433,
  "udp_own_port": 0
}
```

Then use WebAdmin to add the same local UDP recreation for WireGuard or UDP OpenVPN, usually on `127.0.0.1:16666`.

### 4) Peer client with both inspected-path and high-loss-path transports
If you want one peer config that can use both WebSocket and `myudp`, keep the bootstrap config simple and tune the rest in WebAdmin. The sample below is also paste-ready as a single JSON object:

Assumptions:

- both transport paths are meaningful in the target environment
- the listener side is configured to accept the selected transports
- the client environment can use the required runtime dependencies for both overlay modes

```json
{
  "overlay_transport": "ws,myudp",
  "ws_peer": "bridge.example.com",
  "ws_peer_port": 443,
  "ws_own_port": 0,
  "udp_peer": "bridge.example.com",
  "udp_peer_port": 4433,
  "udp_own_port": 0
}
```

Then use WebAdmin to define:

- the local UDP service recreation such as WireGuard on `127.0.0.1:16666`
- any additional published TCP or UDP services
- authentication, log policy, and instance naming

Using config files plus WebAdmin makes these multi-transport setups much easier to review and maintain than long shell commands with many inline options.

### 5) TUN interface example (Linux and Windows)

A TUN device is a virtual Layer 3 network interface. It is useful when you want to tunnel complete IP traffic between two hosts or sites instead of exposing only individual TCP or UDP ports. In practice, that means you can use ObstacleBridge to carry routed subnet traffic in the same general way that tools such as WireGuard or OpenVPN carry virtual network traffic.

ChannelMux can expose a local TUN interface as a muxed packet service. For import into the wizard, use top-level runtime config snippets such as the following.

**Paste-ready sample: Peer server (`myudp` listener)**

```json
{
  "overlay_transport": "myudp",
  "udp_bind": "0.0.0.0",
  "udp_own_port": 4443
}
```

**Paste-ready sample: Peer client (`myudp` with local and remote TUN interfaces)**

```json
{
  "overlay_transport": "myudp",
  "udp_peer": "bridge.example.com",
  "udp_peer_port": 4443,
  "udp_own_port": 0,
  "TUN_routing": {
    "tunnel_address": "10.20.0.1",
    "tunnel_prefix": 30,
    "tunnel_gateway": "10.20.0.2",
    "included_routes": ["10.20.0.0/30"],
    "excluded_routes": ["127.0.0.0/8"],
    "dns_servers": ["1.1.1.1", "8.8.8.8"],
    "mtu": 1400
  },
  "own_servers": [
    {
      "name": "site-a-tun-local",
      "listen": {
        "protocol": "tun",
        "ifname": "obtun0"
      },
      "target": {
        "protocol": "tun",
        "ifname": "obtun1"
      }
    }
  ],
  "remote_servers": [
    {
      "name": "site-a-tun-remote",
      "listen": {
        "protocol": "tun",
        "ifname": "obtun1"
      },
      "target": {
        "protocol": "tun",
        "ifname": "obtun0"
      }
    }
  ]
}
```

Interpretation:

- `own_servers[0].listen.ifname` is the interface created on the peer-client side
- `own_servers[0].target.ifname` is the interface name the peer-client expects on the remote side
- `remote_servers[0].listen.ifname` is the interface created on the peer-server side
- `remote_servers[0].target.ifname` mirrors the peer-client side so both tunnel ends describe the same routed pair
- `TUN_routing` is the shared source for the tunnel MTU, address/gateway, DNS, included/excluded routes, and generated hook environment. A TUN service may still set a service-level `mtu` when it intentionally needs an override, but ordinary configs should inherit `TUN_routing.mtu`.

The listener/server snippet stays transport-focused because listener mode does not use local `own_servers` editing the same way a peer client does. The client snippet above carries both the local TUN service and the remote TUN request in one importable JSON document.

The internal local-TUN ChannelMux service uses reserved service ID `0`; Core codec
facades preserve that valid identifier when emitting its `OPEN` record.

Linux (native) notes

- Linux uses `/dev/net/tun` and the standard Python library.
- The process needs permission to create and configure TUN devices; ObstacleBridge creates the interface and applies the MTU from `TUN_routing.mtu` unless the TUN service explicitly overrides it. When a local `tun` service is configured from an unprivileged Linux session, `python -m obstacle_bridge` now relaunches itself through `sudo`, preserves the runtime Python environment markers it needs, and warns before `sudo` asks for a password. Address, route, DNS, and firewall setup is normally handled by lifecycle hooks using environment generated from `TUN_routing`.

Example Linux IP assignment (run as root):

```bash
sudo ip addr add 10.20.0.1/30 dev obtun0
sudo ip link set obtun0 up
```

For repeatable site-to-site setup, prefer lifecycle hooks over manual one-off commands. The hook examples later in this README show how to use the repo-provided Linux scripts [scripts/client-tun-hook.sh](scripts/client-tun-hook.sh) and [scripts/server-tun-hook.sh](scripts/server-tun-hook.sh) to assign tunnel addresses, bring interfaces up, preserve the overlay route, adjust the default route, configure DNS, enable forwarding/NAT, and remove rules idempotently on disconnect.

Windows (WinTun) notes — tested path

- ObstacleBridge uses a WinTun adapter on Windows. This requires the Wintun driver (tested with Wintun 0.14.1 from https://www.wintun.net/).
- Administrative privileges are required to install the Wintun driver and to create or configure virtual interfaces.
- When a local `tun` service is configured and the process starts from a regular user session, `python -m obstacle_bridge` now asks Windows for UAC elevation and relaunches the same Python runtime path so WinTun adapter creation can proceed without a separate manual restart. The relaunch carries the per-process `WINTUN_DIR` setting forward explicitly, so a user-scoped WinTun DLL location can still be used after elevation.
- The default and tested Windows runtime path in this repository is direct ctypes binding to `wintun.dll`.

How to use a downloaded Wintun folder with this project

- Download and extract the Wintun release from https://www.wintun.net/ and install the driver per the Wintun instructions.
- Point ObstacleBridge to the folder that contains the desired `wintun.dll` by setting the `WINTUN_DIR` environment variable to the folder containing the DLL, or to a parent folder that contains `bin\\amd64` or `bin\\x86` subfolders.

Expected Wintun release layout

- Official Wintun releases include a small layout such as:
  - `bin\<arch>\wintun.dll` (for example `bin\amd64\wintun.dll` or `bin\x86\wintun.dll`)
  - `include\wintun.h`
  - `LICENSE.txt`, `README.md`, and similar release files

- ObstacleBridge autodetects the DLL and prefers the file under `bin\<arch>\wintun.dll` that matches the running Python process architecture (64-bit Python -> `amd64` or `x64`, 32-bit Python -> `x86`). If `WINTUN_DIR` points at the top-level extracted folder, the code looks inside its `bin` subfolders for the matching architecture. To force a particular DLL, set `WINTUN_DIR` to the exact folder that contains `wintun.dll`, for example `...\bin\amd64`.

PowerShell examples (set permanently for the current user):

```powershell
# If your DLL is in a top-level folder containing the DLL directly:
setx WINTUN_DIR "C:\\Program Files\\Wintun"

# Or point to the specific architecture subfolder (preferred to force x64 vs x86):
setx WINTUN_DIR "C:\\path\\to\\wintun\\bin\\amd64"
```

Notes on selecting the correct DLL

- Match the DLL architecture to the running Python process: use an `amd64` (x64) DLL with 64-bit Python, or `x86` (32-bit) DLL with 32-bit Python. To check Python bitness run:

```powershell
python -c "import struct; print(struct.calcsize('P')*8)"  # prints 64 or 32
```

- ObstacleBridge will attempt to autodetect and load `wintun.dll` from:
  - the folder specified by `WINTUN_DIR` (if set)
  - common Program Files locations (`C:\\Program Files\\Wintun` or `C:\\Program Files (x86)\\Wintun`)
  - `System32` or `SysWOW64`
  - the current working directory

- If autodetection loads the wrong architecture or the wrong DLL, set `WINTUN_DIR` to the specific folder that holds the desired `wintun.dll`, for example `...\\bin\\amd64`, and restart the process.

Running example (PowerShell; a regular user session should trigger a UAC prompt when local TUN services are configured):

```powershell
$env:WINTUN_DIR = 'C:\\path\\to\\wintun\\bin\\amd64'  # or setx as shown above
python -u scripts\\wintun_example.py --duration 5
```

What `scripts/wintun_example.py` does

- loads `wintun.dll` through the same direct ctypes path used by the default Windows runtime
- creates a temporary Wintun adapter
- starts a packet session on that adapter
- sends one small test packet into the adapter
- polls briefly for received packets
- closes the session and adapter again

What to expect on success

- `Loaded wintun.dll from ...`
- `Creating adapter: ...`
- `Adapter handle: ...`
- `Session started`
- `Sent test packet`
- `Session ended`
- `Adapter closed`

- depending on the Windows network stack behavior on that machine, one or more `Received packet size=...` lines may also appear during the polling window

What failures usually mean

- `Unable to load wintun.dll`: `WINTUN_DIR` points to the wrong folder, the DLL is missing, or the DLL architecture does not match the Python process
- `WintunCreateAdapter failed`: the process is not elevated, the driver is not installed correctly, or Windows rejected adapter creation
- `WintunStartSession failed`: adapter creation succeeded, but the packet session could not be started; this usually points to a driver or runtime state problem on the host

Runtime behavior and caveats

- The default runtime path on Windows binds directly to `wintun.dll` using ctypes.
- The ctypes path requires only `wintun.dll` and the driver; no project-specific files need to be added to the downloaded Wintun folder for runtime use.
- Creating adapters and manipulating virtual interfaces requires Administrator privileges. ObstacleBridge requests UAC elevation automatically for local WinTun-backed `tun` services, but the elevation prompt still needs to be approved and a usable WinTun installation still needs to be present.

## Entry points
- runtime launcher: `python -m obstacle_bridge`
- direct bridge CLI help: `python -m obstacle_bridge.bridge --help`

If your configuration includes any `tun,...` service entries, start ObstacleBridge with elevated operating-system privileges. On Linux and macOS, `python -m obstacle_bridge` now warns before relaunching itself through `sudo` for local desktop TUN startup when needed. On Windows that means a usable WinTun installation and either an Administrator session or approval of the automatic UAC relaunch.

The runtime config surface reserves a `tun_execution` section for helper-backed TUN privilege splitting. Its concise configuration keys (`mode`, `helper_backend`, `helper_socket`, `helper_apply_network`, and `helper_log_level`) are equivalent to the CLI destination names. Helper mode starts an authenticated local helper control plane, reports helper state through runtime snapshots, applies network state only when enabled, and keeps live bridge-owned helper launch records during concurrent startup; the normal desktop inline backend remains the default path.

## Configuration

`debug_logging.log_file`, `ws_session.ws_peer`, and `proxy_provider.proxy_provider_worker_native_executable` accept a string or `null`. A null log file disables file logging; null peer and worker-path values leave those optional client targets unconfigured. Component logging settings such as `log_TUN_routing`, `log_admin_web`, `log_channel_mux`, and `log_compress_layer` are independent level settings, not global overrides. They default to `WARNING`, and an absent or invalid persisted value is normalized to that default. `log_udp_target` and `log_admin_udp_target` remain endpoint fields: a historic level placeholder such as `CRITICAL` is normalized to an inactive sink rather than parsed as a host. Supervised peer workers receive their parent component levels, so an explicit parent `log_runner: INFO` is retained in the child.

### Best practice for editing parameters

Prefer WebAdmin for routine parameter editing once the process is reachable. It reduces command-line mistakes, keeps related settings visible in one place, and is the most practical way to review exposure, transport, and security options together before saving them.

Saved runtime configuration contains only registered settings grouped by their component. JSON configuration therefore uses top-level sections such as `runner`, `udp_session`, `admin_web`, and `secure_link`; unsectioned root options are ignored. Unregistered data is not retained when WebAdmin or the CLI writes the configuration file. When an older saved file lacks a known setting or contains JSON `null`, the runtime uses that setting's current typed default; effective Admin configuration never represents a known setting as `null`.

![WebAdmin Config Editor](docs/refered_docs/WebAdmin%20ConfigEditor.png)

The CLI remains useful for bootstrap situations, automation, and remote-first setup on systems such as VPS installations where you may need to expose Admin Web intentionally before the configuration editor is reachable.

## CLI parameter reference
The tables below are generated from the current parser registrations in `bridge.py`, so the defaults and descriptions match the live code.
### UDP overlay
| Option(s) | Default | Description |
|---|---:|---|
| `--udp-bind` | `::` | overlay bind address (IPv4 '0.0.0.0' or IPv6 '::') |
| `--udp-own-port` | `4433` | UDP overlay own port |
| `--udp-peer` | `None` | peer IP/FQDN (IPv4 or IPv6 literal; IPv6 may be in [brackets]) |
| `--udp-peer-port` | `443` | peer overlay port |
| `--udp-peer-idle-timeout-s` | `30.0` | Seconds without a received UDP datagram before client socket recreation or peer-candidate advance; values below two 2-second idle-probe intervals clamp to 4 seconds. |
| `--peer-resolve-family` | `prefer-ipv6` | Peer name resolution policy: prefer IPv6 then IPv4, IPv4 only, or IPv6 only. |
| `--max-inflight` | `32767` | max DATA frames allowed in flight (1..32767). Excess frames are queued. |

### WebSocket overlay
| Option(s) | Default | Description |
|---|---:|---|
| `--ws-path` | `/` | WebSocket HTTP path (default /) |
| `--ws-bind` | `::` | WS overlay bind address. `::` intentionally listens on all interfaces with dual-stack IPv6 plus IPv4-mapped clients where supported; bind a specific address to restrict exposure. `0.0.0.0` is IPv4-only all-interface bind. |
| `--ws-own-port` | `8080` | WS overlay own port |
| `--ws-peer` | `None` | WS peer IP/FQDN; comma-separated IPv4/IPv6 alternatives are accepted |
| `--ws-peer-port` | `8080` | WS peer overlay port |
| `--ws-subprotocol` | `None` | Optional WebSocket subprotocol (e.g. mux2) |
| `--ws-tls` | `False` | Use TLS (wss://). Provide cert/key via your deployment. |
| `--ws-max-size` | `65535` | Advertised WebSocket message-size target for peer sending and listener admission (default 65535). Peer clients keep an unlimited receive-side compatibility path, warning about larger inbound messages rather than disconnecting solely on this target. |
| `--ws-payload-mode` | `binary` | WebSocket payload transfer mode: raw binary frames (default), grouped `semi-text-shape` text frames, base64 text frames, or JSON text frames with the base64 payload in the data field. |
| `--ws-static-dir` | `./web` | Directory to serve as a static web root on the WS port (default ./web). Set to '' to disable. |
| `--ws-send-timeout` | `3.0` | Seconds to wait for a WebSocket frame send before forcing reconnect (default 3.0). |
| `--ws-tcp-user-timeout-ms` | `10000` | TCP_USER_TIMEOUT in milliseconds for WebSocket sockets (default 10000, 0 disables). |
| `--ws-reconnect-grace` | `3.0` | Seconds to wait before reporting DISCONNECTED after WS transport loss (default 3.0). |
| `--ws-proxy-mode` | platform default | WebSocket peer-client proxy mode: `off`, `env`, `manual`, or `system` (Windows). |
| `--ws-proxy-host` | `` | Manual proxy authority for `--ws-proxy-mode manual`; may include percent-encoded `user:password@`. |
| `--ws-proxy-port` | `8080` | Manual WebSocket proxy port for `--ws-proxy-mode manual` (Windows only). |
| `--ws-proxy-auth` | `none` | WebSocket proxy auth mode: `none` or `negotiate` (Windows only). |

WebSocket proxy tunneling is scoped to peer-client WebSocket connections:

- Linux/POSIX uses `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` by default; Windows uses system proxy policy.
- Manual endpoint selection and HTTP `CONNECT` work for both WS and WSS.
- User-info in a proxy URL is sent as HTTP Basic authorization only during CONNECT and is not shown in runtime status.

Current direct WebSocket peer-client bootstrap also performs a separate `GET /` preflight on a separate TCP connection before the later WebSocket upgrade attempt. That preflight must return `200 OK`, the client downloads the full response body before continuing, and the later WebSocket upgrade is refused when the preflight status is not `200`. The proxy-tunneled path skips this preflight.

When `--ws-peer` contains comma-separated IPv4/IPv6 alternatives, the client resolves the configured list first and uses the selected candidate for the websocket URL authority, PAC/system-proxy lookup, proxy CONNECT target, and direct preflight host header. This avoids passing the raw comma-separated list to Windows proxy discovery or HTTP bootstrap code.

Current websocket payload forms:

- `binary`: raw overlay wire bytes in websocket binary frames
- `semi-text-shape`: grouped 6-bit text symbols using `A-Z`, `a-z`, `0-9`, `-`, and `+`, with whitespace between runs of up to 8 symbols
- `base64`: one base64 text frame per overlay payload
- `json-base64`: compact JSON text with the base64 payload in the `data` field
- optional `Negotiate` proxy authentication using the current Windows logon context

### TCP overlay
| Option(s) | Default | Description |
|---|---:|---|
| `--tcp-bp-wbuf-threshold` | `131072` | TCP overlay: write() buffer size threshold in bytes to signal drain (default 131072). |
| `--tcp-bind` | `::` | TCP overlay bind address |
| `--tcp-own-port` | `8081` | TCP overlay own port |
| `--tcp-peer` | `None` | TCP peer IP/FQDN |
| `--tcp-peer-port` | `8081` | TCP peer overlay port |
| `--tcp-bp-latency-ms` | `300` | TCP overlay: if > 0, trigger drain after this latency (ms) whenever pending bytes exist. |
| `--tcp-bp-poll-interval-ms` | `50` | TCP overlay: polling interval for time-based backpressure checks (ms; default 50). |

### QUIC overlay
| Option(s) | Default | Description |
|---|---:|---|
| `--quic-alpn` | `hq-29` | ALPN protocol ID (default hq-29) |
| `--quic-bind` | `::` | QUIC overlay bind address |
| `--quic-own-port` | `443` | QUIC overlay own port |
| `--quic-peer` | `None` | QUIC peer IP/FQDN |
| `--quic-peer-port` | `443` | QUIC peer overlay port |
| `--quic-cert` | `None` | Server certificate file (PEM) |
| `--quic-key` | `None` | Server private key file (PEM) |

myUDP missed-list recovery is drained in bounded batches with one shared timer-turn budget: its unconfirmed lane excludes peer-reported losses, reserving capacity for fresh SecureLink rekey/control frames. A locally accepted TCP service can retain its OPEN through a transient protected-overlay recovery interval.

TCP, WebSocket, and QUIC peer clients retain a stable resume token across a brief lower-transport outage. Python myUDP retains its reliable UDP session across an Admin-triggered delivery epoch. A shared delivery fence above compression and optional SecureLink is enabled for every lower transport, including myUDP; it retains plaintext records and resumes only from the peer-confirmed watermark, so active multiplexed TCP streams continue without stale ciphertext or acknowledged-frame replay. The fence reserves its 14-byte envelope before ChannelMux sizes a stream record, keeping Python and Swift myUDP payloads within their shared 65,535-byte limit. myUDP retains its reliable datagram acknowledgements below that fence, while its Linux Swift/Python reference qualification also exchanges the fence PING/PONG and fenced DATA records. Peer-address discovery is a SecureLink-protected application exchange below the fence: its wrapper remains outside compression and SecureLink, forwards the lower stream-record budget unchanged, and uses the decoded authenticated path for its request and reply before normal fence or ChannelMux records; accepted native listener peers retain their accepted endpoint through authenticated-session handoff, decrypt that control, and protect their reflected reply. Shared Swift Core emits the post-authentication peer-address and fence bootstrap once; macOS, iOS, and Linux transport owners only send the returned frames. Python SecureLink listeners preserve these peer-address records byte-for-byte and route them to their authenticated peer before any ChannelMux channel rewrite. Listener probes are routed directly to their admitted peer before ChannelMux sees them, and a SecureLink server emits its encrypted handshake acknowledgement before it publishes readiness that can send the first fence probe. A SecureLink rekey completes before the new-key fence records are released. On a listener, a fence-hidden ChannelMux OPEN is still attributed to its authenticated peer by the ChannelMux ownership ledger, so peer metadata keeps the correct live TCP/UDP/TUN counts after a myUDP source-tuple migration. The Python myUDP qualification sends a deterministic 4 KiB record immediately before this epoch and proves the same TCP service socket receives it byte-exactly after reauthentication. Portable Python/Swift parity plans intentionally omit the per-runtime token while validating the same transport behavior; stopping a native runtime also withdraws its authenticated local services.
| `--quic-insecure` | `False` | Client: disable certificate verification (TEST ONLY) |
| `--quic-max-size` | `65535` | Maximum app message size accepted/sent (default 65535). |

### Channel mux
| Option(s) | Default | Description |
|---|---:|---|
| `--own-servers` | `None` | Service catalog for client mode. Define `own_servers` as structured JSON service objects with `listen` and `target` blocks. Python listeners ignore an ordinary catalog, and the shared Linux myUDP listener rejects it, because no target peer is selected; server-owned shared TUN is the separately specified exception. |
| `--remote-servers` | `None` | Service catalog applied on the connected overlay peer in client mode. Define `remote_servers` as structured JSON service objects with `listen` and `target` blocks. A multiplexing listener can broadcast the same catalog independently to authenticated children only with `--channel-mux-listener-publish-remote-services`. |
| `--channel-mux-listener-publish-remote-services` | `False` | Explicitly broadcast the listener's `remote_servers` catalog to each authenticated child. This is not a selected-peer `own_servers` mechanism. |
| `--channel-mux-egress` | `{"mode":"system"}` | JSON target-side egress policy object for ChannelMux client dials. System mode uses WinHTTP/PAC on Windows and `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` on Linux/POSIX for TCP target connections. UDP targets remain direct because HTTP CONNECT-style proxies are not UDP relays. |
| `--mux-tcp-bp-threshold` | `1` | Mux TCP: size threshold (bytes) to trigger drain() (default 1). |
| `--mux-tcp-bp-latency-ms` | `300` | Mux TCP: if > 0, drain writers after this ms when bytes pending. |
| `--mux-tcp-bp-poll-interval-ms` | `50` | Mux TCP: polling interval for time-based backpressure (ms). |
| `--mux-tcp-connect-timeout-s` | `60` | Mux TCP: local target connection timeout in seconds. `0` disables it. |
| `--mux-tcp-read-timeout-s` | `0` | Mux TCP: maximum time between reads from a local TCP endpoint. Disabled by default; set a positive value only when an appropriate deployment-specific bound is known. |
| `--mux-tcp-send-timeout-s` | `0` | Mux TCP: maximum time a local TCP write may remain blocked in `drain()`. Disabled by default; set a positive value only when an appropriate deployment-specific bound is known. |

On a shared listener, a TCP ChannelMux wire channel belongs to the authenticated
peer that opened it. The Python runtime keeps that peer identity in its local
socket ownership while returning replies with the peer's original channel ID,
so one reconnecting client cannot collide with another active client's reused
channel number.

For service-state mistakes, ChannelMux returns compact feedback instead of
silently buffering stray payload: DATA received before OPEN or after CLOSE is
rejected with a WARNING log, and the sender retires its corresponding local
channel.

#### Reverse service publishing with `--remote-servers`

`--remote-servers` lets one peer ask the connected peer to expose listeners and bridge them to peer-local targets.

```bash
--remote-servers "udp,16666,0.0.0.0,udp,127.0.0.1,16666 tcp,3128,0.0.0.0,tcp,127.0.0.1,3128"
```

Expected behavior:

- On connected peer: bind UDP listener on `0.0.0.0:16666`, and connect forwarded UDP channel to `127.0.0.1:16666`.
- On connected peer: bind TCP listener on `0.0.0.0:3128`, and connect forwarded TCP channel to `127.0.0.1:3128`.
- Initiating peer sends a dedicated mux control command after overlay connection so the remote side can install or refresh the requested service catalog.

#### Advanced service lifecycle hooks
This is an expert feature and is intentionally documented with the ChannelMux service catalogs, because hooks belong to structured `own_servers` and `remote_servers` entries.

Service definitions can include optional `lifecycle_hooks` commands.

Hook execution model:

- hooks use `argv` arrays (no implicit shell)
- each hook can define one shared `argv` list or OS-specific command lists (`linux`, `windows`, `darwin`, optional `default`)
- optional `timeout_ms` and `env` values are supported
- listener-side events are `on_created`, `on_channel_connected`, `on_channel_closed`, and `on_stopped`; `on_stopped` is awaited before the listener service is closed during overlay disconnect, peer disconnect, catalog replacement, or process shutdown
- client-side channel events are `before_connect`, `on_connected`, and `after_closed`
- placeholders are expanded from service/channel context (`{service_id}`, `{service_name}`, `{protocol}`, `{channel_id}`, `{ifname}`, `{target_host}`, `{target_port}`, `{listen_port}`, `{event}`, `{role}`, `{catalog}`, `{peer_id}`, `{overlay_transport}`, `{overlay_peer_name}`, `{overlay_peer_host}`, `{overlay_peer_port}`)
- every hook environment also receives `OB_OVERLAY_TRANSPORT`, `OB_OVERLAY_PEER_NAME`, `OB_OVERLAY_PEER_HOST`, and `OB_OVERLAY_PEER_PORT` so scripts can preserve the overlay route without duplicating the peer IP in hook config

Full-tunnel TUN lifecycle hook example for Linux. The repo’s lifecycle hooks are a good fit for this because hook entries can stay simple while small scripts do the idempotent setup and teardown. Hooks use argv arrays with no implicit shell, so multi-step network setup should live in scripts instead of raw one-liners.

The examples below use repo-local script paths (`./scripts/...`) for development. A relative hook path is resolved on the machine that executes the hook, relative to that machine's loaded config file directory. For production, copy these scripts to a root-owned location such as `/usr/local/libexec/obbridge/`, make them executable, and update the `argv` paths accordingly.

What the scripts automate:

- Server: assign `10.20.0.2/30` to `obtun1`, bring the interface up, enable IPv4 forwarding, add forwarding rules between `obtun1` and `eth0`, add NAT for `10.20.0.0/30`, optionally add TCP MSS clamping, and clean those rules up on disconnect.
- Client: assign `10.20.0.1/30` to `obtun0`, bring the interface up, auto-detect or preserve the route to the overlay server public IP outside the tunnel, preserve excluded local subnets on their original interfaces when full-tunnel routes are installed, replace the default route via `10.20.0.2 dev obtun0`, set tunnel DNS, and restore the previous default route on disconnect.
- TUN routing environment: the runtime generates `MTU`, `TUN_ADDR`, `TUN_GW`, `TUN_ADDR6`, `TUN_GW6`, `PEER_ADDR`, `PEER_ADDR6`, `TUN_SUBNET`, `TUN_SUBNET6`, `DNS1`, `DNS2`, `INCLUDED_ROUTES`, `EXCLUDED_ROUTES`, `ENABLE_TCPMSS`, and optional tcpdump variables from the top-level `TUN_routing` section. Hook-level `env` should be reserved for machine-local values such as `WAN_IF` or deliberate per-event overrides.
- Client environment: the client hook script auto-detects the original default gateway/interface and reads the resolved overlay peer address from `OB_OVERLAY_PEER_HOST`, so the hook config usually does not need explicit underlay values.
- Dual-stack note: Linux and Darwin route exclusion helpers also filter IPv4-mapped IPv6 loopback or host forms such as `::ffff:127.0.0.1/128` so listener self-reachability exclusions do not get duplicated across families.

Single peer-client config assumptions:

- Client TUN interface: `obtun0`
- Server TUN interface: `obtun1`
- Client tunnel address from `TUN_routing`: `192.168.105.1/30`
- Server tunnel gateway from `TUN_routing`: `192.168.105.2`
- Client IPv6 tunnel address from `TUN_routing`: `fd20:105::1/126`
- Server IPv6 tunnel gateway from `TUN_routing`: `fd20:105::2`
- Server WAN interface: `eth0`
- DNS servers from `TUN_routing`: `1.1.1.1` and `8.8.8.8`

Combined peer-client config fragment:

```json
{
  "TUN_routing": {
    "tunnel_address": "192.168.105.1",
    "tunnel_prefix": 30,
    "tunnel_gateway": "192.168.105.2",
    "tunnel_address6": "fd20:105::1",
    "tunnel_prefix6": 126,
    "tunnel_gateway6": "fd20:105::2",
    "included_routes": ["0.0.0.0/0"],
    "excluded_routes": ["127.0.0.0/8"],
    "included_routes6": ["::/0"],
    "excluded_routes6": ["::1/128"],
    "dns_servers": ["1.1.1.1", "8.8.8.8"],
    "mtu": 1400,
    "enable_tcpmss": true
  },
  "own_servers": [
    {
      "name": "site-a-tun-local",
      "listen": {
        "protocol": "tun",
        "ifname": "obtun0"
      },
      "target": {
        "protocol": "tun",
        "ifname": "obtun1"
      },
      "lifecycle_hooks": {
        "listener": {
          "on_created": {
            "argv": {
              "linux": ["./scripts/client-tun-hook.sh", "up", "{ifname}"]
            },
            "timeout_ms": 15000
          },
          "on_channel_connected": {
            "argv": {
              "linux": ["./scripts/client-tun-hook.sh", "up", "{ifname}"]
            },
            "timeout_ms": 15000
          },
          "on_stopped": {
            "argv": {
              "linux": ["./scripts/client-tun-hook.sh", "down", "{ifname}"]
            },
            "timeout_ms": 15000
          }
        }
      }
    }
  ],
  "remote_servers": [
    {
      "name": "site-b-tun-remote",
      "listen": {
        "protocol": "tun",
        "ifname": "obtun1"
      },
      "target": {
        "protocol": "tun",
        "ifname": "obtun0"
      },
      "lifecycle_hooks": {
        "listener": {
          "on_created": {
            "argv": {
              "linux": ["./scripts/server-tun-hook.sh", "up", "{ifname}"]
            },
            "env": {
              "WAN_IF": "eth0"
            },
            "timeout_ms": 15000
          },
          "on_channel_connected": {
            "argv": {
              "linux": ["./scripts/server-tun-hook.sh", "up", "{ifname}"]
            },
            "env": {
              "WAN_IF": "eth0"
            },
            "timeout_ms": 15000
          },
          "on_stopped": {
            "argv": {
              "linux": ["./scripts/server-tun-hook.sh", "down", "{ifname}"]
            },
            "env": {
              "WAN_IF": "eth0"
            },
            "timeout_ms": 15000
          }
        }
      }
    }
  ]
}
```

In this combined form, the peer client defines both ends. The local `own_servers` hook runs on the peer client and configures `obtun0`. The `remote_servers` entry is sent to the connected peer server; its `listener` hooks run on that peer server and configure `obtun1`.

#### Adding a second peer client to the same peer server

A second peer can also use the same peer server as an Internet-exit TUN gateway, but it must not reuse the first peer's tunnel interface names or tunnel subnets on the peer server. Treat each client-to-server TUN as a separate point-to-point link:

| Link | Client interface | Server interface | IPv4 client | IPv4 server | IPv6 client | IPv6 server |
|---|---|---|---|---|---|---|
| Peer client A | `obtun0` | `obtun1` | `192.168.105.1/30` | `192.168.105.2/30` | `fd20:105::1/126` | `fd20:105::2/126` |
| Peer client B | `obtun0` | `obtun2` | `192.168.105.5/30` | `192.168.105.6/30` | `fd20:105::5/126` | `fd20:105::6/126` |

For the second peer client, keep the client-side `own_servers` hook shape the same, but give that peer its own `TUN_routing` values:

```json
{
  "TUN_routing": {
    "tunnel_address": "192.168.105.5",
    "tunnel_prefix": 30,
    "tunnel_gateway": "192.168.105.6",
    "tunnel_address6": "fd20:105::5",
    "tunnel_prefix6": 126,
    "tunnel_gateway6": "fd20:105::6",
    "included_routes": ["0.0.0.0/0"],
    "excluded_routes": ["127.0.0.0/8"],
    "included_routes6": ["::/0"],
    "excluded_routes6": ["::1/128"],
    "dns_servers": ["1.1.1.1", "8.8.8.8"],
    "mtu": 1400,
    "enable_tcpmss": true
  }
}
```

Also change the second peer client's `remote_servers` TUN listener to use a different server-side interface. The server-side hook receives the corresponding peer/server addresses and subnets from the same `TUN_routing` block; only `WAN_IF` remains as a server-local hook environment value for the provided NAT script:

```json
{
  "name": "site-b-tun-remote-client-b",
  "listen": {
    "protocol": "tun",
    "ifname": "obtun2"
  },
  "target": {
    "protocol": "tun",
    "ifname": "obtun0"
  },
  "lifecycle_hooks": {
    "listener": {
      "on_created": {
        "argv": {
          "linux": ["./scripts/server-tun-hook.sh", "up", "{ifname}"]
        },
        "env": {
          "WAN_IF": "eth0"
        },
        "timeout_ms": 15000
      },
      "on_channel_connected": {
        "argv": {
          "linux": ["./scripts/server-tun-hook.sh", "up", "{ifname}"]
        },
        "env": {
          "WAN_IF": "eth0"
        },
        "timeout_ms": 15000
      },
      "on_stopped": {
        "argv": {
          "linux": ["./scripts/server-tun-hook.sh", "down", "{ifname}"]
        },
        "env": {
          "WAN_IF": "eth0"
        },
        "timeout_ms": 15000
      }
    }
  }
}
```

Important multi-peer notes:

- Do not let two peer clients request the same server-side TUN interface such as `obtun1`. The operating system TUN device is exclusive; reusing it causes collisions or ambiguous packet routing.
- Do not reuse the same `/30` IPv4 or `/126` IPv6 tunnel subnet for multiple peers. Allocate one point-to-point subnet per peer.
- It is fine for every peer client to use `obtun0` locally because each client is a different machine. The server side is the shared machine, so the server-side names must be unique: `obtun1`, `obtun2`, `obtun3`, and so on.
- The provided server hook NATs each TUN subnet toward `WAN_IF`, which is enough for multiple independent full-tunnel clients to reach the Internet through the same server.
- The provided server hook does not add peer-to-peer forwarding rules between `obtun1` and `obtun2`. If clients should reach each other through the server, add explicit routes/firewall policy for that design instead of relying on the Internet-exit NAT rules.
- Each peer client's `remote_servers` catalog is scoped to that overlay peer connection, so identical service IDs in different peer configs are acceptable. Interface names and tunnel subnets are the resources that must stay unique on the shared peer server.

Make the repo-local scripts executable after checkout if your filesystem did not preserve executable bits:

```bash
chmod 0750 ./scripts/server-tun-hook.sh ./scripts/client-tun-hook.sh
```

Operational notes:

- Remote hook scripts must exist on the machine that executes them. If the peer client sends `./scripts/server-tun-hook.sh` inside `remote_servers`, the peer server must have that script at `./scripts/server-tun-hook.sh` relative to its own config file directory, or use an absolute path that exists on the peer server.
- Verify interface names before hardcoding `eth0`: `ip route get 1.1.1.1`.
- Preserve the overlay peer route on the client. The provided client hook uses `OB_OVERLAY_PEER_HOST` from the runtime to add the host route via the original gateway; without that route, the tunnel may try to carry its own transport packets and collapse.
- DNS can explain cases where `ping` works but web pages do not. The client script uses `resolvectl`; adapt that part if the system does not use `systemd-resolved`.
- IPv6 full-tunnel routing is opt-in. Set `tunnel_address6`, `tunnel_prefix6`, `tunnel_gateway6`, `included_routes6`, and `excluded_routes6` in `TUN_routing`; the runtime carries those values into hook variables such as `TUN_ADDR6`, `TUN_GW6`, `PEER_ADDR6`, and `TUN_SUBNET6`. The server script enables IPv6 forwarding and adds an `ip6tables` MASQUERADE rule for `TUN_SUBNET6`, which is NAT66. NAT66 is not the ideal IPv6 design, but it is useful when the server has IPv6 Internet access and you do not have a routed IPv6 prefix for the tunnel.
- Keep TCP MSS clamping enabled through `TUN_routing.enable_tcpmss=true` when tunneling full-path traffic over a reduced MTU.
- The server script uses `iptables -C` checks before adding rules, so repeated `up` hooks do not create duplicate firewall rules.
- Use `listener.on_stopped` for route/firewall teardown because it runs for service-level shutdown caused by overlay disconnect, peer disconnect, catalog replacement, or process shutdown. `on_channel_closed` remains useful for per-channel cleanup, but `on_stopped` is the deterministic safety net for full-tunnel routing.

### Proxy provider
| Option(s) | Default | Description |
|---|---:|---|
| `--proxy-provider-enabled`, `--no-proxy-provider-enabled` | `False` | Enable the local explicit proxy provider. |
| `--proxy-provider-bind` | `127.0.0.1` | Local bind address for proxy listeners. Keep this on loopback unless you intentionally want LAN clients to use this proxy. |
| `--proxy-provider-http-port` | `13881` | Local HTTP and HTTPS `CONNECT` proxy listener port. |
| `--proxy-provider-socks5-port` | `13882` | Local SOCKS5 TCP `CONNECT` proxy listener port. |
| `--proxy-provider-protocols` | `http-connect socks5-connect` | Enabled proxy protocol families. Supported values are `http-connect`, `socks5-connect`, `http`, and `socks5`. |
| `--proxy-provider-auth` | `{"mode":"none","username":"","token":""}` | JSON auth object. Use `mode` `token`, `basic`, or `password` plus `username` and `token` or `password` to require proxy authentication. |
| `--proxy-provider-egress` | `{"mode":"system","address_families":["ipv4","ipv6"]}` | JSON egress policy object for outbound proxy connections. System mode uses WinHTTP/PAC on Windows and `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` on Linux/POSIX. |
| `--proxy-provider-policy` | `{"allow_private_destinations":false,"blocked_host_patterns":[]}` | JSON destination policy object. |
| `--log-proxy-provider` | inherited | Override the proxy provider logger level, for example `INFO` or `DEBUG`. |

#### Browser setup for HTTP, HTTPS, and SOCKS

ObstacleBridge can expose a first-party local proxy provider for browser or application traffic. The provider is separate from the overlay peer connection: it listens on local loopback ports, accepts explicit proxy clients, and then opens direct outbound connections from the ObstacleBridge runtime.

To opt into a desktop proxy child, add `--proxy-provider-worker python` or `--proxy-provider-worker native`. The default destination policy rejects private destinations; use `--proxy-provider-policy '{"allow_private_destinations":true,"blocked_host_patterns":[]}'` only when local/private access is intended. `blocked_host_patterns` is a case-insensitive `*`/`?` blocklist applied before resolution. Build the native executable with `swift build --product ObstacleBridgeProxyWorker` and supply its path with `--proxy-provider-worker-native-executable`. Both children accept explicit `127.0.0.1` or `::1` loopback binds and `direct` or `system` egress. On macOS and Linux, system egress uses the test override or `HTTPS_PROXY`/`HTTP_PROXY` and respects `NO_PROXY`/`no_proxy`; both preserve duplex half-close so a completed request can receive a large upstream reply. Contract-v1 requires an explicit authentication object and rejects malformed loopback binds, ports, protocols, authentication, egress, and destination policy before a child is started; the existing IPv4/IPv6 egress address-family setting remains accepted. Both supervisors report the same redacted worker lifecycle fields, including `worker.capabilities`, listeners, and `last_error`; the WebAdmin Proxy tab renders the selected mode, worker lifecycle, and capabilities. Configured status exposes auth mode and username but never token/password values. A supervisor-issued generation is echoed by readiness and snapshot frames, so stale worker observations cannot change the active status. Invalid configuration and listener-start failure reach the local supervisor as stable redacted error codes. The supervisor replaces a lost child; active proxy connections do not survive replacement. The completed PXY-2 same-host Python/native contract matrix is qualified independently on macOS and Linux; it does not require a macOS-to-Linux worker pairing.

For native Python-worker deployment, the configured executable is authoritative; otherwise `OBSTACLEBRIDGE_NATIVE_PROXY_WORKER` can identify the packaged worker before the development `PATH` lookup. The selected path must be a regular executable file. Native desktop hosts resolve their bundled `ObstacleBridgeProxyWorker` beside the host executable. An invalid candidate fails before private worker IPC and never selects the in-process provider.

Desktop proxy-worker and native-host status use the shared redacted lifecycle errors `unavailable`, `startup_failed`, and `invalid_configuration`; transient initial launch failures and later worker loss use the same bounded recovery path, which clears the error while retaining generation and failed-start counters.
Proxy `enabled` reports configured intent through the shared Apple status projection; listener and worker fields report the independently changing runtime state.
Admin status includes the selected logging collector lifecycle and bounded dropped-record count; a native child record waits behind a concurrent collector lifecycle transition rather than being silently discarded.
PXY-3 lifecycle and collector qualification is complete in separately named Linux proxy-collector and macOS proxy-collector/host gates; each host runs only its local worker selections.
PXY-4 proxy-worker qualification is complete in independently successful Linux and macOS gates. Each selects the Python-supervisor traffic/recovery and proxy-to-collector cases plus a bundled-host test for `python-worker` and `packaged-native-worker`; the host tests prove authenticated HTTP CONNECT/SOCKS5 traffic, collector status/log snapshots, replacement, and shutdown. The macOS host matrix reserves its status, listener, and echo ports as one distinct loopback set before launch. The packaged-native cases use sibling discovery; no cross-operating-system worker pairing is required. The desktop process-isolation summary therefore lists no remaining proxy-worker gap.

The completed macOS logging producer boundary inventories the Python runner,
its Admin/proxy/peer children, the macOS host, and native proxy/peer children.
In private-collector mode each producer has record-only delivery; source and
host-runtime guards exclude direct stream/file sinks and confirm startup records
reach the selected collector rather than host stdout or stderr.

The desktop supervisor coordinates worker configuration, capabilities,
lifecycle, recovery, and redacted status; it does not relay high-rate packet,
TUN, service, or producer-log traffic. Those data paths use direct bounded
private worker channels. Admin Web uses the supervisor only for bounded,
redacted collector log queries and subscriptions.

On desktop Linux and macOS, the Python runner supports the experimental `--peer-stack-worker python --no-tun-enabled-on-startup` for a single outbound TCP peer. `--peer-stack-worker native --peer-stack-worker-native-executable /path/to/ObstacleBridgeHostRunner` on macOS or `/path/to/ObstacleBridgeLinux` on Linux selects a native child (or resolves the platform executable on `PATH`). The child owns the peer stack and TCP/UDP services, and the supervisor replaces it after failure. Native mode has generation-fenced snapshots but currently rejects reconnect, rekey and reload controls; it does not start Admin, proxy, telemetry or TUN. Both modes reject TUN services and peer configuration updates. Listener peers and other overlay transports remain unqualified. Existing connections are lost when the child is replaced.

The default local ports are:

- HTTP and HTTPS proxy traffic through HTTP absolute-form and `CONNECT`: `127.0.0.1:13881`
- SOCKS5 TCP `CONNECT`: `127.0.0.1:13882`

Paste-ready config fragment:

```json
{
  "proxy_provider": {
    "enabled": true,
    "bind": "127.0.0.1",
    "http_port": 13881,
    "socks5_port": 13882,
    "protocols": ["http-connect", "socks5-connect"],
    "auth": {
      "mode": "none",
      "username": "",
      "token": ""
    },
    "egress": {
      "mode": "system",
      "address_families": ["ipv4", "ipv6"]
    },
    "policy": {
      "allow_private_destinations": false,
      "blocked_host_patterns": []
    },
    "log_proxy_provider": "INFO"
  }
}
```

Equivalent CLI example:

```bash
python -m obstacle_bridge \
  --proxy-provider-enabled \
  --proxy-provider-bind 127.0.0.1 \
  --proxy-provider-http-port 13881 \
  --proxy-provider-socks5-port 13882 \
  --proxy-provider-protocols http-connect socks5-connect \
  --log-proxy-provider INFO
```

To require proxy authentication, set `auth.mode` to `token`, `basic`, or `password` and provide both `username` and `token` or `password`. HTTP clients use Basic proxy authentication; SOCKS5 clients use username/password authentication.

Always bypass the ObstacleBridge overlay peer host or IP in browser and operating-system proxy settings. Otherwise the bridge may try to carry its own peer connection through the local proxy, which can loop or deadlock the tunnel. Include at least:

```text
localhost
127.0.0.1
<your-overlay-peer-host-or-ip>
```

If the config uses multiple transports or both hostname and resolved IP forms, add all of them to the bypass list.

Command-line smoke tests:

```bash
curl --proxy http://127.0.0.1:13881 http://example.com/
curl --proxy http://127.0.0.1:13881 https://example.com/
curl --socks5-hostname 127.0.0.1:13882 http://example.com/
curl --socks5-hostname 127.0.0.1:13882 https://example.com/
```

When the provider is enabled, WebAdmin shows its Proxy page with configured ports, listener state, active connections, standalone RX/s and TX/s values, byte counters, and last error. A closed Technical details disclosure contains the Proxy Worker state: it distinguishes in-process mode from a supervised, non-detached child and shows child PID, control-socket connectivity, server-started state, and lifecycle. Listener cards are vertically ordered. The page is omitted while the provider is disabled.

macOS setup:

1. Open System Settings.
2. Go to Network.
3. Select the active interface, such as Ethernet or Wi-Fi.
4. Open Details, then Proxies.
5. Enable Web Proxy (HTTP) with server `127.0.0.1` and port `13881`.
6. Enable Secure Web Proxy (HTTPS) with server `127.0.0.1` and port `13881`.
7. Optionally enable SOCKS Proxy with server `127.0.0.1` and port `13882`.
8. In "Bypass proxy settings for these Hosts & Domains", add `localhost`, `127.0.0.1`, and the ObstacleBridge peer hostname or IP.

Linux Firefox setup:

1. Open Settings.
2. Search for Network Settings.
3. Choose Manual proxy configuration.
4. Set HTTP Proxy to `127.0.0.1`, port `13881`.
5. Set HTTPS Proxy to `127.0.0.1`, port `13881`.
6. Set SOCKS Host to `127.0.0.1`, port `13882`, and choose SOCKS v5 if you want Firefox to use SOCKS for selected flows.
7. Add `localhost`, `127.0.0.1`, and the ObstacleBridge peer hostname or IP to "No proxy for".

Linux Chrome/Chromium setup:

- Chrome usually follows the desktop environment proxy settings. On GNOME, use Settings, Network, Network Proxy, Manual, then set HTTP and HTTPS to `127.0.0.1:13881`, SOCKS to `127.0.0.1:13882`, and add the peer host/IP plus localhost entries to ignored hosts.
- For a single Chrome test instance, start it with explicit flags:

```bash
google-chrome \
  --user-data-dir=/tmp/obstaclebridge-chrome-proxy-test \
  --proxy-server="http=127.0.0.1:13881;https=127.0.0.1:13881;socks5=127.0.0.1:13882" \
  --proxy-bypass-list="localhost;127.0.0.1;<your-overlay-peer-host-or-ip>"
```

Use `chromium` or `chromium-browser` instead of `google-chrome` if that is the installed binary on your distribution.

### Admin web
| Option(s) | Default | Description |
|---|---:|---|
| `--admin-web` | `True` | Enable admin web interface |
| `--admin-web-bind` | `127.0.0.1` | Bind address for admin web interface |
| `--admin-web-port` | `18080` | Port for admin web interface |
| `--admin-web-path` | `/` | Base path for admin web interface |
| `--admin-web-dir` | `./admin_web` | Directory containing admin web files |
| `--admin-web-name` | `` | Optional instance name shown in the admin web window title and headline |
| `--admin-web-token` | `` | Optional bearer token for admin restart endpoint |
| `--admin-web-auth-disable` | `False` | Disable admin web username/password challenge |
| `--admin-web-username` | `` | Username for admin web access when challenge-based authentication is enabled |
| `--admin-web-password` | `` | Password for admin web access when challenge-based authentication is enabled; redacted from admin config snapshots |
| `--admin-web-log-max-lines` | `1200` | Maximum number of debug log lines kept in memory for the admin web log view |

When `--admin-web-username` and `--admin-web-password` are configured and auth is not disabled, the admin web page requires a challenge-response login. The browser requests a one-time seed, hashes `seed:username:password` client-side, and sends only the hash proof back to the server. The login flow works over HTTP as well as HTTPS; when the browser is not in a secure context, the admin page uses a JavaScript SHA-256 fallback instead of Web Crypto. The configured password is not returned by the admin config API.

On the WebSocket peer-client path, failed proxy-tunnel bootstrap attempts continue to surface as normal connection-failure state in status/admin views. If a timed-out proxy helper finishes only after the timeout path has already cancelled it, that late cleanup is treated as expected cancellation rather than as a separate unhandled asyncio callback error.

The local proxy provider defaults to `proxy_provider_egress.mode="system"` on Python runtimes. In that mode, outbound HTTP and SOCKS5 proxy-provider traffic resolves Windows system proxy/PAC settings on Windows, and honors `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` on Linux/POSIX. When no upstream proxy is selected, destinations still connect directly.

ChannelMux target-side TCP dials use the same resolver by default with `channel_mux_egress.mode="system"` (or nested config `channel_mux.egress.mode="system"`). This covers remote service targets such as `remote_servers[].target.host` values outside localhost; UDP service targets stay on direct UDP until a UDP-capable proxy relay is added.

Saving configuration changes uses a second challenge-response confirmation bound to the exact update block, so the current admin password must be re-entered before the server applies guarded config writes.

The Configuration tab normally keeps `secure_link_psk` write-only. When admin authentication is enabled, the row also offers a small reveal action: the operator must re-enter the current admin password, the server verifies a fresh reveal proof, returns only an encrypted envelope, and the browser decrypts the PSK locally in the popup. The displayed value disappears when the popup is closed. Because that local decryption uses browser Web Crypto, remote HTTP origins cannot reveal the PSK in browsers that require a secure context; prefer exposing the admin endpoint through the own-server/server-role overlay path, or use HTTPS, localhost, a VPN/TUN route, or an SSH tunnel for remote reveal workflows.

The admin-web design note in [docs/WEBADMIN_DESIGN.md](docs/WEBADMIN_DESIGN.md) explains the applied auth, session, live-update, and secret-redaction concepts in more detail.

An open WebAdmin page receives status and peer updates through the shared `/api/live` WebSocket subscription; if a browser cannot keep that subscription, the page falls back to bounded HTTP polling. The bounded Runtime Analysis metrics are retained in live status updates on Python and every Swift host, so the detailed runtime list remains populated after the first browser snapshot.

On Linux native myUDP, authenticated receive uses nonblocking socket readiness and a separate protocol-timer source; it does not hold a receive thread in a timed `recv` wait while idle. Its isolated synchronous bootstrap/exchange fallback likewise uses `MSG_DONTWAIT` with only a configured bounded `poll` wait when no event-loop owner exists. Plain TCP and WebSocket use post-bootstrap readiness ownership with incremental frame buffers, while TLS WebSocket and QUIC surface their NIO inbound callbacks through the same pattern. A one-record asynchronous transport callback is re-armed after each successful record for the receiver lifetime. Receive-owner qualification verifies publication, epoch ownership, and stop cancellation independently from delivery-fence application framing; dedicated receive and ChannelMux fixtures qualify delivered records. Partial records wait for the next callback rather than causing a blocking completion read. An enabled Swift overlay client keeps its retry lifecycle non-terminal through repeated lower-layer failures; Linux, macOS, and iOS share that Core policy and the Apple packet-tunnel UDP owner has a CI probe for it.

The Swift products apply this receive-owner rule to long-lived transports, service sockets, TUN packet devices, helper IPC, Admin Web, worker IPC, and logging; the delivered boundaries, bootstrap exception, and remaining conversions are tracked in [Swift Asynchronous I/O Boundary Plan](docs/SWIFT_ASYNC_IO_DESIGN.md). The non-Sendable desktop logging supervisor completes request-ID-correlated log snapshots through a nonblocking datagram read source or its independent deadline; accepted records coalesce a bounded cache refresh, while synchronous Admin projection returns the last completed snapshot without waiting. A refresh state transition stays inside the supervisor’s correlated query completion rather than capturing it in a Sendable callback. A successful collector replacement exposes its new generation and restart count together, so no running status can report a replacement without its restart. The public native collector’s test probe gives a cold Swift process a bounded startup interval on macOS CI, while every UDP query retains its own deadline. Linux native myUDP reports malformed inbound datagrams at warning level and drops them without reconnecting an otherwise viable session, matching Python. Linux and packaged macOS TUN-helper clients retain partial common-OBIP frames behind nonblocking `DispatchSourceRead` sources rather than synchronously completing a frame read. The shared native Admin worker owns its inherited lifetime signal through a nonblocking `DispatchSourceRead` and its bootstrap/parent-RPC frame reads through nonblocking POSIX readiness, avoiding blocking `FileHandle` reads on Linux and macOS; after bootstrap, the Linux native peer child owns its control fd through a serial `DispatchSourceRead` and shared incremental OBIP decoder. Python HTTP CONNECT keeps its explicitly isolated thread-only compatibility setup for blocking connect and Windows SSPI/Negotiate, then uses nonblocking deadline-bounded request/response framing; the legacy synchronous Admin-Web parent facade likewise uses nonblocking, readiness-gated private worker IPC.

The Linux native peer child keeps its inherited control descriptor and common-OBIP decoder inside a non-Sendable serial readiness owner after bootstrap.

The Linux native Admin child moves each authenticated live WebSocket from the request worker to a nonblocking read/write owner with bounded partial frames and an independent topic timer.

Python, Linux, macOS, and iOS products show their build identity in the WebAdmin headline and Runtime Metadata view. A Python source checkout reports its live Git revision and working-tree state; Git-less deployments report the build stamp generated immediately before deployment. The commit is always the standard first eight characters of the Git revision, with build timestamp and taint state.

After a complete in-place update of a source checkout, the running launcher can
be restarted from WebAdmin; its fresh child reports the new checkout identity,
including when that child runs with elevated local privileges.

The [Python application deployment design](docs/PythonApp_Design.md) defines
the identity and lifecycle contract for source checkouts, VPS updates, GitHub
archives/releases, and Synology DSM SPK installation. Named Python release ZIP
and Synology SPK artifacts stamp and probe extracted Git-less payloads outside
the checkout before publication; generic GitHub source archives remain intentionally
unstamped.

The broader security design note in [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) summarizes secure-link protection, WebAdmin auth, encrypted config-secret persistence, controlled secret reveal, API attack scenarios, malformed-frame handling, file-access threats, and remaining deployment boundaries.

What the admin web shows:

- A summary row with the currently open UDP, TCP, and TUN channel counts.
- Runtime analysis retains bounded current and rolling process metrics without packet contents, credentials, keys, nonces, peer traffic detail, or per-task activity history. The authenticated Admin surface exposes those live measurements without persisting lifecycle files.
- Traffic cards for app-side RX/TX and peer-side RX/TX rates.
- A peer-session table that separates Transport endpoint/state, Protocol status and timing, SecureLink reported status and phase, Compression reported status, ChannelMux traffic/channel counts plus candidate/restart timers, and TUN throttle diagnostics. Client rows include their locally initiated TUN channels even when the peer-ownership ledger currently contains only TCP channels. Peer throttle reporting contains current delay/backpressure state only, not retired byte-budget, scope, or previous-window fields. Transport, Protocol, and ChannelMux remain visible for every non-listening peer, while enabled SecureLink and Compression layers remain visible throughout failed or reconnecting states. Connecting Python `myudp` clients keep showing their configured target endpoint there even before a live peer socket is learned.
- Python and native Linux `myudp` peer diagnostics include the myUDP2 stream-record, chunk, batch, and queue budgets plus live batch/chunk/stream-byte totals, queue age, retransmitted-chunk, malformed-batch, malformed-stream, and frames-to/from-SecureLink counters. The native counter advances at the shared myUDP/SecureLink framing boundary for handshake, rekey, and protected application frames, independent of application-payload delivery. Peer ChannelMux RX/TX bytes and messages are separately aggregated from the owned service connection rows, not inferred from SecureLink frames. SecureLink separately reports passed client-to-server and server-to-client frames plus client-originated drops; passed totals cover protected handshake/control as well as application frames that cross the boundary. Swift myUDP2 parity remains a release prerequisite.
- Transport State, Protocol Status, and layer Reported Status pills use green for connected and red for disconnected, keeping transitions distinct from definitive connection state.
- Accepted listener peers retain their peer-local transport metrics while their SecureLink and compression pills use that peer’s authenticated wrapper state.
- UDP, TCP, and TUN connection tables that show open/listening summaries, configured service names, current mappings or interfaces, local listening state, requested remote TCP/UDP listeners, remote endpoints, and per-channel byte/message counters. Active UDP/TCP rows also show RX Idle and TX Idle as elapsed durations since the last matching local service activity; no activity timestamp is exposed.
- The dedicated TUN / Routing view renders one row for each physical shared TUN interface with binding-derived overall RX/TX, followed by one row per configured ownership peer with bound/not-bound state, protocol-qualified connection ID, learned addresses, and binding-specific RX/TX counters. The tab is enabled by the versioned Core-owned `/api/tun-routing/status` capability rather than a product-specific configuration switch, so Linux, macOS, and iOS expose the same Admin API and page behavior. A process-wide shared binding identity keeps same-number peers from independent WS and myUDP listener muxes distinct, while the TUN page resolves it back to the true binding transport and connection id; its stable reader owner is activated before the first authenticated shared binding is published, so reverse traffic does not depend on whether a Swift or Python peer connects first. Disconnect and peer-scoped TUN-close cleanup remove closed bindings and channel aliases from every shared-device holder, and counters remain consistent when an in-process virtual-peer mux receives traffic while the shared-device reader-owner observes the device, alongside interface-facing ChannelMux flow counters, shared-drop totals, per-reason drop summaries, recent drop context, helper lifecycle phase, and runtime warnings such as a TUN device that exists but is missing its expected configured tunnel address, so TUN-path failures can be distinguished from healthy overlay transport state. Low-level ICMP/probe/reply counters remain available in a closed Technical details section at the bottom of the page.
- A peer-scoped rekey action inside each peer security block for operator-triggered secure-link rotation on authenticated client-side sessions.
- A configuration tab that exposes the live runtime options such as overlay transports, listener ports, `--remote-servers`, admin web settings, and log levels.
- Structured service editors for `own_servers` and `remote_servers`, so the JSON preview opens a focused per-service popup with protocol-aware fields, add/remove controls, and left/right navigation. Removing a service commits immediately and, when another entry remains, keeps the popup open on the next valid service so multi-entry cleanup stays fast.
- A debug log tab with recent in-memory log lines, which is especially useful while investigating channel setup, backpressure, reconnects, and late-data cases.

### Logging
| Option(s) | Default | Description |
|---|---:|---|
| `--log` | `WARNING` | logging level (default WARNING; try INFO or DEBUG) be aware of --console-level and --file-level |
| `--log-file` | `None` | file path to also write logs enabled by --log |
| `--log-file-max-bytes` | `0` | Maximum on-disk log file size in bytes before rotation; `0` disables rotation |
| `--log-file-backup-count` | `5` | Number of rotated log files to keep when `--log-file-max-bytes` is enabled |
| `--console-level` | `INFO` | console (stdout) logging level (default INFO) |
| `--file-level` | `DEBUG` | file logging level (default: same as --log) |
| `--log-udp-target` | unset | Best-effort UDP log receiver `host:port`; a direct text-entry endpoint field, not a log-level selector. Transport failures drop records. |
| `--log-udp-only` | `false` | Use only the UDP sender, isolating runtime work from local logging sinks. |
| `--log-admin-udp-target` | `--log-udp-target` | UDP receiver queried by Admin Web when UDP-only logging is active; a direct text-entry endpoint field. |
| `--telemetry-enabled` | `false` | Enable bounded HTTPS telemetry configuration outside bridge and packet paths. |
| `--telemetry-endpoint` | `https://127.0.0.1:18443/v1/telemetry/batches` | HTTPS collector endpoint for telemetry batches. Replace loopback with the reachable collector address for remote clients. |
| `--telemetry-spool-directory` | `/var/lib/obstaclebridge/telemetry-client` | Local bounded telemetry spool directory. |
| `--telemetry-client-certificate-directory` | `/etc/obstaclebridge/telemetry-client` | Python uploader client certificate, key, and collector-CA directory. |
| `--telemetry-client-address-family` | `prefer-ipv6` | Python uploader endpoint policy: IPv6 preferred with IPv4 fallback, IPv6 only, or IPv4 only. |
| `--telemetry-collector-enabled` | `false` | Enable this host's separate HTTPS telemetry collector service. |
| `--telemetry-collector-bind` | `::` | Collector bind address. |
| `--telemetry-collector-address-family` | `prefer-ipv6` | Collector bind policy: IPv6 preferred with IPv4 fallback, IPv6 only, or IPv4 only. |
| `--telemetry-collector-port` | `18443` | Collector HTTPS TCP port. |
| `--telemetry-collector-spool-directory` | `/var/lib/obstaclebridge/telemetry-ingest` | Collector accepted-event and replay-state directory. |
| `--telemetry-collector-tls-cert` | `/etc/obstaclebridge/telemetry/server.cert.pem` | Collector TLS server certificate PEM path. |
| `--telemetry-collector-tls-key` | `/etc/obstaclebridge/telemetry/server.key.pem` | Collector TLS server private-key PEM path. |
| `--telemetry-collector-client-ca` | `/etc/obstaclebridge/telemetry/client-ca.cert.pem` | Trusted telemetry client CA PEM path. |
| `--telemetry-collector-revocations` | `/var/lib/obstaclebridge/telemetry-ingest/revocations.json` | Revoked client-certificate serial list path. |
| `--debug-stderr` | `False` | mirror DEBUG lines to stderr (default: off) |

The optional private UDP logger is isolated best-effort diagnostics only. Its bounded Admin query correlates each UDP reply with an opaque request ID, so delayed replies cannot be mistaken for a newer snapshot. The Python Runner additionally provides a bounded, allowlisted local event
producer, crash-safe spool, single-flight background uploader, and mTLS-required
reference ingest process. The worker emits a startup load sample and repeats it
every 15 seconds; empty drains are no-ops and one background flush owns
spool/network delivery outside forwarding callbacks;
failures are warning-level debug-log evidence and
never block the bridge;
the reference uploader uses only acknowledged delivery and the collector rejects
replayed/admission-exhausted batches; public-Internet telemetry
remains gated by the remaining authentication-operations and abuse-hardening sequence in
[docs/LOGGING_DESIGN.md](docs/LOGGING_DESIGN.md).
The remaining desktop logging-worker separation is sequenced as reproducible
macOS-only and Linux-only packages in
[the architecture work-package plan](docs/ARCHITECTURE.md#remaining-work-packages);
Python/native combinations are exercised on the same host, not across host
operating systems.
The common desktop-worker IPC foundation uses only inherited local sockets: its
bounded versioned frame carries a fenced generation plus either a canonical
control object or opaque binary data, and its hello exchange deterministically
negotiates capabilities. Python-supervised peer children and Python/native
hello-negotiated proxy supervisor-worker pairs, hello-negotiated macOS/Linux native and Python peer workers, private Python/native logging collectors (not their public
UDP endpoint; native supervisor qualification compiles that shared codec), and the hello-negotiated Python Admin
worker use this contract for their control frames on macOS and Linux, whether Python or
native; peers exchange opaque data only after negotiating `peer.binary-data`, private logging and all privileged helpers bound unauthenticated initial admission and reject token-HELLO renegotiation. Malformed, stale, partial, or deadline-expired control traffic retires its channel; replacement always grants fresh descriptors and a new generation. Python and native macOS/Linux privileged helpers use generation-fenced `OBIP` request/response/event/data frames after negotiating `tun.control`, `tun.packet`, and `tun.event` through HELLO/READY. A macOS host-local probe starts the packaged helper, completes a Python-client snapshot exchange, and proves it exits after authenticated owner loss; the required Linux Swift lane runs the corresponding owner-loss case. A shared native Admin-child bootstrap accepts only verified inherited Unix-stream control/lifetime and record-only log descriptors, performs the generation-fenced Admin HELLO/READY exchange, obtains a deadline-limited correlated bootstrap-status reply from its parent, and exits when its owner closes the lifetime capability; packaged macOS and required Linux Swift socketpair probes cover that boundary. Linux CI also runs the shared stale-reply retirement probe with its packaged helper and Admin evidence; macOS runs its equivalent packaged probes locally. The Linux child derives its onboarding invite selection from an allowlisted live peer snapshot and passes a dedicated authenticated invite source into the Core token/PSK-masked-preview policy.
The packaged macOS HostRunner and Linux-only socketpair tests prove verified inherited Unix-stream Admin control/lifetime descriptors, the HELLO/READY exchange, record-only inherited log, deadline-limited correlated bootstrap-status parent RPC, bounded withheld-reply failure, rejected non-socket descriptors, and bounded owner-loss exit. The Python supervisor services the bootstrap RPC before awaiting native-child readiness. Both children own the complete authenticated browser contract through serialized, allowlisted parent RPC: browser assets, redacted status/meta/config-schema/log/connection/peer/read-only-TUN documents, legacy and version-13 live sessions, configuration mutation, onboarding, secret reveal, remote-service replacement, and privileged controls. The macOS probe drives every dispatched read/write/control route and proves direct-loopback delivery plus correlated concurrent status replies; the Linux socketpair probe covers the equivalent bounded surface. Required Linux CI launches the packaged native Admin from the Python supervisor, serves status, kills it, and proves same-port recovery.

When a Python supervisor selects a private collector on macOS, its native peer
worker receives only a separate inherited record-only descriptor; it emits
bounded lifecycle records and cannot query the collector.
The macOS host likewise sends payload-free operational event names to that
collector while it is selected.
Python separates telemetry configuration into `telemetry_client` and `telemetry_server`;
the client section holds producer settings and the server section holds collector settings.
The telemetry installation ID is always derived from
the client-certificate common name rather than entered in configuration.
The local telemetry-status CLI reports redacted spool occupancy and delivery metadata only.
WebAdmin shows the Telemetry tab only when either the telemetry client or collector is enabled, and shows each role's card only when that role is enabled.
For a Linux Python collector/client reference deployment, the repository provides
`generate_telemetry_ca.py`, `generate_telemetry_server_certificate.py`, and
`generate_telemetry_client_certificate.py`; the server script can include an
FQDN and direct static IPv4/IPv6 addresses in one certificate.
`ios/scripts/generate_telemetry_ios_identity.sh` creates a password-protected
PKCS#12 identity and public collector CA for protected iPhone Keychain
enrolment; the extension derives its telemetry installation ID from that
identity rather than reading a private key from app storage.
`ios/scripts/upload_ios_telemetry_identity.sh` performs a verified temporary
transfer of that encrypted package and its password into the app Documents
container; the next app/tunnel start imports the key into the shared Keychain
and removes the staging files.
`ios/scripts/clear_ios_logs.sh` removes only iPhone diagnostic logs through a
one-shot app request, including the extension's private App Group logs while
preserving configuration, telemetry spool, and enrolment data.
Run `python scripts/qualify_telemetry.py` for the local producer-latency pre-qualification check.

### Runner
| Option(s) | Default | Description |
|---|---:|---|
| `--overlay-transport` | `myudp` | Overlay transport between peers: comma-separated list from myudp,tcp,quic,ws. Multiple transports are supported simultaneously for listening instances. |
| `--overlay-reconnect-retry-delay-ms` | `30000` | Delay in milliseconds between failed reconnect attempts for `tcp`/`quic`/`ws` client overlays. |
| `--client-restart-if-disconnected` | `0.0` | If configured as a peer client (for example --udp-peer set) and overlay stays disconnected for this many seconds, request process restart. 0 disables. |

When the outer lifecycle remains non-ready, ChannelMux rotates the lower stack after 15 seconds. Each unsuccessful rotation begins a new disconnected epoch, so configured peer candidates continue to be attempted until the outer stack reconnects or three full candidate cycles request one supervised process restart. The myUDP client watchdog observes the same candidate-cycle state and cannot restart between an IPv6 attempt and its configured IPv4 fallback. If a lower layer rejects a rotation before creating an epoch, ChannelMux releases its pending-epoch guard and retries after the same grace period instead of leaving the path stuck.

A typed transport `Disconnected` lifecycle event is authoritative: SecureLink immediately withdraws authenticated readiness and Compression follows, even if a stale raw transport object briefly still appears connected. A new transport epoch is still propagated while SecureLink remains failed or disconnected, allowing ChannelMux to continue its bounded candidate rotations through restart-required exhaustion. The peer page keeps each peer identity cell bounded to that peer's own detail rows, including listener-derived IDs such as `ws:0:-1`. If that callback is missed, the authenticated secure-link watchdog fails closed after one handshake-timeout window of lower-layer non-readiness; the Swift shared adapter applies the same rule on its next observed transport-state snapshot.

ChannelMux also protects SecureLink handshake and rekey traffic under load: `channelmux_transport_delay_threshold_ms` defaults to 5000 whole milliseconds. At or above it, TCP pauses local reads and UDP drops new local packets. TUN continues draining locally, but its completed mux DATA/DATA_FRAG is dropped immediately before SecureLink; TUN OPEN control remains eligible. A deliberately dropped TUN frame never reserves a ChannelMux counter, so recovery resumes with the next contiguous per-service sequence. `channelmux_transport_delay_rotation_delay_ms` defaults to 30000 whole milliseconds; if estimated delay remains high for that duration, ChannelMux requests the normal connection rotation. Admission resumes when RTT recovers. The `mux_tcp_*_timeout_s` settings likewise use whole seconds.

WebAdmin presents that state as one active/inactive throttle indicator in each peer's ChannelMux box. The TUN / Routing page presents the same indicator only beside aggregate physical-interface statistics; shared-peer binding rows remain focused on binding state, connection identity, and RX/TX traffic rather than quota detail.

### Own public IP

Every peer client uses a small transport-adjacent protocol to ask its connected peer which source address and port it observes. The Peer page’s Transport block presents **Own Public IP** alongside compact Connection Uptime and Last Incoming values. It reports the peer-observed IPv4 or IPv6 source tuple for the active `myudp`, TCP, WebSocket, or QUIC path, is refreshed on each connection epoch, and remains empty until the peer replies. IPv6 uses `[address]:port`; IPv4-mapped dual-stack observations are published as normal IPv4 addresses. The diagnostic wrapper preserves the underlying transport's connected state and metrics, so it cannot turn a live peer into a disconnected Admin Web row. This is not an external address lookup and does not depend on SecureLink.

**Last Incoming** is transport activity rather than application traffic: on
myUDP it advances for accepted data, CONTROL, and IDLE records. This keeps an
idle but healthy secure session distinct from a stale transport.

### Compression layer

Compression is now enabled by default and runs below `ChannelMux` and above secure-link/session wrappers.

Behavior summary:

- eligible mux frame types are compressed opportunistically
- if compression does not shrink the payload, the frame is sent uncompressed
- compressed frames use `0x80 + base_mtype` signaling, then are restored before `ChannelMux` processing on RX
- peer clients define whether a peer connection uses compression; peer-server listeners keep a passive decoder and activate compression statistics/replies only after a peer sends a valid compressed frame
- peer-server local compression settings do not need to match the client; after activation, the server compresses replies for that peer using the baseline `zlib` policy

#### Compression parameters
| Option(s) | Default | Description |
|---|---:|---|
| `--compress-layer` / `--no-compress-layer` | `True` | Enable or disable mux-aware compression wrapper. Default is enabled. |
| `--compress-layer-algo` | `zlib` | Compression algorithm (`zlib` currently). |
| `--compress-layer-level` | `3` | Compression level for `zlib` (`0..9`). |
| `--compress-layer-min-bytes` | `64` | Minimum mux payload size before attempting compression. |
| `--compress-layer-types` | `data,data_frag` | Comma-separated allow-list of mux message types eligible for compression. |

Observability:

- `/api/status` omits compression counters; compression telemetry is peer-scoped
- `/api/peers` includes per-peer `compress_layer` counters and peer traffic rates
- WebAdmin shows compression statistics only inside peer rows; an enabled layer with no attempted-compression input reports `0.0%` savings rather than `n/a`
- On peer servers, WebAdmin shows compression on peer rows only for connected peer rows where the peer client activated compression

To explicitly run without compression on both peers, set:

```bash
--no-compress-layer
```

### Secure-link

#### Common parameters
| Option(s) | Default | Description |
|---|---:|---|
| `--secure-link` | `False` | Enable secure-link. Delivered modes are PSK and certificate-based secure-link over `myudp`, `tcp`, `ws`, and `quic`. |
| `--secure-link-mode` | `off` | Secure-link mode. Supported values are `off`, `psk`, and `cert`. |
| `--secure-link-retry-backoff-initial-ms` | `1000` | Initial client-side retry backoff after a secure-link authentication failure, in milliseconds. |
| `--secure-link-retry-backoff-max-ms` | `5000` | Maximum client-side retry backoff after repeated secure-link authentication failures, in milliseconds. |
| `--secure-link-require` | `False` | Fail closed if secure-link cannot be negotiated or authenticated. |

#### PSK mode parameters
| Option(s) | Default | Description |
|---|---:|---|
| `--secure-link-psk` | `` | Pre-shared secret for `secure_link_mode=psk`. Both peers must use the same non-empty value. |
| `--secure-link-rekey-after-frames` | `0` | Automatically initiate PSK rekey after this many protected data frames are sent. `0` disables frame-triggered rekeying. |
| `--secure-link-rekey-after-seconds` | `0.0` | Automatically initiate PSK rekey after this many authenticated seconds, once the current session has already carried protected client data. `0` disables time-triggered rekeying. |

#### Cert mode parameters
| Option(s) | Default | Description |
|---|---:|---|
| `--secure-link-root-pub` | `` | Root public key PEM for `secure_link_mode=cert`. |
| `--secure-link-cert-body` | `` | Local certificate body JSON for `secure_link_mode=cert`. |
| `--secure-link-cert-sig` | `` | Detached certificate signature file for `secure_link_mode=cert`. |
| `--secure-link-private-key` | `` | Local identity private key PEM for `secure_link_mode=cert`. |
| `--secure-link-revoked-serials` | `` | Optional JSON-array or line-based revoked-serial file for `secure_link_mode=cert`. |
| `--secure-link-cert-reload-on-restart` | `True` | Reload certificate material on process restart. In `secure_link_mode=cert`, operators can also trigger live reload through the admin API or WebAdmin. |

### Runtime launcher

Use `python -m obstacle_bridge` for normal runtime instances. It includes restart supervision and forwards bridge options.
For local source checkouts, install the package in editable mode first (`pip install -e .`) so the module entrypoint resolves.

- Default (uses `ObstacleBridge.cfg`):

```bash
python -m obstacle_bridge
```

- Windows (show output; useful for debugging):

```powershell
python -m obstacle_bridge --no-redirect
```

- Use another config file:

```bash
python -m obstacle_bridge --config ObstacleBridge.cfg
```

Launcher options: `--interval` (seconds between restarts when the process exits with code 77), `--no-redirect`, and `--command`.
Any unknown launcher options are forwarded to `bridge.py`.
During delayed restart windows (`exit code 77`), the launcher keeps serving `/api/status` on the configured WebAdmin bind/port. It publishes the remaining restart time as negative `uptime_sec`, allowing an already-open WebAdmin page to show the countdown without loading a special holding page.
When the default redirected mode is active and startup fails early, the launcher now replays the hidden child stderr tail so issues such as an inaccessible `--log-file` path are still shown to the operator.

#### Current secure-link quick start

The current runtime includes both delivered secure-link modes:

- `secure_link_mode=psk`
- `secure_link_mode=cert`

Recommended operator flow:

1. enable WebAdmin on both peers
2. configure secure-link in the JSON config file or through the Configuration tab
3. start both peers and open the peer cards in WebAdmin first
4. use the API only for details that are not yet surfaced in WebAdmin

Current limitations and operator caveats:

- WebAdmin is the preferred surface for secure-link visibility, but some aggregate reload/apply summaries and peer-scoped enforcement diagnostics are still easier to inspect through `/api/status` and `/api/peers`.
- `secure_link_rekey_after_frames` and `secure_link_rekey_after_seconds` are optional controls. Leave them at `0` unless you intentionally want automatic rekey behavior.
- operator-forced rekey is scoped to authenticated client-side secure-link sessions on the targeted peer row. If no protected client data has been sent yet, the WebAdmin action and `/api/secure-link/rekey` reject the request rather than guessing past the handshake boundary.
- certificate-mode live reload depends on valid operator-supplied trust material for `secure_link_root_pub`, `secure_link_cert_body`, `secure_link_cert_sig`, `secure_link_private_key`, and optional `secure_link_revoked_serials`. The runtime applies and enforces that material, but certificate issuance and rotation tooling are still outside the product.
- cert-mode operators can trigger `Reload Revocation`, `Reload Local Identity`, and `Reload All` from WebAdmin or `/api/secure-link/reload`, but some detailed enforcement results remain easier to audit through the API than through the current WebAdmin presentation.

Minimal listener example:

```json
{
  "overlay_transport": "tcp",
  "tcp_bind": "::",
  "tcp_own_port": 8081,
  "secure_link": true,
  "secure_link_mode": "psk",
  "secure_link_psk": "change-this-demo-secret",
  "secure_link_rekey_after_frames": 0,
  "secure_link_rekey_after_seconds": 0.0,
  "secure_link_require": true
}
```

Cert-mode operators can also apply updated trust material without process restart from the Secure-Link tab in WebAdmin:

- use `Reload Revocation` after updating the revoked-serials file
- use `Reload Local Identity` after replacing the local certificate/signature/private-key material
- use `Reload All` when both trust inputs changed and you want one operator action to apply the full set

The same reload scopes remain available through `/api/secure-link/reload` for automation.

Detailed API signals after a cert-mode reload succeeds:

- `/api/status` reports the aggregate reload result, scope, timestamp, active material generation, and cumulative dropped-peer count
- `/api/peers` reports peer-scoped reload/enforcement details such as active material generation, trust-enforcement timestamp, and disconnect reason/detail
- peers invalidated by a new revocation set are dropped immediately
- peers authenticated under superseded local identity material are dropped and must re-authenticate under the new generation

Minimal peer example:

```json
{
  "overlay_transport": "tcp",
  "tcp_peer": "127.0.0.1",
  "tcp_peer_port": 8081,
  "tcp_own_port": 0,
  "secure_link": true,
  "secure_link_mode": "psk",
  "secure_link_psk": "change-this-demo-secret",
  "secure_link_rekey_after_frames": 0,
  "secure_link_rekey_after_seconds": 0.0,
  "secure_link_require": true
}
```

Start them with:

```bash
python -m obstacle_bridge --config secure_link_server.json
python -m obstacle_bridge --config secure_link_client.json
```

What to look for in WebAdmin first:

- WebAdmin shows secure-link details inside each peer block instead of a single legacy headline state, with peer cards laid out full-width across the browser
- the Configuration tab masks `secure_link_psk` and keeps it write-only in the web UI during normal editing; authenticated operators can use the eye action to reveal it only after a fresh password proof, with local browser decryption inside the popup
- peer cards show connection uptime, and myudp-specific protocol statistics remain visible only when the peer is actually using the myudp transport
- when `secure_link.mode=cert`, WebAdmin also shows peer identity and trust details such as subject id/name, roles, deployment id, serial, issuer, trust-anchor id, and trust-validation status
- when rekeying is enabled, the peer block can briefly show `rekey_in_progress=true` while the session rotates to a fresh `secure_link.session_id`
- on healthy authenticated runs, the peer block exposes `last_event`, `last_event_unix_ts`, `last_authenticated_unix_ts`, `authenticated_session_total`, `secure_link_rekey_total`, `transport_disconnect_total`, `udp_peer_endpoint_change_total`, and `last_rekey_trigger`; the earlier plural counter names remain compatibility aliases
- operators can force rekey on an authenticated client-side secure-link session from the peer security block in WebAdmin

API fallback for details not fully surfaced in WebAdmin yet:

- `/api/peers` shows the peer row with `secure_link.authenticated=true`
- `/api/status` remains limited to runtime metadata and aggregate secure-link reload/apply summaries
- connection, traffic, and compression telemetry are exposed through `/api/connections` and peer-scoped `/api/peers` rows
- the supported admin/API contract is intentionally summary-oriented; detailed per-frame secure-link handshake-debug telemetry is not part of the normal WebAdmin surface
- if the PSK does not match, the client and server stay disconnected and the failure is reported as:
  - `secure_link.state=failed`
  - `failure_code=1`
  - `failure_reason=bad_psk`
  - repeated client-side retries show increasing `consecutive_failures`, a bounded `retry_backoff_sec`, a populated `next_retry_unix_ts`, a populated `failure_session_id`, increasing `handshake_attempts_total`, and `last_event=retry_scheduled`
- if a client has only locally verified `server_hello` but has not yet received peer-confirmed protected traffic, SecureLink remains `handshaking` and reports `Disconnected` to ChannelMux rather than surfacing as authenticated or connected; if that unconfirmed state lasts 60 seconds, the runtime fails it closed as a lifecycle error instead of leaving a one-sided authenticated/handshaking split in place. A TCP, WebSocket, or QUIC listener also retires an accepted peer that never begins SecureLink authentication within that deadline, even if it still answers RTT control frames.
- if an already-authenticated secure-link session later fails closed, SecureLink reports `Disconnected` and ChannelMux requests one lower-layer rotation after 15 seconds; raw transport liveness does not reset the three-cycle restart budget until the outer stack reports `Connected`. An operator-triggered cert local-identity reload requests that same cascaded rotation immediately so the replacement identity can authenticate without waiting for the failure timer

Current WebAdmin gap to close in a future update:

- aggregate cert-reload results and some peer-scoped enforcement diagnostics are still easier to inspect through `/api/status` and `/api/peers` than through WebAdmin

API alternative for operator-forced rekey when scripting or automation is preferred:

```bash
curl -sS -X POST http://127.0.0.1:18081/api/secure-link/rekey \
  -H 'Content-Type: application/json' \
  -d '{"peer_id":"0:0"}'
```

Operator notes:

- use `--secure-link-require` when you want a hard failure instead of falling back to plaintext behavior
- use a long random PSK for anything beyond local testing
- leave `secure_link_rekey_after_frames=0` unless you intentionally want to exercise or validate rekey behavior
- use `secure_link_rekey_after_seconds` when you want automatic rotation on long-lived authenticated client-side sessions without waiting for a frame-count threshold
- on lossy transports, a pending rekey retransmits its unchanged hello or commit with bounded exponential backoff; duplicate controls resend the retained reply or done, while the original fail-closed rekey deadline still applies
- operator-forced rekey currently applies to authenticated client-side secure-link sessions for the targeted peer row; if no protected client data has been sent yet, the WebAdmin action and admin API both reject the request rather than guessing its way past the handshake boundary
- if you are intentionally testing wrong-PSK or rollout mistakes, `secure_link_retry_backoff_initial_ms` and `secure_link_retry_backoff_max_ms` let you tune how aggressively the client retries after secure-link auth failures
- post-authentication SecureLink failures report `Disconnected`; ChannelMux requests the lower-layer rotation after its continuous-disconnection policy expires
- the current PSK runtime uses strictly monotonic per-direction protected-data counters starting at `1`; counter `0` is reserved and counter exhaustion fails closed rather than wrapping
- malformed or unexpected secure-link frames fail closed and remain observable through the admin/API surface; they do not continue forwarding overlay traffic on the affected peer
- the delivered PSK mode remains useful for development/testing/lab bring-up, while the delivered cert mode is the deployment-rooted trust model described in [docs/SECURE_LINK_DESIGN.md](docs/SECURE_LINK_DESIGN.md)

#### Secure-link certificate setup

The current runtime supports `secure_link_mode=cert`, and the following workflow is the expected way to prepare the certificate/key material that mode consumes.

The trust model is:

- one admin root keypair per deployment
- one leaf keypair per peer client or peer server
- one admin-signed leaf certificate per peer

#### 1. Generate the admin root keypair

```bash
openssl genpkey -algorithm ED25519 -out admin_root_key.pem
openssl pkey -in admin_root_key.pem -pubout -out admin_root_pub.pem
```

Keep:

- `admin_root_key.pem` offline and tightly controlled
- `admin_root_pub.pem` distributed to the peer client and peer server nodes that should trust this deployment

#### 2. Generate a leaf keypair for one peer

Example for a listener/server identity:

```bash
openssl genpkey -algorithm ED25519 -out peer_server_key.pem
openssl pkey -in peer_server_key.pem -pubout -out peer_server_pub.pem
```

Repeat the same pattern for a client identity, for example:

```bash
openssl genpkey -algorithm ED25519 -out peer_client_key.pem
openssl pkey -in peer_client_key.pem -pubout -out peer_client_pub.pem
```

#### 3. Create the unsigned certificate body

The certificate input profile is documented in [docs/SYSTEM_BOUNDARY.md](docs/SYSTEM_BOUNDARY.md). A minimal server leaf example looks like:

```json
{
  "version": 1,
  "serial": "srv-0001",
  "issuer_id": "deployment-admin",
  "subject_id": "bridge-server-01",
  "subject_name": "Public Bridge Server",
  "deployment_id": "lab-a",
  "public_key_algorithm": "Ed25519",
  "public_key": "BASE64_ENCODED_PUBLIC_KEY",
  "roles": ["server"],
  "issued_at": "2026-04-04T12:00:00Z",
  "not_before": "2026-04-04T12:00:00Z",
  "not_after": "2027-04-04T12:00:00Z",
  "constraints": []
}
```

Replace `BASE64_ENCODED_PUBLIC_KEY` with the actual leaf public key material.

Important:

- the file must be one valid JSON object
- include the opening `{` and closing `}`
- do not paste multiple JSON objects into the same file

If you want to sanity-check the file before canonicalizing it:

```bash
python -m json.tool peer_server_cert_body.json > /dev/null
```

#### 4. Canonicalize the certificate body before signing

One simple dependency-light way is to use Python itself to emit a stable compact JSON form:

```bash
python -c "import json,sys; print(json.dumps(json.load(open(sys.argv[1], 'r', encoding='utf-8')), sort_keys=True, separators=(',', ':')))" \
  peer_server_cert_body.json > peer_server_cert_body.c14n.json
```

If that command fails with `JSONDecodeError: Extra data`, the input file is not a single valid JSON object. A common cause is a missing opening `{` or accidentally pasting extra lines into the file.

The runtime signs the canonicalized certificate body, excluding the `signature` field itself.

#### 5. Sign the canonicalized body with the admin root key

```bash
openssl pkeyutl -sign -rawin \
  -inkey admin_root_key.pem \
  -in peer_server_cert_body.c14n.json \
  -out peer_server_cert.sig
```

Optional verification step:

```bash
openssl pkeyutl -verify -rawin -pubin \
  -inkey admin_root_pub.pem \
  -in peer_server_cert_body.c14n.json \
  -sigfile peer_server_cert.sig
```

#### 6. Provide the runtime inputs

For cert mode, each node needs:

- its own certificate body JSON
- its own detached certificate signature
- its own private key PEM
- the deployment root public key PEM
- optionally a revoked-serials file

This stays consistent with the current runtime boundary:

- ObstacleBridge uses key material and certificates
- ObstacleBridge does not generate private keys or sign certificates
- primitive signature verification and encryption/decryption are delegated to the selected crypto library in the delivered secure-link runtime

#### 7. Enable certificate mode on each node

After certificates are created and signed, wire cert-mode inputs on both nodes and restart.

On each peer (server and client), set secure-link to cert mode in config:

```json
"secure_link": true,
"secure_link_mode": "cert",
"secure_link_require": true,
"secure_link_root_pub": "/path/admin_root_pub.pem",
"secure_link_cert_body": "/path/this_node_cert_body.json",
"secure_link_cert_sig": "/path/this_node_cert.sig",
"secure_link_private_key": "/path/this_node_key.pem",
"secure_link_revoked_serials": ""
```

- use the same `admin_root_pub.pem` on both nodes, but different leaf cert/key per node
- server node uses server leaf cert+key (roles should include `server`)
- client node uses client leaf cert+key (roles should include `client`)
- keep `secure_link_require=true` so the runtime fails closed (no plaintext fallback)

Restart both peers, then verify in WebAdmin or API:

- `/api/peers` shows `secure_link.state=authenticated`
- certificate identity fields are populated (subject/issuer/deployment/trust)

Optional operations follow-up:

- maintain `secure_link_revoked_serials` and use `/api/secure-link/reload` (or WebAdmin reload actions) after updates

## Notes
- Listener mode intentionally ignores `--own-servers`, because a multi-peer listener cannot unambiguously bind one local listener to one remote peer.
- Multi-transport mode is currently intended for listening instances without configured transport peers (for example no `--udp-peer`, `--tcp-peer`, `--quic-peer`, or `--ws-peer`).
- WebSocket listener mode supports multiple simultaneous peers with per-peer mux-channel rewriting so that peer-local channel IDs do not collide inside the shared mux logic. Each accepted peer must establish RTT liveness within 60 seconds and is closed independently if it later loses RTT liveness, so a stale socket cannot keep the listener transport falsely ready.
- Python listener-side remote TCP services use per-service single-flight startup, so catalog installation and listener self-healing cannot race into duplicate port binds.

## For Contributors

### Contributor guidance
- Development process: [docs/DEVELOPMENT_PROCESS.md](docs/DEVELOPMENT_PROCESS.md)
- User use-cases in the README: [README.md](README.md)
- System boundary and assumptions: [docs/SYSTEM_BOUNDARY.md](docs/SYSTEM_BOUNDARY.md)
- Requirements: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md)
- MyUDP transport design: [docs/MYUDP_DESIGN.md](docs/MYUDP_DESIGN.md)
- Security design and threat scenarios: [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md)
- Testing guide and traceability entrypoints: [docs/README_TESTING.md](docs/README_TESTING.md)
- Runtime performance investigation and monitoring: [docs/Runtime.md](docs/Runtime.md)
- Enable local pre-commit guards once per clone: `./scripts/install_local_hooks.sh`

Testing statistics and traceability are now reported per product instead of as one blended count blob. See [docs/README_TESTING.md](docs/README_TESTING.md) for the detailed guide, and use `python3 scripts/report_product_traceability.py` for the current machine-derived snapshot. Use `python3 scripts/report_runtime_option_type_matrix.py` to compare published option shapes across Swift iOS/macOS/Linux and Python macOS/Linux/Windows; `python3 scripts/check_runtime_option_type_matrix.py` enforces the zero-`TYPE-MISMATCH` baseline. In the product traceability report, `python` means the Python CLI/runtime product across supported host operating systems, including macOS Python; `macos` means the macOS Swift app product. The shared Swift package boundary is exercised separately through the `ObstacleBridgeCore` and `ObstacleBridgeApplePackageProbe` build targets.

The native Python and compiled Swift TUN helpers share Linux lifecycle hardening: package-prestarted helper handoff for Synology packaging experiments, helper and inline process-identity reporting on the TUN page, support-diagnostics exposure through `/api/status`, readiness-owned `O_NONBLOCK` and bounded Linux/macOS Python helper packet draining, helper-reader ownership handoff protection for shared-TUN helper mode, peer-plus-channel scoped shared-TUN routing so independent listener clients may use the same channel number and the actual shared server TUN reader retains peer routing across ChannelMux instances, full-tunnel policy routing that retains every kernel-connected local LAN such as libvirt and VMware bridges in the main table without replacing it through an underlay even when explicitly excluded, non-blocking Admin Web verification probes so live TUN diagnostics stay responsive while peer/global internal ICMP checks refresh in the background, and route-only included-route enable/suspend control for supported helper backends. Shared Apple UDP receives use `DispatchSourceRead` with `MSG_DONTWAIT`; Python Admin-child bootstrap and owner-lifetime IPC use awaited descriptor reads, while the isolated child-log relay and restart-placeholder web handoff use readiness-gated nonblocking receives. Diff-based Python and Swift CI guards preserve the no-new-blocking-I/O rule, requiring a documented bounded exception where an asynchronous dependency boundary is unavailable. The cross-layer connection lifecycle and rotation rework has typed transport and SecureLink propagation; SecureLink reports failure without initiating reconnect, and a new SecureLink session is considered recovered only after peer-confirmed authentication, while Compression, ChannelMux, Runner, and Swift adoption remain in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Oversized protected WebSocket UDP coverage verifies exact payload bytes and peer counters across the fragmentation boundary; diagnostic log routing remains an operator aid rather than a wire-contract dependency.

Configured server-owned shared TUN interfaces stay open while overlay peers reconnect: the runtime clears peer channels and pauses admission without removing the helper-managed interface or its host-network state. A listener return packet is admitted only through an active remote-peer binding that resolves to that shared device; the server's proactive local listener `OPEN` is control-plane announcement state and cannot create an ownership-route candidate. Elevated Linux coverage invokes a completed live PSK SecureLink rekey through its passwordless-elevation launcher and proves subsequent shared-TUN client-to-client packet carriage. Python ChannelMux recreates a configured local TUN binding from its bounded maintenance sweep when a transport epoch cleared it before SecureLink application readiness returned, and advances the local TUN-admission epoch there so recovered channels forward packets. Python ChannelMux, the Apple UDP owner, and the native Linux Swift packet-tunnel owner retain their local TUN channel and make bounded current-epoch OPEN reannouncements only while outbound traffic lacks inbound delivery, recovering from a lost reconnect control frame without an Admin API or WebAdmin change. A Python shared-TUN listener reannounces separately to each active authenticated peer so peer-scoped TUN data remains counter-contiguous. The native Linux myUDP owner keeps its readiness-driven receive path non-terminal and treats delayed UDP port-unreachable reporting as a retryable fresh-epoch signal.

The shared Python/Swift ChannelMux fixture passes explicit inbound DATA and
CLOSE counters for server and client paths to preserve the portable Core replay
contract in parity tests. Those counters are independently sequenced for each
authenticated peer and TCP, UDP, or TUN service channel, so interleaved
services do not produce false discontinuities.

The same Core contract reserves odd ChannelMux IDs for peer/client owners and
even IDs for listener owners; Linux, macOS, and iOS use that shared allocation
policy rather than platform-specific ID assignment.

Cross-runtime service qualification separately observes protected-overlay
readiness and asynchronous local TCP-listener publication before sending data,
recreating the pre-send client socket while bounded transient refusal or
connection-abort results clear.
Its concurrent Linux Swift/Python catalog cases allocate every overlay,
service, target, and Admin port from worker-partitioned ranges, preventing
released ephemeral-port collisions between xdist workers.

Admin metadata is limited to current process, uptime, transport, build, and
dependency information; it omits retired crypto-extraction and snapshot-cache
diagnostics.

### Current coverage snapshot
Current snapshot from `python3 scripts/report_product_traceability.py`:

#### Suite statistics

| Product | Test files | Test defs |
| --- | ---: | ---: |
| Python CLI/runtime, including macOS Python | `85` | `1285` |
| macOS Swift app | `1` | `102` |
| iOS app/extension | `33` | `261` |

#### Requirement traceability

| Product | Integration covered | Unit covered | Any covered |
| --- | ---: | ---: | ---: |
| Python CLI/runtime, including macOS Python | `82/94 = 87.2%` | `92/94 = 97.9%` | `92/94 = 97.9%` |
| macOS Swift app | `5/94 = 5.3%` | `14/94 = 14.9%` | `19/94 = 20.2%` |
| iOS app/extension | `10/94 = 10.6%` | `28/94 = 29.8%` | `30/94 = 31.9%` |

#### Architecture traceability

| Product | Integration covered | Unit covered | Any covered |
| --- | ---: | ---: | ---: |
| Python CLI/runtime, including macOS Python | `8/8 = 100.0%` | `8/8 = 100.0%` | `8/8 = 100.0%` |
| macOS Swift app | `3/8 = 37.5%` | `4/8 = 50.0%` | `5/8 = 62.5%` |
| iOS app/extension | `4/8 = 50.0%` | `8/8 = 100.0%` | `8/8 = 100.0%` |

The supporting manifests remain shared:

- product-requirement traceability: [.github/requirements_traceability.yaml](.github/requirements_traceability.yaml)
- architecture traceability: [.github/architecture_traceability.yaml](.github/architecture_traceability.yaml)

This baseline also includes explicit traceability for the layered reconnect contract where a Python `myudp` transport-loss callback clears stale RTT readiness and publishes the disconnected lifecycle edge before its liveness runtime detaches, the lower overlay transport can remain connected while SecureLink is still re-handshaking, and a paused myUDP relay can return with a different server-observed UDP source port only when the replacement listener child also regains ChannelMux service ownership rather than merely authenticating. Linux Swift foreground `myudp` recovery probes retain the independent peer endpoint until its protected reply is drained and the client has emitted a Core CONTROL or IDLE acknowledgement, allow a repeated-loss probe's first protected application record through its test-owned subprocess deadline, survive two independently dropped protected application copies and a delayed, duplicated, reverse-ordered multi-chunk reply while returning Core CONTROL and IDLE effects in the same protected exchange, and a macOS mixed Swift/Python `myudp` matrix recovers a full CONTROL missing list by splitting retransmissions into wire-valid DATA batches. The mixed host-runner qualification builds only the current host binary and leaves checkout-owned Finder metadata untouched. A valid wire-sequential end-to-end counter-rollover probe remains an explicit qualification gap.
Linux Swift Admin additionally publishes one redacted Core/adapter peer projection with lifecycle/readiness, epoch/session diagnostics, retry presentation, protected-frame counters/totals, sampled ChannelMux RX/TX rates, connection-row-derived TCP/UDP/TUN counts, and the shared delay-throttle summary. The projection deliberately excludes PSKs, nonces, keys, and plaintext; broader Python failure-category detail remains tracked as an explicit Linux Swift gap.
Its silent-peer qualification records a replacement authenticated snapshot before retired protected data withdraws that epoch.
It also covers the dedicated TUN / Routing admin surface for global-connectivity name-resolution reporting and the ChannelMux ICMP breadcrumb lane used to correlate local-TUN read, overlay send/receive, and local-TUN write decisions during packet-loss investigations. TUN-helper lifecycle diagnostics and low-level counters remain available in its collapsed Technical details disclosure. Python and iOS regression coverage additionally guards the shared ChannelMux, packet-flow, and ICMP/name-resolution admission boundaries so no TUN-originated traffic is emitted before the layered connected state is reached. Once ready, TUN reads remain unthrottled; only completed ChannelMux TUN data is dropped immediately before SecureLink when estimated transport delay reaches two seconds.
The authenticated TUN-helper protocol-v1 header and JSON control envelope are Core-owned, so a Python runtime can use the same local helper wire contract with compiled Linux and macOS resource owners instead of accepting a platform-specific control ABI. Core also owns canonical JSON serialization for Linux and Apple Admin documents, while service catalogs retain their protocol key order. Each selector rebuilds when the compiled helper's embedded Git identity is dirty, absent, or mismatched; authenticated macOS clients receive helper-originated packet/event frames and use the Python-compatible subnet-peer default when a tunnel gateway is omitted.
The current snapshot coverage also includes peer-admin reporting for applied stream endpoints, so `/api/peers` can distinguish a configured multi-host candidate list from the concrete `ws` or `quic` peer address that was actually selected.

This top-level section is intentionally compact and honest. Keep the detailed behavior, rationale, and scenario-level discussion in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SYSTEM_BOUNDARY.md](docs/SYSTEM_BOUNDARY.md), and [docs/README_TESTING.md](docs/README_TESTING.md).

### Python/Swift drift indicator
Current snapshot from `python3 scripts/report_python_swift_drift.py`:

This section is intentionally narrower than product coverage. It shows the evidence we have that Python and Swift are functionally aligned, not a claim that the two implementations are fully equivalent.
Desktop-only process ownership is reviewed across macOS and Linux; iOS extensions retain their separate execution boundary.

| Evidence lane | Meaning | Integration covered | Unit covered | Any covered |
| --- | --- | ---: | ---: | ---: |
| Direct unit parity | Python and Swift produce the same bytes or state transitions for the same inputs | `0` | `120` | `120` |
| Mixed-runtime integration | Python and Swift runtimes interoperate over live overlay paths | `12` | `0` | `12` |
| Swift-backed integration | Swift host-runner behavior is exercised against Python-backed expectations and peers | `94` | `0` | `94` |
| Swift contract probes | Swift-only contract tests guard expected behavior without directly comparing Python output | `0` | `35` | `35` |
| Total parity-oriented evidence | Sum of the lanes above | `113` | `155` | `268` |

Important caveat:

- this is evidence of drift resistance, not proof of full equivalence
- physical-device iOS behavior is still not covered by a full automated parity lane
- new Swift-only features still need explicit parity or interop tests before they should be considered aligned by default

### CI split note

- Routine Linux CI builds and publishes the release Swift runner, then restores execute permission on downloaded native runner and worker artifacts before peer-worker qualification. It rebuilds the Swift test graph from the checked-out source before running the focused `ObstacleBridgeLinuxLiveRuntimeTests` and `ObstacleBridgeChannelMuxEgressSequencerTests`; this prevents a restored scratch directory from executing an obsolete test bundle. `test_native_proxy_supervisor.py` owns the Swift-supervisor contract for both the Python and native proxy workers in their process-native harness, so the broad hosted SwiftPM runtime suite does not duplicate that cross-process launch; the local/package SwiftPM probe remains available for direct validation. It then runs the 28 Linux-Swift integration scenarios with `pytest -vv --timeout=90 -n 4 tests/integration/test_overlay_e2e.py -m "not windows_only" -k "linux_swift"`. The macOS Swift-backed lane also runs the Core egress-concurrency suite before device qualification. A separate runtime-interop matrix invokes the same basic `test_overlay_e2e.py` catalog as Python↔Python and Python-listener↔Linux-native-client, retaining each pairing's child-process logs as artifacts and checking native service-byte projection; an authenticated-startup failure includes bounded tails from both participants. Its five-record, 65,535-byte native-myUDP pressure case obtains listener readiness from the native Admin snapshot, so no synthetic TCP connection enters the measured send-window workload. Listener service checks read the common `/api/peers` wrapper before inspecting peer rows. The broad 193-case overlay lifecycle suite is a manual workflow-dispatch qualification command so unrelated socket/process shutdown waits do not delay ordinary PR feedback.

- A repository-wide Swift concurrency guard requires changed `@unchecked Sendable` collection owners to declare actor/lock/serial ownership and concurrency-test evidence; any narrowly audited exception is pinned by exact source identity, type, ownership marker, and host test. On a first branch push or when a force-push predecessor is unavailable, it resolves GitHub's base SHA to the branch merge base. macOS runs the shared Core collection suite with Thread Sanitizer.
- A separate Linux Swift LeakSanitizer job builds the native runner with AddressSanitizer, performs Python-peer myUDP/SecureLink, foreground WebAdmin/local-diagnostic-log, authenticated TUN-helper IPC lifecycle, and sustained TCP service traffic through ten time-triggered SecureLink rekeys; it fails if a Swift process exits with a sanitizer error or reports a retained allocation. Its independent job budget keeps sanitizer compilation outside the shared Linux integration lane.
- Linux runs the elevated TUN subset separately with `pytest -q tests/integration/test_linux_elevated.py -m "linux_elevated"`
- The manual `run_linux_swift_privileged_tun` integration-workflow input targets an `obstaclebridge-privileged` self-hosted Linux runner and executes `OBSTACLEBRIDGE_PRIVILEGED_TUN=1 ./scripts/run_linux_swift_privileged_tun_tests.sh`, which builds the product and qualifies native Swift TUN, route, DNS, and hook lifecycle effects plus real TUN UDP receive and TCP round trips while both WebAdmin endpoints remain responsive through three SecureLink rekeys.
- macOS runs the Python elevated TUN matrix separately with `./scripts/run_macos_elevated_tests.sh`. The default Swift elevated matrix, `./scripts/run_macos_swift_elevated_tests.sh`, is the supported functional fallback coverage: it builds once, proves real Swift-owned `utun`, route/DNS hook apply/remove, and packet carry through the bundled HostRunner’s automatic XPC-or-Darwin-loopback choice. The utun adapter rebases the raw IP payload after removing Darwin’s four-byte family header before it reaches shared Core. Local operators can use `--interactive-elevation` for the Terminal administrator prompt; unattended CI uses scoped passwordless `sudo`. Packaged-SMAppService/XPC activation, installed-artifact lifecycle, and XPC helper-death scenarios are explicitly excluded while the known macOS 26 BTM `fullPath is nil` blocker remains unresolved. They run only with `--run-packaged-xpc-qualification` as focused resolution evidence and do not make the routine functional result fail. The Swift wrapper reuses one complete app build for selected tests, monitors cold builds by compiler/process-tree activity rather than a fixed build deadline, and allows 300 seconds per live test. Hosted macOS skips the host-runner packet-injection lane because it cannot grant the required TUN permission, and skips the Python inline route/DNS mutation case before any hook runs because changing hosted-runner network state can sever the Actions control connection; both remain required on authorized local macOS. The Python elevated matrix runs every privileged case in a separate job, while the wrapper emits unbuffered start/result lines and final host diagnostics; the affected job name remains visible even if a hosted runner loses its log connection.
- The macOS Swift-backed CI lane builds, verifies, packages, and tests one normal app bundle from its clean checkout. It retains that ZIP, SHA-256, and build-info JSON as CI evidence; successful `main` builds replace the macOS asset on the `macos-preview` GitHub prerelease for toolchain-free evaluation. The preview is ad-hoc signed rather than notarized, so users must verify its published SHA-256 and it is not production signing/XPC qualification evidence.
- Six independent `main`-branch publishing workflows attach additional assets to that same prerelease: a Synology DSM `.spk`, an installable Python source ZIP, Fedora 44 plus Ubuntu 22.04.5 LTS and Ubuntu 24.04.5 LTS native Swift archives, and an unsigned iOS Simulator IPA. They run in parallel with the macOS lane. The iOS IPA is for Simulator use only; it is not a signed device or TestFlight distribution. Every asset has a companion SHA-256 file.
- Swift raw-source probes compile each referenced product dependency rather than relying on incidental compiler ordering; the iOS TUN helper and shared TCP-owner probes cover RuntimeConfig, its Core configuration and packet-tunnel route policies, the delivery-fence codec, and the Darwin-specific POSIX resolver. Large-stream matrix cases use separate Admin port pairs on macOS.
- Windows runs the Windows-specific non-elevated integration subset with `pytest -q -n 4 tests/integration/test_overlay_e2e.py -m "windows_only"`
- Windows runs the elevated TUN subset separately with `pytest -q tests/integration/test_windows_elevated.py -m "windows_elevated"`, including inline WinTun channel-open coverage plus `windows-native` helper-mode route/address/DNS apply, packet carry, helper-death warning, and Admin-triggered stale-state repair coverage when Administrator rights and a usable `wintun.dll` are available
- The iOS E2E testing set is tracked separately from the bridge.py shared gate:
  - host-side iOS E2E/runtime contract coverage: `pytest -q tests/integration/test_ios_e2e.py`, including the myUDP packet-tunnel remote-admin regression that exercises forwarded `/api/status`, `/api/live`, and WebAdmin asset reachability without stalling the iOS bridge queue behind TUN verification waits
  - the simulator test-build lane exercises the iOS Swift overlay and simulated TUN against a Python host peer after layered application readiness; VPN and system TUN acceptance remain device-only
  - opt-in simulator overlay coverage uses the test-only app build and commands in `docs/README_TESTING.md`
  - focused iOS companion/E2E Python tests: `pytest -q ios/tests`
- Recent validation for this branch used the Windows-local unit suite, the Windows `windows_only` subset, the Windows elevated TUN subset, and the Linux shared integration subset; the dedicated Linux elevated subset is part of the split CI expectation as well.
- The Linux shared integration subset is currently validated with the runtime-generated localhost TLS fixture set, availability-aware loopback allocation, and bounded listener-service recovery probes after peer replacement; concurrent native Admin cases use distinct loopback addresses as well as ports.
- Certificate revocation reload coverage now treats `/api/status` reload scope/result and dropped-peer counters as the stable post-disconnect signal, because the peer-scoped failed row can be transient after the revoked secure-link session is torn down.
- The Linux shared subset also includes a listener stale-junk-peer regression that waits for `/api/peers` decode-error visibility before asserting stale-row reap behavior, which keeps the gate aligned with the admin snapshot's eventually consistent update path.
- macOS elevated scripts preserve the GitHub Actions marker through sudo so hosted-runner diagnostic branches remain active after privilege escalation.
- SecureLink keeps a 60-second deadline for initial authentication and for a pending rekey on either peer role; the portable Swift Core peers and fuller platform runtimes fail closed rather than remaining indefinitely rekeying while lower transport RTT control traffic continues. Equivalent listener rekey-hello retransmits retain their first deadline.
- The portable Swift Core and Python PSK peers implement the explicit rekey hello/reply/commit/done exchange with authenticated pending keys, idempotent reply-to-commit and commit-to-done retransmission, client-send hold between commit and done, serialized session cutover, a bounded prior inbound-generation overlap selected by its session identifier with an independent replay counter, fresh directional counters, replay rejection, and authoritative authenticated-generation/completed-rekey totals; automatic triggers and broader operational lifecycle reporting remain owned by the fuller platform runtimes during Core convergence.
- The Core client also provides injected session-id/random-byte sources and a pollable protected-frame/time rekey policy. Runtime adapters supply the scheduler, configuration, and operational state around that common policy.
- Apple SecureLink delegates its PSK frame namespace, derivation, proofs, protected-frame AEAD, peer-confirmed readiness, session/counter and pending-rekey/send-hold snapshots, and client/listener handshake, data, rekey, and deadline lifecycle to the pinned Core `Crypto` surface; the Apple frame/JSON facade has no transcript/proof/key-derivation compatibility API, and generated projects add the product as both a target dependency and framework reference, while Apple retains only transport and operator-status adaptation.
- The macOS ChannelMux parity runner compiles the canonical Core source, SecureLink transcript, runtime-metrics support, native-service specification, and RuntimeConfig route policy with portable service, listener-hook, tunnel-routing, UDP-peer, overlay-planning, first-start, Admin authentication/configuration-change challenge orchestration, TUN-helper protocol/state/loopback semantics, TUN state/effect policy, overlay-channel coordination, and remote-service catalog facade required by the TCP and UDP owners with its pinned `Crypto` module. Its local-TCP EOF comparison waits for all scheduled dial and receive work rather than relying on task order, so a timeout wrapper cannot hide the required CLOSE frame; its myUDP Python reference peer remains bound until test teardown if the post-reply acknowledgement has not arrived, preventing a loaded CI host from converting reply drain into a port-close failure. Linux shared and Swift-backed macOS CI report each active test, enforce bounded pytest/compiler timeouts, and stop at 15 minutes if an otherwise quiet probe cannot finish.
- `ObstacleBridgeNativeCrypto` is the required Objective-C selector boundary only: it delegates HKDF, PBKDF2, AEAD, Ed25519, and X25519 to Core and does not import CryptoKit or CommonCrypto.
- Swift Core owns the canonical RuntimeConfig schema, scalar parsing, grouped-payload detection, overlay bootstrap selection, transport peer field selection, WebSocket peer-address parsing, overlay payload/inflight limits, peer-exclusion route derivation, admin-auth update transitions, configuration-secret field selection, and versioned URL-safe envelope serialization; Apple and Linux retain their respective machine-identity and ChaChaPoly/HKDF adapters, while Linux uses the Python-compatible `enc:v1:` envelope rather than a policy fork.
- Apple-only Swift adapters are co-located under `swift/Sources/ObstacleBridgeAppleShared`; macOS and iOS product closures reference that source root directly, while portable behavior remains in `ObstacleBridgeCore`.
- Product entrypoints live beside their platform sources: `ObstacleBridgeiOS`, `ObstacleBridgeMacOS`, and the consolidated Linux executable plus `Adapters` subtree under `ObstacleBridgeLinux`.
- The iOS project patcher keeps its repository-relative Swift references at the canonical project-root depth, repairs stale generated references after source-root moves, includes complete Core ChannelMux codec ownership in its Apple targets, restores missing CPython extension-framework metadata before bundle validation, and re-signs each extension framework with its final plist bundle identifier.
- Swift Core owns packet-tunnel IPv4/IPv6 route-record validation, containment, IPv4 subnet-mask derivation, and diagnostic projection; Apple retains `NEPacketTunnelNetworkSettings` projection, while Linux packet-device route/DNS integration remains `LSW-SC.2L-L`.
- Swift Core owns proxy HTTP/SOCKS parsing, authority normalization, proxy-header rewriting, and credential validation. Apple retains Network.framework listener/connection effects; Linux listener admission remains a separate `LSW-SC.2L-A` integration.
- Swift Core owns overlay connection-row serialization plus state and traffic transitions; Apple retains Network.framework endpoint projection and connection drivers, with Linux connection-owner adoption separately tracked by `LSW-SC.2L-A`.
- Swift Core owns Admin live-topic admission, tab-to-topic projection, and polling intervals; Apple retains the Network.framework listener and WebSocket session driver, with Linux Admin-Web adoption separately tracked by `LSW-SC.2L-A`.
- Swift Core owns peer-address parsing, family preference, literal normalization, compatibility, and ordering; Apple retains POSIX resolution and sockaddr conversion, with Linux resolver adoption separately tracked by `LSW-SC.2L-A`.
- Swift Core owns TUN-probe target-family policy, outstanding-probe state, ICMP-reply accounting, counters, cache retention, and diagnostic projection; Apple retains POSIX target lookup plus packet-device and waiter delivery, with Linux admission separately tracked by `LSW-SC.2L-I`.
- myUDP listener peers that continue control traffic without producing an application payload are removed after a bounded pre-auth grace period; Swift myUDP clients publish the remaining app-readiness recovery time and rebuild the sole peer socket before retrying SecureLink.
- Admin status polling keeps a minimal live-session fallback when stats snapshotting fails before a cached status exists.

### Development environment and procedure
- Feature development is done on Fedora 42.
- The primary IDE is Visual Studio Code.
- ChatGPT 5.4 Codex integration is used for implementation support.
- Changes are mainly prompt-driven, with comparatively little direct source editing by hand.
- On each change, the focus is on test feedback and on extending the test environment to cover the functional increase.
- Integration testing is executed on a local machine running Python 3.13.12.
- After successful local validation, deployment is tested on a VPS running Ubuntu 24.04.03 LTS with Python 3.12.3 and a Fedora 42 client system.
- After successful validation there, deployment is also intended for the productive NAS environment running Synology DSM with SynoCommunity `python3.14`.
- The currently proven Synology operator path is: install SynoCommunity `python3.14`, SSH to the NAS, run `sudo python3.14 -m pip install -e .`, then start with `sudo python3.14 -m obstacle_bridge`.
- The repository now also carries a Synology DSM SPK wrapper for that NAS path. The current SPK is explicitly marked as a beta package, declares a `python314` package dependency, emits a DSM-acceptable outer SPK archive layout, bootstraps Python dependencies into the package var directory, keeps DSM-managed service restart behavior aligned with the bridge runtime's dedicated restart exit codes, and supports a package-user helper-handoff prototype that prestarts helper metadata and lets the runtime attach through `OBSTACLEBRIDGE_PRESTARTED_TUN_HELPER_CONFIG`. The current service runner also temporarily relaxes shell `errexit` around the bridge child process so restart exit codes `75` and `77` can be handled by the wrapper loop instead of being misreported to DSM as a final stop. Current DSM 7.2.2 installation policy still keeps the installable package on the package-user side of the privilege boundary, so the wrapper remains suitable for transport/service relay and helper lifecycle experiments rather than a root-owned Synology TUN appliance; see [docs/synology_design.md](docs/synology_design.md), [synology/README.md](synology/README.md), and `python3 scripts/build_synology_spk.py`.

### Trouble shooting recommendations
Debugging in a project like this can be difficult because the behavior emerges from the interaction of different peers, while the relevant evidence is often hidden in a large amount of runtime data.

For CPU, memory, wakeup, and performance-regression diagnosis, use the [runtime performance investigation and monitoring guide](docs/Runtime.md).
The Python and Swift runtimes' in-process monitoring foundation is bounded and
dependency-free: it keeps fixed-bucket, fixed-window aggregate timing for
approved categories, while their runtime owners sample process CPU and memory.
Python and Swift Linux obtain current RSS, Python Windows obtains its current
working set through PSAPI, while macOS Swift uses Mach resident memory. iOS Runtime Analysis instead presents Mach physical footprint in its
Footprint meter, with a 50 MiB observed Network Extension termination-risk
threshold; resident memory remains available as diagnostic evidence. Cached
redacted status exposes bounded current/lifetime/recent process-memory
aggregates; Python additionally accepts an optional process-local warning limit.
the local smoke is socket/TUN-free, and the WebAdmin Runtime Analysis view
shows lifetime and trailing-two-second peak CPU and uninterrupted-work signals;
contributors across overlay receive preparation/data/idle/control, retransmit
reported-missing/unconfirmed sweeps, SecureLink worker/crypto, compression
frame/encode/decode, Apple transport parse/per-payload SecureLink/ChannelMux/
TUN/TCP/UDP/egress/lifecycle boundaries,
TCP server/client/write/close and client-open Core/publication/connection/receive
boundaries, timer, status statistics,
session summaries, worker state, telemetry state, TUN-helper state, peer-stack
state, runtime-metrics/health projection,
connections, peer inventory, build-info, security-advisor, logging, ChannelMux,
and TUN callbacks. myUDP receive and unconfirmed retransmission work use
bounded event-loop FIFOs so a congested window or multi-chunk batch yields
between fixed-size work slices.
Python UDP logging, including the supervised private worker capability path,
is callback-owned and does not retain a worker in a blocking socket receive
loop.
and TUN boundaries are displayed as event-loop occupancy estimates. Inclusive
queue, transaction, payload-batch, TCP-message-dispatch, or TUN-payload wrappers that span separately measurable subtasks are not
shown as uninterrupted-work signals. The
portable Swift Core supplies the same redacted runtime-metrics
status shape to Linux, macOS, and iOS hosts for its shared overlay, SecureLink,
compression, timer, detailed myUDP receive/retransmit boundaries, and its
actionable leaf transport boundaries. On iOS, the TUN / Routing page also
shows the packet-flow FIFO high-water level for the trailing two seconds and
since extension-process start, with its fixed 2,048-packet capacity.
Packet-flow PCAP capture is an opt-in, bounded iOS diagnostic facility rather
than a standard forwarding feature; its status reports capture limits and
writer state when enabled. Native provider diagnostics likewise use bounded
asynchronous file writes, retained rotation, and fixed-size Admin tail reads,
so requesting logs cannot load an unbounded file into the extension. Configured
Python, macOS, Linux, and iOS local file logs likewise default to 1 MiB
rotation with bounded retained backups; their Admin fallback readers use a
fixed-size tail, and Linux native lifecycle writes run on a bounded utility
queue. Set the file-size limit to zero only when unbounded retention is
explicitly required.
Native ChannelMux frame diagnostics are opt-in: set
`channel_mux.log_channel_mux` to `DEBUG` only for a focused trace. Otherwise native
transport owners do not install the high-rate event sink, avoiding per-frame
diagnostic formatting on the data path.
Static WebAdmin asset reads similarly wait for operating-system-backed I/O
outside the serving queue; ObstacleBridge keeps no duplicate in-memory asset
cache.
Trailing-two-second projection reads only
the matching rolling slots per category, and Swift derives recent maxima in one
pass over its bounded aggregate set.

- Enable logging on the relevant component, generate log files, and analyze them carefully. In practice it is often effective to use AI assistance to summarize the logs and provide reasoning about the likely sequence of events.
- Avoid guessing. If the evidence is not strong enough, extend the logging so that the next run produces harder facts instead of more assumptions.
- Keep in mind that the application log only shows what the application is attempting to hand over to the network stack. That does not necessarily prove that the same traffic was actually sent on the network or reached the remote side.
- When transport behavior is in doubt, capture network traffic with tools such as `tcpdump`. Do this on both peer client and peer server whenever possible so the full picture can be reconstructed from both ends.
- Try to reproduce problems in a lower-complexity environment such as the local development machine before debugging them in a more distributed or production-like setup.
- Create integration test cases for controlled reproduction whenever a bug or unclear transport interaction is found.
- Add those reproduction cases to the regression suite so future releases continue to cover the behavior and the functionality does not silently erode over time.

### Testing strategy
- Run the regular pytest suite during normal development to cover unit, integration, and overlay harness regression paths.
- Use the parallel overlay harness for frequent end-to-end validation when transport and socket behavior matter most.
- Keep reconnect, listener, and concurrent multi-peer coverage in the regular regression flow instead of treating them as occasional manual checks.
- Keep the throttled TCP-overlay fairness case in that flow: four synchronized 100 kB downloads sharing one 10 kB/s relay must expose any channel that monopolizes the aggregate path; the shared Python/Swift persistent per-source round robin schedules every TCP, UDP, TUN, and control mux record.
- Keep Python TCP, QUIC, and WebSocket reconnect cleanup covered through stopped-event-loop teardown so supervisor restarts do not emit secondary coroutine-close exceptions.
- Keep UDP multi-peer resolution coverage aligned with dual-stack behavior: `prefer-ipv6` selects IPv6 only with a global IPv6 source when IPv4 is also available, otherwise starts on IPv4; immediate route/address errors also advance to IPv4, while IPv4-mapped sends remain supported on IPv6 sockets.
- Keep the Python and Swift `prefer-ipv6` peer-resolution contract pinned for native IPv4 literals: resolution should keep the IPv4 host identity intact, while IPv4-mapped notation is reserved for IPv6 socket send compatibility.
- Keep reconnect waits aligned with expected process self-restarts, so a freshly relaunched peer gets a bounded chance to reconnect before the integration harness reports failure. Linux native foreground restart records its actor-owned restart request before signalling shutdown and consumes it once before relaunch or exit.
- Keep secure-link multi-peer listener probes gated on authenticated peer state before expecting client-published services to accept traffic.
- Keep WebSocket reconnect coverage in that same regression flow, including secure-link cases that must emit a fresh connected edge after transport-epoch restart instead of inheriting stale connected state from the previous socket.
- Keep TCP, WebSocket, QUIC, and myUDP lower-stream resume coverage aligned: each uses its retained lower-session identity and the one plaintext delivery fence above compression and optional SecureLink so an established ChannelMux TCP service stream continues without record loss after reconnect. The WebSocket proofs cover both cleartext recovery and a byte-exact SHAKE-256 stream interrupted before SecureLink re-authentication, including the production Python-listener↔macOS Swift-client pairing; the protected myUDP proof applies the same deterministic in-flight byte check through the shared SecureLink rekey transition while retaining its UDP endpoint and ChannelMux owner. These tests also prove that listener peers reusing a ChannelMux channel number stay separately routed.
- Keep TUN recovery covered across runtimes: Python announces each configured local TUN listener with `OPEN` after authenticated overlay readiness; Swift does the same for myUDP, TCP, WebSocket, and QUIC after discarding stale mux state, advancing the ChannelMux connection sequence, regenerating startup control frames, and replaying the catalog immediately before the fresh TUN `OPEN`.
- Keep Linux TUN-hook regression coverage aligned with real route behavior, including exact excluded-route snapshotting so local subnets remain bound to their original interfaces during full-tunnel setup.
- The full testing catalog, commands, and scenario-by-scenario criteria are documented in [docs/README_TESTING.md](docs/README_TESTING.md).

### Repository layout
- `src/obstacle_bridge/` — main implementation.
- `tests/unit/` — targeted unit tests.
- `tests/integration/` — end-to-end and subprocess tests.
- `scripts/` — development helpers.
- `docs/` — main project documents such as requirements, architecture, development process, system boundary, testing guide, and whitepaper.
- `docs/SECURE_LINK_DESIGN.md` — Phase 0 design baseline for transport-independent tunnel authentication and encryption.
- `docs/refered_docs/` — referenced examples, diagrams, images, and the smoke-test cheat sheet.
- `.github/requirements_traceability.yaml` — product-requirement to test traceability manifest used by the requirements guard and coverage report.
- `docs/WHITEPAPER.html` — full whitepaper requested for this repository update. Rendered preview: `https://htmlpreview.github.io/?https://raw.githubusercontent.com/ohnoohweh/briidge_lossy/main/docs/WHITEPAPER.html`
- `docs/README_TESTING.md` — consolidated testing catalog, execution commands, and regression coverage notes.
- `wireshark/` — Wireshark dissectors grouped by framing/version.
