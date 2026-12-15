# NetPulse

Home network assessment, speed testing and PDF reports in one local program for Linux, Windows 10/11 and macOS. No cloud account, no AI services.

## Run

Start the binary for your system from `dist/`, or from source (Go 1.26+):

```bash
go run ./cmd/netpulse
```

The dashboard opens at http://localhost:8080. To use a phone, press **Connect a phone** and scan the QR code.

| Flag | Default | Meaning |
|---|---|---|
| `--port N` | `8080` | Dashboard port |
| `--headless` | off | Do not open a browser; the dashboard still runs |
| `--watchdog` | off | Start logging outages every 30 s |
| `--no-lan-scan` | off | No ping sweep or port scan of other devices. Use on networks you do not manage |
| `--update-db` | | Download fresh provider (iptoasn) and device-maker (IEEE) tables into the data directory and exit |
| `--report file.pdf` | | Run one full check, write the PDF and exit (no dashboard; `--port`, `--headless` and `--watchdog` have no effect) |
| `--data dir` | your user config directory, `netpulse/` | Where the database, pairing token and downloaded tables are kept |
| `--version` | | Print the version and exit |

Only scan networks you own or have permission to check. Without `--no-lan-scan`, a full check pings the addresses on your subnet and probes common ports on the devices it finds.

On Linux the `ping` tool must be installed. `nmcli` and `iw` add Wi-Fi detail.

## Wi-Fi security check

The network this computer is connected to is flagged if it is open or uses WEP (bad), still accepts WPA1 or TKIP (warning), or has WPS enabled (warning), with router steps to fix it.

| System | Encryption | WPS |
|---|---|---|
| Linux | `nmcli` | `iw` (cached scan, no root) |
| Windows 10/11 | WLAN API, so it works in any display language | WLAN API; Windows 11 may require location permission |
| macOS | `system_profiler` | **Not readable.** The report says it was not checked |

The Windows Wi-Fi reader and the macOS CoreWLAN reader are tested against constructed data, not yet on real machines. macOS shows the connected access point's address only with Location Services allowed; without it the sticky-client check is skipped and says so. On Linux without `nmcli`, `iw` lists the nearby networks.

## What a full check also tests

- **Where is the fault?** A hop that ignores ping is timed with TCP connections (ports 443 and 80).
- **Internet speed.** Uploads go to Cloudflare, or to `speedtest.clouvider.net` if Cloudflare refuses.
- **Calls.** A 20 ms packet stream to a public STUN server (Cloudflare or Google), falling back to DNS and then TCP, gives a call score from 1 to 4.5. HTTP/3's UDP port 443 is compared with a TCP handshake to the same address; it is not a full HTTP/3 request.
- **IPv6**, when active: the route, and the path MTU (not on Windows).
- **Certificates** are checked against this computer's trusted root store, so a proxy that decrypts traffic shows up.
- **Ports.** Exposed remote desktop, unencrypted router admin pages, outdated SSH algorithms and SMB without 3.1.1 encryption are marked for review.
- **Printers.** If none announces itself, enter a printer's address or another subnet on the printer card to test whether a guest network or VLAN is hiding it.

Every value on the dashboard can be tapped for its normal range and what to do. Short notices in the corner say when a test starts, finishes or fails.

## 24-hour timeline

With the watchdog on (it stays on across restarts, as do a chosen connection type and the last two-laptop result), the dashboard and PDF show a bar of the last 24 hours: outages, latency spikes (a round trip over 100 ms to the router or modem, 150 ms to the provider or 250 ms to the internet) and the time nothing was monitoring, such as while the computer slept. It samples every 30 seconds, so shorter events can be missed.

## Lookup data

Provider and device-maker tables are built into the program. `--update-db`, or **Update databases** on this computer's dashboard, downloads newer ones from iptoasn.com and the IEEE. They are used when newer than the built-in ones. A failed or implausible download changes nothing. This is the only time NetPulse fetches data to store, and it sends nothing about you.

## Administrator rights

NetPulse runs as a normal user. It pings with the system `ping` tool and opens no raw sockets. One check can need root or Administrator rights: looking for duplicate DHCP servers, which must use the DHCP client port. If that port cannot be opened, the dashboard and PDF list the check as not run.

## My Laptop Security & App Traffic

Lists the programs on the computer running NetPulse that are using the network: listening ports, connections, who owns the remote address, and live speeds. An upload is flagged only after three samples in a row (about 5 seconds). Fixed rules mark each one **Normal**, **Review** or **Suspicious**; the rules' lists (backdoor ports, known browsers and sync programs) are in `data/benchmarks.json`. A flag is a reason to look, not proof of infection, and a program can give itself any name. Command lines are never collected.

| System | Tools used | Per-app speeds | Without administrator rights |
|---|---|---|---|
| Linux | `ss`, `/proc` | TCP only | Other users' and system ports have no program name |
| Windows 10/11 | PowerShell, else `netstat` | TCP only, **Administrator only** | No speeds; some program locations missing |
| macOS | `lsof`, `netstat`, `nettop` | All traffic `nettop` counts | Other users' ports have no program name |

The Windows and macOS collectors are tested against sample tool output, not yet on real machines.

Full reports and paired devices include this list. Use **PDF without usernames** (or `redact=true`) to mask account names in file paths, along with the public address, Wi-Fi and device names and half of each MAC address. Names of one or two characters are masked only where they stand alone in a cell.

## Two-laptop wall test

1. On the laptop at the far wall port, run NetPulse and press **Listen as Wall Receiver**. It shows a 4-digit PIN.
2. On the other laptop, type that PIN and press **Test Wall Port**. If it does not find the listener, type the address the listening laptop shows. When both reach the router but not each other, the result says the switch or VLAN is keeping them apart.

The test sends TCP both ways at once, then 50 Mbps of UDP both ways to measure loss and jitter.

Allow UDP 49152 and TCP 49153 in the listening laptop's firewall. Listening stops after 10 minutes, or when you press Stop.

The PIN is needed to run a transfer or read link speed and error counters. Five wrong PINs shut out that address; twenty in total end the session, and pressing Listen again gives a new PIN.

Both laptops must run the same release.

## Router telemetry

NetPulse asks the router, over UPnP IGD and TR-064, for line status, maximum and DSL sync speeds, uptime and traffic totals. It only reads, and never sends a password. Many routers answer only part of this, or nothing; DSL sync speeds in particular usually need a login. Per-device byte counts and live rates appear only if the router volunteers them over TR-064, which few do. SNMP is not polled for them.

## LAN security boundary

The dashboard listens on all network interfaces so phones can reach it.

- **This computer** has full access.
- **Paired devices** (opened the QR link, which carries a secret token) can see reports, run checks and use every control, including the two-laptop PIN. The QR code and link are shown only on this computer. Delete the `token` file in the data directory and restart to unpair everything.
- **Other devices** get a "not paired" message and the stylesheet. They are limited to a burst of 20 requests, then 2 per second.
- **Connections** from other devices are capped at 32 per address, 128 in total and 64 addresses. This computer is not limited.
- Cross-site requests and unknown host names are refused.

While listening, the two-laptop ports answer private and link-local addresses only. Any of them can learn that a listener exists, with the computer's name.

**Traffic is not encrypted.** The dashboard is plain HTTP and the PIN is sent as plain text, so someone able to intercept traffic on your network could read the pairing token, reports or PIN. Do not use it on networks you do not trust, and do not forward its port to the internet.

A device that floods the network can still slow things down; these limits only bound what NetPulse spends on it.

## What it cannot measure

- Per-device traffic on most routers. Run the `/speed` page on each device instead.
- Modem signal levels when the status page needs a login.
- Wi-Fi signal from a phone's browser. Walk a Wi-Fi laptop through the rooms for that.

## Develop

```bash
go test -race ./...
node --test webtest/toast.test.mjs   # dashboard wording; needs Node.js
```

Build all release binaries and `dist/SHA256SUMS.txt` (runs the tests first; the race detector needs a C compiler):

```bash
scripts/build-release.sh
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

Rebuild the lookup tables (ASN data from https://iptoasn.com, public domain):

```bash
go run ./cmd/genassets -oui /usr/share/ieee-data/oui.csv -asn ip2asn-combined.tsv.gz
```
