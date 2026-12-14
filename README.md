# NetPulse

Home network assessment, speed testing and PDF reports in one local program. No cloud account, no AI services.

## Run

```bash
go run ./cmd/netpulse
```

The dashboard opens at http://localhost:8080. To use a phone, press **Connect a phone** and scan the QR code.

| Flag | Meaning |
|---|---|
| `--port 8080` | Dashboard port |
| `--headless` | Do not open a browser |
| `--watchdog` | Log outages every 30 s |
| `--no-lan-scan` | No sweep or port scan of other devices. Use on networks you do not manage |
| `--report file.pdf` | Run one full check, write the PDF and exit |
| `--data dir` | Where the database and pairing token are kept |

Only scan networks you own or have permission to check.

The two-laptop wall test uses UDP 49152 and TCP 49153; allow them in the listening laptop's firewall.

## What it cannot measure

- Per-device traffic: home routers do not share it over UPnP. Run the `/speed` page on each device instead.
- Modem signal levels when the status page needs a login.
- Wi-Fi signal from a phone's browser. Walk a Wi-Fi laptop through the rooms for that.
- Duplicate DHCP servers without administrator rights.

## Develop

```bash
go test -race ./...
```

Rebuild the lookup tables (ASN data from https://iptoasn.com, public domain):

```bash
go run ./cmd/genassets -oui /usr/share/ieee-data/oui.csv -asn ip2asn-combined.tsv.gz
```
