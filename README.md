# HostSweep

[![CI](https://github.com/BegdeBekir/HostSweep/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/HostSweep/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find every live host on an internal network — ICMP, TCP, NetBIOS and ARP in one pass.**

HostSweep answers the first question of an internal test: *what is alive?* Many Windows hosts drop ICMP, so it combines
four methods and lists the host as soon as one of them answers. For every host it also collects the names an attacker
would see — reverse DNS, NetBIOS computer and domain name, whether it is a domain controller — the MAC address and vendor
on the local segment, and an OS family guess from the ICMP TTL.

Step **1** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `icmp` | info | Answered an ICMP echo; the TTL gives an OS family hint (Windows 128, Linux 64, network gear 255) |
| `tcp` | info | A TCP port answered with SYN-ACK or RST — the host is up even when ping is filtered |
| `nbns` | info | NetBIOS node status (UDP 137): computer name, domain/workgroup, logged-on user names, MAC, DC role (<1C>) |
| `arp` | info | Present in the local ARP table after the sweep (same subnet), MAC vendor from the OUI |

## How it works

All probes run concurrently with a shared rate limit. ICMP uses the system `ping` (no raw sockets, no root needed). The
TCP method connects to a few ports Windows and Linux hosts almost always answer on (closed ports still prove the host is up
because they reset). NBNS sends one node-status request per host. Results are merged per host.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/HostSweep
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/HostSweep/releases/latest) and `pip install` it. Without installing: `python -m hostsweep …` from a checkout.

## Usage

```bash
# sweep a /24
hostsweep 10.0.0.0/24

# several ranges, skip the gateway, save JSON for the next tool
hostsweep 10.0.0.0/24 10.0.1.1-100 --exclude 10.0.0.1 -o hosts.json

# only TCP and NetBIOS (no ICMP)
hostsweep 10.0.0.0/22 --methods tcp,nbns
```

### Tool options

| Option | Meaning |
|---|---|
| `--methods LIST` | any of `icmp,tcp,nbns,arp` (default all) |
| `--tcp-ports LIST` | ports used by the TCP method |
| `--no-dns` | skip reverse DNS |
| `--all` | also list hosts that did not answer |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/16 -o hosts.json
portprobe --from hosts.json -o scan.json
```

## Safety

Discovery only: ping, TCP connect and one NetBIOS status query per host. Nothing is sent beyond what a normal client does.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. HostSweep found all 15 lab hosts and recognised the domain controller (DC01, domain LAB).

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | **HostSweep** | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |

## License

MIT — see [LICENSE](LICENSE).
