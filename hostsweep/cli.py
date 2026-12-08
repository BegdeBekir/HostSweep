"""HostSweep — finds live hosts in a network with several independent methods and names them."""
from __future__ import annotations

import asyncio
import functools
import ipaddress
import platform
import re
import shutil
import socket
import subprocess
from typing import Optional

from . import __version__
from . import _core as core
from . import _netbios as nb

DEFAULT_TCP = [22, 80, 135, 139, 443, 445, 3389, 5985, 8080, 8443]
METHODS = ("icmp", "tcp", "nbns", "arp")

# A compact OUI table: virtualisation and the vendors most often seen in corporate networks.
OUI = {
    "00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware", "00:1c:14": "VMware", "00:15:5d": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "02:42:ac": "Docker", "00:16:3e": "Xen", "bc:24:11": "Proxmox",
    "00:1b:21": "Intel", "3c:fd:fe": "Intel", "a0:36:9f": "Intel", "f8:bc:12": "Dell", "18:66:da": "Dell", "d4:ae:52": "Dell",
    "b8:2a:72": "Dell", "14:18:77": "Dell", "3c:a8:2a": "HPE", "94:57:a5": "HPE", "9c:8e:99": "HPE", "00:17:a4": "HP",
    "e4:11:5b": "HPE", "00:25:b5": "Cisco UCS", "00:1b:54": "Cisco", "00:26:0b": "Cisco", "f4:cf:e2": "Cisco", "00:0b:86": "Aruba",
    "00:1a:1e": "Aruba", "e0:55:3d": "Cisco Meraki", "00:09:0f": "Fortinet", "90:6c:ac": "Fortinet", "00:1b:17": "Palo Alto Networks",
    "b4:0c:25": "Palo Alto Networks", "00:0d:b9": "PC Engines", "4c:5e:0c": "MikroTik", "d4:ca:6d": "MikroTik", "00:04:96": "Extreme Networks",
    "00:e0:4c": "Realtek", "ac:1f:6b": "Supermicro", "00:25:90": "Supermicro", "00:11:32": "Synology", "00:08:9b": "QNAP",
    "24:5e:be": "QNAP", "00:80:77": "Brother", "00:00:48": "Epson", "00:17:c8": "Kyocera", "00:00:aa": "Xerox", "00:1e:0b": "HP Printer",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi", "00:03:93": "Apple", "f0:18:98": "Apple",
    "00:1d:d8": "Microsoft", "28:18:78": "Microsoft", "00:0f:66": "Cisco-Linksys", "00:24:a5": "Buffalo", "00:1e:c9": "Dell",
    "00:a0:98": "NetApp", "00:c0:b7": "APC", "00:20:85": "Eaton", "00:1a:4b": "Hikvision", "44:19:b6": "Hikvision", "3c:ef:8c": "Dahua",
}


def vendor(mac: str) -> str:
    return OUI.get(mac.lower()[:8], "") if mac else ""


def os_from_ttl(ttl: Optional[int]) -> str:
    if not ttl:
        return ""
    if ttl <= 64:
        return "Linux/Unix"
    if ttl <= 128:
        return "Windows"
    return "Network device"


# --------------------------------------------------------------------------- methods

_PING_TTL = re.compile(r"ttl[=:](\d+)", re.I)
_PING_TIME = re.compile(r"(?:time|zeit|temps|tiempo|süre|tempo)[=<]\s*([\d.,]+)\s*ms", re.I)


def ping_cmd(host: str, timeout: float) -> Optional[list]:
    exe = shutil.which("ping")
    if not exe:
        return None
    v6 = ":" in host
    if platform.system() == "Windows":
        return [exe, "-n", "1", "-w", str(int(timeout * 1000))] + (["-6"] if v6 else []) + [host]
    if platform.system() == "Darwin":
        return [exe] + (["-6"] if v6 else []) + ["-c", "1", "-W", str(int(timeout * 1000)), host]
    return [exe] + (["-6"] if v6 else []) + ["-c", "1", "-W", str(max(1, int(round(timeout)))), "-n", host]


def parse_ping(out: str) -> tuple[bool, Optional[int], Optional[float]]:
    m = _PING_TTL.search(out)
    if not m:
        return False, None, None
    t = _PING_TIME.search(out)
    rtt = float(t.group(1).replace(",", ".")) if t else None
    return True, int(m.group(1)), rtt


async def icmp(host: str, timeout: float) -> tuple[bool, Optional[int], Optional[float]]:
    cmd = ping_cmd(host, timeout)
    if not cmd:
        return False, None, None
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                                    stdin=subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout + 3)
    except (OSError, asyncio.TimeoutError):
        return False, None, None
    return parse_ping(out.decode("utf-8", "replace"))


async def tcp_probe(host: str, port: int, timeout: float) -> str:
    """'open', 'closed' (RST: the host is up) or '' (no answer)."""
    try:
        _, w = await core.tcp_open(host, port, timeout)
        await core.close(w)
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except (OSError, asyncio.TimeoutError):
        return ""


async def reverse_dns(ip: str, timeout: float) -> str:
    try:
        name = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), timeout)
        return name[0]
    except (OSError, asyncio.TimeoutError, UnicodeError):
        return ""


def arp_table() -> dict:
    """IP -> MAC from the operating system's neighbour cache (filled by the probes above)."""
    table: dict = {}
    try:
        with open("/proc/net/arp") as fh:
            for ln in fh.read().splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00" and parts[2] != "0x0":
                    table[parts[0]] = parts[3].lower()
        return table
    except OSError:
        pass
    cmds = [["ip", "neigh"], ["arp", "-an"], ["arp", "-a"]]
    for c in cmds:
        exe = shutil.which(c[0])
        if not exe:
            continue
        try:
            out = subprocess.run([exe] + c[1:], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        for ln in out.splitlines():
            ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", ln)
            mac = re.search(r"(([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})", ln)
            if ip and mac and "incomplete" not in ln.lower() and "failed" not in ln.lower():
                m = ":".join(x.zfill(2) for x in re.split("[:-]", mac.group(1))).lower()
                if m not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") and not m.startswith("01:00:5e"):
                    table[ip.group(1)] = m
        if table:
            return table
    return table


# --------------------------------------------------------------------------- sweep


async def sweep_host(t: core.Target, args) -> dict:
    host = t.host
    via, open_ports = [], []
    ttl = rtt = None
    tasks = {}
    if "icmp" in args.methods:
        tasks["icmp"] = asyncio.ensure_future(icmp(host, args.timeout))
    if "tcp" in args.methods:
        tasks["tcp"] = asyncio.ensure_future(asyncio.gather(*(tcp_probe(host, p, args.timeout) for p in args.tcp_ports)))
    if "nbns" in args.methods:
        tasks["nbns"] = asyncio.ensure_future(asyncio.to_thread(nb.nbstat, host, min(args.timeout, 2.0)))
    res = {k: await v for k, v in tasks.items()}
    if res.get("icmp") and res["icmp"][0]:
        via.append("icmp")
        _, ttl, rtt = res["icmp"]
    if "tcp" in res:
        states = res["tcp"]
        if any(states):
            via.append("tcp")
        open_ports = [p for p, s in zip(args.tcp_ports, states) if s == "open"]
    nbr = res.get("nbns")
    if nbr:
        via.append("nbns")
    row = {"host": host, "alive": bool(via), "via": via, "hostname": "", "netbios": nbr["computer"] if nbr else "",
           "workgroup": nbr["domain"] if nbr else "", "domain_controller": bool(nbr and nbr["is_dc"]),
           "mac": nbr["mac"] if nbr else "", "vendor": "", "ttl": ttl, "rtt_ms": rtt, "os_guess": os_from_ttl(ttl),
           "open_ports": open_ports}
    if nbr and nbr["users"]:
        row["netbios_users"] = nbr["users"]
    if row["alive"] and not args.no_dns:
        try:
            ipaddress.ip_address(host)
            row["hostname"] = await reverse_dns(host, min(args.timeout, 3.0))
        except ValueError:
            row["hostname"] = host
    return row


async def run(args) -> int:
    args.methods = [m.strip() for m in args.methods.split(",") if m.strip()]
    bad = [m for m in args.methods if m not in METHODS]
    if bad:
        raise core.TargetError("unknown method(s): " + ", ".join(bad))
    args.tcp_ports = core.parse_ports(args.tcp_ports)
    targets = core.build_targets(args)
    hosts = list(dict.fromkeys(core.Target(t.host) for t in targets))
    if "icmp" in args.methods and not ping_cmd("127.0.0.1", 1):
        core.info("note: no 'ping' command found — ICMP method skipped", args.quiet)
    report = core.Report("hostsweep", __version__, arguments=[], targets=len(hosts))
    core.info("hostsweep: sweeping %d host(s) with %s" % (len(hosts), ", ".join(args.methods)), args.quiet)
    rows = await core.run_all(hosts, functools.partial(sweep_host, args=args), args.concurrency, args.rate, not args.quiet, "hostsweep")
    rows = [r for r in rows if r]
    if "arp" in args.methods:
        table = await asyncio.to_thread(arp_table)
        for r in rows:
            mac = table.get(r["host"])
            if mac:
                r["mac"] = r["mac"] or mac
                if not r["alive"]:
                    r["alive"] = True
                r["via"].append("arp")
    for r in rows:
        r["vendor"] = vendor(r["mac"])
    if not args.all:
        rows = [r for r in rows if r["alive"]]
    rows.sort(key=lambda r: _sort_key(r["host"]))
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


def _sort_key(h: str):
    try:
        ip = ipaddress.ip_address(h)
        return (0, ip.version, int(ip))
    except ValueError:
        return (1, 0, h)


COLUMNS = [("host", "HOST"), ("via", "FOUND BY"), ("hostname", "DNS NAME"), ("netbios", "NETBIOS"), ("workgroup", "DOMAIN"),
           ("domain_controller", "DC"), ("mac", "MAC"), ("vendor", "VENDOR"), ("os_guess", "OS (TTL)"), ("open_ports", "OPEN TCP")]


def parser():
    p = core.base_parser("hostsweep", "Find live hosts: ICMP echo, TCP connect (open or reset both prove a host), "
                         "NetBIOS node status (name, domain, MAC, domain controllers) and the ARP cache.", __version__,
                         epilog="examples:\n  hostsweep 10.0.0.0/24\n  hostsweep -iL scope.txt --exclude 10.0.0.1 -o hosts.json\n"
                                "  hostsweep 192.168.1.0/24 --methods tcp,nbns --tcp-ports 445,3389")
    g = p.add_argument_group("discovery")
    g.add_argument("--methods", default=",".join(METHODS), help="comma list of icmp,tcp,nbns,arp (default all)")
    g.add_argument("--tcp-ports", default=",".join(map(str, DEFAULT_TCP)), help="ports for TCP discovery (default %(default)s)")
    g.add_argument("--no-dns", action="store_true", help="skip reverse DNS lookups")
    g.add_argument("--all", action="store_true", help="also list hosts that did not answer")
    p.set_defaults(concurrency=128, timeout=1.5)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
