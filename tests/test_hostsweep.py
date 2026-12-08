import asyncio
import socket
import struct

from hostsweep import _netbios as nb
from hostsweep import cli


def test_os_from_ttl():
    assert cli.os_from_ttl(128) == "Windows"
    assert cli.os_from_ttl(64) == "Linux/Unix"
    assert cli.os_from_ttl(250) == "Network device"
    assert cli.os_from_ttl(None) == ""


def test_vendor_lookup():
    assert cli.vendor("00:50:56:aa:bb:cc") == "VMware"
    assert cli.vendor("08-00-27-00-00-01") in ("VirtualBox", "")


def test_parse_ping_windows_and_linux():
    assert cli.parse_ping("Reply from 10.0.0.1: bytes=32 time<1ms TTL=128") == (True, 128, 1.0)
    assert cli.parse_ping("64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.045 ms") == (True, 64, 0.045)
    assert cli.parse_ping("Request timed out.")[0] is False


def _nbstat_reply(names, mac=b"\x00\x50\x56\x01\x02\x03"):
    body = bytes([len(names)])
    for name, suffix, group in names:
        body += name.ljust(15).encode()[:15] + bytes([suffix]) + struct.pack(">H", 0x8000 if group else 0x0400)
    body += mac + b"\x00" * 40
    head = struct.pack(">HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0)
    q = b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00"
    return head + q + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body


def test_parse_nbstat_domain_controller():
    data = _nbstat_reply([("DC01", 0x00, False), ("CORP", 0x00, True), ("CORP", 0x1C, True), ("ALICE", 0x03, False)])
    r = nb.parse_nbstat(data)
    assert r["computer"] == "DC01" and r["domain"] == "CORP" and r["is_dc"]
    assert r["mac"].lower().startswith("00:50:56")


def test_tcp_probe_open_and_closed():
    async def go():
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
        s.close()
        res = await cli.tcp_probe("127.0.0.1", port, 2), await cli.tcp_probe("127.0.0.1", closed, 2)
        srv.close()
        return res
    open_r, closed_r = asyncio.run(go())
    assert open_r == "open"
    assert closed_r in ("closed", "")
