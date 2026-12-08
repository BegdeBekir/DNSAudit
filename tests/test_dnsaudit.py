import argparse
import socket
import struct

from dnsaudit import _dns as dns
from dnsaudit import cli


def rr(name, t, rdata, cls=1):
    return dns.encode_name(name) + struct.pack(">HHIH", t, cls, 60, len(rdata)) + rdata


def soa(zone):
    return rr(zone, dns.SOA, dns.encode_name("ns1." + zone) + dns.encode_name("hm." + zone) + struct.pack(">IIIII", 1, 2, 3, 4, 5))


def reply(q, flags, answers=()):
    end = 12
    while q[end]:
        end += 1 + q[end]
    end += 5
    return q[:2] + struct.pack(">HHHHH", flags, 1, len(answers), 0, 0) + q[12:end] + b"".join(answers)


class Server:
    """A scripted DNS server: zones it hosts, AXFR / update / recursion behaviour, version string."""

    def __init__(self, zones=("corp.local",), axfr=(), update="REFUSED", recursion=False, version="", ptr=""):
        self.zones, self.axfr_zones, self.update, self.recursion, self.version, self.ptr = zones, axfr, update, recursion, version, ptr

    def udp(self, host, data, port=53, timeout=3, src_port=0):
        m = dns.parse(data)
        name, qt, qc = m.questions[0]
        if m.opcode == 5:
            code = {"NOERROR": 0, "REFUSED": 5, "NOTAUTH": 9}[self.update if name in self.zones else "NOTAUTH"]
            return reply(data, 0xA800 | code)
        if qc == 3:
            if name == "version.bind" and self.version:
                return reply(data, 0x8400, [rr(name, dns.TXT, bytes([len(self.version)]) + self.version.encode(), 3)])
            return reply(data, 0x8405)
        if qt == dns.SOA and name in self.zones:
            return reply(data, 0x8580, [soa(name)])
        if qt == dns.SOA and name == "":
            return reply(data, 0x8180 if self.recursion else 0x8005)
        if qt == dns.PTR and self.ptr:
            return reply(data, 0x8580, [rr(name, dns.PTR, dns.encode_name(self.ptr))])
        if qt == dns.A and name == "www.example.com":
            return reply(data, 0x8180, [rr(name, dns.A, socket.inet_aton("93.184.215.14"))]) if self.recursion else reply(data, 0x8005)
        return reply(data, 0x8183 if self.recursion else 0x8003)

    def tcp(self, host, data, port=53, timeout=5, **kw):
        name = dns.parse(data).questions[0][0]
        if name not in self.axfr_zones:
            yield reply(data, 0x8485)
            return
        recs = [soa(name), rr("vpn." + name, dns.A, socket.inet_aton("10.0.0.1")), rr("sql-prod." + name, dns.A, socket.inet_aton("10.0.0.2")),
                rr("www." + name, dns.A, socket.inet_aton("10.0.0.3"))]
        yield reply(data, 0x8480, recs[:2])
        yield reply(data, 0x8480, recs[2:] + [soa(name)])


def args(**kw):
    a = argparse.Namespace(timeout=1, zone=[], no_guess=True, no_axfr=False, no_update=False, no_recursion=False, no_version=False,
                           recursion_name="www.example.com", max_records=1000, evidence_names=100, tcp_fallback_check=False)
    a.__dict__.update(kw)
    return a


def install(monkeypatch, server):
    monkeypatch.setattr(cli.dns, "udp", server.udp)
    monkeypatch.setattr(cli.dns, "tcp_messages", server.tcp)


def checks(findings):
    return {(f.check, f.title.split(":")[-1].strip() if f.check == "dns-axfr" else f.evidence.get("zone", "")): f.severity for f in findings}


def test_hardened_dc(monkeypatch):
    install(monkeypatch, Server(zones=("corp.local", "_msdcs.corp.local")))
    rows, findings = cli.audit("10.0.0.10", args(), ["corp.local"])
    assert findings == [] and [r["zone"] for r in rows if r["kind"] == "zone"] == ["corp.local", "_msdcs.corp.local"]
    assert rows[1]["result"] == "AXFR refused; update REFUSED"


def test_everything_wrong(monkeypatch):
    install(monkeypatch, Server(zones=("legacy.lab",), axfr=("legacy.lab",), update="NOERROR", recursion=True, version="9.11.4-P2"))
    rows, findings = cli.audit("10.0.0.53", args(zone=["legacy.lab"]), [])
    by = {f.check: f for f in findings}
    assert by["dns-axfr"].severity == "high" and by["dns-axfr"].evidence["records"] == 5
    assert by["dns-axfr"].evidence["notable"] == ["sql-prod.legacy.lab", "vpn.legacy.lab"]
    assert by["dns-insecure-update"].severity == "high" and by["dns-recursion"].severity == "low"
    assert by["dns-eol-bind"].severity == "medium" and by["dns-version"].severity == "info"
    assert rows[0]["version"] == "9.11.4-P2" and rows[0]["result"] == "recursion open" and rows[1]["records"] == 5


def test_non_authoritative_zones_skipped(monkeypatch):
    install(monkeypatch, Server(zones=(), update="NOERROR"))
    rows, findings = cli.audit("10.0.0.53", args(zone=["other.local"]), [])
    assert [r["kind"] for r in rows] == ["server"] and findings == []


def test_switches(monkeypatch):
    install(monkeypatch, Server(zones=("z.lab",), axfr=("z.lab",), update="NOERROR", recursion=True, version="9.18.1"))
    rows, findings = cli.audit("10.0.0.53", args(zone=["z.lab"], no_axfr=True, no_update=True, no_recursion=True, no_version=True), [])
    assert findings == [] and rows[1]["result"] == "AXFR skipped; update skipped"


def test_silent_server(monkeypatch):
    monkeypatch.setattr(cli.dns, "udp", lambda *a, **k: None)
    assert cli.audit("10.0.0.99", args(), []) is None


def test_zone_guess_from_ptr_and_reverse(monkeypatch):
    install(monkeypatch, Server(ptr="ns1.branch.corp.local"))
    zones = cli.zones_for("10.1.2.3", args(no_guess=False, zone=["X.Lab."]), ["corp.local"])
    assert zones == ["x.lab", "corp.local", "_msdcs.corp.local", "2.1.10.in-addr.arpa", "branch.corp.local"]


def test_update_probe_is_prerequisite_only():
    m = dns.parse(cli.update_probe("corp.local", "x.corp.local"))
    assert m.opcode == 5 and m.questions == [("corp.local", dns.SOA, 1)]
    assert len(m.answers) == 1 and m.answers[0].cls == 254 and m.answers[0].type == dns.ANY  # prerequisite: name not in use
    assert m.authority == []  # empty update section


def test_bind_eol():
    assert cli.bind_eol("9.11.4-P2-RedHat-9.11.4-26") and cli.bind_eol("BIND 9.16.1") and not cli.bind_eol("9.18.24")
    assert not cli.bind_eol("Microsoft DNS 6.1.7601") and not cli.bind_eol("dnsmasq-2.80") and not cli.bind_eol("")


def test_axfr_refused_and_truncated(monkeypatch):
    install(monkeypatch, Server())
    assert cli.axfr("10.0.0.1", "corp.local", 1, 10) == {"ok": False, "records": [], "error": "REFUSED"}

    def broken(*a, **k):
        raise OSError("connection reset")
        yield  # pragma: no cover
    monkeypatch.setattr(cli.dns, "tcp_messages", broken)
    assert cli.axfr("10.0.0.1", "corp.local", 1, 10)["error"] == "connection reset"


def test_axfr_max_records(monkeypatch):
    install(monkeypatch, Server(axfr=("big.lab",)))
    z = cli.axfr("10.0.0.1", "big.lab", 1, 2)
    assert z["ok"] and len(z["records"]) == 2


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "--zone", "a.lab, b.lab"])
    assert a.zone == ["a.lab", "b.lab"] and a.recursion_name == "www.example.com"
