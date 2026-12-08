"""DNSAudit — DNS servers inside the network: zone transfers to anyone (AXFR), unsigned dynamic updates accepted (tested with
a prerequisite-only UPDATE that cannot change anything), open recursion, and the server version (version.bind, end-of-life
BIND)."""
from __future__ import annotations

import asyncio
import functools
import os
import re
import socket
import struct

from . import __version__
from . import _core as core
from . import _dns as dns

NOTABLE = re.compile(r"(^|[.\-_])(vpn|sql|db|mysql|mssql|oracle|backup|bkp|veeam|admin|adm|dc\d*|jenkins|git|gitlab|vault|ldap|"
                     r"citrix|vcenter|esx|idrac|ilo|ipmi|nas|san|fw|firewall|proxy|mail|exchange|owa|test|dev|staging|kibana|elastic|"
                     r"grafana|prometheus|sccm|wsus|ca|pki|adfs|sso|radius|ise|siem|splunk)([.\-_0-9]|$)", re.I)
BIND_SUPPORTED = (9, 18)  # 9.16 and older are end-of-life


def chaos(server: str, name: str, timeout: float) -> str:
    q = dns.query(name, dns.TXT, rd=False, qclass=3)
    r = dns.udp(server, q, 53, timeout)
    if not r:
        return ""
    try:
        m = dns.parse(r)
    except dns.DNSError:
        return ""
    for a in m.answers:
        if a.type == dns.TXT and isinstance(a.data, list):
            return " ".join(a.data).strip()
    return ""


def recursion(server: str, name: str, timeout: float) -> dict | None:
    m = dns.resolve(server, name, dns.A, timeout)
    if not m:
        return None
    addrs = [a.data for a in m.answers if a.type == dns.A]
    return {"ra": m.ra, "rcode": m.rcode_name, "answers": addrs, "open": m.ra and m.rcode == 0 and bool(addrs)}


def axfr(server: str, zone: str, timeout: float, max_records: int) -> dict:
    """{"ok": bool, "records": [...], "error": str}. Stops at the closing SOA or max_records."""
    out = {"ok": False, "records": [], "error": ""}
    soa_seen = 0
    try:
        for raw in dns.tcp_messages(server, dns.query(zone, dns.AXFR, rd=False), 53, timeout):
            m = dns.parse(raw)
            if m.rcode:
                out["error"] = m.rcode_name
                return out
            for a in m.answers:
                if a.type == dns.SOA:
                    soa_seen += 1
                out["records"].append(a)
            if soa_seen >= 2 or len(out["records"]) >= max_records:
                break
        out["ok"] = soa_seen >= 1 and len(out["records"]) > 0
        if not out["records"] and not out["error"]:
            out["error"] = "closed"
    except (OSError, dns.DNSError) as e:
        out["error"] = str(e) or type(e).__name__
    return out


def authoritative(server: str, zone: str, timeout: float) -> bool:
    """The server answers the zone's SOA with the AA flag set (it hosts the zone)."""
    m = dns.resolve(server, zone, dns.SOA, timeout)
    return bool(m) and m.aa and any(a.type == dns.SOA and a.name.lower().rstrip(".") == zone for a in m.answers)


def update_probe(zone: str, name: str | None = None) -> bytes:
    """RFC 2136 UPDATE with one prerequisite ('<random>.<zone>' is not in use) and an empty update section: a server that
    accepts unsigned updates answers NOERROR, one that requires GSS-TSIG / TSIG answers REFUSED. Nothing is changed."""
    name = name or "dnsaudit-%s.%s" % (os.urandom(4).hex(), zone)
    hdr = struct.pack(">HHHHHH", int.from_bytes(os.urandom(2), "big"), 0x2800, 1, 1, 0, 0)
    return hdr + dns.encode_name(zone) + struct.pack(">HH", dns.SOA, 1) + dns.encode_name(name) + struct.pack(">HHIH", dns.ANY, 254, 0, 0)


def update_test(server: str, zone: str, timeout: float) -> str:
    r = dns.udp(server, update_probe(zone), 53, timeout)
    if not r:
        return "no answer"
    try:
        return dns.parse(r).rcode_name
    except dns.DNSError:
        return "invalid"


def bind_eol(version: str) -> bool:
    """'9.11.4-P2', 'BIND 9.16.1' -> True (older than 9.18); other products (Microsoft DNS, dnsmasq, PowerDNS) -> False."""
    m = re.match(r"(?:BIND\s+)?(\d+)\.(\d+)\.\d+", version.strip(), re.I)
    return bool(m) and int(m.group(1)) == 9 and (int(m.group(1)), int(m.group(2))) < BIND_SUPPORTED


def zones_for(server: str, args, domains: list) -> list:
    zones = list(args.zone)
    for d in domains:
        zones += [d, "_msdcs." + d]
    if not args.no_guess:
        try:
            if ":" not in server:
                zones.append(".".join(reversed(server.split(".")[:3])) + ".in-addr.arpa")
            m = dns.resolve(server, dns.reverse_name(server), dns.PTR, args.timeout, 53)
            for a in (m.answers if m else []):
                if a.type == dns.PTR and isinstance(a.data, str) and a.data.count(".") >= 2:
                    zones.append(a.data.split(".", 1)[1].rstrip("."))
        except (ValueError, OSError):
            pass
    return list(dict.fromkeys(z.lower().strip(".") for z in zones if z))


def audit(server: str, args, domains: list):
    t = args.timeout
    probe = dns.resolve(server, ".", dns.SOA, t)
    if probe is None and not args.tcp_fallback_check:
        return None
    if probe is None:
        try:
            socket.create_connection((server, 53), timeout=t).close()
        except OSError:
            return None
    rows, findings = [], []
    version = "" if args.no_version else chaos(server, "version.bind", t)
    hostname = "" if args.no_version else (chaos(server, "hostname.bind", t) or chaos(server, "id.server", t))
    rec = None if args.no_recursion else recursion(server, args.recursion_name, t)
    rows.append({"kind": "server", "host": server, "zone": "", "result": "recursion %s" % (
        "open" if rec and rec["open"] else ("available, no answer" if rec and rec["ra"] else "off")) if rec else "",
        "records": "", "version": version, "name": hostname})
    if version:
        findings.append(core.Finding(server, 53, "dns-version", "DNS server discloses its version (%s)" % version, "info",
                                     "version.bind (CHAOS TXT) answers '%s'%s." % (version, " and hostname.bind '%s'" % hostname if hostname else ""),
                                     {"version": version, "hostname": hostname},
                                     "Set 'version \"none\";' (BIND) or the equivalent option to hide the version."))
        if bind_eol(version):
            findings.append(core.Finding(server, 53, "dns-eol-bind", "End-of-life BIND %s" % version, "medium",
                                         "BIND 9.16 and older no longer receive security fixes; BIND has a long record of remotely "
                                         "triggerable crashes (e.g. CVE-2023-50387 KeyTrap, CVE-2023-3341).", {"version": version},
                                         "Upgrade to a supported BIND branch (9.18 / 9.20)."))
    if rec and rec["open"]:
        findings.append(core.Finding(server, 53, "dns-recursion", "DNS server resolves external names for anyone who asks", "low",
                                     "%s answered %s -> %s with recursion available. Expected on the internal resolvers; on other servers "
                                     "(appliances, forgotten BIND / dnsmasq) it allows cache snooping and is a DNS tunnelling path "
                                     "outside the official resolvers." % (server, args.recursion_name, ", ".join(rec["answers"][:3])),
                                     {"name": args.recursion_name, "answers": rec["answers"]},
                                     "Restrict recursion to client networks (allow-recursion) or disable it on authoritative-only servers."))
    for zone in zones_for(server, args, domains):
        if not authoritative(server, zone, t):
            continue
        z = axfr(server, zone, t, args.max_records) if not args.no_axfr else {"ok": False, "records": [], "error": "skipped"}
        up = update_test(server, zone, t) if not args.no_update else "skipped"
        names = sorted({r.name.lower() for r in z["records"]})
        types: dict = {}
        for r in z["records"]:
            types[r.type_name] = types.get(r.type_name, 0) + 1
        rows.append({"kind": "zone", "host": server, "zone": zone, "result": "AXFR %s; update %s" % (
            "allowed" if z["ok"] else ("refused" if z["error"] in ("REFUSED", "NOTAUTH", "closed") else z["error"] or "refused"), up),
            "records": len(z["records"]) if z["ok"] else "", "version": "", "name": ""})
        if z["ok"]:
            notable = [n for n in names if NOTABLE.search(n.split(".")[0] if not n.startswith("_") else "")][:40]
            findings.append(core.Finding(server, 53, "dns-axfr", "Zone transfer allowed: %s (%d records)" % (zone, len(z["records"])), "high",
                                         "%s transfers the whole zone %s to an unauthenticated client: %d records, %d names (%s). It is a "
                                         "complete map of the hosts and services in that zone." % (
                                             server, zone, len(z["records"]), len(names), ", ".join("%s %d" % kv for kv in sorted(types.items()))),
                                         {"zone": zone, "records": len(z["records"]), "types": types, "notable": notable,
                                          "names": names[:args.evidence_names]},
                                         "Allow zone transfers only to the secondary servers (allow-transfer / Windows: 'Only to servers "
                                         "listed on the Name Servers tab')."))
        if up == "NOERROR":
            findings.append(core.Finding(server, 53, "dns-insecure-update", "Unsigned dynamic updates accepted for %s" % zone, "high",
                                         "%s processed an unsigned UPDATE for %s (prerequisite-only, nothing was written). Anyone on the "
                                         "network can add or replace records in the zone — e.g. register wpad, or overwrite a server "
                                         "name to capture its traffic and credentials." % (server, zone), {"zone": zone, "rcode": up},
                                         "Set the zone to 'Secure only' dynamic updates (AD-integrated) or require TSIG (allow-update { key ... })."))
    return rows, findings


def discover_domains(hosts: list, args) -> list:
    if args.domain_name:
        return [args.domain_name]
    if args.no_ldap:
        return []
    from . import _ldap as L
    out = []
    for h in hosts[:16]:
        try:
            c = L.connect(h, L.Creds(), args.timeout)
            try:
                nc = c.rootdse(["defaultNamingContext", "rootDomainNamingContext"])
            finally:
                c.close()
            for k in ("defaultNamingContext", "rootDomainNamingContext"):
                if nc.get(k):
                    out.append(L.dn_to_domain(nc.get(k)))
        except Exception as e:  # noqa: BLE001 - rootDSE is best effort
            core.debug("%s: rootDSE: %s" % (h, e))
        if out:
            break
    return list(dict.fromkeys(out))


async def run(args) -> int:
    targets = core.build_targets(args, services=("domain", "dns", "ldap"), ports=(53,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("dnsaudit", __version__, targets=len(hosts))
    domains = await asyncio.to_thread(discover_domains, hosts, args)
    if domains:
        core.info("dnsaudit: AD domain %s (zones %s also tested)" % (", ".join(domains), ", ".join(domains + ["_msdcs." + d for d in domains])),
                  args.quiet)
    res = await core.run_all(hosts, functools.partial(audit, args=args, domains=domains), args.concurrency, args.rate, not args.quiet, "dns")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "SERVER"), ("kind", "KIND"), ("zone", "ZONE"), ("result", "RESULT"), ("records", "RECORDS"), ("version", "VERSION"),
           ("name", "NAME")]


def _zone_list(s: str) -> list:
    return [x.strip() for x in s.split(",") if x.strip()]


def parser():
    p = core.base_parser("dnsaudit", "DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life "
                         "BIND.", __version__,
                         epilog="examples:\n  dnsaudit 10.0.0.10 10.0.0.11\n  dnsaudit --from scan.json --zone corp.local,corp.com\n"
                                "  dnsaudit 10.0.0.0/24 --no-update -o dns.json")
    g = p.add_argument_group("options")
    g.add_argument("--zone", type=_zone_list, default=[], help="zones to test (comma-separated); AD domains and the server's own "
                   "reverse / forward zone are added automatically")
    g.add_argument("--domain-name", default="", help="AD DNS domain (default: from the targets' rootDSE)")
    g.add_argument("--no-ldap", action="store_true", help="do not read the AD domain from rootDSE")
    g.add_argument("--no-guess", action="store_true", help="do not add the server's own reverse / PTR zone")
    g.add_argument("--no-axfr", action="store_true", help="skip zone transfers")
    g.add_argument("--no-update", action="store_true", help="skip the dynamic-update test")
    g.add_argument("--no-recursion", action="store_true", help="skip the recursion test")
    g.add_argument("--no-version", action="store_true", help="skip version.bind / hostname.bind")
    g.add_argument("--recursion-name", default="www.example.com", help="external name used for the recursion test")
    g.add_argument("--max-records", type=int, default=200000, help="stop a zone transfer after this many records")
    g.add_argument("--evidence-names", type=int, default=500, help="names kept in the evidence of an AXFR finding")
    g.add_argument("--tcp-fallback-check", action="store_true", help="also test servers that only answer over TCP")
    p.set_defaults(timeout=3.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
