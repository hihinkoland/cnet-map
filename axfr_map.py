#!/usr/bin/env python3

"""
This is a simple script to traverse the DNS hierarchy for BCS Computer Network course virtual network.
It performs recursive AXFR queries starting from the root zone, collects all records, and outputs them in JSON format.
The output JSON contains the entire zone tree, including subzones, records, and IP-to-MAC mappings for all discovered IP addresses.
The script uses asyncio for concurrent DNS queries and subprocesses to probe IP addresses for MAC resolution.
The output JSON file can be used for further analysis, visualization, or integration with other tools.

Requirements:
- Python 3.9+
- dnspython library (install via pip)
- linux environment with ping and ip commands available for probing IP addresses and reading neighbor tables.

Usage:
    python3 axfr_map.py

Hint:
    Use along with the network mapping html+js visualizer.

Disclosure of AI use:
> This script was in parts generated with the assistance of Generative AI (Copilot and Gemini).
> The AI was used to create some specific functions and to extract parts from a more complex netork mapping script I made prior.

License:
> Anybody is free to use, modify, and distribute this script for the purposes of the BCS Computer Networks course, or any affiliated educational purposes.
> No warranty is provided, and the author is not responsible for any misuse or damage caused by this script.
"""

import asyncio
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Literal, cast

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataset
import dns.rdatatype
import dns.rdtypes.ANY.SOA
import dns.xfr
import dns.zone

# --- Configuration ---
# Root network name, with bootstrap DNS server and its IPs for initial resolution. (essentially manual NS+A/AAAA glue)
NETWORK: str = "muppet."
ROOT_DNS: str = f"ns1.{NETWORK}"
ROOT_BOOTSTRAP_IPS: list[str] = ["100.110.120.1", "fd37:3877:3444::1"]

# Maximum recursion depth for subzone crawling. (1=only root/TLD, 2=up to 2LD, 3=max 3LD, etc.)
MAX_RECURSION: int = 5
# Minimum recursion depth for logging status messages. (1=only root/TLD, 2=up to 2LD, 3=all up to 3LD, etc.)
# Here set to 2, so we can see whether all registrars (2LDs) are reachable and have AXFR enabled, but not flood the output with all 3LDs.
REQUIRED_RECURSION: int = 2
# Timeout for DNS queries in seconds (float). (used for AXFR and SOA queries)
QUERY_TIMEOUT: float = 3.0

# When True, query candidate NS IPs directly for the zone's SOA (with RD=0)
# whenever AXFR fails/is refused, supplementing responding_ip, soa_mname, soa_serial, and records.
PROBE_SOA_FALLBACK: bool = True

# Output JSON file name - should be in accordance with afxr_muppet.d.ts
OUT_FILE: str = "afxr_muppet.json"

# Optional record type filter: set to None to keep all records, or e.g. {"A", "AAAA", "NS", "SOA"}
RECORD_FILTER: set[str] | None = {"A", "AAAA", "NS", "SOA", "PTR"}


# ------------------------------------------- ZONE RECURSION AXFR -------------------------------------------

@dataclass
class ZoneNode:
    zone: str
    dns: str
    ips: list[str] = field(default_factory=list)
    responding_ip: str | None = None
    soa_mname: str | None = None
    soa_serial: int | None = None
    records: list[dict[str, str]] | None = field(default_factory=list)
    subzones: list[ZoneNode] | None = field(default_factory=list)
    capability: Literal['none', 'soa', 'axfr'] = "none"

    def to_dict(self) -> dict[str, Any]:
        return {
            "zone": self.zone,
            "dns": self.dns,
            "ips": self.ips,
            "responding_ip": self.responding_ip,
            "soa_mname": self.soa_mname,
            "soa_serial": self.soa_serial,
            "records": self.records,
            "subzones": (
                [sz.to_dict() for sz in self.subzones]
                if self.subzones is not None
                else None
            ),
            "capability": self.capability,
        }

    def _zone_ips_recursive(self, ipset: set[str]) -> None:
        ipset.update(self.ips)
        if self.responding_ip:
            ipset.add(self.responding_ip)
        if self.subzones:
            for sz in self.subzones:
                sz._zone_ips_recursive(ipset=ipset)

    def all_zone_ips(self) -> set[str]:
        ipset: set[str] = set()
        self._zone_ips_recursive(ipset=ipset)
        return ipset


def log_status(level: int, zone_name: str, status: str) -> None:
    """Print status to stderr for levels <= REQUIRED_RECURSION."""
    if level <= REQUIRED_RECURSION:
        clean_zone = zone_name.rstrip(".")
        print(f"- {clean_zone} = {status}", file=sys.stderr)


async def resolve_ns_ips(
    ns_fqdn: str,
    glue_map: dict[str, list[str]],
    bootstrap_ips: list[str],
) -> list[str]:
    """Resolve an NS hostname using parent glue records first, falling back to root DNS."""
    normalized = ns_fqdn.rstrip(".") + "."
    if normalized in glue_map and glue_map[normalized]:
        return glue_map[normalized]

    ips: list[str] = []
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = bootstrap_ips
    resolver.lifetime = QUERY_TIMEOUT

    for rtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(normalized, rtype)
            ips.extend(rdata.to_text() for rdata in answer)
        except (dns.exception.DNSException, OSError):
            continue

    return list(dict.fromkeys(ips))


async def attempt_axfr(
    zname: dns.name.Name,
    ips: list[str],
) -> tuple[dns.zone.Zone | None, str, str | None]:
    """
    Attempt an async AXFR against candidate IPs.
    Returns (Zone, 'SUCCESS', responding_ip) or (None, 'UNREACHABLE' | 'FAILED', None).
    """
    if not ips:
        return None, "UNREACHABLE", None

    saw_network_reachable = False

    for ip in ips:
        try:
            zone = dns.zone.Zone(zname, relativize=False)
            await asyncio.wait_for(
                dns.asyncquery.inbound_xfr(
                    where=ip,
                    txn_manager=zone,
                    lifetime=QUERY_TIMEOUT,
                ),
                timeout=QUERY_TIMEOUT + 0.5,
            )
            return zone, "SUCCESS", ip
        except (TimeoutError, ConnectionRefusedError, OSError):
            continue
        except (dns.exception.FormError, dns.xfr.TransferError, dns.exception.DNSException):
            saw_network_reachable = True
            continue

    return None, ("FAILED" if saw_network_reachable else "UNREACHABLE"), None


async def query_authoritative_soa(
    zname: dns.name.Name,
    ips: list[str],
) -> tuple[str, dns.rdtypes.ANY.SOA.SOA] | None:
    """
    Query each candidate IP directly for `zname IN SOA` with RD=0.
    Returns (responding_ip, SOA_rdata) for the first IP that answers with AA=1 and NOERROR.
    """
    if not ips:
        return None

    query = dns.message.make_query(zname, dns.rdatatype.SOA, want_dnssec=False)
    query.flags &= ~dns.flags.RD  # Disable recursion: test local authority only

    for ip in ips:
        try:
            resp = await dns.asyncquery.udp(query, where=ip, timeout=QUERY_TIMEOUT)
            if resp.flags & dns.flags.TC:
                resp = await dns.asyncquery.tcp(query, where=ip, timeout=QUERY_TIMEOUT)
        except (TimeoutError, ConnectionRefusedError, OSError, dns.exception.DNSException):
            continue

        is_aa = bool(resp.flags & dns.flags.AA)
        if not is_aa or resp.rcode() != dns.rcode.NOERROR:
            continue

        for rrset in resp.answer:
            if rrset.rdtype == dns.rdatatype.SOA and len(rrset) > 0:
                return ip, cast(dns.rdtypes.ANY.SOA.SOA, rrset[0])

    return None


async def crawl_zone(
    zone_name: str,
    ns_host: str,
    ips: list[str],
    level: int,
    visited: set[str],
) -> ZoneNode:
    canonical_zone = zone_name.rstrip(".") + "."
    clean_ns = ns_host.rstrip(".")
    node = ZoneNode(zone=canonical_zone, dns=clean_ns, ips=ips)

    if canonical_zone in visited:
        return node
    visited.add(canonical_zone)

    zname = dns.name.from_text(canonical_zone)
    zone_obj, outcome, axfr_ip = await attempt_axfr(zname, ips)

    if outcome != "SUCCESS" or zone_obj is None:
        node.subzones = None
        node.records = None

        # Optional direct SOA probe when AXFR is refused/unavailable
        if PROBE_SOA_FALLBACK and ips:
            soa_hit = await query_authoritative_soa(zname, ips)
            if soa_hit is not None:
                soa_ip, soa = soa_hit
                node.responding_ip = soa_ip
                node.soa_mname = soa.mname.to_text().rstrip(".")
                node.soa_serial = soa.serial
                node.capability = "soa"

                if RECORD_FILTER is None or "SOA" in RECORD_FILTER:
                    node.records = [
                        {
                            "type": "SOA",
                            "key": canonical_zone.rstrip("."),
                            "value": soa.to_text(),
                        }
                    ]
                else:
                    node.records = []

                log_status(
                    level,
                    canonical_zone,
                    f"SOA ONLY ({outcome}, authoritative at {soa_ip}, mname={node.soa_mname})",
                )
                return node

        if outcome == "UNREACHABLE":
            log_status(level, canonical_zone, f"NOT AVAILABLE ({clean_ns} ip address unreachable)")
        else:
            log_status(level, canonical_zone, "FAILED (AXFR transfer failed)")
        return node
    else:
        node.capability = "axfr"

    node.responding_ip = axfr_ip

    # Extract primary SOA identity from AXFR zone
    soa_rdataset = zone_obj.get_rdataset(zname, dns.rdatatype.SOA)
    if soa_rdataset and len(soa_rdataset) > 0:
        soa = cast(dns.rdtypes.ANY.SOA.SOA, soa_rdataset[0])
        node.soa_mname = soa.mname.to_text().rstrip(".")
        node.soa_serial = soa.serial

    # Extract records, glue A/AAAA map, and child NS delegations
    extracted_records: list[dict[str, str]] = []
    glue_map: dict[str, list[str]] = defaultdict(list)
    child_ns: dict[str, list[str]] = defaultdict(list)
    total_raw_records = 0

    for name, node_data in zone_obj.nodes.items():
        fqdn_owner = name.to_text()  # always ends with '.' since relativize=False
        clean_owner = fqdn_owner.rstrip(".")

        dtss: list[dns.rdataset.Rdataset] = node_data.rdatasets

        for rdataset in dtss:
            rtype = dns.rdatatype.to_text(rdataset.rdtype)

            for rdata in rdataset:
                rdata: dns.rdata.Rdata
                total_raw_records += 1
                raw_val = rdata.to_text()
                clean_val = raw_val.rstrip(".") if rtype in ("NS", "CNAME", "PTR") else raw_val

                # Collect glue A/AAAA records for NS resolution
                if rtype in ("A", "AAAA"):
                    glue_map[fqdn_owner].append(clean_val)

                # Collect subzone delegations (NS records whose owner != current zone apex)
                if rtype == "NS" and fqdn_owner != canonical_zone:
                    ns_target = raw_val.rstrip(".") + "."
                    child_ns[fqdn_owner].append(ns_target)

                if RECORD_FILTER is None or rtype in RECORD_FILTER:
                    extracted_records.append(
                        {
                            "type": rtype,
                            "key": clean_owner,
                            "value": clean_val,
                        }
                    )

    node.records = extracted_records
    log_status(level, canonical_zone, f"SUCCESS (with {total_raw_records} records)")

    # Stop recursing once MAX_RECURSION depth is reached
    if level >= MAX_RECURSION or not child_ns:
        node.subzones = []
        return node

    # Launch concurrent child zone crawls
    tasks: list[asyncio.Task[ZoneNode]] = []
    for subzone_fqdn, ns_list in sorted(child_ns.items()):
        primary_ns = ns_list[0]
        resolved_ips: list[str] = []
        for ns_entry in ns_list:
            resolved_ips.extend(await resolve_ns_ips(ns_entry, glue_map, ROOT_BOOTSTRAP_IPS))
        unique_ips = list(dict.fromkeys(resolved_ips))

        tasks.append(
            asyncio.create_task(
                crawl_zone(
                    zone_name=subzone_fqdn,
                    ns_host=primary_ns,
                    ips=unique_ips,
                    level=level + 1,
                    visited=visited,
                )
            )
        )

    if tasks:
        node.subzones = await asyncio.gather(*tasks)

    return node


# ------------------------------------------- IP ADDR CONVERSION -------------------------------------------

MAC_REGEX = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")


async def _run_silent(args: list[str]) -> None:
    process = await asyncio.create_subprocess_exec(
        *args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    await process.communicate()


async def _probe_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    iface: str,
    semaphore: asyncio.Semaphore,
) -> None:
    flag = "-6" if ip_obj.version == 6 else "-4"
    cmd = ["ping", flag, "-c", "1", "-W", "1", "-I", iface, ip_obj.compressed]
    async with semaphore:
        await _run_silent(cmd)


async def _read_linux_neighbors(iface: str) -> dict[str, str]:
    proc = await asyncio.create_subprocess_exec(
        "ip", "neigh", "show", "dev", iface,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await proc.communicate()

    mapping: dict[str, str] = {}
    for line in stdout.decode(errors="ignore").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        match = MAC_REGEX.search(line)
        if match:
            try:
                norm_ip = ipaddress.ip_address(parts[0]).compressed
                mapping[norm_ip] = match.group(1).lower()
            except ValueError:
                continue
    return mapping


async def _get_local_iface_macs(iface: str) -> dict[str, str]:
    """Map IPs assigned directly to `iface` to its own MAC (since `ip neigh` excludes self)."""
    mac_path = Path(f"/sys/class/net/{iface}/address")
    if not mac_path.exists():
        return {}
    local_mac = mac_path.read_text().strip().lower()

    proc = await asyncio.create_subprocess_exec(
        "ip", "-o", "addr", "show", "dev", iface,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await proc.communicate()

    local_map: dict[str, str] = {}
    for line in stdout.decode(errors="ignore").splitlines():
        # Format: "3: enX1    inet 100.110.120.50/24 ..." or "... inet6 fd37:3877:3444::32/48 ..."
        parts = line.split()
        if "inet" in parts:
            cidr = parts[parts.index("inet") + 1]
        elif "inet6" in parts:
            cidr = parts[parts.index("inet6") + 1]
        else:
            continue
        ip_str = cidr.split("/", 1)[0]
        try:
            local_map[ipaddress.ip_address(ip_str).compressed] = local_mac
        except ValueError:
            continue

    return local_map


async def get_ip_macs(
    ips: Collection[str],
    iface: str = "enX1",
    concurrency: int = 32,
) -> dict[str, str]:
    parsed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for raw in ips:
        try:
            parsed.append(ipaddress.ip_address(raw.strip()))
        except ValueError:
            continue

    if not parsed:
        return {}

    unique_ips = list({ip.compressed: ip for ip in parsed}.values())
    semaphore = asyncio.Semaphore(concurrency)

    # 1. Probe all IPs in parallel (bounded by semaphore) to populate ARP/NDP cache
    await asyncio.gather(*(_probe_ip(ip, iface, semaphore) for ip in unique_ips))

    # 2. Read neighbor table + local interface IPs
    neighbors, local_ips = await asyncio.gather(
        _read_linux_neighbors(iface),
        _get_local_iface_macs(iface),
    )
    known = {**neighbors, **local_ips}

    return {ip.compressed: known[ip.compressed] for ip in unique_ips if ip.compressed in known}


# ------------------------------------------- MAIN -------------------------------------------

async def main() -> None:
    root_ips = await resolve_ns_ips(ROOT_DNS, {}, ROOT_BOOTSTRAP_IPS)
    visited: set[str] = set()

    root_tree = await crawl_zone(
        zone_name=NETWORK,
        ns_host=ROOT_DNS,
        ips=root_ips,
        level=1,
        visited=visited,
    )

    all_ips = root_tree.all_zone_ips()
    ips_to_mac = await get_ip_macs(all_ips)

    ROOT_OBJ: dict[str, dict] = {
        "dns": root_tree.to_dict(),
        "macs": ips_to_mac,
    }

    PATH = os.path.join(os.path.dirname(__file__), OUT_FILE)
    with open(PATH, 'w') as dumpfile:
        json.dump(ROOT_OBJ, fp=dumpfile, indent='\t')
        print(f"Dumped to json at {PATH}")


if __name__ == "__main__":
    asyncio.run(main())