#!/usr/bin/env python3
"""
SUSE Multi-Linux Manager (MLM) CVE Patch Query Tool
Reads CVEs and GHSA IDs from 'cve.txt' (or prompts for a file) and asks for optional RPM(s).

- GHSA-xxxx-xxxx-xxxx entries -> automatically resolved to CVE ID(s) via api.osv.dev
- RPM(s) entered  -> checks whether the matching packages carry an erratum that
                       fixes each CVE, per distribution (FIXED / NOT AFFECTED / MISSING / PKG NOT FOUND).
- RPM left blank  -> channel mode: groups target channels per distribution,
                       deduplicates entries, and reports missing CVE patches with
                       Issue & Release Dates (checking suse.com/security/cve for Not Affected status).
"""

import getpass
from html.parser import HTMLParser
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
import xmlrpc.client

# Configuration
MLM_SERVER = "mcl-suma"
API_URL = f"https://{MLM_SERVER}/rpc/api"
SUSE_CVE_BASE_URL = "https://www.suse.com/security/cve"
OSV_API_BASE_URL = "https://api.osv.dev/v1/vulns"

# Distribution to Channel Mapping
DISTRO_CHANNELS = {
    "SLES4SAP15 SP7": [
        "managertools-sle15-updates-x86_64-sap-sp7",
        "sle-module-containers15-sp7-updates-x86_64-sap",
        "sle-module-public-cloud15-sp7-updates-x86_64-sap",
        "sle-module-desktop-applications15-sp7-updates-x86_64-sap",
        "sle-module-python3-15-sp7-updates-x86_64-sap",
        "sle-module-server-applications15-sp7-updates-x86_64-sap",
        "sle-module-web-scripting15-sp7-updates-x86_64-sap",
        "sle-module-basesystem15-sp7-updates-x86_64-sap",
    ],
    "SLES4SAP15 SP5": [
        "managertools-sle15-updates-x86_64-sap-sp5",
        "sle-module-containers15-sp5-updates-x86_64-sap",
        "sle-module-public-cloud15-sp5-updates-x86_64-sap",
        "sle-module-desktop-applications15-sp5-updates-x86_64-sap",
        "sle-module-python3-15-sp5-updates-x86_64-sap",
        "sle-module-server-applications15-sp5-updates-x86_64-sap",
        "sle-module-web-scripting15-sp5-updates-x86_64-sap",
        "sle-module-basesystem15-sp5-updates-x86_64-sap",
    ],
    # "SLES 15 SP7": [
    #     "managertools-sle15-updates-x86_64-sp7",
    #     "sle-module-basesystem15-sp7-updates-x86_64",
    # ],
    # "SLES 15 SP5": [
    #     "managertools-sle15-updates-x86_64-sp5",
    #     "sle-module-basesystem15-sp5-updates-x86_64",
    # ],
    # "MLS 7 / RES 7": [
    #     "res-7-ltss-updates-x86_64",
    #     "managertools-el7-updates-x86_64-lbt7",
    # ],
    # "MLS 8 / RES 8": [
    #     "res-8-updates-x86_64",
    #     "res-cb-8-updates-x86_64",
    #     "res-as-8-updates-x86_64",
    #     "managertools-el8-updates-x86_64",
    # ],
    # "MLS 9 / SLL 9": [
    #     "sll-as-9-updates-x86_64",
    #     "sll-9-updates-x86_64",
    #     "managertools-el9-updates-x86_64",
    #     "sll-cb-9-updates-x86_64",
    # ],
}

# Maps DISTRO_CHANNELS keys to product substrings found on https://www.suse.com/security/cve/<CVE>.html
DISTRO_SUSE_PRODUCTS = {
    "SLES4SAP15 SP7": [
        "SUSE Linux Enterprise Server for SAP Applications 15 SP7",
        "SUSE Linux Enterprise Server 15 SP7",
        "Basesystem 15 SP7",
        "Server Applications 15 SP7",
    ],
    "SLES4SAP15 SP5": [
        "SUSE Linux Enterprise Server for SAP Applications 15 SP5",
        "SUSE Linux Enterprise Server 15 SP5",
        "Basesystem 15 SP5",
        "Server Applications 15 SP5",
    ],
    "SLES 15 SP7": [
        "SUSE Linux Enterprise Server 15 SP7",
        "Basesystem 15 SP7",
    ],
    "SLES 15 SP5": [
        "SUSE Linux Enterprise Server 15 SP5",
        "Basesystem 15 SP5",
    ],
    "MLS 7 / RES 7": [
        "SUSE Linux Enterprise Server with Expanded Support 7",
        "Red Hat Enterprise Linux 7",
        "Liberty Linux 7",
    ],
    "MLS 8 / RES 8": [
        "SUSE Linux Enterprise Server with Expanded Support 8",
        "SUSE Liberty Linux 8",
        "Liberty Linux 8",
    ],
    "MLS 9 / SLL 9": [
        "SUSE Liberty Linux 9",
        "Liberty Linux 9",
    ],
}


def log(msg):
    """Prints progress lines immediately without output buffering."""
    print(msg, flush=True)


# --------------------------------------------------------------------------- #
# GHSA -> CVE Resolver (via OSV API + GitHub Advisory fallback)
# --------------------------------------------------------------------------- #
def resolve_ghsa_to_cves(ghsa_id):
    """Resolves a GHSA-xxxx-xxxx-xxxx identifier to a list of CVE IDs."""
    ghsa_id = ghsa_id.lower()
    # OSV expects lowercase 'ghsa-' prefix with original case or lowercase ID
    osv_url = f"{OSV_API_BASE_URL}/GHSA-{ghsa_id[5:]}"
    req = urllib.request.Request(
        osv_url, headers={"User-Agent": "Mozilla/5.0 (mlm-cve-auditor)"}
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            aliases = payload.get("aliases", [])
            cves = [
                a.upper()
                for a in aliases
                if re.fullmatch(r"CVE-\d{4}-\d{4,7}", a, re.IGNORECASE)
            ]
            if cves:
                return list(dict.fromkeys(cves))
    except Exception:
        pass

    # Fallback: scrape GitHub Advisory HTML page for CVE references
    gh_url = f"https://github.com/advisories/GHSA-{ghsa_id[5:]}"
    req = urllib.request.Request(
        gh_url, headers={"User-Agent": "Mozilla/5.0 (mlm-cve-auditor)"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            html = resp.read().decode("utf-8", errors="replace")
            matches = re.findall(r"CVE-\d{4}-\d{4,7}", html, re.IGNORECASE)
            return list(dict.fromkeys([m.upper() for m in matches]))
    except Exception:
        return []


# --------------------------------------------------------------------------- #
# SUSE Security CVE Web Scraper (stdlib only)
# --------------------------------------------------------------------------- #
class _TableParser(HTMLParser):
    """Extracts all HTML <tr> rows as lists of cell text strings."""

    def __init__(self):
        super().__init__()
        self.in_row = False
        self.in_cell = False
        self.rows = []
        self.current_row = []
        self.current_cell = []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.in_row = True
            self.current_row = []
        elif tag in ("td", "th") and self.in_row:
            self.in_cell = True
            self.current_cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.in_cell:
            text = " ".join("".join(self.current_cell).split())
            self.current_row.append(text)
            self.in_cell = False
        elif tag == "tr" and self.in_row:
            if self.current_row:
                self.rows.append(self.current_row)
            self.in_row = False

    def handle_data(self, data):
        if self.in_cell:
            self.current_cell.append(data)


class SuseCveTracker:
    """Fetches and caches CVE status tables from https://www.suse.com/security/cve/."""

    def __init__(self):
        self.cache = {}

    def fetch(self, cve):
        cve = cve.upper()
        if cve in self.cache:
            return self.cache[cve]

        url = f"{SUSE_CVE_BASE_URL}/{cve}.html"
        log(f"    -> Fetching SUSE Security advisory page: {url}")
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 (mlm-cve-auditor)"}
        )

        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                html = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                result = {
                    "found": False,
                    "overall": "Not listed in SUSE CVE DB (unrelated software)",
                    "entries": [],
                }
            else:
                result = {
                    "found": False,
                    "overall": f"SUSE CVE lookup HTTP {e.code}",
                    "entries": [],
                }
            self.cache[cve] = result
            return result
        except Exception as e:
            result = {
                "found": False,
                "overall": f"SUSE CVE lookup failed: {e}",
                "entries": [],
            }
            self.cache[cve] = result
            return result

        overall_match = re.search(
            r"Overall state of this security issue:\s*([^<\n]+)", html, re.IGNORECASE
        )
        overall = (
            " ".join(overall_match.group(1).split())
            if overall_match
            else "Unknown"
        )

        parser = _TableParser()
        parser.feed(html)

        entries = []
        for row in parser.rows:
            if len(row) >= 3:
                prod, pkg, state = row[0], row[1], row[2]
                if prod.lower() == "product" and pkg.lower() == "package":
                    continue
                entries.append({"product": prod, "package": pkg, "state": state})

        result = {"found": True, "overall": overall, "entries": entries}
        self.cache[cve] = result
        return result

    def check_distro(self, cve, distro_name, rpm_query=None):
        """Returns (status_code, detail_message) for a CVE + distribution (and optional RPM)."""
        data = self.fetch(cve)
        if not data["found"]:
            return ("NOT IN SUSE DB", data["overall"])

        product_patterns = [
            p.lower() for p in DISTRO_SUSE_PRODUCTS.get(distro_name, [distro_name])
        ]

        pkg_prefix = None
        if rpm_query:
            pkg_prefix = re.split(r"-\d", rpm_query, maxsplit=1)[0].lower()

        matched_entries = []
        for entry in data["entries"]:
            prod_l = entry["product"].lower()
            if not any(pat in prod_l for pat in product_patterns):
                continue
            if pkg_prefix:
                pkg_l = entry["package"].lower()
                if not (pkg_l == pkg_prefix or pkg_l.startswith(pkg_prefix)):
                    continue
            matched_entries.append(entry)

        if not matched_entries:
            if rpm_query:
                return (
                    "NOT AFFECTED",
                    f"Package '{rpm_query}' not listed as affected for {distro_name} on suse.com (Overall: {data['overall']})",
                )
            return (
                "MISSING",
                f"No product match on suse.com for {distro_name} (Overall: {data['overall']})",
            )

        states = {e["state"] for e in matched_entries}
        states_lower = {s.lower() for s in states}
        pkgs = sorted({e["package"] for e in matched_entries})

        if states_lower == {"not affected"}:
            return (
                "NOT AFFECTED",
                f"SUSE CVE DB: Not affected ({', '.join(pkgs)})",
            )

        state_summary = ", ".join(sorted(states))
        return (
            "MISSING",
            f"Patch Missing in MLM | SUSE CVE DB: {state_summary} ({', '.join(pkgs)})",
        )


# --------------------------------------------------------------------------- #
# Input helpers
# --------------------------------------------------------------------------- #
def load_cves():
    """Checks for default 'cve.txt' first; if missing, prompts the user for a filename.
    Extracts CVE IDs and resolves any GHSA-xxxx-xxxx-xxxx entries to their mapped CVEs."""
    default_filename = "cve.txt"

    if os.path.exists(default_filename):
        filename = default_filename
        log(f"[+] Found default file '{default_filename}'. Reading entries...")
    else:
        log(f"[!] Default file '{default_filename}' not found.")
        filename = input("Enter the CVE list filename/path: ").strip()

        if not os.path.exists(filename):
            log(f"[-] Error: File '{filename}' not found.")
            sys.exit(1)

    try:
        with open(filename, "r") as f:
            content = f.read()
    except Exception as e:
        log(f"[-] Error reading file: {e}")
        sys.exit(1)

    raw_cves = re.findall(r"CVE-\d{4}-\d{4,7}", content, re.IGNORECASE)
    raw_ghsas = re.findall(
        r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}",
        content,
        re.IGNORECASE,
    )

    unique_cves = list(dict.fromkeys([c.upper() for c in raw_cves]))
    unique_ghsas = list(dict.fromkeys([f"GHSA-{g[5:].lower()}" for g in raw_ghsas]))

    unresolved_ghsas = []
    if unique_ghsas:
        log(f"[+] Found {len(unique_ghsas)} GHSA identifier(s); resolving to CVEs via OSV...")
        for ghsa in unique_ghsas:
            mapped_cves = resolve_ghsa_to_cves(ghsa)
            if mapped_cves:
                log(f"    -> {ghsa} resolved to: {', '.join(mapped_cves)}")
                for c in mapped_cves:
                    if c not in unique_cves:
                        unique_cves.append(c)
            else:
                log(f"    [!] {ghsa} has no mapped CVE ID (malware/ecosystem-only advisory).")
                unresolved_ghsas.append(ghsa)

    if not unique_cves and not unresolved_ghsas:
        log(f"[-] Error: No valid CVEs or GHSA IDs found in '{filename}'. Check file format.")
        sys.exit(1)

    log(f"[+] Total unique CVE(s) queued for audit: {len(unique_cves)}")
    return unique_cves, unresolved_ghsas


def prompt_rpms():
    """Asks for optional RPM names / name-version prefixes (comma separated)."""
    print("\nOptional: enter RPM(s) to check the CVEs against, comma separated.")
    print("A name or name-version prefix works, e.g.:")
    print("  venv-salt-minion")
    print("  venv-salt-minion-3006.")
    print("  venv-salt-minion-3006.0-1.el8, openssl-1.1.1k")
    print("Leave blank to check CVE patch coverage by channel (original mode).")
    raw = input("\nRPM(s) [blank = channel mode]: ").strip()

    rpms = []
    for item in raw.split(","):
        item = item.strip()
        if item.lower().endswith(".rpm"):
            item = item[:-4]
        if item:
            rpms.append(item)

    return list(dict.fromkeys(rpms))


def fmt(value):
    """XML-RPC dates can arrive as DateTime objects; render everything as text."""
    if value is None or value == "":
        return "N/A"
    return str(value)


def print_table(rows, headers):
    """Prints a formatted ASCII table."""
    if not rows:
        print("No records found.")
        return

    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, val in enumerate(row):
            col_widths[i] = max(col_widths[i], len(str(val)))

    row_format = " | ".join([f"{{:<{w}}}" for w in col_widths])
    separator = "-+-".join(["-" * w for w in col_widths])

    print("\n" + row_format.format(*headers))
    print(separator)
    for row in rows:
        print(row_format.format(*row))


def wrap_items(items, per_line=2, indent="  "):
    """Splits a list of items over several short lines for use inside a table cell."""
    return [
        indent + ", ".join(items[i : i + per_line])
        for i in range(0, len(items), per_line)
    ]


def print_overview_table(overview, distros):
    """Prints an overview matrix: one row per RPM, one column per distribution."""
    headers = ["RPM"] + list(distros)
    body = []

    for rpm, per_distro in overview.items():
        row = [[rpm]]
        for distro in distros:
            info = per_distro.get(distro)
            if not info:
                cell = ["N/A"]
            elif info["status"] == "PKG NOT FOUND":
                cell = ["PKG NOT FOUND"]
            else:
                fixed = info["fixed"]
                not_affected = info["not_affected"]
                missing = info["missing"]
                total = len(fixed) + len(not_affected) + len(missing)
                ok_count = len(fixed) + len(not_affected)

                if not missing:
                    cell = [f"[OK] ALL CLEAR ({ok_count}/{total})"]
                    if fixed:
                        cell += ["Fixed:"] + wrap_items(fixed)
                    if not_affected:
                        cell += ["Not affected:"] + wrap_items(not_affected)
                else:
                    cell = [f"[!] {ok_count}/{total} CLEAR ({len(missing)} MISSING)"]
                    if fixed:
                        cell += ["Fixed:"] + wrap_items(fixed)
                    if not_affected:
                        cell += ["Not affected:"] + wrap_items(not_affected)
                    cell += ["NOT fixed:"] + wrap_items(missing)
            row.append(cell)
        body.append(row)

    col_widths = [len(h) for h in headers]
    for row in body:
        for i, cell in enumerate(row):
            for line in cell:
                col_widths[i] = max(col_widths[i], len(line))

    row_format = " | ".join([f"{{:<{w}}}" for w in col_widths])
    separator = "-+-".join(["-" * w for w in col_widths])

    print("\n" + row_format.format(*headers))
    print(separator)
    for row in body:
        height = max(len(cell) for cell in row)
        for n in range(height):
            print(row_format.format(*[c[n] if n < len(c) else "" for c in row]))
        print(separator)


def print_unresolved_ghsas(unresolved_ghsas):
    """Prints a summary block if any GHSA entries had no associated CVE."""
    if not unresolved_ghsas:
        return
    print("\n" + "=" * 75)
    print(" UNMAPPED GHSA ADVISORIES (NO CVE ASSIGNED)")
    print("=" * 75)
    for ghsa in unresolved_ghsas:
        print(f" [-] {ghsa}: No CVE alias assigned (typically upstream malware/ecosystem-only)")


# --------------------------------------------------------------------------- #
# Mode 1: channel-based CVE check (no RPM specified)
# --------------------------------------------------------------------------- #
def run_channel_mode(client, session, cve_list, suse_tracker, unresolved_ghsas):
    table_rows = []
    missing_report = []
    not_affected_report = []
    total_cves = len(cve_list)

    log(f"[+] Querying MLM for {total_cves} CVE(s) and analyzing distribution status...\n")

    for idx, cve in enumerate(cve_list, start=1):
        log(f"[{idx}/{total_cves}] Checking {cve} in MLM errata...")
        try:
            errata_list = client.errata.findByCve(session, cve)
            found_by_channel = {}

            if errata_list:
                log(f"    -> Found {len(errata_list)} advisory/advisories in MLM; resolving channels & details...")
                for errata in errata_list:
                    advisory_name = errata.get(
                        "advisory_name", errata.get("advisory", "Unknown")
                    )

                    try:
                        channels = client.errata.applicableToChannels(
                            session, advisory_name
                        )
                    except Exception:
                        channels = []

                    synopsis = "N/A"
                    issue_date = errata.get("issue_date", errata.get("date", "N/A"))
                    release_date = "N/A"

                    try:
                        details = client.errata.getDetails(session, advisory_name)
                        if details:
                            synopsis = (
                                details.get("synopsis")
                                or details.get("advisory_synopsis")
                                or details.get("summary")
                                or "N/A"
                            )
                            issue_date = (
                                details.get("issue_date")
                                or details.get("date")
                                or issue_date
                            )
                            release_date = (
                                details.get("update_date")
                                or details.get("last_modified_date")
                                or details.get("updated")
                                or issue_date
                            )
                    except Exception:
                        synopsis = (
                            errata.get("synopsis") or errata.get("summary") or "N/A"
                        )
                        release_date = issue_date

                    for ch in channels:
                        label = ch.get("label")
                        if label not in found_by_channel:
                            found_by_channel[label] = []
                        found_by_channel[label].append(
                            (advisory_name, issue_date, release_date, synopsis)
                        )
            else:
                log("    -> No errata found in MLM; will verify status on suse.com...")

            for distro_name, channel_list in DISTRO_CHANNELS.items():
                distro_found = False
                deduped_advisories = {}

                for ch_label in channel_list:
                    if ch_label in found_by_channel:
                        distro_found = True
                        for adv_name, i_date, r_date, syn in found_by_channel[ch_label]:
                            if adv_name not in deduped_advisories:
                                deduped_advisories[adv_name] = {
                                    "issue_date": i_date,
                                    "release_date": r_date,
                                    "synopsis": syn,
                                    "channels": [],
                                }
                            if ch_label not in deduped_advisories[adv_name]["channels"]:
                                deduped_advisories[adv_name]["channels"].append(ch_label)

                if distro_found:
                    advs = ", ".join(deduped_advisories.keys())
                    log(f"    -> [{distro_name}] PATCHED ({advs})")
                    for adv_name, adv_info in deduped_advisories.items():
                        ch_str = ", ".join(adv_info["channels"])
                        table_rows.append([
                            cve,
                            distro_name,
                            adv_name,
                            adv_info["issue_date"],
                            adv_info["release_date"],
                            ch_str,
                            adv_info["synopsis"],
                        ])
                else:
                    log(f"    -> [{distro_name}] Not in MLM channels; checking suse.com CVE database...")
                    status_code, detail_msg = suse_tracker.check_distro(cve, distro_name)
                    log(f"    -> [{distro_name}] {status_code}: {detail_msg}")
                    table_rows.append([
                        cve,
                        distro_name,
                        status_code,
                        "N/A",
                        "N/A",
                        "N/A",
                        detail_msg,
                    ])
                    if status_code in ("NOT AFFECTED", "NOT IN SUSE DB"):
                        not_affected_report.append((cve, distro_name, detail_msg))
                    else:
                        missing_report.append((cve, distro_name, detail_msg))

        except Exception as err:
            log(f"    -> [!] Error checking {cve}: {err}")
            table_rows.append([cve, "ALL", "ERROR", "N/A", "N/A", "N/A", str(err)])

    print_table(
        table_rows,
        [
            "CVE",
            "Distribution",
            "Advisory / Status",
            "Issue Date",
            "Release Date",
            "Channel(s)",
            "Status / Synopsis",
        ],
    )

    print_unresolved_ghsas(unresolved_ghsas)

    if not_affected_report:
        print("\n" + "=" * 75)
        print(" NOT AFFECTED / UNRELATED SUMMARY (via suse.com/security/cve)")
        print("=" * 75)
        for cve, distro, msg in not_affected_report:
            print(f" [-] {cve} ({distro}): {msg}")

    print("\n" + "=" * 75)
    print(" MISSING PATCH SUMMARY")
    print("=" * 75)
    if missing_report:
        for cve, distro, msg in missing_report:
            print(f" [!] {cve} is MISSING from {distro} -> {msg}")
    else:
        print(" [+] All applicable CVEs have matching patches in all target distributions!")


# --------------------------------------------------------------------------- #
# Mode 2: RPM-based CVE check
# --------------------------------------------------------------------------- #
def run_rpm_mode(client, session, cve_list, rpm_queries, suse_tracker, unresolved_ghsas):
    table_rows = []
    problems = []
    not_affected_list = []
    overview = {}

    channel_pkg_cache = {}
    errata_cache = {}
    cve_cache = {}
    total_cves = len(cve_list)

    log("[+] Querying MLM and analyzing RPM coverage...\n")

    for rpm_query in rpm_queries:
        needle = rpm_query.lower()
        overview[rpm_query] = {}
        log(f"[*] Scanning channels for RPM query '{rpm_query}'...")

        for distro_name, channel_list in DISTRO_CHANNELS.items():
            matched = {}
            for ch_label in channel_list:
                if ch_label not in channel_pkg_cache:
                    log(f"    -> Loading package index for channel '{ch_label}'...")
                    try:
                        channel_pkg_cache[ch_label] = (
                            client.channel.software.listAllPackages(session, ch_label)
                        )
                    except Exception as err:
                        log(f"    [!] Could not list packages in '{ch_label}': {err}")
                        channel_pkg_cache[ch_label] = []

                for pkg in channel_pkg_cache[ch_label]:
                    nvr = f"{pkg['name']}-{pkg['version']}-{pkg['release']}"
                    if not nvr.lower().startswith(needle):
                        continue
                    pid = pkg["id"]
                    if pid not in matched:
                        matched[pid] = {"nvr": nvr, "channels": []}
                    if ch_label not in matched[pid]["channels"]:
                        matched[pid]["channels"].append(ch_label)

            if not matched:
                log(f"    -> [{distro_name}] No package matching '{rpm_query}' found.")
                for cve in cve_list:
                    table_rows.append([
                        cve, distro_name, rpm_query, "PKG NOT FOUND",
                        "N/A", "N/A", "N/A", "N/A", "N/A",
                        f"No package matching '{rpm_query}'",
                    ])
                    problems.append((cve, distro_name, rpm_query, "PKG NOT FOUND", ""))
                overview[rpm_query][distro_name] = {
                    "status": "PKG NOT FOUND",
                    "fixed": [],
                    "not_affected": [],
                    "missing": [],
                }
                continue

            log(f"    -> [{distro_name}] Found {len(matched)} matching package build(s); indexing providing errata...")
            coverage = {}
            for pid, pinfo in matched.items():
                if pid not in errata_cache:
                    try:
                        errata_cache[pid] = (
                            client.packages.listProvidingErrata(session, pid) or []
                        )
                    except Exception:
                        errata_cache[pid] = []

                for errata in errata_cache[pid]:
                    advisory = errata.get("advisory") or errata.get(
                        "advisory_name", "Unknown"
                    )
                    if advisory not in cve_cache:
                        try:
                            cve_cache[advisory] = (
                                client.errata.listCves(session, advisory) or []
                            )
                        except Exception:
                            cve_cache[advisory] = []

                    for cve in cve_cache[advisory]:
                        key = (pinfo["nvr"], advisory)
                        entry = coverage.setdefault(cve.upper(), {}).setdefault(
                            key,
                            {
                                "issue_date": fmt(errata.get("issue_date")),
                                "release_date": fmt(
                                    errata.get("last_modified_date")
                                    or errata.get("update_date")
                                    or errata.get("issue_date")
                                ),
                                "synopsis": fmt(errata.get("synopsis")),
                                "channels": [],
                            },
                        )
                        for ch in pinfo["channels"]:
                            if ch not in entry["channels"]:
                                entry["channels"].append(ch)

            fixed_cves = []
            not_affected_cves = []
            missing_cves = []

            for idx, cve in enumerate(cve_list, start=1):
                if cve in coverage:
                    advs = ", ".join(sorted({adv for _, adv in coverage[cve].keys()}))
                    log(f"    [{idx}/{total_cves}] {cve} ({distro_name} / {rpm_query}) -> FIXED ({advs})")
                    fixed_cves.append(cve)
                    for (nvr, advisory), info in sorted(coverage[cve].items()):
                        table_rows.append([
                            cve, distro_name, rpm_query, "FIXED",
                            nvr, advisory,
                            info["issue_date"], info["release_date"],
                            ", ".join(info["channels"]), info["synopsis"],
                        ])
                else:
                    log(f"    [{idx}/{total_cves}] {cve} ({distro_name} / {rpm_query}) -> Not in package errata; checking suse.com...")
                    status_code, detail_msg = suse_tracker.check_distro(
                        cve, distro_name, rpm_query
                    )
                    log(f"        -> {status_code}: {detail_msg}")
                    table_rows.append([
                        cve, distro_name, rpm_query, status_code,
                        "N/A", "N/A", "N/A", "N/A", "N/A",
                        detail_msg,
                    ])
                    if status_code in ("NOT AFFECTED", "NOT IN SUSE DB"):
                        not_affected_cves.append(cve)
                        not_affected_list.append((cve, distro_name, rpm_query, detail_msg))
                    else:
                        missing_cves.append(cve)
                        problems.append((cve, distro_name, rpm_query, status_code, detail_msg))

            overview[rpm_query][distro_name] = {
                "status": "OK",
                "fixed": fixed_cves,
                "not_affected": not_affected_cves,
                "missing": missing_cves,
            }

    print_table(
        table_rows,
        [
            "CVE",
            "Distribution",
            "RPM Query",
            "Status",
            "Package",
            "Advisory",
            "Issue Date",
            "Release Date",
            "Channel(s)",
            "Synopsis",
        ],
    )

    print_unresolved_ghsas(unresolved_ghsas)

    if not_affected_list:
        print("\n" + "=" * 75)
        print(" NOT AFFECTED / UNRELATED SUMMARY (via suse.com/security/cve)")
        print("=" * 75)
        for cve, distro, rpm, msg in not_affected_list:
            print(f" [-] {cve} ({distro} / {rpm}): {msg}")

    print("\n" + "=" * 75)
    print(" MISSING / UNCOVERED SUMMARY")
    print("=" * 75)
    if problems:
        for cve, distro, rpm, status, msg in problems:
            if status == "PKG NOT FOUND":
                print(f" [!] {cve}: '{rpm}' not found in {distro}")
            else:
                print(f" [!] {cve}: not fixed by '{rpm}' in {distro} -> {msg}")
    else:
        print(" [+] Every applicable CVE is fixed or not affected in all distributions!")

    print("\n" + "=" * 75)
    print(" OVERVIEW: WHAT IS FIXED WHERE (RPM x DISTRIBUTION)")
    print("=" * 75)
    print_overview_table(overview, list(DISTRO_CHANNELS.keys()))


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main():
    cve_list, unresolved_ghsas = load_cves()
    if not cve_list:
        print_unresolved_ghsas(unresolved_ghsas)
        log("\n[-] No CVEs to check against MLM.")
        sys.exit(0)

    rpm_queries = prompt_rpms()

    if rpm_queries:
        log(f"\n[+] RPM mode: checking against {', '.join(rpm_queries)}")
    else:
        log("\n[+] No RPM specified: using channel mode.")

    username = input("\nMLM Username: ")
    password = getpass.getpass("MLM Password: ")

    ssl_context = ssl._create_unverified_context()
    client = xmlrpc.client.ServerProxy(API_URL, context=ssl_context)

    try:
        session = client.auth.login(username, password)
        log(f"\n[+] Connected to MLM at {MLM_SERVER}")
    except Exception as e:
        log(f"[-] Authentication failed: {e}")
        sys.exit(1)

    suse_tracker = SuseCveTracker()

    try:
        if rpm_queries:
            run_rpm_mode(client, session, cve_list, rpm_queries, suse_tracker, unresolved_ghsas)
        else:
            run_channel_mode(client, session, cve_list, suse_tracker, unresolved_ghsas)
    finally:
        try:
            client.auth.logout(session)
        except Exception:
            pass

    log("\n[+] Query complete.")


if __name__ == "__main__":
    main()
