#!/usr/bin/env python3
"""
SUSE Multi-Linux Manager (MLM) CVE Patch Query Tool
Reads CVEs and GHSA IDs from 'cve.txt' (or prompts for a file), lets you select
which distribution(s) from DISTRO_CHANNELS to audit (or 'all'), optionally verifies
which channels are synced in MLM, optionally skips SUSE CVSS score lookups for
patched CVEs (for faster execution), and audits CVEs against those channels.
Automatically saves the tabular audit results to /tmp/<filename>_<YYYYMMDD>.csv
using UTF-8-SIG encoding for clean Excel display.

Usage:
  python3 mlm_cve_auditor.py                   # Interactive mode
  python3 mlm_cve_auditor.py --skip-sync-check # Bypass MLM sync verification
  python3 mlm_cve_auditor.py --skip-score      # Skip suse.com CVSS score lookups on patched CVEs
"""

import csv
from datetime import datetime
import getpass
from html.parser import HTMLParser
import json
import os
import re
import ssl
import sys
import textwrap
import urllib.error
import urllib.request
import xmlrpc.client

# Configuration
MLM_SERVER = "mcl-suma"
API_URL = f"https://{MLM_SERVER}/rpc/api"
SUSE_CVE_BASE_URL = "https://www.suse.com/security/cve"
OSV_API_BASE_URL = "https://api.osv.dev/v1/vulns"
OUTPUT_DIR = "/tmp"

# Default overrides (can also be passed via CLI flags or chosen at runtime)
DEFAULT_SKIP_SYNC_CHECK = False
DEFAULT_SKIP_SCORE = False

# Distribution to Channel Mapping
DISTRO_CHANNELS = {
    "SLES4SAP15 SP7": [
        "sle-module-basesystem15-sp7-pool-x86_64-sap",
        "sle-module-containers15-sp7-pool-x86_64-sap",
        "managertools-sle15-updates-x86_64-sap-sp7",
        "sle-module-containers15-sp7-updates-x86_64-sap",
        "sle-module-public-cloud15-sp7-updates-x86_64-sap",
        "sle-module-public-cloud15-sp7-pool-x86_64-sap",
        "sle-module-devtools15-sp7-updates-x86_64-sap",
        "sle-module-devtools15-sp7-pool-x86_64-sap",
        "sle-module-desktop-applications15-sp7-updates-x86_64-sap",
        "sle-module-python3-15-sp7-updates-x86_64-sap",
        "sle-module-python3-15-sp7-pool-x86_64-sap",
        "sle-module-server-applications15-sp7-updates-x86_64-sap",
        "sle-module-systems-management-15-sp7-pool-x86_64-sap",
        "sle-module-systems-management-15-sp7-updates-x86_64-sap",
        "sle-module-web-scripting15-sp7-updates-x86_64-sap",
        "sle-module-basesystem15-sp7-updates-x86_64-sap",
    ],
    "SLES4SAP15 SP6": [
        "sle-module-basesystem15-sp6-pool-x86_64-sap",
        "sle-module-containers15-sp6-pool-x86_64-sap",
        "managertools-sle15-updates-x86_64-sap-sp6",
        "sle-module-containers15-sp6-updates-x86_64-sap",
        "sle-module-public-cloud15-sp6-updates-x86_64-sap",
        "sle-module-public-cloud15-sp6-pool-x86_64-sap",
        "sle-module-devtools15-sp6-updates-x86_64-sap",
        "sle-module-devtools15-sp6-pool-x86_64-sap",
        "sle-module-desktop-applications15-sp6-updates-x86_64-sap",
        "sle-module-python3-15-sp6-updates-x86_64-sap",
        "sle-module-python3-15-sp6-pool-x86_64-sap",
        "sle-module-server-applications15-sp6-updates-x86_64-sap",
        "sle-module-systems-management-15-sp6-pool-x86_64-sap",
        "sle-module-systems-management-15-sp6-updates-x86_64-sap",
        "sle-module-web-scripting15-sp6-updates-x86_64-sap",
        "sle-module-basesystem15-sp6-updates-x86_64-sap",
    ],
    "SLES4SAP15 SP5": [
        "sle-module-basesystem15-sp5-pool-x86_64-sap",
        "sle-module-containers15-sp5-pool-x86_64-sap",
        "managertools-sle15-updates-x86_64-sap-sp5",
        "sle-module-containers15-sp5-updates-x86_64-sap",
        "sle-module-public-cloud15-sp5-updates-x86_64-sap",
        "sle-module-public-cloud15-sp5-pool-x86_64-sap",
        "sle-module-devtools15-sp5-updates-x86_64-sap",
        "sle-module-devtools15-sp5-pool-x86_64-sap",
        "sle-module-desktop-applications15-sp5-updates-x86_64-sap",
        "sle-module-python3-15-sp5-updates-x86_64-sap",
        "sle-module-python3-15-sp5-pool-x86_64-sap",
        "sle-module-server-applications15-sp5-updates-x86_64-sap",
        "sle-module-systems-management-15-sp5-pool-x86_64-sap",
        "sle-module-systems-management-15-sp5-updates-x86_64-sap",
        "sle-module-web-scripting15-sp5-updates-x86_64-sap",
        "sle-module-basesystem15-sp5-updates-x86_64-sap",
    ],
    "SLES 15 SP7": [
        "sle-module-basesystem15-sp7-pool-x86_64",
        "sle-module-containers15-sp7-pool-x86_64",
        "managertools-sle15-updates-x86_64-sp7",
        "sle-module-containers15-sp7-updates-x86_64",
        "sle-module-public-cloud15-sp7-updates-x86_64",
        "sle-module-public-cloud15-sp7-pool-x86_64",
        "sle-module-devtools15-sp7-updates-x86_64",
        "sle-module-devtools15-sp7-pool-x86_64",
        "sle-module-desktop-applications15-sp7-updates-x86_64",
        "sle-module-python3-15-sp7-updates-x86_64",
        "sle-module-python3-15-sp7-pool-x86_64",
        "sle-module-server-applications15-sp7-updates-x86_64",
        "sle-module-systems-management-15-sp7-pool-x86_64",
        "sle-module-systems-management-15-sp7-updates-x86_64",
        "sle-module-web-scripting15-sp7-updates-x86_64",
        "sle-module-basesystem15-sp7-updates-x86_64",
    ],
    "SLES 15 SP6": [
        "sle-module-basesystem15-sp6-pool-x86_64",
        "sle-module-containers15-sp6-pool-x86_64",
        "managertools-sle15-updates-x86_64-sp6",
        "sle-module-containers15-sp6-updates-x86_64",
        "sle-module-public-cloud15-sp6-updates-x86_64",
        "sle-module-public-cloud15-sp6-pool-x86_64",
        "sle-module-devtools15-sp6-updates-x86_64",
        "sle-module-devtools15-sp6-pool-x86_64",
        "sle-module-desktop-applications15-sp6-updates-x86_64",
        "sle-module-python3-15-sp6-updates-x86_64",
        "sle-module-python3-15-sp6-pool-x86_64",
        "sle-module-server-applications15-sp6-updates-x86_64",
        "sle-module-systems-management-15-sp6-pool-x86_64",
        "sle-module-systems-management-15-sp6-updates-x86_64",
        "sle-module-web-scripting15-sp6-updates-x86_64",
        "sle-module-basesystem15-sp6-updates-x86_64",
    ],
    "SLES 15 SP5": [
        "sle-module-basesystem15-sp5-pool-x86_64",
        "sle-module-containers15-sp5-pool-x86_64",
        "managertools-sle15-updates-x86_64-sp5",
        "sle-module-containers15-sp5-updates-x86_64",
        "sle-module-public-cloud15-sp5-updates-x86_64",
        "sle-module-public-cloud15-sp5-pool-x86_64",
        "sle-module-devtools15-sp5-updates-x86_64",
        "sle-module-devtools15-sp5-pool-x86_64",
        "sle-module-desktop-applications15-sp5-updates-x86_64",
        "sle-module-python3-15-sp5-updates-x86_64",
        "sle-module-python3-15-sp5-pool-x86_64",
        "sle-module-server-applications15-sp5-updates-x86_64",
        "sle-module-systems-management-15-sp5-pool-x86_64",
        "sle-module-systems-management-15-sp5-updates-x86_64",
        "sle-module-web-scripting15-sp5-updates-x86_64",
        "sle-module-basesystem15-sp5-updates-x86_64",
    ],
    "MLS 7 / RES 7": [
        "res-7-ltss-updates-x86_64",
        "managertools-el7-updates-x86_64-lbt7",
    ],
    "MLS 8 / RES 8": [
        "res-8-updates-x86_64",
        "res-cb-8-updates-x86_64",
        "res-as-8-updates-x86_64",
        "managertools-el8-updates-x86_64",
    ],
    "MLS 9 / SLL 9": [
        "sll-as-9-updates-x86_64",
        "sll-9-updates-x86_64",
        "managertools-el9-updates-x86_64",
        "sll-cb-9-updates-x86_64",
    ],
}

# Maps DISTRO_CHANNELS keys to product substrings on https://www.suse.com/security/cve/<CVE>.html
DISTRO_SUSE_PRODUCTS = {
    "SLES4SAP15 SP7": [
        "SUSE Linux Enterprise Server for SAP Applications 15 SP7",
        "SUSE Linux Enterprise Server 15 SP7",
    ],
    "SLES4SAP15 SP6": [
        "SUSE Linux Enterprise Server for SAP Applications 15 SP6",
        "SUSE Linux Enterprise Server 15 SP6",
    ],
    "SLES4SAP15 SP5": [
        "SUSE Linux Enterprise Server for SAP Applications 15 SP5",
        "SUSE Linux Enterprise Server 15 SP5",
    ],
    "SLES 15 SP7": [
        "SUSE Linux Enterprise Server 15 SP7",
    ],
    "SLES 15 SP6": [
        "SUSE Linux Enterprise Server 15 SP6",
    ],
    "SLES 15 SP5": [
        "SUSE Linux Enterprise Server 15 SP5",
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

# Status codes that represent resolved/non-vulnerable states (excluded from Action-Required Missing list)
CLEAR_STATUS_CODES = {
    "NOT AFFECTED",
    "NOT IN SUSE DB",
    "FIXED (POOL)",
    "FIXED (ALREADY FIXED)",
}


def log(msg):
    """Prints progress lines immediately without output buffering."""
    print(msg, flush=True)


def compact_list(items, limit=6):
    """Formats a sorted list cleanly and truncates with '+N more' if long."""
    items = sorted(set(items))
    if not items:
        return "None"
    if len(items) <= limit:
        return ", ".join(items)
    shown = ", ".join(items[:limit])
    return f"{shown} (+{len(items) - limit} more)"


def build_csv_path(input_filename):
    """Builds /tmp/<input_basename>_<YYYYMMDD>.csv from the input CVE filename."""
    base_name = os.path.splitext(os.path.basename(input_filename))[0] or "cve"
    date_str = datetime.now().strftime("%Y%m%d")
    return os.path.join(OUTPUT_DIR, f"{base_name}_{date_str}.csv")


def export_csv(csv_path, headers, rows):
    """Writes tabular audit results to a UTF-8-SIG CSV file (renders cleanly in Excel)."""
    try:
        os.makedirs(os.path.dirname(csv_path), exist_ok=True)
        with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            for row in rows:
                cleaned = [
                    " ".join(str(cell).splitlines()) if cell is not None else ""
                    for cell in row
                ]
                writer.writerow(cleaned)
        log(f"[+] CSV report saved to: {csv_path}")
    except Exception as e:
        log(f"[-] Failed to write CSV report to '{csv_path}': {e}")


def criticality_from_score(score_str):
    """Maps a numeric CVSS score to standard SUSE severity labels when explicit text isn't provided."""
    if not score_str or score_str == "N/A":
        return "N/A"
    m = re.search(r"(\d+(?:\.\d+)?)", str(score_str))
    if not m:
        return "N/A"
    try:
        val = float(m.group(1))
    except ValueError:
        return "N/A"
    if val >= 9.0:
        return "Critical"
    if val >= 7.0:
        return "Important"
    if val >= 4.0:
        return "Moderate"
    if val > 0.0:
        return "Low"
    return "None"


def normalize_criticality(raw_val, score_str="N/A"):
    """Normalizes MLM or SUSE severity strings (e.g., 'important: ...' -> 'Important')."""
    if raw_val:
        txt = str(raw_val).strip()
        for label in ("Critical", "Important", "High", "Moderate", "Medium", "Low"):
            if re.search(rf"\b{label}\b", txt, re.IGNORECASE):
                if label.lower() == "high":
                    return "Important"
                if label.lower() == "medium":
                    return "Moderate"
                return label
    return criticality_from_score(score_str)


# --------------------------------------------------------------------------- #
# MLM Synced Channel Verification (with override support)
# --------------------------------------------------------------------------- #
def resolve_synced_channels(client, session, selected_distros):
    """Queries MLM to verify which candidate channels in selected_distros exist and are synced."""
    log("[+] Querying MLM to verify which configured channels are synced...")

    mlm_channels = {}
    try:
        raw = client.channel.listSoftwareChannels(session) or []
        for ch in raw:
            lbl = ch.get("label")
            if lbl:
                mlm_channels[lbl] = {"packages": ch.get("packages")}
    except Exception:
        try:
            raw = client.channel.listAllChannels(session) or []
            for ch in raw:
                lbl = ch.get("label")
                if lbl:
                    mlm_channels[lbl] = {"packages": ch.get("packages")}
        except Exception as err:
            log(
                f"[!] Warning: Could not list channels from MLM ({err}); using script channel list directly."
            )
            return dict(selected_distros)

    synced_distros = {}

    for distro_name, candidate_channels in selected_distros.items():
        synced_for_distro = []
        skipped_details = []

        for ch_label in candidate_channels:
            if ch_label not in mlm_channels:
                skipped_details.append(f"{ch_label} (not present on MLM)")
                continue

            pkg_count = int(mlm_channels[ch_label]["packages"] or 0)
            if pkg_count == 0:
                try:
                    pkgs = (
                        client.channel.software.listAllPackages(session, ch_label)
                        or []
                    )
                    pkg_count = len(pkgs)
                except Exception:
                    pkg_count = 0
                mlm_channels[ch_label]["packages"] = pkg_count

            if pkg_count > 0:
                synced_for_distro.append((ch_label, pkg_count))
            else:
                skipped_details.append(f"{ch_label} (0 packages / unsynced)")

        log(f"\n    * {distro_name}:")
        if synced_for_distro:
            for ch_label, count in synced_for_distro:
                log(f"        [SYNCED]  {ch_label} ({count:,} pkgs)")
            synced_distros[distro_name] = [ch for ch, _ in synced_for_distro]
        else:
            log("        [NONE]    No synced channels detected for this distribution.")

        for skipped in skipped_details:
            log(f"        [SKIPPED] {skipped}")

    if not synced_distros:
        log("\n[!] No synced channels were detected via MLM channel metadata.")
        ans = (
            input(
                "Override and use the script's configured DISTRO_CHANNELS directly? [Y/n]: "
            )
            .strip()
            .lower()
        )
        if ans in ("", "y", "yes"):
            log("[+] Override enabled: using configured DISTRO_CHANNELS directly.")
            return dict(selected_distros)
        log("[-] Exiting without running audit.")
        sys.exit(1)

    return synced_distros


# --------------------------------------------------------------------------- #
# GHSA -> CVE Resolver (via OSV API + GitHub Advisory fallback)
# --------------------------------------------------------------------------- #
def resolve_ghsa_to_cves(ghsa_id):
    """Resolves a GHSA-xxxx-xxxx-xxxx identifier to a list of CVE IDs."""
    ghsa_id = ghsa_id.lower()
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
# SUSE Security CVE Web Scraper (stdlib only, rowspan-aware)
# --------------------------------------------------------------------------- #
class _TableParser(HTMLParser):
    """Extracts HTML tables while expanding rowspan cells so every row retains its Product name."""

    def __init__(self):
        super().__init__()
        self.in_table = False
        self.in_row = False
        self.in_cell = False
        self.is_header_cell = False
        self.cell_rowspan = 1
        self.tables = []
        self.current_table = []
        self.current_row = []
        self.current_cell = []
        self.active_spans = {}  # col_idx -> (remaining_rows, text, is_th)

    def _flush_spans_for_col(self, col_idx):
        while col_idx in self.active_spans:
            rem, txt, is_th = self.active_spans[col_idx]
            self.current_row.append((txt, is_th))
            if rem <= 1:
                del self.active_spans[col_idx]
            else:
                self.active_spans[col_idx] = (rem - 1, txt, is_th)
            col_idx += 1
        return col_idx

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.in_table = True
            self.current_table = []
            self.active_spans = {}
        elif tag == "tr" and self.in_table:
            self.in_row = True
            self.current_row = []
        elif tag in ("td", "th") and self.in_row:
            self.in_cell = True
            self.is_header_cell = tag == "th"
            self.current_cell = []
            attr_dict = dict(attrs)
            try:
                self.cell_rowspan = max(1, int(attr_dict.get("rowspan", 1)))
            except ValueError:
                self.cell_rowspan = 1
        elif self.in_cell:
            self.current_cell.append(" ")

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.in_cell:
            col_idx = self._flush_spans_for_col(len(self.current_row))
            text = " ".join("".join(self.current_cell).split())
            self.current_row.append((text, self.is_header_cell))
            if self.cell_rowspan > 1:
                self.active_spans[col_idx] = (
                    self.cell_rowspan - 1,
                    text,
                    self.is_header_cell,
                )
            self.in_cell = False
        elif tag == "tr" and self.in_row:
            self._flush_spans_for_col(len(self.current_row))
            if self.current_row:
                self.current_table.append(self.current_row)
            self.in_row = False
        elif tag == "table" and self.in_table:
            if self.current_table:
                self.tables.append(self.current_table)
            self.in_table = False
            self.active_spans = {}
        elif self.in_cell:
            self.current_cell.append(" ")

    def handle_data(self, data):
        if self.in_cell:
            self.current_cell.append(data)


class SuseCveTracker:
    """Fetches and caches CVE metadata (SUSE CVSS score, criticality, product states)
    from https://www.suse.com/security/cve/."""

    ADVISORY_RE = re.compile(
        r"\bSUSE-(?:SU|RU|OU|SLE-[A-Za-z0-9_-]+)-\d{4}:\d+(?:-\d+)?|\bSUSE-SLE-[A-Za-z0-9_-]+-\d{4}-\d+"
    )
    GA_PATCH_RE = re.compile(
        r"(SUSE\s+Linux\s+Enterprise[^\n()]*?\bGA\s+[A-Za-z0-9_.+-]+)",
        re.IGNORECASE,
    )

    def __init__(self, skip_score_lookup=False):
        self.cache = {}
        self.skip_score_lookup = skip_score_lookup

    @staticmethod
    def _is_not_affected_state(state_str):
        """Returns True for 'Not affected' and qualified variants like 'Not affected (vulnerable code not present)'."""
        s = state_str.strip().lower()
        return s == "not affected" or s.startswith("not affected")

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
                    "overall": "Not in SUSE CVE DB (unrelated software)",
                    "suse_score": "N/A",
                    "criticality": "N/A",
                    "entries": [],
                }
            else:
                result = {
                    "found": False,
                    "overall": f"SUSE CVE lookup HTTP {e.code}",
                    "suse_score": "N/A",
                    "criticality": "N/A",
                    "entries": [],
                }
            self.cache[cve] = result
            return result
        except Exception as e:
            result = {
                "found": False,
                "overall": f"SUSE CVE lookup failed: {e}",
                "suse_score": "N/A",
                "criticality": "N/A",
                "entries": [],
            }
            self.cache[cve] = result
            return result

        plain_text = " ".join(re.sub(r"<[^>]+>", " ", html).split())

        overall_match = re.search(
            r"Overall state of this security issue\s*:\s*([^.]+)",
            plain_text,
            re.IGNORECASE,
        )
        overall = overall_match.group(1).strip() if overall_match else ""

        sev_match = re.search(
            r"rated as having\s+(critical|important|high|moderate|medium|low|none)\s+severity",
            plain_text,
            re.IGNORECASE,
        )
        if not sev_match:
            sev_match = re.search(
                r"(?:SUSE\s+)?(?:Severity|Impact|Rating)\s*:?\s*(Critical|Important|High|Moderate|Medium|Low|None)\b",
                plain_text,
                re.IGNORECASE,
            )
        raw_sev = sev_match.group(1) if sev_match else ""

        parser = _TableParser()
        parser.feed(html)

        # Extract Base Score & Vector from the CVSS table (prefers 'SUSE' column, falls back to 'NVD' / 'CNA')
        suse_score = "N/A"
        for table in parser.tables:
            if not table:
                continue
            header_cells = [txt.strip() for txt, _ in table[0]]
            header_lower = [h.lower() for h in header_cells]
            if not any("cvss detail" in h or "base score" in h for h in header_lower):
                continue

            target_col = None
            source_tag = ""
            for i, h in enumerate(header_lower):
                if h == "suse":
                    target_col = i
                    source_tag = ""
                    break
            if target_col is None:
                for i, h in enumerate(header_lower):
                    if "national vulnerability database" in h or h == "nvd":
                        target_col = i
                        source_tag = " (NVD)"
                        break
            if target_col is None:
                for i, h in enumerate(header_lower):
                    if "cna" in h and i > 0:
                        target_col = i
                        source_tag = " (CNA)"
                        break

            if target_col is not None:
                base_score_val = ""
                vector_val = ""
                for row in table[1:]:
                    cells = [txt.strip() for txt, _ in row]
                    if len(cells) <= target_col:
                        continue
                    metric = cells[0].lower()
                    val = cells[target_col]
                    if "base score" in metric and val and val != "-":
                        base_score_val = val
                    elif "vector" in metric and val and val != "-":
                        vector_val = val
                if base_score_val:
                    suse_score = (
                        f"{base_score_val} ({vector_val}){source_tag}"
                        if vector_val
                        else f"{base_score_val}{source_tag}"
                    )
                    break

        criticality = normalize_criticality(raw_sev, suse_score)

        entries = []
        for table in parser.tables:
            col_map = {"product": 0, "package": 1, "state": 2, "patch": 3}
            start_idx = 0
            if table and any(is_th for _, is_th in table[0]):
                headers = [txt.lower() for txt, _ in table[0]]
                if any("cvss detail" in h for h in headers):
                    continue
                for i, h in enumerate(headers):
                    if "product" in h:
                        col_map["product"] = i
                    elif "package" in h or "binary" in h:
                        col_map["package"] = i
                    elif "state" in h or "status" in h:
                        col_map["state"] = i
                    elif "patch" in h or "advis" in h:
                        col_map["patch"] = i
                start_idx = 1

            for row in table[start_idx:]:
                cells = [txt for txt, _ in row]
                if len(cells) < 3:
                    continue

                prod = (
                    cells[col_map["product"]]
                    if col_map["product"] < len(cells)
                    else ""
                )
                pkg_raw = (
                    cells[col_map["package"]]
                    if col_map["package"] < len(cells)
                    else ""
                )
                state_raw = (
                    cells[col_map["state"]]
                    if col_map["state"] < len(cells)
                    else ""
                )
                patch_raw = (
                    cells[col_map["patch"]]
                    if col_map["patch"] < len(cells)
                    else ""
                )

                if prod.lower() == "product" and pkg_raw.lower() == "package":
                    continue

                combined_patch_text = f"{state_raw} {patch_raw}"
                advisories = self.ADVISORY_RE.findall(combined_patch_text)
                ga_patches = self.GA_PATCH_RE.findall(combined_patch_text)

                clean_state = re.split(
                    r"\bPatchnames\s*:", state_raw, flags=re.IGNORECASE
                )[0].strip()
                if not clean_state:
                    clean_state = (
                        "Released" if (advisories or ga_patches) else "Affected"
                    )

                base_pkg = re.split(
                    r"\s*(?:>=|<=|=|<|>)\s*", pkg_raw, maxsplit=1
                )[0].strip()

                entries.append({
                    "product": prod,
                    "package": base_pkg,
                    "package_full": pkg_raw,
                    "state": clean_state,
                    "advisories": advisories,
                    "ga_patches": ga_patches,
                })

        result = {
            "found": True,
            "overall": overall,
            "suse_score": suse_score,
            "criticality": criticality,
            "entries": entries,
        }
        self.cache[cve] = result
        return result

    def get_score_and_criticality(self, cve):
        """Returns (criticality, suse_score) if score lookup is enabled, else ('N/A', 'N/A')."""
        if self.skip_score_lookup:
            return "N/A", "N/A"
        data = self.fetch(cve)
        return data.get("criticality", "N/A"), data.get("suse_score", "N/A")

    def check_distro(self, cve, distro_name, rpm_query=None):
        """Evaluates SUSE's status for a CVE + distro and returns an explicit status code:
        - NOT IN SUSE DB
        - NOT AFFECTED
        - FIXED (ALREADY FIXED)
        - FIXED (POOL)
        - MISSING (PATCH AVAILABLE)
        - AFFECTED (NO FIX YET)
        """
        data = self.fetch(cve)
        crit = data.get("criticality", "N/A")
        score = data.get("suse_score", "N/A")

        if not data["found"]:
            return {
                "code": "NOT IN SUSE DB",
                "criticality": crit,
                "suse_score": score,
                "short": data["overall"],
                "detail_lines": [data["overall"]],
            }

        product_patterns = [
            p.lower()
            for p in DISTRO_SUSE_PRODUCTS.get(distro_name, [distro_name])
        ]

        pkg_prefix = None
        if rpm_query:
            pkg_prefix = re.split(r"-\d", rpm_query, maxsplit=1)[0].lower()

        matched_entries = []
        for pat in product_patterns:
            tier_matches = []
            for entry in data["entries"]:
                prod_l = entry["product"].lower()
                if "ltss" in prod_l and "ltss" not in pat:
                    continue
                if pat not in prod_l:
                    continue
                if pkg_prefix:
                    pkg_l = entry["package"].lower()
                    if not (pkg_l == pkg_prefix or pkg_l.startswith(pkg_prefix)):
                        continue
                tier_matches.append(entry)
            if tier_matches:
                matched_entries = tier_matches
                break

        if not matched_entries:
            overall_note = (
                f" (Overall: {data['overall']})" if data["overall"] else ""
            )
            if rpm_query:
                msg = f"Not affected / '{rpm_query}' not listed for {distro_name}{overall_note}"
                return {
                    "code": "NOT AFFECTED",
                    "criticality": crit,
                    "suse_score": score,
                    "short": msg,
                    "detail_lines": [msg],
                }
            if "resolved" in data["overall"].lower():
                msg = f"Not affected / product not listed on suse.com ({data['overall']})"
                return {
                    "code": "NOT AFFECTED",
                    "criticality": crit,
                    "suse_score": score,
                    "short": msg,
                    "detail_lines": [msg],
                }
            msg = f"No product match on suse.com for {distro_name}{overall_note}"
            return {
                "code": "AFFECTED (NO FIX YET)",
                "criticality": crit,
                "suse_score": score,
                "short": msg,
                "detail_lines": [msg],
            }

        # 1. All matching rows are 'Not affected' (including 'Not affected (vulnerable code not present)')
        if all(self._is_not_affected_state(e["state"]) for e in matched_entries):
            pkgs = compact_list(
                [e["package"] for e in matched_entries if e["package"]],
                limit=5,
            )
            states_desc = ", ".join(sorted({e["state"] for e in matched_entries}))
            msg = f"{states_desc} ({pkgs})" if pkgs != "None" else states_desc
            return {
                "code": "NOT AFFECTED",
                "criticality": crit,
                "suse_score": score,
                "short": msg,
                "detail_lines": [msg],
            }

        actionable_entries = [
            e
            for e in matched_entries
            if not self._is_not_affected_state(e["state"])
        ]
        active_states = sorted({e["state"] for e in actionable_entries})
        active_states_lower = {s.lower() for s in active_states}
        active_pkgs = sorted(
            {e["package"] for e in actionable_entries if e["package"]}
        )
        advisories = sorted(
            {adv for e in actionable_entries for adv in e["advisories"]}
        )
        ga_patches = sorted(
            {gp for e in actionable_entries for gp in e.get("ga_patches", [])}
        )

        state_str = ", ".join(active_states)
        pkg_str = compact_list(active_pkgs, limit=6)
        adv_str = compact_list(advisories, limit=4)

        # 2. Already fixed in base release / GA Pool media
        if active_states_lower <= {"already fixed"}:
            msg = f"Already fixed in base release ({pkg_str})"
            return {
                "code": "FIXED (ALREADY FIXED)",
                "criticality": crit,
                "suse_score": score,
                "short": msg,
                "detail_lines": [msg],
            }

        # SUSE lists GA/Pool fixes either as 'Released' without SUSE-SU IDs, or with
        # 'Patchnames: SUSE Linux Enterprise ... GA <pkg-nvr>'
        if ga_patches and not advisories:
            ga_str = compact_list(ga_patches, limit=3)
            msg = f"Fixed in Pool / GA release ({ga_str})"
            return {
                "code": "FIXED (POOL)",
                "criticality": crit,
                "suse_score": score,
                "short": msg,
                "detail_lines": [msg],
            }

        if "released" in active_states_lower and not advisories:
            released_pkgs = compact_list(
                [
                    e["package"]
                    for e in actionable_entries
                    if e["state"].lower() in ("released", "already fixed")
                    and e["package"]
                ],
                limit=6,
            )
            msg = f"Fixed in Pool / GA release ({released_pkgs or pkg_str})"
            return {
                "code": "FIXED (POOL)",
                "criticality": crit,
                "suse_score": score,
                "short": msg,
                "detail_lines": [msg],
            }

        # 3. Upstream patch exists on suse.com, but hasn't been synced/found in MLM channels
        if advisories:
            short_summary = (
                f"Fix released upstream ({adv_str}) - not in MLM | Pkgs: {pkg_str}"
            )
            detail_lines = [
                f"Criticality: {crit} | SUSE Score: {score}",
                f"SUSE State : {state_str} (Patch exists upstream; sync/check MLM channels)",
                f"Packages   : {pkg_str}",
                f"Advisories : {adv_str}",
            ]
            return {
                "code": "MISSING (PATCH AVAILABLE)",
                "criticality": crit,
                "suse_score": score,
                "short": short_summary,
                "detail_lines": detail_lines,
            }

        # 4. Affected / Pending / Investigating with no patch released yet
        short_summary = f"Affected - no fix released yet (SUSE State: {state_str} | Pkgs: {pkg_str})"
        detail_lines = [
            f"Criticality: {crit} | SUSE Score: {score}",
            f"SUSE State : {state_str} (No patch released yet by SUSE)",
            f"Packages   : {pkg_str}",
        ]
        return {
            "code": "AFFECTED (NO FIX YET)",
            "criticality": crit,
            "suse_score": score,
            "short": short_summary,
            "detail_lines": detail_lines,
        }


# --------------------------------------------------------------------------- #
# Input helpers
# --------------------------------------------------------------------------- #
def load_cves():
    """Checks for default 'cve.txt' first; if missing, prompts the user for a filename.
    Returns (unique_cves, unresolved_ghsas, input_filename)."""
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
    unique_ghsas = list(
        dict.fromkeys([f"GHSA-{g[5:].lower()}" for g in raw_ghsas])
    )

    unresolved_ghsas = []
    if unique_ghsas:
        log(
            f"[+] Found {len(unique_ghsas)} GHSA identifier(s); resolving to CVEs via OSV..."
        )
        for ghsa in unique_ghsas:
            mapped_cves = resolve_ghsa_to_cves(ghsa)
            if mapped_cves:
                log(f"    -> {ghsa} resolved to: {', '.join(mapped_cves)}")
                for c in mapped_cves:
                    if c not in unique_cves:
                        unique_cves.append(c)
            else:
                log(
                    f"    [!] {ghsa} has no mapped CVE ID (malware/ecosystem-only advisory)."
                )
                unresolved_ghsas.append(ghsa)

    if not unique_cves and not unresolved_ghsas:
        log(
            f"[-] Error: No valid CVEs or GHSA IDs found in '{filename}'. Check file format."
        )
        sys.exit(1)

    log(f"[+] Total unique CVE(s) queued for audit: {len(unique_cves)}")
    return unique_cves, unresolved_ghsas, filename


def prompt_distributions():
    """Prompts the user to select which distribution(s) from DISTRO_CHANNELS to check, or 'all'."""
    distro_names = list(DISTRO_CHANNELS.keys())

    print("\nSelect product(s) / distribution(s) to check:")
    print("  0. All distributions (default)")
    for idx, name in enumerate(distro_names, start=1):
        ch_count = len(DISTRO_CHANNELS[name])
        print(f"  {idx}. {name} ({ch_count} configured channel(s))")

    while True:
        raw = input(
            "\nEnter number(s) or name(s) comma-separated [default = all]: "
        ).strip()

        if not raw or raw.lower() in ("0", "all", "*"):
            return dict(DISTRO_CHANNELS)

        selected = {}
        invalid_tokens = []

        for token in raw.split(","):
            tok = token.strip()
            if not tok:
                continue

            if tok.lower() in ("0", "all", "*"):
                return dict(DISTRO_CHANNELS)

            if tok.isdigit():
                num = int(tok)
                if 1 <= num <= len(distro_names):
                    name = distro_names[num - 1]
                    selected[name] = DISTRO_CHANNELS[name]
                else:
                    invalid_tokens.append(tok)
                continue

            norm_tok = re.sub(r"\s+", " ", tok.lower())
            exact_matches = [d for d in distro_names if d.lower() == norm_tok]
            if exact_matches:
                for name in exact_matches:
                    selected[name] = DISTRO_CHANNELS[name]
                continue

            partial_matches = [d for d in distro_names if norm_tok in d.lower()]
            if len(partial_matches) == 1:
                name = partial_matches[0]
                selected[name] = DISTRO_CHANNELS[name]
            elif len(partial_matches) > 1:
                print(
                    f"[!] Ambiguous input '{tok}' matches multiple products: "
                    f"{', '.join(partial_matches)}. Please be more specific."
                )
                invalid_tokens.append(tok)
            else:
                invalid_tokens.append(tok)

        if invalid_tokens:
            print(
                f"[-] Unrecognized selection: {', '.join(invalid_tokens)}. "
                f"Choose numbers 0-{len(distro_names)} or product names."
            )
            continue

        if selected:
            return selected


def prompt_sync_check_override(cli_skip):
    """Determines whether to verify synced channels in MLM or use DISTRO_CHANNELS directly."""
    if cli_skip or DEFAULT_SKIP_SYNC_CHECK:
        log(
            "[+] Sync check override active: using script's DISTRO_CHANNELS directly."
        )
        return True

    raw = (
        input(
            "\nVerify synced channels in MLM first? [Y = check MLM / n = use script channels directly]: "
        )
        .strip()
        .lower()
    )
    if raw in ("n", "no", "skip", "override"):
        log(
            "[+] Override selected: using script's DISTRO_CHANNELS directly without MLM sync check."
        )
        return True
    return False


def prompt_skip_score_lookup(cli_skip_score):
    """Determines whether to skip fetching SUSE CVSS scores on suse.com for patched CVEs."""
    if cli_skip_score or DEFAULT_SKIP_SCORE:
        log(
            "[+] Fast mode active: skipping suse.com CVE score lookups for patched CVEs."
        )
        return True

    raw = (
        input(
            "\nFetch SUSE CVSS scores from suse.com for patched CVEs? [y = fetch scores / N = skip for speed]: "
        )
        .strip()
        .lower()
    )
    if raw in ("y", "yes"):
        return False

    log("[+] Skipping suse.com CVE score lookups for patched CVEs (faster mode).")
    return True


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


def print_table(rows, headers, max_col_width=55, group_by_col=0):
    """Prints a formatted ASCII table, drawing horizontal separators strictly between CVE groups."""
    if not rows:
        print("No records found.")
        return

    wrapped_rows = []
    col_widths = [len(h) for h in headers]

    for row in rows:
        group_key = str(row[group_by_col]) if group_by_col is not None else None
        cell_lines_list = []
        for i, val in enumerate(row):
            text = str(val)
            if len(text) > max_col_width and i >= len(headers) - 2:
                lines = textwrap.wrap(text, width=max_col_width) or [text]
            else:
                lines = [text]
            cell_lines_list.append(lines)
            for line in lines:
                col_widths[i] = max(col_widths[i], len(line))
        wrapped_rows.append((group_key, cell_lines_list))

    row_format = " | ".join([f"{{:<{w}}}" for w in col_widths])
    separator = "-+-".join(["-" * w for w in col_widths])

    print("\n" + row_format.format(*headers))
    print(separator)

    prev_group = None
    for idx, (group_key, cell_lines_list) in enumerate(wrapped_rows):
        if idx > 0 and group_key != prev_group:
            print(separator)
        prev_group = group_key

        height = max(len(c) for c in cell_lines_list)
        for line_idx in range(height):
            print(
                row_format.format(
                    *[
                        c[line_idx] if line_idx < len(c) else ""
                        for c in cell_lines_list
                    ]
                )
            )
    print(separator)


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
                        cell += ["Not affected / Pool:"] + wrap_items(
                            not_affected
                        )
                else:
                    cell = [f"[!] {ok_count}/{total} CLEAR ({len(missing)} UNRESOLVED)"]
                    if fixed:
                        cell += ["Fixed:"] + wrap_items(fixed)
                    if not_affected:
                        cell += ["Not affected / Pool:"] + wrap_items(
                            not_affected
                        )
                    cell += ["Affected / Missing:"] + wrap_items(missing)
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
        print(
            f" [-] {ghsa}: No CVE alias assigned (typically upstream malware/ecosystem-only)"
        )


def extract_errata_meta(details, errata):
    """Extracts synopsis, issue_date, release_date, criticality, and CVSS score from MLM errata."""
    synopsis = (
        (details.get("synopsis") if details else None)
        or (details.get("advisory_synopsis") if details else None)
        or (details.get("summary") if details else None)
        or errata.get("synopsis")
        or errata.get("summary")
        or "N/A"
    )
    issue_date = fmt(
        (details.get("issue_date") if details else None)
        or (details.get("date") if details else None)
        or errata.get("issue_date")
        or errata.get("date")
    )
    release_date = fmt(
        (details.get("update_date") if details else None)
        or (details.get("last_modified_date") if details else None)
        or (details.get("updated") if details else None)
        or errata.get("last_modified_date")
        or errata.get("update_date")
        or issue_date
    )

    raw_score = (
        (details.get("cvss3") if details else None)
        or (details.get("cvss") if details else None)
        or (details.get("cvss_score") if details else None)
        or errata.get("cvss3")
        or errata.get("cvss")
        or "N/A"
    )
    score_str = fmt(raw_score)

    raw_sev = (
        (details.get("severity") if details else None)
        or errata.get("severity")
        or synopsis
    )
    crit_str = normalize_criticality(raw_sev, score_str)

    return {
        "synopsis": str(synopsis),
        "issue_date": issue_date,
        "release_date": release_date,
        "criticality": crit_str,
        "score": score_str,
    }


# --------------------------------------------------------------------------- #
# Mode 1: channel-based CVE check (no RPM specified)
# --------------------------------------------------------------------------- #
def run_channel_mode(
    client,
    session,
    cve_list,
    active_distros,
    suse_tracker,
    unresolved_ghsas,
    csv_path,
):
    table_rows = []
    action_needed_report = []
    clear_report = []
    total_cves = len(cve_list)

    log(
        f"\n[+] Querying MLM for {total_cves} CVE(s) across distribution channels...\n"
    )

    for idx, cve in enumerate(cve_list, start=1):
        log(f"[{idx}/{total_cves}] Checking {cve} in MLM errata...")
        suse_crit, suse_score = suse_tracker.get_score_and_criticality(cve)

        try:
            errata_list = client.errata.findByCve(session, cve)
            found_by_channel = {}

            if errata_list:
                log(
                    f"    -> Found {len(errata_list)} advisory/advisories in MLM; resolving channels & details..."
                )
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

                    details = None
                    try:
                        details = client.errata.getDetails(
                            session, advisory_name
                        )
                    except Exception:
                        details = None

                    meta = extract_errata_meta(details, errata)
                    final_crit = (
                        suse_crit if suse_crit != "N/A" else meta["criticality"]
                    )
                    final_score = (
                        suse_score if suse_score != "N/A" else meta["score"]
                    )

                    for ch in channels:
                        label = ch.get("label")
                        if label not in found_by_channel:
                            found_by_channel[label] = []
                        found_by_channel[label].append((
                            advisory_name,
                            final_crit,
                            final_score,
                            meta["issue_date"],
                            meta["release_date"],
                            meta["synopsis"],
                        ))
            else:
                log(
                    "    -> No errata found in MLM; will verify status on suse.com..."
                )

            for distro_name, channel_list in active_distros.items():
                distro_found = False
                deduped_advisories = {}

                for ch_label in channel_list:
                    if ch_label in found_by_channel:
                        distro_found = True
                        for (
                            adv_name,
                            crit,
                            score,
                            i_date,
                            r_date,
                            syn,
                        ) in found_by_channel[ch_label]:
                            if adv_name not in deduped_advisories:
                                deduped_advisories[adv_name] = {
                                    "criticality": crit,
                                    "suse_score": score,
                                    "issue_date": i_date,
                                    "release_date": r_date,
                                    "synopsis": syn,
                                    "channels": [],
                                }
                            if (
                                ch_label
                                not in deduped_advisories[adv_name]["channels"]
                            ):
                                deduped_advisories[adv_name]["channels"].append(
                                    ch_label
                                )

                if distro_found:
                    advs = ", ".join(deduped_advisories.keys())
                    first_adv = next(iter(deduped_advisories.values()))
                    log(
                        f"    -> [{distro_name}] PATCHED ({advs}) | "
                        f"Criticality: {first_adv['criticality']} | "
                        f"SUSE Score: {first_adv['suse_score']}"
                    )
                    for adv_name, adv_info in deduped_advisories.items():
                        ch_str = ", ".join(adv_info["channels"])
                        table_rows.append([
                            cve,
                            distro_name,
                            adv_info["criticality"],
                            adv_info["suse_score"],
                            adv_name,
                            adv_info["issue_date"],
                            adv_info["release_date"],
                            ch_str,
                            adv_info["synopsis"],
                        ])
                else:
                    log(
                        f"    -> [{distro_name}] Not in target MLM channels; checking suse.com CVE database..."
                    )
                    res = suse_tracker.check_distro(cve, distro_name)
                    log(
                        f"    -> [{distro_name}] {res['code']} | "
                        f"Criticality: {res['criticality']} | SUSE Score: {res['suse_score']}"
                    )
                    table_rows.append([
                        cve,
                        distro_name,
                        res["criticality"],
                        res["suse_score"],
                        res["code"],
                        "N/A",
                        "N/A",
                        "N/A",
                        res["short"],
                    ])
                    if res["code"] in CLEAR_STATUS_CODES:
                        clear_report.append((
                            cve,
                            distro_name,
                            res["code"],
                            res["criticality"],
                            res["suse_score"],
                            res["short"],
                        ))
                    else:
                        action_needed_report.append((
                            cve,
                            distro_name,
                            res["code"],
                            res["criticality"],
                            res["suse_score"],
                            res["detail_lines"],
                        ))

        except Exception as err:
            log(f"    -> [!] Error checking {cve}: {err}")
            table_rows.append([
                cve,
                "ALL",
                suse_crit,
                suse_score,
                "ERROR",
                "N/A",
                "N/A",
                "N/A",
                str(err),
            ])

    headers = [
        "CVE",
        "Distribution",
        "Criticality",
        "SUSE Score",
        "Advisory / Status",
        "Issue Date",
        "Release Date",
        "Channel(s)",
        "Status / Synopsis",
    ]
    print_table(table_rows, headers, group_by_col=0)
    export_csv(csv_path, headers, table_rows)

    print_unresolved_ghsas(unresolved_ghsas)

    if clear_report:
        print("\n" + "=" * 75)
        print(" NOT AFFECTED / ALREADY FIXED IN POOL SUMMARY (via suse.com/security/cve)")
        print("=" * 75)
        for cve, distro, code, crit, score, msg in clear_report:
            print(
                f" [-] {cve:<16} | {distro:<14} | {code:<21} | {crit:<9} | {score:<12} | {msg}"
            )

    print("\n" + "=" * 75)
    print(" AFFECTED / MISSING PATCH SUMMARY")
    print("=" * 75)
    if action_needed_report:
        for cve, distro, code, crit, score, detail_lines in action_needed_report:
            print(
                f"\n [!] {cve} ({distro}) - {code} "
                f"[Criticality: {crit} | SUSE Score: {score}]"
            )
            for line in detail_lines:
                print(f"       {line}")
    else:
        print(
            " [+] All applicable CVEs are patched, already fixed, or not affected in all target distributions!"
        )


# --------------------------------------------------------------------------- #
# Mode 2: RPM-based CVE check
# --------------------------------------------------------------------------- #
def run_rpm_mode(
    client,
    session,
    cve_list,
    rpm_queries,
    active_distros,
    suse_tracker,
    unresolved_ghsas,
    csv_path,
):
    table_rows = []
    problems = []
    not_affected_list = []
    overview = {}

    channel_pkg_cache = {}
    errata_cache = {}
    errata_details_cache = {}
    cve_cache = {}
    total_cves = len(cve_list)

    log("\n[+] Querying MLM and analyzing RPM coverage across channels...\n")

    for rpm_query in rpm_queries:
        needle = rpm_query.lower()
        overview[rpm_query] = {}
        log(f"[*] Scanning channels for RPM query '{rpm_query}'...")

        for distro_name, channel_list in active_distros.items():
            matched = {}
            for ch_label in channel_list:
                if ch_label not in channel_pkg_cache:
                    log(
                        f"    -> Loading package index for channel '{ch_label}'..."
                    )
                    try:
                        channel_pkg_cache[ch_label] = (
                            client.channel.software.listAllPackages(
                                session, ch_label
                            )
                        )
                    except Exception as err:
                        log(
                            f"    [!] Could not list packages in '{ch_label}': {err}"
                        )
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
                log(
                    f"    -> [{distro_name}] No package matching '{rpm_query}' found."
                )
                for cve in cve_list:
                    suse_crit, suse_score = (
                        suse_tracker.get_score_and_criticality(cve)
                    )
                    msg = f"No package matching '{rpm_query}'"
                    table_rows.append([
                        cve,
                        distro_name,
                        rpm_query,
                        suse_crit,
                        suse_score,
                        "PKG NOT FOUND",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        msg,
                    ])
                    problems.append((
                        cve,
                        distro_name,
                        rpm_query,
                        suse_crit,
                        suse_score,
                        "PKG NOT FOUND",
                        [msg],
                    ))
                overview[rpm_query][distro_name] = {
                    "status": "PKG NOT FOUND",
                    "fixed": [],
                    "not_affected": [],
                    "missing": [],
                }
                continue

            log(
                f"    -> [{distro_name}] Found {len(matched)} matching package build(s); indexing providing errata..."
            )
            coverage = {}
            for pid, pinfo in matched.items():
                if pid not in errata_cache:
                    try:
                        errata_cache[pid] = (
                            client.packages.listProvidingErrata(session, pid)
                            or []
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

                    if advisory not in errata_details_cache:
                        try:
                            errata_details_cache[advisory] = (
                                client.errata.getDetails(session, advisory)
                            )
                        except Exception:
                            errata_details_cache[advisory] = None

                    meta = extract_errata_meta(
                        errata_details_cache[advisory], errata
                    )

                    for cve in cve_cache[advisory]:
                        key = (pinfo["nvr"], advisory)
                        entry = coverage.setdefault(cve.upper(), {}).setdefault(
                            key,
                            {
                                "criticality": meta["criticality"],
                                "score": meta["score"],
                                "issue_date": meta["issue_date"],
                                "release_date": meta["release_date"],
                                "synopsis": meta["synopsis"],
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
                suse_crit, suse_score = suse_tracker.get_score_and_criticality(
                    cve
                )
                if cve in coverage:
                    advs = ", ".join(
                        sorted({adv for _, adv in coverage[cve].keys()})
                    )
                    first_info = next(iter(coverage[cve].values()))
                    disp_crit = (
                        suse_crit
                        if suse_crit != "N/A"
                        else first_info["criticality"]
                    )
                    disp_score = (
                        suse_score
                        if suse_score != "N/A"
                        else first_info["score"]
                    )
                    log(
                        f"    [{idx}/{total_cves}] {cve} ({distro_name} / {rpm_query}) -> "
                        f"FIXED ({advs}) | Criticality: {disp_crit} | SUSE Score: {disp_score}"
                    )
                    fixed_cves.append(cve)
                    for (nvr, advisory), info in sorted(coverage[cve].items()):
                        final_crit = (
                            suse_crit
                            if suse_crit != "N/A"
                            else info["criticality"]
                        )
                        final_score = (
                            suse_score if suse_score != "N/A" else info["score"]
                        )
                        table_rows.append([
                            cve,
                            distro_name,
                            rpm_query,
                            final_crit,
                            final_score,
                            "FIXED",
                            nvr,
                            advisory,
                            info["issue_date"],
                            info["release_date"],
                            ", ".join(info["channels"]),
                            info["synopsis"],
                        ])
                else:
                    log(
                        f"    [{idx}/{total_cves}] {cve} ({distro_name} / {rpm_query}) -> Not in package errata; checking suse.com..."
                    )
                    res = suse_tracker.check_distro(cve, distro_name, rpm_query)
                    log(
                        f"        -> {res['code']} | Criticality: {res['criticality']} | "
                        f"SUSE Score: {res['suse_score']}"
                    )
                    table_rows.append([
                        cve,
                        distro_name,
                        rpm_query,
                        res["criticality"],
                        res["suse_score"],
                        res["code"],
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        res["short"],
                    ])
                    if res["code"] in CLEAR_STATUS_CODES:
                        not_affected_cves.append(cve)
                        not_affected_list.append((
                            cve,
                            distro_name,
                            rpm_query,
                            res["code"],
                            res["criticality"],
                            res["suse_score"],
                            res["short"],
                        ))
                    else:
                        missing_cves.append(cve)
                        problems.append((
                            cve,
                            distro_name,
                            rpm_query,
                            res["criticality"],
                            res["suse_score"],
                            res["code"],
                            res["detail_lines"],
                        ))

            overview[rpm_query][distro_name] = {
                "status": "OK",
                "fixed": fixed_cves,
                "not_affected": not_affected_cves,
                "missing": missing_cves,
            }

    headers = [
        "CVE",
        "Distribution",
        "RPM Query",
        "Criticality",
        "SUSE Score",
        "Status",
        "Package",
        "Advisory",
        "Issue Date",
        "Release Date",
        "Channel(s)",
        "Synopsis",
    ]
    print_table(table_rows, headers, group_by_col=0)
    export_csv(csv_path, headers, table_rows)

    print_unresolved_ghsas(unresolved_ghsas)

    if not_affected_list:
        print("\n" + "=" * 75)
        print(" NOT AFFECTED / ALREADY FIXED IN POOL SUMMARY (via suse.com/security/cve)")
        print("=" * 75)
        for cve, distro, rpm, code, crit, score, msg in not_affected_list:
            print(
                f" [-] {cve:<16} | {distro:<14} | {code:<21} | {crit:<9} | {score:<12} | {rpm} -> {msg}"
            )

    print("\n" + "=" * 75)
    print(" AFFECTED / MISSING SUMMARY")
    print("=" * 75)
    if problems:
        for cve, distro, rpm, crit, score, status, detail_lines in problems:
            if status == "PKG NOT FOUND":
                print(
                    f"\n [!] {cve} ({distro}) - '{rpm}' not found in channels "
                    f"[Criticality: {crit} | SUSE Score: {score}]"
                )
            else:
                print(
                    f"\n [!] {cve} ({distro} / {rpm}) - {status} "
                    f"[Criticality: {crit} | SUSE Score: {score}]"
                )
                for line in detail_lines:
                    print(f"       {line}")
    else:
        print(
            " [+] Every applicable CVE is fixed, already fixed, or not affected in all distributions!"
        )

    print("\n" + "=" * 75)
    print(" OVERVIEW: WHAT IS FIXED WHERE (RPM x DISTRIBUTION)")
    print("=" * 75)
    print_overview_table(overview, list(active_distros.keys()))


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main():
    cli_skip_sync = any(
        arg in ("--skip-sync-check", "--no-sync-check", "--use-script-channels")
        for arg in sys.argv[1:]
    )
    cli_skip_score = any(
        arg in ("--skip-score", "--no-score", "--fast")
        for arg in sys.argv[1:]
    )

    cve_list, unresolved_ghsas, input_filename = load_cves()
    csv_path = build_csv_path(input_filename)
    log(f"[+] Default CSV output path: {csv_path}")

    if not cve_list:
        print_unresolved_ghsas(unresolved_ghsas)
        log("\n[-] No CVEs to check against MLM.")
        sys.exit(0)

    selected_distros = prompt_distributions()
    log(f"[+] Selected distribution(s): {', '.join(selected_distros.keys())}")

    skip_sync_check = prompt_sync_check_override(cli_skip_sync)
    skip_score_lookup = prompt_skip_score_lookup(cli_skip_score)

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

    suse_tracker = SuseCveTracker(skip_score_lookup=skip_score_lookup)

    try:
        if skip_sync_check:
            active_distros = dict(selected_distros)
        else:
            active_distros = resolve_synced_channels(
                client, session, selected_distros
            )

        if rpm_queries:
            run_rpm_mode(
                client,
                session,
                cve_list,
                rpm_queries,
                active_distros,
                suse_tracker,
                unresolved_ghsas,
                csv_path,
            )
        else:
            run_channel_mode(
                client,
                session,
                cve_list,
                active_distros,
                suse_tracker,
                unresolved_ghsas,
                csv_path,
            )
    finally:
        try:
            client.auth.logout(session)
        except Exception:
            pass

    log("\n[+] Query complete.")


if __name__ == "__main__":
    main()
