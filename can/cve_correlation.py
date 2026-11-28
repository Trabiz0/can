"""Stage 2: turn "service X version Y" into "these known CVEs apply".

Two independent data sources feed this stage:

  A. nmap NSE script results gathered during the scan
       - `vulners`: looked up each detected CPE on vulners.com.
       - `vuln` category scripts: actively checked for specific flaws.
  B. The NVD (National Vulnerability Database) REST API, queried here by CPE
     (or by product+version keywords when nmap produced no CPE).

Each source can miss things or be wrong, so findings are MERGED per CVE ID
and every Vulnerability remembers which sources reported it.

IMPORTANT caveat to keep in mind when reading results:
    Version-based correlation says "this version number is listed as
    affected", not "this host is exploitable". Linux distributions routinely
    backport security fixes without changing the upstream version string, so
    false positives are normal. Treat findings as leads to verify, not proof.
"""

from __future__ import annotations

import os
import re
import time
from typing import Callable, Optional

import requests

from .models import HostResult, Service, Vulnerability, severity_from_score

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Type of the optional progress callback: receives a short status string.
Progress = Optional[Callable[[str], None]]


# ---------------------------------------------------------------------------
# Merging
# ---------------------------------------------------------------------------


def _add_vulnerability(service: Service, new: Vulnerability) -> None:
    """Add `new` to the service, merging with an existing entry for that CVE.

    Merge policy: NVD is the authoritative source for scores and
    descriptions, so its values win; otherwise we only fill in blanks. The
    `sources` sets are always unioned so provenance is never lost.
    """
    for existing in service.vulnerabilities:
        if existing.cve_id != new.cve_id:
            continue
        nvd_is_new_info = "nvd" in new.sources and "nvd" not in existing.sources
        if new.cvss_score is not None and (existing.cvss_score is None or nvd_is_new_info):
            existing.cvss_score = new.cvss_score
            existing.cvss_version = new.cvss_version
            existing.severity = new.severity
        if new.description and (not existing.description or nvd_is_new_info):
            existing.description = new.description
        existing.sources |= new.sources
        return
    service.vulnerabilities.append(new)


# ---------------------------------------------------------------------------
# Source A: nmap NSE script output
# ---------------------------------------------------------------------------


def _from_vulners(data) -> list[Vulnerability]:
    """Interpret the `vulners` script's structured output.

    After scanner._convert_script_data() it looks like:

        {"cpe:/a:apache:http_server:2.4.49": [
            {"id": "CVE-2021-41773", "cvss": "7.5", "type": "cve", "is_exploit": "true"},
            {"id": "EDB-ID:50383",   "cvss": "7.5", "type": "exploitdb", ...},
        ]}

    vulners mixes CVEs with other bulletin types (vendor advisories, exploit
    archive entries...). We keep only real CVE identifiers: they are the
    common key every other database understands, and this tool has no use
    for links to exploit code.
    """
    found: list[Vulnerability] = []
    if not isinstance(data, dict):
        return found
    for entries in data.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cve_id = str(entry.get("id", "")).upper()
            if not CVE_RE.fullmatch(cve_id):
                continue
            try:
                score = float(entry.get("cvss", ""))
            except (TypeError, ValueError):
                score = None
            found.append(
                Vulnerability(
                    cve_id=cve_id,
                    cvss_score=score,
                    # vulners reports a bare number with no CVSS version, so
                    # we band it ourselves using the standard thresholds.
                    severity=severity_from_score(score),
                    sources={"vulners"},
                )
            )
    return found


def _from_vuln_script(script_id: str, data, output: str) -> list[Vulnerability]:
    """Interpret output from scripts in nmap's `vuln` category.

    Most of those scripts use nmap's shared `vulns` library, which emits one
    table per check containing a "state" such as "VULNERABLE", "LIKELY
    VULNERABLE" or "NOT VULNERABLE", plus an "ids" list like
    ["CVE:CVE-2011-3192", "BID:49303"]. We walk the structure looking for
    tables in a vulnerable state and pull the CVE IDs out of them.

    These scripts actually tested for the flaw, so a hit here is stronger
    evidence than a version match - hence the distinct "nse:<script>" source.
    """
    found: dict[str, Vulnerability] = {}
    source = f"nse:{script_id}"

    def record(cve_id: str, title: str) -> None:
        cve_id = cve_id.upper()
        found.setdefault(cve_id, Vulnerability(cve_id=cve_id, description=title, sources={source}))

    def walk(node, key_hint: str = "") -> None:
        if isinstance(node, dict):
            state = node.get("state")
            # "NOT VULNERABLE" contains the word "VULNERABLE", so check the
            # negative form explicitly.
            if isinstance(state, str) and "VULNERABLE" in state.upper() and not state.upper().startswith("NOT"):
                title = node.get("title") if isinstance(node.get("title"), str) else ""
                # The CVE may be the table's own key or listed under "ids".
                haystack = " ".join([key_hint, str(node.get("ids", ""))])
                for cve_id in CVE_RE.findall(haystack):
                    record(cve_id, title)
            for key, value in node.items():
                walk(value, str(key))
        elif isinstance(node, list):
            for value in node:
                walk(value, key_hint)

    walk(data)

    # Fallback for older scripts that only produce text: accept CVE IDs if the
    # text explicitly reports a vulnerable state.
    if not found and re.search(r"State:\s*(LIKELY )?VULNERABLE", output, re.IGNORECASE):
        for cve_id in CVE_RE.findall(output):
            record(cve_id, "")
    return list(found.values())


def correlate_from_scripts(host: HostResult) -> None:
    """Attach CVEs found by NSE scripts during the scan to their services."""
    for service in host.services:
        for script in service.scripts:
            if script.script_id == "vulners":
                vulns = _from_vulners(script.data)
            else:
                vulns = _from_vuln_script(script.script_id, script.data, script.output)
            for vuln in vulns:
                _add_vulnerability(service, vuln)


# ---------------------------------------------------------------------------
# Source B: the NVD REST API
# ---------------------------------------------------------------------------


class NVDError(Exception):
    """The NVD API could not be queried."""


def cpe22_to_cpe23(cpe: str) -> Optional[str]:
    """Convert nmap's CPE 2.2 URI into the CPE 2.3 string the NVD API needs.

        cpe:/a:apache:http_server:2.4.49
     -> cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*

    A CPE 2.3 name always has 11 components after "cpe:2.3"
    (part, vendor, product, version, update, edition, language, sw_edition,
    target_sw, target_hw, other); unspecified ones are "*" (= "any").

    Returns None when the CPE has no version: "all CVEs ever filed against
    Apache httpd" is not a useful answer for one specific server.
    """
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[len("cpe:/"):].split(":")
    if len(parts) < 4 or not parts[3]:
        return None
    part, vendor, product, version = parts[0], parts[1], parts[2], parts[3]
    update = parts[4] if len(parts) > 4 and parts[4] else "*"

    # nmap reports e.g. OpenSSH as version "7.2p2", but NVD files that as
    # version "7.2" with update "p2". Split the suffix so the lookup matches.
    match = re.fullmatch(r"(\d+(?:\.\d+)*)(p\d+)", version)
    if match and update == "*":
        version, update = match.group(1), match.group(2)

    components = [part, vendor, product, version, update] + ["*"] * 6
    return "cpe:2.3:" + ":".join(components)


class NVDClient:
    """Minimal client for the NVD CVE API 2.0 with polite rate limiting.

    Docs: https://nvd.nist.gov/developers/vulnerabilities

    Rate limits (rolling 30-second window):
        without an API key:  5 requests
        with an API key:    50 requests
    Going over gets you HTTP 403/429 and, if you persist, a temporary block.
    A free key is available at https://nvd.nist.gov/developers/request-an-api-key
    and is read from the NVD_API_KEY environment variable (never hard-code
    secrets in source files).
    """

    API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    PAGE_SIZE = 2000  # the API's maximum
    MAX_PAGES = 3  # safety cap; a single CPE practically never needs more
    MAX_RETRIES = 3

    def __init__(self, api_key: Optional[str] = None, progress: Progress = None):
        self.api_key = api_key or os.environ.get("NVD_API_KEY") or None
        # Spacing requests evenly keeps us under the limit by construction:
        # 30s / 5 requests = 6s (NVD's own recommendation); with a key
        # 30s / 50 = 0.6s.
        self.min_interval = 0.6 if self.api_key else 6.0
        self._last_request = 0.0
        self._progress = progress or (lambda message: None)
        # Remember answers so two ports running the same software cost one
        # request instead of two.
        self._cache: dict[tuple[str, str], list[Vulnerability]] = {}
        # A Session reuses the TCP/TLS connection between requests.
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "can/1.0 (educational vulnerability assessment)"
        if self.api_key:
            self._session.headers["apiKey"] = self.api_key

    # -- public API ---------------------------------------------------------

    def set_progress(self, progress: Progress) -> None:
        """Point status messages at a new callback.

        A network scan reuses ONE client for every host (so the cache and the
        rate-limit clock are shared) but shows a fresh spinner per host.
        """
        self._progress = progress or (lambda message: None)

    def cves_for_cpe(self, cpe23: str) -> list[Vulnerability]:
        """CVEs whose affected-configuration data matches this exact CPE.

        `cpeName` makes NVD evaluate its version ranges for us (e.g. "all
        versions before 2.4.51"), which is far more accurate than text search.
        """
        return self._query("cpeName", cpe23, source="nvd")

    def cves_for_keywords(self, product: str, version: str) -> list[Vulnerability]:
        """Fallback: CVEs whose description mentions the product AND version.

        Much less precise than a CPE match (descriptions are free text), so
        results are tagged "nvd-keyword" for the reader to weigh accordingly.
        """
        return self._query("keywordSearch", f"{product} {version}", source="nvd-keyword")

    # -- internals ----------------------------------------------------------

    def _query(self, parameter: str, value: str, source: str) -> list[Vulnerability]:
        cache_key = (parameter, value)
        if cache_key in self._cache:
            return self._cache[cache_key]

        results: list[Vulnerability] = []
        start_index = 0
        for _ in range(self.MAX_PAGES):
            payload = self._get({parameter: value, "resultsPerPage": self.PAGE_SIZE, "startIndex": start_index})
            items = payload.get("vulnerabilities", [])
            for item in items:
                vuln = self._parse_cve(item.get("cve", {}), source)
                if vuln:
                    results.append(vuln)
            # The API is paginated: keep going until we've seen totalResults.
            start_index += len(items)
            if not items or start_index >= payload.get("totalResults", 0):
                break

        self._cache[cache_key] = results
        return results

    def _get(self, params: dict) -> dict:
        """One HTTP GET with rate limiting, retries and clear errors."""
        for attempt in range(1, self.MAX_RETRIES + 1):
            # Wait until at least min_interval has passed since the last call.
            wait = self.min_interval - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

            try:
                response = self._session.get(self.API_URL, params=params, timeout=30)
            except requests.RequestException as exc:
                raise NVDError(f"network error contacting NVD: {exc}") from exc

            if response.status_code == 200:
                try:
                    return response.json()
                except ValueError as exc:
                    raise NVDError("NVD returned a response that was not valid JSON") from exc

            if response.status_code == 404:
                # NVD answers 404 for a CPE name it considers invalid. That
                # is "no data for this service", not a failure of the run.
                return {}

            if response.status_code in (403, 429, 503) and attempt < self.MAX_RETRIES:
                # Rate limited (or NVD is overloaded). The limit is a rolling
                # 30-second window, so waiting it out fully resets our quota.
                # Exponential-ish backoff: 30s, then 60s.
                delay = 30 * attempt
                self._progress(f"NVD rate limit hit - waiting {delay}s before retrying")
                time.sleep(delay)
                continue

            raise NVDError(f"NVD API returned HTTP {response.status_code}")
        raise NVDError("NVD API kept rate-limiting us; giving up")

    @staticmethod
    def _parse_cve(cve: dict, source: str) -> Optional[Vulnerability]:
        """Extract the fields we report from one NVD CVE record."""
        cve_id = cve.get("id", "")
        if not CVE_RE.fullmatch(cve_id):
            return None
        # Rejected CVEs were withdrawn (duplicates, not-a-bug, ...).
        if cve.get("vulnStatus") == "Rejected":
            return None

        description = next(
            (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
        )

        # A CVE can carry scores under several CVSS versions. We prefer v3.x
        # (the most widely populated and understood), then v4.0, then legacy
        # v2. Within a version, the "Primary" entry is NVD's own analysis as
        # opposed to a vendor-supplied ("Secondary") one.
        score = version = severity = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if not entries:
                continue
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            version = data.get("version")
            # v3/v4 put the severity inside cvssData; v2 puts it one level up.
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            break

        return Vulnerability(
            cve_id=cve_id,
            cvss_score=float(score) if score is not None else None,
            cvss_version=version,
            severity=(severity or severity_from_score(score)).upper(),
            description=" ".join(description.split()),
            sources={source},
        )


def correlate_from_nvd(host: HostResult, client: NVDClient, progress: Progress = None) -> list[str]:
    """Query NVD for every service and merge the results. Returns warnings.

    Failures here must never lose the results we already have from the scan,
    so errors are converted into warnings and we stop querying (if NVD is
    unreachable for one service it will be for the rest, and each failed
    attempt costs a long timeout).
    """
    warnings: list[str] = []
    notify = progress or (lambda message: None)

    for service in host.services:
        label = f"{service.port}/{service.protocol}"
        cpe_names = [c for c in (cpe22_to_cpe23(cpe) for cpe in service.cpes) if c]
        try:
            if cpe_names:
                for cpe in dict.fromkeys(cpe_names):  # de-duplicate, keep order
                    notify(f"NVD lookup for {label}: {cpe}")
                    for vuln in client.cves_for_cpe(cpe):
                        _add_vulnerability(service, vuln)
            elif service.product and service.version:
                notify(f"NVD keyword lookup for {label}: {service.product} {service.version}")
                for vuln in client.cves_for_keywords(service.product, service.version):
                    _add_vulnerability(service, vuln)
            # No version at all -> nothing meaningful to look up; skip quietly.
        except NVDError as exc:
            warnings.append(
                f"NVD correlation stopped at port {label}: {exc}. "
                "Results from NVD may be incomplete."
            )
            break
    return warnings
