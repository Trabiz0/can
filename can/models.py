"""Plain data containers shared by every stage of the pipeline.

WHY a separate module?
    The scanner produces data, the correlator enriches it, and the reporters
    display it. If each stage invented its own dict layout they would be
    tightly coupled ("which key did the scanner use for the port again?").
    Dataclasses give us one agreed-upon shape, attribute access, and type
    hints - so you can add a new stage (say, a JSON exporter) by reading only
    this file.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

# Severity names in display order, most serious first. The reporters iterate
# over this tuple so that ordering is defined in exactly one place.
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def severity_from_score(score: Optional[float]) -> str:
    """Map a CVSS base score (0.0-10.0) to a qualitative severity rating.

    These bands are the official CVSS v3.x/v4.0 qualitative scale. We use them
    whenever a data source gives us only a number (the nmap `vulners` script
    does this) so that every finding can be bucketed and colour-coded the
    same way regardless of where it came from.
    """
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    # A score of exactly 0.0 means "no impact" in CVSS; in practice feeds use
    # it as a placeholder for "not scored yet", so we don't call it LOW.
    return "UNKNOWN"


@dataclass
class Vulnerability:
    """One CVE associated with one service."""

    cve_id: str
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None  # e.g. "3.1"; None if the source didn't say
    severity: str = "UNKNOWN"
    description: str = ""
    # Which data sources reported this CVE (e.g. {"vulners", "nvd"}). Seeing
    # two independent sources agree raises confidence; seeing only a keyword
    # match lowers it. A set so merging duplicates is trivial.
    sources: set[str] = field(default_factory=set)
    # Names of Metasploit modules that reference this CVE. This is a LABEL
    # only ("public tooling exists, so prioritise patching") - this tool never
    # loads or runs any of them.
    msf_modules: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        """Link to the authoritative NVD page for further reading."""
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"

    @property
    def sort_key(self) -> tuple:
        """Sort helper: highest score first, unscored last, then newest CVE.

        Python sorts tuples element by element, so we negate the score to get
        descending order from an ascending sort. CVE IDs look like
        CVE-YYYY-NNNN, so comparing the reversed ID components roughly puts
        newer CVEs first among equal scores.
        """
        has_score = self.cvss_score is not None
        year, _, number = self.cve_id.removeprefix("CVE-").partition("-")
        return (
            0 if has_score else 1,
            -(self.cvss_score or 0.0),
            -int(year) if year.isdigit() else 0,
            -int(number) if number.isdigit() else 0,
        )


@dataclass
class ScriptOutput:
    """Raw result of one nmap NSE script that ran against a port.

    The scanner stores these untouched and the correlator interprets them.
    Keeping "collect" and "interpret" apart means supporting a new NSE script
    only requires touching cve_correlation.py.
    """

    script_id: str  # e.g. "vulners"
    output: str  # the human-readable text nmap would print
    # The script's structured data (nmap's <table>/<elem> XML) converted to
    # nested dicts/lists. Far more reliable to parse than the text above.
    data: object = None


@dataclass
class Service:
    """One port on the host and whatever nmap learned about it."""

    port: int
    protocol: str  # "tcp" or "udp"
    state: str  # "open", "open|filtered", ...
    name: str = ""  # nmap's service name guess, e.g. "http"
    product: str = ""  # e.g. "Apache httpd"
    version: str = ""  # e.g. "2.4.49"
    extrainfo: str = ""  # e.g. "(Debian)"
    # CPE = Common Platform Enumeration, a standard machine-readable name for
    # a product+version (e.g. "cpe:/a:apache:http_server:2.4.49"). It's the
    # key that lets us look a service up in vulnerability databases reliably.
    cpes: list[str] = field(default_factory=list)
    scripts: list[ScriptOutput] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)

    @property
    def display_version(self) -> str:
        """Human-friendly "product version (extra)" string."""
        parts = [self.product, self.version]
        text = " ".join(p for p in parts if p)
        if self.extrainfo:
            text = f"{text} ({self.extrainfo})" if text else self.extrainfo
        return text or "unknown"

    @property
    def max_score(self) -> float:
        """Highest CVSS score on this service, or -1 if it has no scored CVEs.

        Used to order services so the most dangerous port is shown first.
        """
        scores = [v.cvss_score for v in self.vulnerabilities if v.cvss_score is not None]
        return max(scores) if scores else -1.0

    def sorted_vulnerabilities(self) -> list[Vulnerability]:
        return sorted(self.vulnerabilities, key=lambda v: v.sort_key)


@dataclass
class HostResult:
    """Everything known about the scanned host."""

    target: str  # exactly what the user typed
    address: str = ""  # the IP nmap actually scanned
    hostnames: list[str] = field(default_factory=list)
    state: str = "unknown"  # "up" / "down" / "unknown"
    services: list[Service] = field(default_factory=list)

    def sorted_services(self) -> list[Service]:
        """Most severe service first; ties broken by port number."""
        return sorted(self.services, key=lambda s: (-s.max_score, s.port))

    def severity_counts(self) -> dict[str, int]:
        """How many findings fall into each severity bucket (for the summary)."""
        counts = {name: 0 for name in SEVERITY_ORDER}
        for service in self.services:
            for vuln in service.vulnerabilities:
                counts[vuln.severity if vuln.severity in counts else "UNKNOWN"] += 1
        return counts

    @property
    def total_vulnerabilities(self) -> int:
        return sum(len(s.vulnerabilities) for s in self.services)


@dataclass
class ScanReport:
    """The final product handed to the reporters: results + how we got them."""

    host: HostResult
    started_at: datetime
    finished_at: Optional[datetime] = None
    nmap_command: str = ""
    nmap_version: str = ""
    # Which correlation sources were actually used, for transparency.
    sources_used: list[str] = field(default_factory=list)
    # How authorisation was established ("allowlist", "flag", "interactive").
    authorization_method: str = ""
    # Non-fatal problems (NVD rate-limited, script missing, ...) so the reader
    # knows where the report may be incomplete. A report that silently omits
    # data is worse than one that says "this part failed".
    warnings: list[str] = field(default_factory=list)


@dataclass
class NetworkReport:
    """A whole network run: one ScanReport per live host, plus run-level facts.

    It deliberately *contains* ordinary ScanReports rather than inventing a
    second per-host format, so everything that can display one host (the
    terminal summary, the HTML service blocks) is reused unchanged.
    """

    network: str  # e.g. "192.168.1.0/24"
    total_addresses: int
    started_at: datetime
    finished_at: Optional[datetime] = None
    live_hosts: list[str] = field(default_factory=list)  # found by the ping sweep
    reports: list[ScanReport] = field(default_factory=list)  # one per host scanned
    # Hosts whose scan failed (address -> reason). Recorded rather than
    # aborting the run: one unreachable machine shouldn't cost you the rest.
    failed: dict[str, str] = field(default_factory=dict)
    interrupted: bool = False  # the user pressed Ctrl-C part-way through
    discovery_command: str = ""
    nmap_version: str = ""
    sources_used: list[str] = field(default_factory=list)
    authorization_method: str = ""
    warnings: list[str] = field(default_factory=list)  # run-level, not per-host

    @property
    def total_open_ports(self) -> int:
        return sum(len(report.host.services) for report in self.reports)

    @property
    def total_vulnerabilities(self) -> int:
        return sum(report.host.total_vulnerabilities for report in self.reports)

    def severity_counts(self) -> dict[str, int]:
        """Severity buckets summed over every host."""
        counts = {name: 0 for name in SEVERITY_ORDER}
        for report in self.reports:
            for name, number in report.host.severity_counts().items():
                counts[name] += number
        return counts

    def sorted_reports(self) -> list[ScanReport]:
        """Hosts ordered worst first (highest CVSS score), then by address."""

        def key(report: ScanReport):
            host = report.host
            worst = max((service.max_score for service in host.services), default=-1.0)
            try:
                address = int(ipaddress.ip_address(host.address or host.target))
            except ValueError:
                address = 0
            return (-worst, address)

        return sorted(self.reports, key=key)
