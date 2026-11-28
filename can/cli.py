"""Command-line entry point: parses arguments and wires the pipeline together.

    validate + authorise  ->  scan (nmap)  ->  correlate CVEs
        ->  [optional Metasploit labels]  ->  terminal report + HTML report

For a network (CIDR) target the middle of that pipeline simply runs once per
live host, after a discovery sweep:

    validate + authorise the RANGE  ->  discover live hosts (nmap -sn)
        ->  for each host: scan -> correlate -> [labels] -> short summary
        ->  combined overview + one combined HTML report

Each stage lives in its own module and knows nothing about the others; this
file is the only place that knows the order. To add a stage (say, a JSON
exporter) you write a module and add a few lines to main().
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from . import __version__
from .authorization import (
    DEFAULT_MAX_RANGE,
    LEGAL_NOTICE,
    SHORT_NOTICE,
    AuthorizationError,
    authorize,
    parse_target,
)
from .cve_correlation import NVDClient, correlate_from_nvd, correlate_from_scripts
from .models import NetworkReport, ScanReport
from .report_html import render_html, render_network_html
from .report_terminal import render_network_overview, render_summary, render_terminal
from .scanner import ScannerError, ScanOptions, discover_hosts, run_scan

# Exit codes, so scripts calling this tool can tell outcomes apart.
EXIT_OK = 0
EXIT_ERROR = 1  # scan failed (nmap missing, timeout, ...)
EXIT_REFUSED = 2  # invalid target or authorisation not established


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="can",
        description=(
            "Network reconnaissance and vulnerability assessment for one authorised "
            "host or network. Detects services, correlates known CVEs, and reports. "
            "It does not exploit anything."
        ),
        epilog="Example: can 192.168.56.101 --i-have-authorization --nvd",
    )
    parser.add_argument("target", help="a single IP address or hostname, or a network in CIDR notation (192.168.1.0/24)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    auth = parser.add_argument_group("authorisation (one of these is required)")
    auth.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="assert that you own the target (every host in it, for a network) or have "
             "explicit written permission to test it",
    )
    auth.add_argument(
        "--allowlist",
        metavar="FILE",
        help="file of authorised IPs / CIDR networks / hostnames "
             "(default: ./allowlist.txt, then ~/.config/can/allowlist.txt)",
    )

    scan = parser.add_argument_group("scan options")
    scan.add_argument("-p", "--ports", help="ports to scan, e.g. 22,80,443 or 1-1024 (default: nmap's top 1000)")
    scan.add_argument("--top-ports", type=int, metavar="N", help="scan the N most common ports")
    scan.add_argument("-T", "--timing", type=int, choices=range(0, 6), default=None, metavar="0-5",
                      help="nmap timing template; lower is slower and gentler "
                           "(default: 4 for a single host, 3 for a network)")
    scan.add_argument("--timeout", type=int, default=1800, metavar="SECONDS",
                      help="abort the nmap run after this long (default: 1800; per host for a network)")

    net = parser.add_argument_group("network (CIDR) scans")
    net.add_argument("--host-delay", type=float, default=1.0, metavar="SECONDS",
                     help="pause between hosts so the network isn't hammered (default: 1)")
    net.add_argument("--max-range-size", type=int, default=DEFAULT_MAX_RANGE, metavar="N",
                     help=f"refuse networks with more than N addresses (default: {DEFAULT_MAX_RANGE}, i.e. a /22)")

    cve = parser.add_argument_group("CVE correlation")
    cve.add_argument("--no-vulners", action="store_true",
                     help="do not run nmap's 'vulners' script (it sends detected versions to vulners.com)")
    cve.add_argument("--vuln-scripts", action="store_true",
                     help="also run nmap's 'vuln' script category (excluding exploit/dos scripts); slower and noisier")
    cve.add_argument("--nvd", action="store_true",
                     help="also query the NVD API for CVEs + CVSS scores (set NVD_API_KEY for faster lookups)")

    msf = parser.add_argument_group("optional Metasploit labelling (search only - never runs modules)")
    msf.add_argument("--msf-check", action="store_true",
                     help="label CVEs that have a known Metasploit module (needs msfrpcd + MSF_RPC_PASSWORD)")
    msf.add_argument("--msf-host", default="127.0.0.1", help="msfrpcd host (default: 127.0.0.1)")
    msf.add_argument("--msf-port", type=int, default=55553, help="msfrpcd port (default: 55553)")
    msf.add_argument("--msf-no-ssl", action="store_true", help="connect to msfrpcd without TLS")

    out = parser.add_argument_group("output")
    out.add_argument("-o", "--output", metavar="FILE",
                     help="HTML report path (default: reports/report_<target>_<timestamp>.html; "
                          "a network scan writes one combined report)")
    out.add_argument("--no-html", action="store_true", help="skip the HTML report")
    out.add_argument("-v", "--verbose", "--full", dest="verbose", action="store_true",
                     help="print the full detailed breakdown (every service and CVE) instead of the short summary")
    out.add_argument("--max-cves", type=int, default=10, metavar="N",
                     help="max CVEs listed in the terminal: in total for the short summary, per service "
                          "with --verbose (default: 10; the HTML report always shows all)")
    return parser


class HostAssessor:
    """Runs the scan -> correlate -> label pipeline for ONE host.

    Both modes use this same object: a single-target run calls assess() once,
    a network run calls it once per live host. Keeping it in one place is
    what guarantees a host is assessed identically either way. It also holds
    the things worth sharing between hosts - most importantly a single NVD
    client, so its cache and rate-limit clock span the whole run.
    """

    def __init__(self, args: argparse.Namespace, console: Console, method: str, timing: int):
        self.args = args
        self.console = console
        self.method = method
        self.options = ScanOptions(
            ports=args.ports,
            top_ports=args.top_ports,
            use_vulners=not args.no_vulners,
            use_vuln_scripts=args.vuln_scripts,
            timing=timing,
            timeout=args.timeout,
        )
        self._nvd_client: NVDClient | None = None

    def assess(self, target: str, label: str = "") -> ScanReport:
        """Assess one host. Raises ScannerError / KeyboardInterrupt from the scan."""
        args, console = self.args, self.console
        started = datetime.now()
        warnings: list[str] = []
        sources: list[str] = []

        # ---- Scan --------------------------------------------------------
        # console.status shows a spinner while the (blocking) nmap run is in
        # progress, so the tool never looks frozen.
        with console.status(f"{label}Scanning {target} with nmap (service/version detection)... this can take a few minutes"):
            result = run_scan(target, self.options)

        host = result.host
        warnings += result.warnings
        # Record a source only if its script actually ran (the scanner drops
        # scripts and adds a warning when they aren't installed).
        scripts_ran = "--script" in result.command
        if scripts_ran and not args.no_vulners:
            sources.append("nmap vulners script")
        if scripts_ran and args.vuln_scripts:
            sources.append("nmap vuln scripts")

        # ---- Correlate CVEs. Skipped if there is nothing to correlate. -----
        if host.services:
            correlate_from_scripts(host)

            if args.nvd:
                sources.append("NVD API")
                with console.status(f"{label}Querying the NVD...") as status:
                    if self._nvd_client is None:
                        self._nvd_client = NVDClient()
                        if args.verbose and not self._nvd_client.api_key:
                            console.print(
                                "[dim]No NVD_API_KEY set: NVD allows 5 requests per 30s, so lookups are "
                                "spaced ~6s apart.[/dim]"
                            )
                    self._nvd_client.set_progress(status.update)
                    try:
                        warnings += correlate_from_nvd(host, self._nvd_client, progress=status.update)
                    except KeyboardInterrupt:
                        warnings.append("NVD correlation was interrupted; NVD results are incomplete.")

            # ---- Optional Metasploit labelling. Imported lazily so the tool
            #      has zero dependency on it unless the user opts in. ---------
            if args.msf_check and host.total_vulnerabilities:
                from .msf_lookup import label_known_tooling

                with console.status(f"{label}Checking Metasploit module index (search only)...") as status:
                    skipped_reason = label_known_tooling(
                        host,
                        rpc_host=args.msf_host,
                        rpc_port=args.msf_port,
                        ssl=not args.msf_no_ssl,
                        progress=status.update,
                    )
                if skipped_reason:
                    warnings.append(skipped_reason)
                else:
                    sources.append("Metasploit module index (labels only)")

        return ScanReport(
            host=host,
            started_at=started,
            finished_at=datetime.now(),
            nmap_command=result.command,
            nmap_version=result.nmap_version,
            sources_used=sources,
            authorization_method=self.method,
            warnings=warnings,
        )


def _print_error(console: Console, prefix: str, message: str) -> None:
    # Error text can contain nmap's own output, so print it as plain text
    # (no rich markup parsing) after the styled prefix.
    console.print(f"\n[bold red]{prefix}[/bold red]", end=" ")
    console.print(message, markup=False, highlight=False)


def _write_html(console: Console, args: argparse.Namespace, target: str, started: datetime, write) -> bool:
    """Write the HTML report via `write(path)`; returns False on failure."""
    if args.no_html:
        return True
    # Make the target safe for a filename ('/' in CIDR, ':' in IPv6).
    safe_target = re.sub(r"[^A-Za-z0-9.-]", "_", target)
    default_name = f"reports/report_{safe_target}_{started:%Y%m%d_%H%M%S}.html"
    try:
        path = write(args.output or default_name)
    except OSError as exc:
        _print_error(console, "Could not write the HTML report:", str(exc))
        return False
    # soft_wrap keeps the path on one line so it stays clickable/copyable.
    console.print(f"\nFull report: [bold]{path}[/bold]", highlight=False, soft_wrap=True)
    return True


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console()

    # ------------------------------------------------------------------
    # 0. Legal notice - shown on every run, before anything else happens.
    # ------------------------------------------------------------------
    # The default output is compact, so the notice is one line there and
    # the full text is shown with --verbose. Either way it is never skipped.
    if args.verbose:
        console.print(Panel(LEGAL_NOTICE, title="[bold yellow]AUTHORISED USE ONLY[/bold yellow]",
                            border_style="yellow", expand=False), markup=True, highlight=False)
    else:
        console.print(SHORT_NOTICE, style="yellow", markup=False, highlight=False)

    # ------------------------------------------------------------------
    # 1. Authorisation guard. Nothing touches the network before this.
    #    For a network, this ONE decision covers the whole range.
    # ------------------------------------------------------------------
    try:
        target, network = parse_target(args.target, max_addresses=args.max_range_size)
        method = authorize(
            target,
            flag_given=args.i_have_authorization,
            allowlist_path=args.allowlist,
            console=console,
        )
    except AuthorizationError as exc:
        _print_error(console, "Refused:", str(exc))
        return EXIT_REFUSED
    except (KeyboardInterrupt, EOFError):
        console.print("\nAborted.")
        return EXIT_REFUSED
    if args.verbose:
        console.print(f"\n[green]Authorisation confirmed[/green] for [bold]{target}[/bold] (via {method}).")

    if network is None:
        return _run_single(args, console, target, method)
    return _run_network(args, console, target, network.num_addresses, method)


def _run_single(args: argparse.Namespace, console: Console, target: str, method: str) -> int:
    """One host: scan, correlate, report."""
    started = datetime.now()
    assessor = HostAssessor(args, console, method, timing=args.timing if args.timing is not None else 4)
    try:
        report = assessor.assess(target)
    except ScannerError as exc:
        _print_error(console, "Scan failed:", str(exc))
        return EXIT_ERROR
    except KeyboardInterrupt:
        console.print("\nScan interrupted.")
        return EXIT_ERROR
    # A single-host report's clock starts before the scan, as it always has.
    report.started_at = started

    # Short summary by default; the long per-service breakdown on request.
    # The HTML report below is written in full either way.
    render = render_terminal if args.verbose else render_summary
    render(report, console, max_cves=max(1, args.max_cves))

    ok = _write_html(console, args, target, started, lambda path: render_html(report, path))
    return EXIT_OK if ok else EXIT_ERROR


def _run_network(args: argparse.Namespace, console: Console, network: str, size: int, method: str) -> int:
    """A CIDR range: discovery sweep, then each live host in turn."""
    # Gentler defaults than a single-host scan: we're about to touch many
    # machines on a shared network, so favour politeness over speed.
    timing = args.timing if args.timing is not None else 3
    net = NetworkReport(network=network, total_addresses=size, started_at=datetime.now(),
                        authorization_method=method)

    # ---- Discovery sweep: which addresses have a live host? -----------------
    try:
        with console.status(f"Discovering live hosts in {network} ({size} addresses, nmap ping sweep)..."):
            discovery = discover_hosts(network, timing=timing, timeout=args.timeout)
    except ScannerError as exc:
        _print_error(console, "Host discovery failed:", str(exc))
        return EXIT_ERROR
    except KeyboardInterrupt:
        console.print("\nHost discovery interrupted.")
        return EXIT_ERROR
    net.live_hosts = discovery.live_hosts
    net.discovery_command = discovery.command
    net.warnings += discovery.warnings
    count = len(net.live_hosts)
    console.print(f"\nDiscovery: [bold]{count}[/bold] host{'' if count == 1 else 's'} up "
                  f"of {size} addresses in {network}", highlight=False)

    # ---- Each live host, strictly one at a time -------------------------------
    # Sequential on purpose: parallel scans would multiply the traffic on the
    # network (and the load on vulners/NVD) for the sake of finishing sooner.
    assessor = HostAssessor(args, console, method, timing=timing)
    render = render_terminal if args.verbose else render_summary
    try:
        for index, address in enumerate(net.live_hosts, 1):
            label = f"[{index}/{count}] "
            if index > 1 and args.host_delay > 0:
                with console.status(f"{label}Pausing {args.host_delay:g}s before the next host..."):
                    time.sleep(args.host_delay)
            try:
                report = assessor.assess(address, label=label)
            except ScannerError as exc:
                # One bad host must not cost us the rest of the network.
                net.failed[address] = str(exc)
                console.print(Text(f"\n{label}{address}: scan failed - {exc}", style="yellow"), markup=False)
                continue
            net.reports.append(report)
            net.nmap_version = net.nmap_version or report.nmap_version
            for source in report.sources_used:
                if source not in net.sources_used:
                    net.sources_used.append(source)
            # Print each host as soon as it is done, so results arrive while
            # the rest of the run continues. Text() keeps "[1/5]" literal.
            console.print()
            console.rule(Text(f"{label}{address}", style="dim"), style="dim", align="left")
            render(report, console, max_cves=max(1, args.max_cves))
    except KeyboardInterrupt:
        # Keep what we have: finished hosts still get an overview and report.
        net.interrupted = True
        console.print("\nInterrupted - reporting the hosts finished so far.")

    net.finished_at = datetime.now()
    render_network_overview(net, console)

    ok = _write_html(console, args, network, net.started_at, lambda path: render_network_html(net, path))
    # The run "failed" only if hosts were found but none could be scanned.
    if not ok or (net.live_hosts and not net.reports):
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
