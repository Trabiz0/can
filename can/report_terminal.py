"""Stage 4a: terminal output (built with `rich`). Two views of the same data:

render_summary()   DEFAULT. A handful of lines readable at a glance: the
                   target, each open port with service+version, and only the
                   CRITICAL/HIGH CVEs - the ones that need attention first.

render_network_overview()
                   Network scans only: printed once at the end, after the
                   per-host output - totals plus one line per host.

render_terminal()  --verbose. The long breakdown:
                   header (host, when, how) -> severity summary -> open ports
                   overview -> one table of CVEs per service, worst first.

Neither view is the complete record: long CVE lists are truncated (see
`max_cves`) and everything always goes in the HTML report.
"""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import SEVERITY_ORDER, NetworkReport, ScanReport, Service

# One place that decides what each severity looks like in the terminal.
SEVERITY_STYLES = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "dim",
}


def _severity_text(severity: str) -> Text:
    # Padding the label makes the coloured CRITICAL badge look deliberate.
    label = f" {severity} " if severity == "CRITICAL" else severity
    return Text(label, style=SEVERITY_STYLES.get(severity, "dim"))


def _worst_severity(service: Service) -> str:
    """The most serious severity present on a service ('' if no findings)."""
    present = {v.severity for v in service.vulnerabilities}
    return next((name for name in SEVERITY_ORDER if name in present), "")


# The severities worth interrupting someone for in the compact view.
_URGENT = ("CRITICAL", "HIGH")


def render_summary(report: ScanReport, console: Console, max_cves: int = 10) -> None:
    """The short default view: target, open ports, critical/high CVEs."""
    host = report.host
    counts = host.severity_counts()

    # --- Line 1: who was scanned and the headline numbers ---------------------
    headline = Text()
    headline.append(host.target, style="bold")
    aliases = [name for name in dict.fromkeys([host.address, *host.hostnames]) if name and name != host.target]
    if aliases:
        headline.append(f" ({', '.join(aliases)})", style="dim")
    ports = len(host.services)
    headline.append(f"  |  {ports} open port{'' if ports == 1 else 's'}")
    if ports:
        total = host.total_vulnerabilities
        headline.append(f"  |  {total} CVE{'' if total == 1 else 's'}")
        if total:
            headline.append(": ")
            headline.append(f"{counts['CRITICAL']} critical", style=SEVERITY_STYLES["CRITICAL"] if counts["CRITICAL"] else "dim")
            headline.append(", ")
            headline.append(f"{counts['HIGH']} high", style=SEVERITY_STYLES["HIGH"] if counts["HIGH"] else "dim")
    console.print()
    console.print(headline)

    if not host.services:
        console.print("  No open ports found (host down, filtered, or nothing listening).", style="yellow")
        _print_warnings(report, console)
        return

    # --- Open ports: one line each ------------------------------------------------
    # Table.grid is a borderless table - we only want its column alignment.
    port_grid = Table.grid(padding=(0, 2))
    port_grid.add_column(justify="right", style="cyan", no_wrap=True)
    port_grid.add_column(no_wrap=True)
    port_grid.add_column()
    for service in sorted(host.services, key=lambda s: s.port):
        # Text(...) because banners are untrusted and may contain "[...]".
        port_grid.add_row(f"  {service.port}/{service.protocol}", Text(service.name or "?"), Text(service.display_version))
    console.print()
    console.print(port_grid)

    # --- Critical/high CVEs only, worst first across the whole host ---------------
    urgent = sorted(
        ((vuln, service) for service in host.services for vuln in service.vulnerabilities if vuln.severity in _URGENT),
        key=lambda pair: (pair[0].sort_key, pair[1].port),
    )
    if urgent:
        cve_grid = Table.grid(padding=(0, 2))
        for _ in range(4):
            cve_grid.add_column(no_wrap=True)
        cve_grid.add_column()
        for vuln, service in urgent[:max_cves]:
            cve_grid.add_row(
                Text("  ") + _severity_text(vuln.severity),
                f"{vuln.cvss_score:.1f}" if vuln.cvss_score is not None else "-",
                Text(vuln.cve_id, style=f"link {vuln.url}"),
                Text(f"{service.port}/{service.protocol}", style="dim"),
                Text("known tooling" if vuln.msf_modules else "", style="bold magenta"),
            )
        console.print()
        console.print(cve_grid)
        if len(urgent) > max_cves:
            console.print(f"  ... and {len(urgent) - max_cves} more critical/high", style="dim")
    elif host.total_vulnerabilities:
        console.print("\n  No critical or high severity CVEs.", style="green")
    else:
        console.print("\n  No known CVEs matched the detected versions.", style="green")

    # Say what was left out so "short" is never mistaken for "complete".
    other = host.total_vulnerabilities - len(urgent)
    if other:
        console.print(f"  + {other} lower-severity or unscored CVE{'' if other == 1 else 's'} not shown (--verbose or the HTML report)", style="dim")

    _print_warnings(report, console)


def render_network_overview(net: NetworkReport, console: Console) -> None:
    """Combined totals for a network run, then one line per host (worst first)."""
    counts = net.severity_counts()
    up, ports, total = len(net.live_hosts), net.total_open_ports, net.total_vulnerabilities

    console.print()
    console.rule(Text(f"Network overview: {net.network}", style="bold"), style="cyan")
    headline = Text()
    headline.append(f"{up} host{'' if up == 1 else 's'} up", style="bold")
    headline.append(f" of {net.total_addresses} addresses", style="dim")
    headline.append(f"  |  {ports} open port{'' if ports == 1 else 's'}")
    headline.append(f"  |  {total} CVE{'' if total == 1 else 's'}")
    if total:
        headline.append(": ")
        headline.append(f"{counts['CRITICAL']} critical", style=SEVERITY_STYLES["CRITICAL"] if counts["CRITICAL"] else "dim")
        headline.append(", ")
        headline.append(f"{counts['HIGH']} high", style=SEVERITY_STYLES["HIGH"] if counts["HIGH"] else "dim")
    console.print(headline)

    if net.reports:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="cyan", no_wrap=True)
        grid.add_column(justify="right", no_wrap=True)
        grid.add_column(justify="right", no_wrap=True)
        grid.add_column(no_wrap=True)
        grid.add_column(style="dim")
        for report in net.sorted_reports():
            host = report.host
            host_counts = host.severity_counts()
            worst = next((name for name in SEVERITY_ORDER if host_counts[name]), "")
            n_ports, n_cves = len(host.services), host.total_vulnerabilities
            grid.add_row(
                f"  {host.address or host.target}",
                f"{n_ports} port{'' if n_ports == 1 else 's'}",
                f"{n_cves} CVE{'' if n_cves == 1 else 's'}" if n_cves else "",
                _severity_text(worst) if worst else Text(""),
                Text(", ".join(host.hostnames)),  # untrusted (reverse DNS) -> Text
            )
        console.print()
        console.print(grid)
    elif not net.live_hosts:
        console.print(
            "  No live hosts answered the discovery sweep. Hosts that ignore probes look "
            "like unused addresses; a root (ARP) sweep on a local network is more reliable.",
            style="yellow",
        )

    # Anything that makes the picture incomplete is stated, never implied.
    if net.interrupted:
        console.print(
            Text(f"! Interrupted: scanned {len(net.reports)} of {up} live hosts.", style="yellow"), markup=False
        )
    for address, reason in net.failed.items():
        console.print(Text(f"! {address}: scan failed - {reason}", style="yellow"), markup=False)
    for warning in net.warnings:
        console.print(Text("! ", style="yellow bold") + Text(warning, style="yellow"), markup=False)


def render_terminal(report: ScanReport, console: Console, max_cves: int = 10) -> None:
    """The long --verbose view: every service with its own CVE table."""
    host = report.host

    # --- Header ------------------------------------------------------------
    title = host.target
    if host.address and host.address != host.target:
        title += f" ({host.address})"
    facts = Table.grid(padding=(0, 2))
    facts.add_column(style="dim")
    facts.add_column()
    facts.add_row("Target", Text(title, style="bold"))
    if host.hostnames:
        facts.add_row("Hostnames", Text(", ".join(host.hostnames)))
    facts.add_row("Scanned", report.started_at.strftime("%Y-%m-%d %H:%M:%S"))
    if report.finished_at:
        seconds = (report.finished_at - report.started_at).total_seconds()
        facts.add_row("Duration", f"{seconds:.0f}s")
    facts.add_row("CVE sources", ", ".join(report.sources_used) or "none")
    facts.add_row("Authorised via", report.authorization_method)
    console.print()
    console.print(Panel(facts, title="[bold]Vulnerability Assessment Report[/bold]", border_style="cyan", expand=False))

    # --- Nothing found? Explain why, rather than print empty tables. ---------
    if not host.services:
        console.print(
            Panel(
                "No open ports were found.\n\n"
                "Possible reasons: the host is down or unreachable, a firewall is "
                "filtering every probed port, or nothing listens on the ports scanned.\n"
                "Try a wider range (e.g. [bold]-p 1-65535[/bold]) or check connectivity.",
                title="No results",
                border_style="yellow",
                expand=False,
            )
        )
        _print_warnings(report, console)
        return

    # --- Severity summary ----------------------------------------------------
    counts = host.severity_counts()
    summary = Text()
    for name in SEVERITY_ORDER:
        summary.append(f" {counts[name]} {name} ", style=SEVERITY_STYLES[name] if counts[name] else "dim")
        summary.append("  ")
    console.print()
    console.print(
        Text.assemble(
            ("Findings: ", "bold"),
            (f"{host.total_vulnerabilities} CVE(s) across {len(host.services)} open port(s)\n", ""),
        ),
        summary,
    )

    # --- Ports overview -------------------------------------------------------
    overview = Table(title="Open ports", box=box.SIMPLE_HEAD, title_justify="left", title_style="bold")
    overview.add_column("Port", justify="right", style="cyan", no_wrap=True)
    overview.add_column("Service")
    overview.add_column("Product / version")
    overview.add_column("CVEs", justify="right")
    overview.add_column("Worst")
    for service in host.sorted_services():
        worst = _worst_severity(service)
        overview.add_row(
            f"{service.port}/{service.protocol}",
            # Text(...) rather than plain str: rich parses "[...]" in plain
            # strings as styling markup, and a service banner is untrusted
            # text that could contain brackets (and crash or restyle output).
            Text(service.name or "?"),
            Text(service.display_version),
            str(len(service.vulnerabilities)),
            _severity_text(worst) if worst else Text("-", style="dim"),
        )
    console.print()
    console.print(overview)

    # --- Per-service CVE detail ------------------------------------------------
    any_tooling = False
    for service in host.sorted_services():
        vulns = service.sorted_vulnerabilities()
        if not vulns:
            continue
        table = Table(
            title=Text(f"{service.port}/{service.protocol}  {service.name}  -  {service.display_version}"),
            title_justify="left",
            title_style="bold cyan",
            box=box.ROUNDED,
            expand=True,
        )
        table.add_column("CVE", no_wrap=True)
        table.add_column("CVSS", justify="right", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Description", ratio=1, overflow="fold")
        table.add_column("Source", style="dim")
        for vuln in vulns[:max_cves]:
            cve = Text(vuln.cve_id, style=f"link {vuln.url}")
            if vuln.msf_modules:
                any_tooling = True
                cve.append(" *", style="bold magenta")
            description = vuln.description or "(no description - see NVD link)"
            if len(description) > 160:
                description = description[:157].rstrip() + "..."
            table.add_row(
                cve,
                f"{vuln.cvss_score:.1f}" if vuln.cvss_score is not None else "-",
                _severity_text(vuln.severity),
                Text(description),
                Text(", ".join(sorted(vuln.sources))),
            )
        hidden = len(vulns) - max_cves
        caption = f"... and {hidden} more (see the HTML report)" if hidden > 0 else None
        console.print()
        console.print(Group(table, Text(caption, style="dim italic")) if caption else table)

    if host.total_vulnerabilities == 0:
        console.print(
            "\n[green]No known CVEs were matched to the detected service versions.[/green]\n"
            "[dim]That is not proof of safety: undetected versions, misconfigurations and "
            "unpublished flaws are outside what version matching can see.[/dim]"
        )
    if any_tooling:
        console.print(
            "\n[bold magenta]*[/bold magenta] = a public Metasploit module references this CVE "
            "(known tooling exists - prioritise remediation)."
        )

    _print_warnings(report, console)
    console.print(
        "\n[dim]Version-based matches indicate *potential* exposure and can be false positives "
        "(e.g. distro-backported fixes). Verify before acting.[/dim]"
    )


def _print_warnings(report: ScanReport, console: Console) -> None:
    for warning in report.warnings:
        # markup=False: warnings can contain text from nmap/HTTP errors with
        # square brackets, which rich would otherwise try to read as styling.
        console.print(Text("! ", style="yellow bold") + Text(warning, style="yellow"), markup=False)
