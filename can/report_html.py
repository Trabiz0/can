"""Stage 4b: the exportable, self-contained HTML report (built with Jinja2).

WHY a template engine instead of building HTML with string concatenation?
    1. Separation: the look of the report lives in templates/report.html.j2,
       so you can restyle it without touching Python.
    2. Security: service banners, hostnames and CVE descriptions are
       attacker-influenced text (a hostile server chooses its own banner!).
       With autoescape enabled, Jinja2 HTML-escapes every value it inserts,
       so a banner containing "<script>" is displayed as text instead of
       being executed when you open the report (i.e. no stored XSS).
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .models import SEVERITY_ORDER, NetworkReport, ScanReport


def _environment() -> Environment:
    return Environment(
        # PackageLoader finds templates relative to the installed package,
        # so it works no matter which directory the tool is run from.
        loader=PackageLoader("can", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _write(html: str, output_path: str) -> Path:
    path = Path(output_path).expanduser()
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path.resolve()


def _duration(started, finished):
    return round((finished - started).total_seconds()) if finished else None


def render_html(report: ScanReport, output_path: str) -> Path:
    """Render a single-host report to `output_path`; returns the resolved path."""
    host = report.host
    html = _environment().get_template("report.html.j2").render(
        report=report,
        host=host,
        services=host.sorted_services(),
        counts=host.severity_counts(),
        severity_order=SEVERITY_ORDER,
        duration=_duration(report.started_at, report.finished_at),
        tool_version=__version__,
    )
    return _write(html, output_path)


def render_network_html(net: NetworkReport, output_path: str) -> Path:
    """Render ONE combined report for a network run (overview + every host)."""
    html = _environment().get_template("network_report.html.j2").render(
        net=net,
        reports=net.sorted_reports(),  # worst host first, same order as the overview table
        counts=net.severity_counts(),
        severity_order=SEVERITY_ORDER,
        duration=_duration(net.started_at, net.finished_at),
        tool_version=__version__,
    )
    return _write(html, output_path)
