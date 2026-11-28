"""Offline unit tests: no network access and no scanning required.

Run from the project root with:   python -m unittest discover -s tests -v
"""

import tempfile
import unittest
from datetime import datetime
from pathlib import Path

import io

from rich.console import Console

import subprocess
from unittest import mock

import can.cli
import can.scanner
from can.authorization import AuthorizationError, authorize, parse_target, target_in_allowlist, validate_target
from can.cli import build_parser
from can.models import NetworkReport
from can.report_html import render_network_html
from can.report_terminal import render_network_overview, render_summary, render_terminal
from can.scanner import ScanResult, discover_hosts
from can.cve_correlation import NVDClient, cpe22_to_cpe23, correlate_from_scripts
from can.models import ScanReport, severity_from_score
from can.report_html import render_html
from can.scanner import ScanOptions, ScannerError, build_command, parse_nmap_xml

# Don't let test runs append to the real audit log in the project directory.
import os

import can.authorization

can.authorization.AUDIT_LOG = os.devnull
# ...and don't let an allowlist on the developer's machine change the results.
can.authorization.DEFAULT_ALLOWLISTS = ()

FIXTURE = Path(__file__).parent / "fixtures" / "sample_scan.xml"


def load_host():
    host, _ = parse_nmap_xml(FIXTURE.read_text(encoding="utf-8"), "192.0.2.10")
    return host


class TargetValidation(unittest.TestCase):
    def test_accepts_single_hosts(self):
        self.assertEqual(validate_target("192.168.1.5"), "192.168.1.5")
        self.assertEqual(validate_target("::1"), "::1")
        self.assertEqual(validate_target("Scanme.Nmap.org"), "scanme.nmap.org")
        self.assertEqual(validate_target("localhost"), "localhost")

    def test_rejects_anything_that_widens_scope_or_injects_options(self):
        for bad in ["10.0.0.0/24", "10.0.0.1-50", "10.0.0.*", "10.0.0.1 10.0.0.2",
                    "a.com,b.com", "-oN/tmp/x", "--script=exploit", "host;id", ""]:
            with self.assertRaises(AuthorizationError, msg=bad):
                validate_target(bad)


class Authorization(unittest.TestCase):
    def test_allowlist_matches_ip_cidr_and_hostname(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allow.txt"
            path.write_text("# lab\n192.168.56.0/24\n10.1.2.3  # one box\nlab-vm.example\n")
            self.assertTrue(target_in_allowlist("192.168.56.77", path))
            self.assertTrue(target_in_allowlist("10.1.2.3", path))
            self.assertTrue(target_in_allowlist("lab-vm.example", path))
            self.assertFalse(target_in_allowlist("10.1.2.4", path))

    def test_refuses_without_flag_allowlist_or_tty(self):
        # Under unittest stdin is not a TTY, so there's no interactive path.
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "allow.txt"
            empty.write_text("")
            with self.assertRaises(AuthorizationError):
                authorize("192.0.2.10", flag_given=False, allowlist_path=str(empty))

    def test_default_allowlists_are_consulted(self):
        with tempfile.TemporaryDirectory() as tmp:
            user_file = Path(tmp) / "allowlist.txt"
            user_file.write_text("192.0.2.10\n")
            original = can.authorization.DEFAULT_ALLOWLISTS
            can.authorization.DEFAULT_ALLOWLISTS = (Path(tmp) / "missing.txt", user_file)
            try:
                self.assertEqual(authorize("192.0.2.10", flag_given=False), "allowlist")
            finally:
                can.authorization.DEFAULT_ALLOWLISTS = original

    def test_missing_explicit_allowlist_is_an_error(self):
        with self.assertRaises(AuthorizationError):
            authorize("192.0.2.10", flag_given=True, allowlist_path="/nonexistent/allow.txt")


class Scanner(unittest.TestCase):
    def test_command_is_detection_only(self):
        command = build_command("nmap", "192.0.2.10", ScanOptions(use_vuln_scripts=True, ports="22,80"))
        self.assertIn("-sV", command)
        self.assertIn("-Pn", command)
        script_expression = command[command.index("--script") + 1]
        self.assertIn("not exploit", script_expression)
        self.assertIn("not dos", script_expression)
        self.assertEqual(command[-1], "192.0.2.10")

    def test_bad_port_spec_rejected(self):
        with self.assertRaises(ScannerError):
            build_command("nmap", "192.0.2.10", ScanOptions(ports="80 --script exploit"))

    def test_parses_only_open_ports(self):
        host = load_host()
        self.assertEqual(host.address, "192.0.2.10")
        self.assertEqual(host.hostnames, ["lab-vm.example"])
        self.assertEqual([s.port for s in host.services], [22, 80, 8080])  # 443 is filtered
        ssh = host.services[0]
        self.assertEqual((ssh.product, ssh.version), ("OpenSSH", "7.2p2"))
        self.assertEqual(ssh.cpes, ["cpe:/a:openbsd:openssh:7.2p2"])

    def test_garbage_xml_raises_scanner_error(self):
        with self.assertRaises(ScannerError):
            parse_nmap_xml("not xml at all", "x")

    def test_no_host_element_means_down(self):
        host, _ = parse_nmap_xml("<nmaprun version='7'></nmaprun>", "192.0.2.99")
        self.assertEqual(host.state, "down")
        self.assertEqual(host.services, [])


class Correlation(unittest.TestCase):
    def setUp(self):
        self.host = load_host()
        correlate_from_scripts(self.host)
        self.by_port = {s.port: s for s in self.host.services}

    def test_vulners_keeps_only_cves(self):
        ids = [v.cve_id for v in self.by_port[22].sorted_vulnerabilities()]
        self.assertEqual(ids, ["CVE-2016-10009", "CVE-2016-10012"])  # EDB entry dropped, sorted by score

    def test_vuln_script_respects_state(self):
        ids = {v.cve_id for v in self.by_port[80].vulnerabilities}
        self.assertIn("CVE-2011-3192", ids)  # VULNERABLE
        self.assertNotIn("CVE-2017-5638", ids)  # NOT VULNERABLE

    def test_severity_and_ordering(self):
        self.assertEqual(self.by_port[80].sorted_vulnerabilities()[0].severity, "CRITICAL")
        self.assertEqual([s.port for s in self.host.sorted_services()], [80, 22, 8080])
        counts = self.host.severity_counts()
        self.assertEqual((counts["CRITICAL"], counts["HIGH"], counts["LOW"], counts["UNKNOWN"]), (1, 1, 1, 1))

    def test_severity_bands(self):
        self.assertEqual(
            [severity_from_score(s) for s in (9.0, 8.9, 7.0, 6.9, 4.0, 3.9, 0.1, 0.0, None)],
            ["CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW", "LOW", "UNKNOWN", "UNKNOWN"],
        )

    def test_cpe_conversion(self):
        self.assertEqual(cpe22_to_cpe23("cpe:/a:apache:http_server:2.4.49"),
                         "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        self.assertEqual(cpe22_to_cpe23("cpe:/a:openbsd:openssh:7.2p2"),
                         "cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*:*")
        self.assertIsNone(cpe22_to_cpe23("cpe:/o:linux:linux_kernel"))  # no version

    def test_nvd_record_parsing(self):
        record = {
            "id": "CVE-2021-41773",
            "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Path  traversal\nflaw."}],
            "metrics": {
                "cvssMetricV2": [{"type": "Primary", "baseSeverity": "MEDIUM", "cvssData": {"version": "2.0", "baseScore": 4.3}}],
                "cvssMetricV31": [
                    {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
                    {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"}},
                ],
            },
        }
        vuln = NVDClient._parse_cve(record, "nvd")
        self.assertEqual((vuln.cvss_score, vuln.cvss_version, vuln.severity), (7.5, "3.1", "HIGH"))
        self.assertEqual(vuln.description, "Path traversal flaw.")
        self.assertIsNone(NVDClient._parse_cve({"id": "CVE-2020-0001", "vulnStatus": "Rejected"}, "nvd"))


def make_report():
    host = load_host()
    correlate_from_scripts(host)
    return ScanReport(host=host, started_at=datetime.now(), finished_at=datetime.now(),
                      authorization_method="flag", sources_used=["nmap vulners script"])


def capture(render, report, **kwargs) -> str:
    """Render to an in-memory, colourless console and return the text."""
    buffer = io.StringIO()
    render(report, Console(file=buffer, width=100, color_system=None), **kwargs)
    return buffer.getvalue()


class TerminalOutput(unittest.TestCase):
    def test_summary_shows_ports_and_only_critical_high(self):
        text = capture(render_summary, make_report())
        self.assertIn("192.0.2.10", text)
        for expected in ("22/tcp", "OpenSSH 7.2p2", "80/tcp", "Apache httpd 2.4.49", "8080/tcp"):
            self.assertIn(expected, text)
        self.assertIn("CVE-2021-41773", text)  # critical
        self.assertIn("CVE-2016-10009", text)  # high
        self.assertNotIn("CVE-2016-10012", text)  # low
        self.assertNotIn("CVE-2011-3192", text)  # unscored
        self.assertIn("2 lower-severity or unscored CVEs not shown", text)
        # Worst first, and genuinely short.
        self.assertLess(text.index("CVE-2021-41773"), text.index("CVE-2016-10009"))
        self.assertLess(len(text.strip().splitlines()), 12)

    def test_summary_respects_max_cves(self):
        text = capture(render_summary, make_report(), max_cves=1)
        self.assertNotIn("CVE-2016-10009", text)
        self.assertIn("1 more critical/high", text)

    def test_summary_with_no_open_ports(self):
        host, _ = parse_nmap_xml("<nmaprun version='7'></nmaprun>", "192.0.2.99")
        report = ScanReport(host=host, started_at=datetime.now(), authorization_method="flag")
        self.assertIn("No open ports found", capture(render_summary, report))

    def test_verbose_view_lists_everything(self):
        text = capture(render_terminal, make_report())
        for cve in ("CVE-2021-41773", "CVE-2016-10009", "CVE-2016-10012", "CVE-2011-3192"):
            self.assertIn(cve, text)

    def test_verbose_flag_and_alias(self):
        parser = build_parser()
        self.assertFalse(parser.parse_args(["host"]).verbose)  # short summary is the default
        for flag in ("--verbose", "--full", "-v"):
            self.assertTrue(parser.parse_args(["host", flag]).verbose)


DISCOVERY_XML = """<nmaprun version="7.94">
  <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac"/></host>
  <host><status state="down"/><address addr="192.0.2.3" addrtype="ipv4"/></host>
  <host><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/></host>
</nmaprun>"""


class NetworkTargets(unittest.TestCase):
    def test_parse_target_classifies_hosts_and_networks(self):
        self.assertEqual(parse_target("192.0.2.10"), ("192.0.2.10", None))
        self.assertEqual(parse_target("Lab-VM.example"), ("lab-vm.example", None))
        target, network = parse_target("192.0.2.77/24")  # host bits are normalised away
        self.assertEqual((target, network.num_addresses), ("192.0.2.0/24", 256))
        self.assertEqual(parse_target("192.0.2.10/32"), ("192.0.2.10", None))  # one address = single host

    def test_oversized_and_malformed_ranges_rejected(self):
        for bad in ["10.0.0.0/8", "192.0.2.0/33", "nonsense/24", "192.0.2.1-50", "192.0.2.*", "192.0.2.0/24,198.51.100.0/24"]:
            with self.assertRaises(AuthorizationError, msg=bad):
                parse_target(bad)
        # The limit is adjustable, deliberately.
        self.assertEqual(parse_target("10.0.0.0/16", max_addresses=65536)[1].num_addresses, 65536)

    def test_allowlist_must_cover_the_whole_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allow.txt"
            path.write_text("192.168.56.0/24\n10.1.2.3\n")
            self.assertTrue(target_in_allowlist("192.168.56.0/24", path))
            self.assertTrue(target_in_allowlist("192.168.56.64/26", path))  # subset
            self.assertFalse(target_in_allowlist("192.168.0.0/16", path))  # superset
            self.assertFalse(target_in_allowlist("10.1.2.0/30", path))  # one listed IP != its subnet
            self.assertFalse(target_in_allowlist("fd00::/120", path))  # other IP version
            self.assertEqual(authorize("192.168.56.0/26", flag_given=False, allowlist_path=str(path)), "allowlist")
            with self.assertRaises(AuthorizationError):  # no flag, no tty, not covered
                authorize("192.168.0.0/22", flag_given=False, allowlist_path=str(path))

    def test_flag_covers_whole_range(self):
        self.assertEqual(authorize("192.0.2.0/24", flag_given=True), "flag")


class Discovery(unittest.TestCase):
    def test_sweep_uses_ping_scan_and_returns_live_hosts_in_order(self):
        fake = subprocess.CompletedProcess([], 0, stdout=DISCOVERY_XML, stderr="")
        with mock.patch.object(can.scanner, "find_nmap", return_value="nmap"), \
                mock.patch.object(can.scanner, "_execute", return_value=fake) as execute:
            result = discover_hosts("192.0.2.0/28")
        command = execute.call_args[0][0]
        self.assertIn("-sn", command)
        self.assertNotIn("-sV", command)
        self.assertEqual(command[-1], "192.0.2.0/28")
        self.assertEqual(result.live_hosts, ["192.0.2.9", "192.0.2.10"])  # down host dropped, numeric order

    def test_sweep_failure_raises(self):
        fake = subprocess.CompletedProcess([], 1, stdout="", stderr="boom")
        with mock.patch.object(can.scanner, "find_nmap", return_value="nmap"), \
                mock.patch.object(can.scanner, "_execute", return_value=fake):
            with self.assertRaises(ScannerError):
                discover_hosts("192.0.2.0/28")


def make_network_report():
    quiet, _ = parse_nmap_xml("<nmaprun version='7'><host><status state='up'/>"
                              "<address addr='192.0.2.9' addrtype='ipv4'/></host></nmaprun>", "192.0.2.9")
    quiet_report = ScanReport(host=quiet, started_at=datetime.now(), finished_at=datetime.now())
    return NetworkReport(network="192.0.2.0/28", total_addresses=16, started_at=datetime.now(),
                         finished_at=datetime.now(), live_hosts=["192.0.2.9", "192.0.2.10", "192.0.2.11"],
                         reports=[quiet_report, make_report()], failed={"192.0.2.11": "timed out"},
                         authorization_method="flag")


class NetworkReporting(unittest.TestCase):
    def test_totals_and_ordering(self):
        net = make_network_report()
        self.assertEqual((net.total_open_ports, net.total_vulnerabilities), (3, 4))
        self.assertEqual(net.severity_counts()["CRITICAL"], 1)
        self.assertEqual([r.host.address for r in net.sorted_reports()], ["192.0.2.10", "192.0.2.9"])  # worst first

    def test_terminal_overview(self):
        text = capture(render_network_overview, make_network_report())
        self.assertIn("3 hosts up of 16 addresses", text)
        self.assertIn("3 open ports", text)
        self.assertIn("4 CVEs: 1 critical, 1 high", text)
        self.assertIn("192.0.2.11: scan failed - timed out", text)
        self.assertLess(text.index("  192.0.2.10"), text.index("  192.0.2.9 "))

    def test_combined_html_has_overview_and_per_host_detail(self):
        with tempfile.TemporaryDirectory() as tmp:
            html = render_network_html(make_network_report(), str(Path(tmp) / "n.html")).read_text(encoding="utf-8")
        self.assertIn("192.0.2.0/28", html)
        self.assertEqual(html.count('<section class="host"'), 2)
        self.assertIn('href="#host-1"', html)
        for cve in ("CVE-2021-41773", "CVE-2016-10012", "CVE-2011-3192"):  # full detail, not just critical/high
            self.assertIn(cve, html)
        self.assertIn("192.0.2.11: scan failed", html)
        self.assertNotIn("<script>alert(1)</script>", html)


class NetworkRun(unittest.TestCase):
    """End-to-end through the CLI with nmap replaced by fakes."""

    def run_cli(self, argv, live_hosts, fail=()):
        scanned = []

        def fake_scan(target, options):
            scanned.append((target, options.timing))
            if target in fail:
                raise ScannerError("simulated failure")
            host = load_host()
            host.target = host.address = target
            return ScanResult(host=host, command="nmap -sV -Pn --script vulners " + target, nmap_version="7.94", warnings=[])

        discovery = can.scanner.DiscoveryResult(live_hosts=list(live_hosts), command="nmap -sn", warnings=[])
        buffer = io.StringIO()
        console = Console(file=buffer, width=100, color_system=None)
        with mock.patch.object(can.cli, "discover_hosts", return_value=discovery) as discover, \
                mock.patch.object(can.cli, "run_scan", side_effect=fake_scan), \
                mock.patch.object(can.cli, "Console", return_value=console):
            code = can.cli.main(argv)
        return code, buffer.getvalue(), scanned, discover

    def test_range_scans_each_live_host_then_prints_overview(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "net.html"
            code, text, scanned, discover = self.run_cli(
                ["192.0.2.0/28", "--i-have-authorization", "--host-delay", "0", "-o", str(out)],
                live_hosts=["192.0.2.9", "192.0.2.10", "192.0.2.11"], fail={"192.0.2.10"})
            html = out.read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        discover.assert_called_once()
        # Sequential, in order, every live host attempted, gentler timing by default.
        self.assertEqual(scanned, [("192.0.2.9", 3), ("192.0.2.10", 3), ("192.0.2.11", 3)])
        self.assertIn("[1/3] 192.0.2.9", text)
        self.assertIn("[3/3] 192.0.2.11", text)
        self.assertIn("192.0.2.10: scan failed - simulated failure", text)
        # Per-host summaries come before the combined overview.
        self.assertLess(text.index("[3/3] 192.0.2.11"), text.index("Network overview: 192.0.2.0/28"))
        self.assertIn("3 hosts up of 16 addresses  |  6 open ports  |  8 CVEs: 2 critical, 2 high", text)
        self.assertEqual(html.count('<section class="host"'), 2)

    def test_range_without_authorisation_never_touches_the_network(self):
        code, text, scanned, discover = self.run_cli(["192.0.2.0/28"], live_hosts=["192.0.2.9"])
        self.assertEqual(code, 2)
        discover.assert_not_called()
        self.assertEqual(scanned, [])

    def test_no_live_hosts(self):
        code, text, scanned, _ = self.run_cli(["192.0.2.0/28", "--i-have-authorization", "--no-html"], live_hosts=[])
        self.assertEqual((code, scanned), (0, []))
        self.assertIn("0 hosts up of 16 addresses", text)

    def test_single_target_does_not_sweep_and_keeps_default_timing(self):
        code, text, scanned, discover = self.run_cli(["192.0.2.10", "--i-have-authorization", "--no-html"], live_hosts=[])
        self.assertEqual(code, 0)
        discover.assert_not_called()
        self.assertEqual(scanned, [("192.0.2.10", 4)])
        self.assertNotIn("Network overview", text)
        self.assertIn("192.0.2.10", text)


class HtmlReport(unittest.TestCase):
    def test_renders_and_escapes_untrusted_text(self):
        host = load_host()
        correlate_from_scripts(host)
        report = ScanReport(host=host, started_at=datetime.now(), finished_at=datetime.now(),
                            authorization_method="flag", sources_used=["nmap vulners script"])
        with tempfile.TemporaryDirectory() as tmp:
            html = render_html(report, str(Path(tmp) / "r.html")).read_text(encoding="utf-8")
        self.assertIn("CVE-2021-41773", html)
        # The fixture's Apache banner contains a <script> tag; it must be
        # escaped, never emitted as live markup.
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)


if __name__ == "__main__":
    unittest.main()
