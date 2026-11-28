"""Stage 1: run nmap and turn its XML output into our data model.

Two entry points:
    discover_hosts()  ping sweep of a network -> which hosts are alive
    run_scan()        port + service/version scan of ONE host
A network scan is simply discover_hosts() followed by run_scan() per host.

WHY shell out to nmap instead of writing our own scanner?
    nmap has 25+ years of work in it: thousands of service fingerprints, OS
    quirks handled, timing tuned. Re-implementing even a fraction would be
    slower and less accurate. Our job is orchestration: build the right
    command, run it safely, and parse the result.

WHY XML output (-oX) rather than scraping the normal text output?
    The text output is meant for humans and its layout changes between
    versions. The XML output is a documented, stable, machine-readable format
    where every fact (port, product, version, CPE, script result) has its own
    element or attribute. Parsing it is reliable; regex-scraping text is not.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Optional

from .models import HostResult, ScriptOutput, Service


class ScannerError(Exception):
    """A scan could not be run or its output could not be understood."""


@dataclass
class ScanOptions:
    """User-tunable knobs for the nmap run."""

    ports: Optional[str] = None  # e.g. "22,80,443" or "1-1024"; None = nmap default
    top_ports: Optional[int] = None  # scan the N most common ports instead
    use_vulners: bool = True  # run the `vulners` NSE script (CVE lookup by version)
    use_vuln_scripts: bool = False  # also run nmap's `vuln` script category
    timing: int = 4  # nmap -T<0-5>; 4 is a sensible default on a LAN
    timeout: int = 1800  # give up after this many seconds


@dataclass
class ScanResult:
    """What run_scan() hands back to the CLI."""

    host: HostResult
    command: str  # the exact command line, shown in the report for reproducibility
    nmap_version: str
    warnings: list[str]


@dataclass
class DiscoveryResult:
    """What discover_hosts() hands back."""

    live_hosts: list[str]  # IP addresses that answered, in numeric order
    command: str
    warnings: list[str]


def find_nmap() -> str:
    """Locate the nmap binary or explain how to get it."""
    path = shutil.which("nmap")
    if not path:
        raise ScannerError(
            "nmap was not found on your PATH. Install it first:\n"
            "  Debian/Ubuntu/Kali:  sudo apt install nmap\n"
            "  Arch Linux:          sudo pacman -S nmap\n"
            "  Fedora:              sudo dnf install nmap\n"
            "  macOS (Homebrew):    brew install nmap\n"
            "  Windows:             https://nmap.org/download.html"
        )
    return path


def build_command(nmap_path: str, target: str, options: ScanOptions) -> list[str]:
    """Assemble the nmap argument list.

    The command is a *list*, not a string. With a list (and shell=False, the
    subprocess default) each item is delivered to nmap as exactly one
    argument, so there is no shell to interpret characters like ';' or '$('.
    That makes command injection through the target or port string
    impossible, on top of the validation done in authorization.py.
    """
    command = [
        nmap_path,
        # -sV: after finding an open port, send probes and match the replies
        # against nmap's fingerprint database to identify the product and
        # version. Version numbers are what make CVE correlation possible.
        "-sV",
        # -Pn: skip the "is the host alive?" ping. Many hosts and firewalls
        # drop ping probes; without -Pn nmap would declare them down and scan
        # nothing. We've been told to scan this one host, so just scan it.
        "-Pn",
        # -oX -: write XML to stdout so we can capture it without temp files.
        "-oX",
        "-",
        f"-T{options.timing}",
    ]

    if options.ports:
        # Only digits, commas and hyphens: enough for "22,80,8000-8100".
        if not re.fullmatch(r"\d[\d,-]*", options.ports):
            raise ScannerError(
                f"Invalid port specification '{options.ports}'. Use e.g. 22,80,443 or 1-1024."
            )
        command += ["-p", options.ports]
    elif options.top_ports:
        command += ["--top-ports", str(options.top_ports)]

    # NSE (Nmap Scripting Engine) scripts run after version detection and can
    # use its results. `--script` accepts a boolean expression of script
    # names and categories.
    scripts = []
    if options.use_vulners:
        # `vulners` takes each CPE that -sV detected and asks the vulners.com
        # API which CVEs affect that exact version. Purely a lookup - it
        # sends nothing extra to the target.
        scripts.append("vulners")
    if options.use_vuln_scripts:
        # The `vuln` category actively checks for specific known flaws. Some
        # scripts in it are ALSO tagged `exploit` (they demonstrate the flaw)
        # or `dos` (they can crash the service). This tool is detection-only,
        # so we explicitly exclude both of those categories.
        scripts.append("(vuln and not exploit and not dos)")
    if scripts:
        command += ["--script", " or ".join(scripts)]

    # nmap needs -6 to scan an IPv6 literal.
    try:
        if ipaddress.ip_address(target).version == 6:
            command.append("-6")
    except ValueError:
        pass  # a hostname; let nmap resolve it

    command.append(target)
    return command


def run_scan(target: str, options: ScanOptions) -> ScanResult:
    """Run nmap against `target` and return parsed results.

    `target` MUST already have passed authorization.validate_target() and
    authorization.authorize(); this function assumes it is safe and in scope.
    """
    nmap_path = find_nmap()
    warnings: list[str] = []
    command = build_command(nmap_path, target, options)
    completed = _execute(command, options.timeout)

    # If an NSE script isn't installed nmap aborts before scanning anything.
    # Rather than fail the whole run, fall back to a plain version scan and
    # tell the user what they're missing (NVD correlation can still work).
    if completed.returncode != 0 and "did not match a category, filename, or directory" in completed.stderr:
        warnings.append(
            "An nmap NSE script was not found (is 'vulners.nse' installed in nmap's "
            "scripts directory?). Scanned without NSE scripts; consider --nvd for CVE correlation."
        )
        options = ScanOptions(**{**options.__dict__, "use_vulners": False, "use_vuln_scripts": False})
        command = build_command(nmap_path, target, options)
        completed = _execute(command, options.timeout)

    if "Failed to resolve" in completed.stderr:
        raise ScannerError(f"Could not resolve hostname '{target}'. Check the name and your DNS.")
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "no error output"
        raise ScannerError(f"nmap exited with status {completed.returncode}: {detail}")

    host, version = parse_nmap_xml(completed.stdout, target)

    # Without root, nmap can't send raw packets and falls back to a full TCP
    # connect scan. That's fine for us, but worth knowing when comparing with
    # results from `sudo nmap`.
    for line in completed.stderr.splitlines():
        if line.strip().startswith("WARNING"):
            warnings.append(f"nmap: {line.strip()}")

    return ScanResult(host=host, command=" ".join(command), nmap_version=version, warnings=warnings)


def discover_hosts(network: str, timing: int = 3, timeout: int = 600) -> DiscoveryResult:
    """Find which addresses in a CIDR network have a live host (`nmap -sn`).

    WHY sweep first instead of port-scanning every address?
        Most addresses in a typical network are unused. A full -sV scan of a
        dead address wastes minutes waiting for replies that never come (and
        with -Pn nmap would try every one). A ping sweep costs a few packets
        per address, so we sweep once and then spend the expensive scans only
        on hosts that exist. It is also far gentler on the network.

    HOW nmap decides a host is "up" depends on privileges:
        * as root on a local network: ARP requests - very reliable, because a
          host cannot use its network at all without answering ARP;
        * as a normal user: it tries TCP connections to ports 80 and 443 -
          a host that silently drops both looks dead and will be missed.
    So an unprivileged sweep can under-report; see the README.

    `network` MUST already have passed authorization.parse_target() and
    authorization.authorize().
    """
    command = [
        find_nmap(),
        "-sn",  # "no port scan": host discovery only
        "-oX",
        "-",
        f"-T{timing}",
    ]
    if ipaddress.ip_network(network, strict=False).version == 6:
        command.append("-6")
    command.append(network)

    completed = _execute(command, timeout)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "no error output"
        raise ScannerError(f"nmap host discovery exited with status {completed.returncode}: {detail}")

    try:
        root = ET.fromstring(completed.stdout)
    except ET.ParseError as exc:
        raise ScannerError(f"Could not parse nmap's XML output: {exc}") from exc

    live: list[str] = []
    for host_node in root.findall("host"):
        status = host_node.find("status")
        if status is None or status.get("state") != "up":
            continue
        address = _ip_address_of(host_node)
        if address:
            live.append(address)
    # Numeric order (so .9 comes before .10), not string order.
    live = sorted(dict.fromkeys(live), key=lambda addr: ipaddress.ip_address(addr))

    warnings = [f"nmap: {line.strip()}" for line in completed.stderr.splitlines() if line.strip().startswith("WARNING")]
    return DiscoveryResult(live_hosts=live, command=" ".join(command), warnings=warnings)


def _ip_address_of(host_node: ET.Element) -> str:
    """The scanned IP of a <host> element (it may also list a MAC address)."""
    for address in host_node.findall("address"):
        if address.get("addrtype") in ("ipv4", "ipv6"):
            return address.get("addr", "")
    return ""


def _execute(command: list[str], timeout: int) -> subprocess.CompletedProcess:
    """Run nmap, capturing stdout (the XML) and stderr (diagnostics) separately."""
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,  # we inspect returncode ourselves for better messages
        )
    except subprocess.TimeoutExpired:
        raise ScannerError(
            f"nmap did not finish within {timeout} seconds. Try fewer ports "
            "(--top-ports 100) or a longer --timeout."
        ) from None
    except OSError as exc:
        raise ScannerError(f"Could not execute nmap: {exc}") from exc


# ---------------------------------------------------------------------------
# XML parsing
# ---------------------------------------------------------------------------
# The relevant shape of nmap's XML (heavily trimmed):
#
#   <nmaprun version="7.94">
#     <host>
#       <status state="up"/>
#       <address addr="192.168.56.101" addrtype="ipv4"/>
#       <hostnames><hostname name="lab-vm"/></hostnames>
#       <ports>
#         <port protocol="tcp" portid="80">
#           <state state="open"/>
#           <service name="http" product="Apache httpd" version="2.4.49">
#             <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
#           </service>
#           <script id="vulners" output="..."> <table>...</table> </script>
#         </port>
#       </ports>
#     </host>
#   </nmaprun>


def parse_nmap_xml(xml_text: str, target: str) -> tuple[HostResult, str]:
    """Convert nmap XML into a HostResult. Returns (host, nmap_version)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ScannerError(f"Could not parse nmap's XML output: {exc}") from exc

    version = root.get("version", "")
    host_node = root.find("host")
    if host_node is None:
        # No <host> element means nmap never got as far as scanning one
        # (e.g. the address was unroutable). Report it as down, not an error.
        return HostResult(target=target, state="down"), version

    host = HostResult(target=target)
    status = host_node.find("status")
    host.state = status.get("state", "unknown") if status is not None else "unknown"

    host.address = _ip_address_of(host_node)

    host.hostnames = list(
        dict.fromkeys(
            node.get("name", "") for node in host_node.findall("hostnames/hostname") if node.get("name")
        )
    )

    for port_node in host_node.findall("ports/port"):
        state_node = port_node.find("state")
        state = state_node.get("state", "") if state_node is not None else ""
        # Only "open" ports have a service we can assess. "filtered" means a
        # firewall dropped our probe; "closed" means nothing is listening.
        # ("open|filtered" appears in UDP scans when nmap can't tell.)
        if not state.startswith("open"):
            continue

        service = Service(
            port=int(port_node.get("portid", "0")),
            protocol=port_node.get("protocol", "tcp"),
            state=state,
        )
        service_node = port_node.find("service")
        if service_node is not None:
            service.name = service_node.get("name", "")
            service.product = service_node.get("product", "")
            service.version = service_node.get("version", "")
            service.extrainfo = service_node.get("extrainfo", "")
            service.cpes = [cpe.text.strip() for cpe in service_node.findall("cpe") if cpe.text]

        for script_node in port_node.findall("script"):
            service.scripts.append(
                ScriptOutput(
                    script_id=script_node.get("id", ""),
                    output=script_node.get("output", ""),
                    data=_convert_script_data(script_node),
                )
            )
        host.services.append(service)

    return host, version


def _convert_script_data(node: ET.Element):
    """Recursively turn NSE <table>/<elem> XML into Python dicts and lists.

    NSE scripts return Lua tables, which nmap serialises as nested <table>
    elements (containers) and <elem> elements (values). Children may carry a
    `key` attribute (like a dict entry) or not (like a list item). Converting
    once, here, means the correlator works with ordinary Python structures
    and never needs to know about XML.
    """
    keyed: dict = {}
    unkeyed: list = []
    for child in node:
        if child.tag == "elem":
            value = (child.text or "").strip()
        elif child.tag == "table":
            value = _convert_script_data(child)
        else:
            continue
        key = child.get("key")
        if key is None:
            unkeyed.append(value)
        else:
            keyed[key] = value

    if keyed and unkeyed:
        # Rare mixed case: keep both rather than lose data.
        return {**keyed, "_items": unkeyed}
    if keyed:
        return keyed
    return unkeyed
