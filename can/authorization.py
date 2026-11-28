"""Target validation, scope checks and the audit log.

Authorisation is ASSUMED: the tool is meant to be run by someone who owns the
target or has permission to test it, so `can <target>` scans straight away
with no confirmation step. The legal notice is still printed on every run as
a reminder of that responsibility.

What this module still guards against is *accidental* scope:
    * validate_target() / parse_target() accept exactly one host or one CIDR
      network, reject anything nmap would read as an option, and refuse
      networks over a size limit (so a mistyped "/8" can't start a
      16-million-address scan).
    * authorize() can optionally lock scans to an allowlist file
      (--allowlist FILE): when given, targets outside it are refused.

Every scan is appended to an audit log (see AUDIT_LOG) so there is a record
of what was scanned, by whom, and when.
"""

from __future__ import annotations

import getpass
import ipaddress
import os
import re
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

LEGAL_NOTICE = """\
This tool performs active network scanning and vulnerability detection.

  * Only scan systems you OWN or have EXPLICIT WRITTEN PERMISSION to test.
  * Unauthorised scanning may be a criminal offence and can violate your
    network provider's or institution's acceptable-use policy.
  * This tool DETECTS and REPORTS only. It does not exploit anything.
  * You are solely responsible for how you use it.

Good practice targets: your own machines/VMs, or intentionally vulnerable
labs such as Metasploitable, DVWA, or HackTheBox/TryHackMe boxes (within
their rules). nmap also provides scanme.nmap.org for light test scans."""

# One-line version of the notice for the default (compact) output. The full
# text above is shown with --verbose.
SHORT_NOTICE = (
    "Scanning on the assumption you own the target or have permission to test it. "
    "Detection and reporting only."
)

# The tool is installed as a global command, so it can be started from any
# directory. Files it needs between runs therefore live in fixed per-user
# locations (following the XDG convention used by most Linux tools) instead
# of "wherever you happened to be standing".
_STATE_HOME = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "can"

AUDIT_LOG = str(_STATE_HOME / "scan_audit.log")

# One DNS label: letters/digits/hyphens, not starting or ending with a hyphen.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")


# Largest network accepted without the user explicitly raising the limit
# (1024 addresses = a /22). A mistyped prefix is an easy and expensive
# mistake - "10.0.0.0/8" is 16 million addresses - so big ranges need a
# deliberate --max-range-size rather than a slip of the finger.
DEFAULT_MAX_RANGE = 1024

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class AuthorizationError(Exception):
    """Raised when the target is invalid or authorisation was not established."""


def parse_target(target: str, max_addresses: int = DEFAULT_MAX_RANGE) -> tuple[str, Optional[Network]]:
    """Classify the target as a single host or a CIDR network.

    Returns (normalised_target, network). `network` is None for a single
    IP/hostname, in which case the string has been through validate_target().

    CIDR notation ("192.168.1.0/24") is the ONLY multi-host form accepted.
    It is unambiguous, the `ipaddress` module can parse and measure it, and
    it can be compared against the allowlist mathematically ("is this range
    entirely inside an authorised network?"). nmap's other forms - dash
    ranges, wildcards, comma lists - stay rejected because we couldn't
    reason about their scope as reliably.
    """
    target = target.strip()
    if "/" not in target:
        return validate_target(target), None

    try:
        # strict=False accepts "192.168.1.5/24" and normalises it to the
        # network it belongs to (192.168.1.0/24), like nmap does.
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        raise AuthorizationError(
            f"'{target}' is not a valid CIDR network. Use e.g. 192.168.1.0/24."
        ) from None

    # A /32 (or IPv6 /128) is one address: treat it as an ordinary single target.
    if network.num_addresses == 1:
        return str(network.network_address), None

    if network.num_addresses > max_addresses:
        raise AuthorizationError(
            f"{network} contains {network.num_addresses:,} addresses, more than the "
            f"limit of {max_addresses:,}. Check the prefix length; if you really are "
            "authorised to scan a range this large, raise the limit with --max-range-size."
        )
    return str(network), network


def validate_target(target: str) -> str:
    """Ensure `target` is exactly ONE IP address or ONE hostname.

    WHY be this strict? Two reasons:

    1. Scope. nmap happily accepts ranges ("10.0.0.1-50"), wildcards
       ("10.0.0.*"), CIDR blocks ("10.0.0.0/8") and multiple targets. Our
       authorisation check is about a single host, so anything that could
       silently widen the scan must be rejected, otherwise "I'm authorised
       for 10.0.0.5" could turn into scanning a whole subnet.

    2. Safety. The target string is passed to the nmap command line. We never
       use a shell (see scanner.py), but a "target" beginning with "-" would
       still be read by nmap as an *option*. Whitelisting the characters a
       real IP/hostname can contain closes that door completely.
    """
    target = target.strip()
    if not target:
        raise AuthorizationError("No target given.")

    # Case 1: a literal IPv4/IPv6 address. ipaddress does the hard parsing.
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass

    # Case 2: a hostname.
    if len(target) > 253 or not _HOSTNAME_RE.match(target):
        raise AuthorizationError(
            f"'{target}' is not a single IP address or hostname. "
            "To scan a network use CIDR notation (e.g. 192.168.1.0/24); dash ranges, "
            "wildcards and multiple targets are not supported."
        )
    # "10.0.0.1-5" passes the hostname regex (digits and hyphens are legal
    # label characters) but nmap would treat it as a five-host range. Real
    # hostnames always end in a label containing a letter (a TLD, or a bare
    # name like "localhost"), so requiring that distinguishes the two.
    last_label = target.rsplit(".", 1)[-1]
    if not re.search(r"[A-Za-z]", last_label):
        raise AuthorizationError(
            f"'{target}' looks like an IP range or malformed address. "
            "Provide one IP address or hostname, or a network in CIDR notation "
            "(e.g. 192.168.1.0/24)."
        )
    return target.lower()


def resolve_addresses(target: str) -> list[str]:
    """Return the IP addresses `target` resolves to (empty list on failure).

    We resolve so that an allowlist written in terms of IPs/networks still
    matches when the user types a hostname - what ultimately gets scanned is
    an IP address, so that's what the allowlist should be able to judge.
    """
    try:
        infos = socket.getaddrinfo(target, None)
    except (socket.gaierror, UnicodeError):
        return []
    # getaddrinfo returns one tuple per (family, socktype) combination, so
    # the same IP appears several times; dict.fromkeys de-duplicates while
    # preserving order.
    return list(dict.fromkeys(info[4][0] for info in infos))


def load_allowlist(path: Path) -> tuple[list[ipaddress._BaseNetwork], set[str]]:
    """Parse the allowlist file into (networks, hostnames).

    File format - one entry per line, '#' starts a comment:
        192.168.56.101        single IP
        192.168.56.0/24       CIDR network
        lab-vm.local          hostname

    Single IPs are stored as /32 (or /128) networks so that matching is one
    uniform "is this address inside any network?" test.
    """
    networks: list[ipaddress._BaseNetwork] = []
    hostnames: set[str] = set()
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            # strict=False lets people write "192.168.1.5/24" without an error.
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            if _HOSTNAME_RE.match(entry):
                hostnames.add(entry.lower())
            else:
                # Fail loudly: a typo in a security control should never be
                # silently ignored.
                raise AuthorizationError(
                    f"{path}:{line_number}: '{entry}' is not a valid IP, CIDR network or hostname."
                )
    return networks, hostnames


def target_in_allowlist(target: str, path: Path) -> bool:
    """True if the target (or EVERY address it resolves to) is allowlisted.

    For a CIDR range, the WHOLE range must sit inside one allowlisted
    network: listing 192.168.56.0/24 authorises scanning 192.168.56.0/26,
    but listing a few single IPs does not authorise the /24 around them.
    """
    networks, hostnames = load_allowlist(path)
    if "/" in target:
        wanted = ipaddress.ip_network(target, strict=False)
        # subnet_of() raises on mixed IPv4/IPv6, hence the version check.
        return any(wanted.version == allowed.version and wanted.subnet_of(allowed) for allowed in networks)
    if target in hostnames:
        return True
    addresses = resolve_addresses(target)
    if not addresses:
        return False
    # all(), not any(): if a hostname resolves to several addresses and only
    # some are allowlisted, we can't be sure which one nmap will pick, so the
    # allowlist alone isn't enough.
    return all(
        any(ipaddress.ip_address(addr.split("%")[0]) in net for net in networks)
        for addr in addresses
    )


def _audit(target: str, method: str, granted: bool) -> None:
    """Append one line to the audit log. Never let logging break a scan."""
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        user = getpass.getuser()
    except Exception:  # getuser can fail in odd environments (no passwd entry)
        user = "unknown"
    line = f"{stamp} user={user} target={target} method={method} granted={granted}\n"
    try:
        Path(AUDIT_LOG).parent.mkdir(parents=True, exist_ok=True)
        with open(AUDIT_LOG, "a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass


def authorize(target: str, *, allowlist_path: Optional[str] = None) -> str:
    """Decide whether scanning `target` may proceed, and log the decision.

    `target` is a single host or a CIDR network (as normalised by
    parse_target). For a network the decision covers the whole range in one
    go - the caller does not re-check each live host individually.

    By default authorisation is assumed and this returns "assumed". If an
    allowlist file is given it acts as a scope lock: the target must be
    covered by it, otherwise AuthorizationError is raised. That is useful
    when you want a hard guarantee a script or a typo can't wander outside
    an agreed set of machines.
    """
    if allowlist_path:
        path = Path(allowlist_path)
        if not path.is_file():
            raise AuthorizationError(f"Allowlist file not found: {allowlist_path}")
        if not target_in_allowlist(target, path):
            _audit(target, "allowlist", False)
            raise AuthorizationError(
                f"'{target}' is not covered by the allowlist {allowlist_path}. Refusing to scan.\n"
                "Add it to the file, or run without --allowlist."
            )
        _audit(target, "allowlist", True)
        return "allowlist"

    _audit(target, "assumed", True)
    return "assumed"
