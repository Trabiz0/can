"""OPTIONAL stage 3: label CVEs for which a Metasploit module is known to exist.

WHAT this is for:
    Defenders prioritise. A CVE with freely available, point-and-click
    tooling is far more likely to be used against you than one that only
    exists as an advisory, so "known tooling exists" is a useful triage
    label alongside the CVSS score.

WHAT this deliberately is NOT:
    This module only SEARCHES Metasploit's module index by CVE number and
    records the names of matching modules. It never loads, configures, or
    executes a module, and cannot: the RPC client below refuses every method
    except login, logout and search (see _ALLOWED_METHODS). Do not extend
    that list.

ISOLATION:
    Nothing else in the package imports this module at import time; cli.py
    imports it lazily only when --msf-check is passed. The `msgpack`
    dependency is likewise imported lazily. So the tool runs fine on a
    machine with neither Metasploit nor msgpack installed.

HOW to make a local Metasploit RPC server available (if you want this):
    msfrpcd -P <password> -a 127.0.0.1          # then:
    export MSF_RPC_PASSWORD=<password>
"""

from __future__ import annotations

import os
from typing import Callable, Optional

import requests

from .models import HostResult

# The complete set of RPC methods this tool is permitted to call.
#   auth.login / auth.logout : obtain and release a session token
#   module.search            : read-only text search of the module index
# Anything else (module.execute, console.*, session.*, ...) is rejected
# before a request is ever built.
_ALLOWED_METHODS = frozenset({"auth.login", "auth.logout", "module.search"})


class MsfUnavailable(Exception):
    """Metasploit RPC can't be used; the caller should skip this stage."""


class MsfSearchClient:
    """A tiny, search-only client for Metasploit's MessagePack RPC API.

    Protocol in brief: each call is an HTTP POST to /api/ whose body is a
    MessagePack-encoded array [method, token, arg1, ...]; the reply is a
    MessagePack-encoded value. (MessagePack is a compact binary JSON.)
    """

    def __init__(self, host: str, port: int, username: str, password: str, ssl: bool = True):
        try:
            import msgpack  # lazy: optional dependency
        except ImportError:
            raise MsfUnavailable(
                "the 'msgpack' package is not installed (pip install msgpack)"
            ) from None
        self._msgpack = msgpack
        self._url = f"{'https' if ssl else 'http'}://{host}:{port}/api/"
        self._session = requests.Session()
        # msfrpcd generates a self-signed certificate on startup, so normal
        # certificate verification would always fail. Disabling verification
        # is acceptable ONLY because this is meant for a daemon on your own
        # machine (default 127.0.0.1); don't point it across a network.
        self._session.verify = False
        if ssl:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._token: Optional[str] = None
        self._login(username, password)

    def _call(self, method: str, *args):
        if method not in _ALLOWED_METHODS:
            # Defence in depth: even a future coding mistake can't turn this
            # client into something that runs modules.
            raise PermissionError(f"RPC method '{method}' is not permitted by this tool")
        message = [method] + ([self._token] if method != "auth.login" else []) + list(args)
        try:
            response = self._session.post(
                self._url,
                data=self._msgpack.packb(message),
                headers={"Content-Type": "binary/message-pack"},
                timeout=15,
            )
            response.raise_for_status()
            return self._msgpack.unpackb(response.content, raw=False, unicode_errors="replace")
        except requests.RequestException as exc:
            raise MsfUnavailable(f"could not reach msfrpcd at {self._url} ({exc.__class__.__name__})") from exc
        except Exception as exc:  # malformed MessagePack and similar
            raise MsfUnavailable(f"unexpected reply from msfrpcd: {exc}") from exc

    def _login(self, username: str, password: str) -> None:
        reply = self._call("auth.login", username, password)
        if not isinstance(reply, dict) or reply.get("result") != "success":
            raise MsfUnavailable("msfrpcd rejected the login (check MSF_RPC_USER / MSF_RPC_PASSWORD)")
        self._token = reply.get("token")

    def modules_for_cve(self, cve_id: str) -> list[str]:
        """Names of modules whose metadata references `cve_id` (search only)."""
        # Metasploit's search syntax wants the ID without the "CVE-" prefix.
        reply = self._call("module.search", "cve:" + cve_id.upper().removeprefix("CVE-"))
        if not isinstance(reply, list):
            return []
        names = [str(m.get("fullname", "")) for m in reply if isinstance(m, dict)]
        return sorted({name for name in names if name})

    def close(self) -> None:
        """Release the session token. Best effort - failure is harmless."""
        if self._token:
            try:
                self._call("auth.logout", self._token)
            except MsfUnavailable:
                pass
            self._token = None


def label_known_tooling(
    host: HostResult,
    *,
    rpc_host: str = "127.0.0.1",
    rpc_port: int = 55553,
    ssl: bool = True,
    progress: Optional[Callable[[str], None]] = None,
) -> Optional[str]:
    """Fill in Vulnerability.msf_modules for every CVE on the host.

    Returns None on success, or a human-readable reason the stage was skipped.
    It never raises for "Metasploit isn't there" - that is an expected,
    normal situation for this optional feature.
    """
    password = os.environ.get("MSF_RPC_PASSWORD")
    if not password:
        return "Metasploit check skipped: set the MSF_RPC_PASSWORD environment variable."
    username = os.environ.get("MSF_RPC_USER", "msf")
    notify = progress or (lambda message: None)

    try:
        client = MsfSearchClient(rpc_host, rpc_port, username, password, ssl=ssl)
    except MsfUnavailable as exc:
        return f"Metasploit check skipped: {exc}."

    # The same CVE often appears on several ports; look each one up once.
    cache: dict[str, list[str]] = {}
    try:
        for service in host.services:
            for vuln in service.vulnerabilities:
                if vuln.cve_id not in cache:
                    notify(f"Checking for known Metasploit modules: {vuln.cve_id}")
                    cache[vuln.cve_id] = client.modules_for_cve(vuln.cve_id)
                vuln.msf_modules = cache[vuln.cve_id]
    except MsfUnavailable as exc:
        return f"Metasploit check stopped early: {exc}. Labels may be incomplete."
    finally:
        client.close()
    return None
