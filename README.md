# can

A command-line **network reconnaissance and vulnerability assessment** tool.
Give it one host - or a whole network in CIDR notation - and it finds open ports, identifies the software and version
behind each one, looks up known CVEs for those versions, and produces a
readable report (a short terminal summary + a full standalone HTML file).

Once installed it is a normal command you can run from any directory:

```bash
can 192.168.56.101 --i-have-authorization
```

> **Detection and reporting only.** This tool does not exploit anything, deliver
> payloads, or run Metasploit modules, and it must only be used against systems
> you own or have explicit written permission to test.

## What it does

```
target ──► authorisation guard ──► nmap -sV -Pn ──► CVE correlation ──► report
                                                     ├─ nmap `vulners` script (default)
                                                     ├─ nmap `vuln` scripts   (--vuln-scripts)
                                                     ├─ NVD REST API          (--nvd)
                                                     └─ Metasploit *labels*   (--msf-check, optional)
```

For a network target (`192.168.1.0/24`) a discovery sweep (`nmap -sn`) runs
first, and the scan → correlate steps then run on each live host in turn.

1. **Authorisation guard** – refuses to scan unless the target (host or whole range) is confirmed authorised.
2. **Scan** – runs the real `nmap` binary (`-sV -Pn`, XML output) and parses the XML.
3. **Correlate** – maps each service+version to CVEs with CVSS severity.
4. **Label (optional)** – marks CVEs that have a known Metasploit module ("known tooling exists"). Search only.
5. **Report** – host → open ports → service+version → CVEs, most severe first.

## Setup

Requirements: **Python 3.10+** and **nmap** (7.x; the `vulners` script ships with modern nmap).

```bash
# 1. Install nmap
sudo pacman -S nmap          # Arch Linux
sudo apt install nmap        # Debian / Ubuntu / Kali
brew install nmap            # macOS

# 2. Install pipx (installs Python programs in their own isolated environment
#    and puts their commands on your PATH)
sudo pacman -S python-pipx   # Arch Linux
sudo apt install pipx        # Debian / Ubuntu / Kali
brew install pipx            # macOS

# 3. Install can as a global command (run inside the project folder)
pipx install --editable .
pipx ensurepath              # only needed if ~/.local/bin isn't on your PATH yet
```

`can` now works from any directory, with no virtualenv to activate.

- `--editable` links the command to this folder, so edits to the source take
  effect immediately. The folder must stay where it is; if you move it, run
  the install again. Drop `--editable` for a frozen copy.
- For the optional Metasploit labels: `pipx install --editable '.[msf]'`.
- To remove it: `pipx uninstall can`.

**No pipx?** The same result by hand - an isolated environment plus a link on
your PATH:

```bash
python3 -m venv ~/.local/share/can/venv
~/.local/share/can/venv/bin/pip install --editable .
ln -sf ~/.local/share/can/venv/bin/can ~/.local/bin/can
```

**Developing?** A project-local environment still works, and is what the
tests use:

```bash
python3 -m venv .venv && source .venv/bin/activate   # fish: activate.fish
pip install --editable .
python -m can --version                       # same as `can`
```

| Dependency | Why | Required? |
|---|---|---|
| `nmap` (binary) | port scanning, version detection, NSE scripts | yes |
| `rich` | colourised terminal output | yes |
| `jinja2` | HTML report templating (auto-escaped) | yes |
| `requests` | NVD API, optional msfrpc transport | yes |
| `msgpack` | Metasploit RPC encoding | only for `--msf-check` |

## The authorisation requirement

Scanning systems without permission is illegal in many places. Before any
packet is sent, the tool prints a legal notice and requires **one** of:

| Method | How |
|---|---|
| **Allowlist file** | List the IPs, CIDR networks or hostnames you're authorised to test (see `allowlist.example.txt`). The tool checks `./allowlist.txt` in the current directory, then `~/.config/can/allowlist.txt`, or the file given with `--allowlist FILE`. |
| **Explicit flag** | Pass `--i-have-authorization`. |
| **Interactive confirmation** | With neither of the above, and only when run from a terminal, you're asked to retype the target. |

Otherwise the tool refuses and exits with status `2`. Every decision (granted
or refused) is appended to `~/.local/state/can/scan_audit.log` with a
timestamp, user, target and method.

The target must be exactly **one** IP address or hostname, or **one** network
in CIDR notation. Dash ranges (`10.0.0.1-50`), wildcards and multiple targets
are rejected so a scan can never silently grow beyond what you authorised.

**Authorising a network.** One decision covers the whole range - you are never
asked per host:

- *Allowlist:* the entire range must sit inside one allowlisted network.
  Listing `192.168.56.0/24` authorises `192.168.56.0/24` and any subnet of it;
  listing a few single IPs does **not** authorise the subnet around them.
- *Flag:* `--i-have-authorization` asserts permission for **every host in the range**.
- *Interactive:* you retype the range, and the prompt states how many addresses it contains.

Networks larger than 1024 addresses (a /22) are refused unless you raise the
limit with `--max-range-size`, so a mistyped prefix like `/8` can't start a
16-million-address scan. Be especially careful with shared networks (dorms,
campus, office Wi-Fi): owning your laptop does not make you authorised to scan
the subnet it is on.

Safe things to practise on: your own machine (`127.0.0.1`), your own VMs,
intentionally vulnerable lab images such as Metasploitable, or
`scanme.nmap.org` (which the nmap project permits light scanning of).

## How to run

```bash
# Basic scan (top 1000 ports, CVEs from nmap's vulners script)
can 192.168.56.101 --i-have-authorization

# Using a per-user allowlist instead of the flag
mkdir -p ~/.config/can
cp allowlist.example.txt ~/.config/can/allowlist.txt
can 127.0.0.1

# The long, detailed terminal breakdown
can 192.168.56.101 --i-have-authorization --verbose

# A whole network: discovery sweep, then each live host in turn
can 192.168.56.0/24 --i-have-authorization

# Add NVD lookups (descriptions + official CVSS scores)
export NVD_API_KEY=your-key          # optional but ~10x faster
can 192.168.56.101 --i-have-authorization --nvd

# Specific ports, custom report path
can lab-vm.local --i-have-authorization -p 22,80,443 -o ~/scans/lab-vm.html
```

### Output

**Terminal, default - a short summary.** The target, each open port with its
service and version, and only the CRITICAL/HIGH CVEs (worst first), plus a
count of anything not shown:

```
Authorised use only - scan only systems you own or have explicit written permission to test. ...

192.0.2.10 (lab-vm.example)  |  3 open ports  |  4 CVEs: 1 critical, 1 high

    22/tcp  ssh         OpenSSH 7.2p2 (Ubuntu 4ubuntu2.8)
    80/tcp  http        Apache httpd 2.4.49
  8080/tcp  http-proxy  unknown

   CRITICAL   9.8  CVE-2021-41773  80/tcp
  HIGH        7.5  CVE-2016-10009  22/tcp
  + 2 lower-severity or unscored CVEs not shown (--verbose or the HTML report)

Full report: /home/you/reports/report_192.0.2.10_20260101_120000.html
```

**Terminal, `--verbose` (alias `--full`, `-v`).** The full legal notice, a
scan header, a severity breakdown, a ports overview, and a table of CVEs with
descriptions and sources for every service.

**Network scans.** After the sweep reports how many hosts are up, each host's
short summary is printed as soon as that host finishes (with a `[3/12]`
progress marker), followed by a combined overview:

```
Discovery: 3 hosts up of 256 addresses in 192.168.56.0/24

[1/3] 192.168.56.1 ─────────────────────────────────────────────
192.168.56.1  |  1 open port  |  0 CVEs
  ...
[2/3] 192.168.56.101 ───────────────────────────────────────────
  ...

─────────────── Network overview: 192.168.56.0/24 ───────────────
3 hosts up of 256 addresses  |  14 open ports  |  41 CVEs: 3 critical, 12 high

  192.168.56.101  12 ports  39 CVEs   CRITICAL   metasploitable.lab
  192.168.56.102   1 port    2 CVEs  HIGH
  192.168.56.1     1 port
```

One **combined HTML report** is written for the run: run totals, a table of
every host (worst first) linking to a section per host, and each section holds
that host's full detail - every port and every CVE, exactly as in a
single-host report. `--verbose` prints the long breakdown per host in the
terminal instead of the short summary.

How a network run behaves:

- **Sequential and gentle.** Hosts are scanned strictly one at a time, with a
  pause between them (`--host-delay`, default 1 s) and nmap timing `-T3`
  instead of the single-host default `-T4` (override with `-T`).
- **Failures don't stop the run.** A host whose scan fails is listed as failed
  in the overview and the report, and the run moves on.
- **Ctrl-C keeps your results.** Interrupting prints the overview and writes
  the report for the hosts finished so far.
- **Discovery can miss hosts.** Without root, nmap decides a host is up by
  trying TCP ports 80 and 443, so a machine that silently drops both looks like
  an unused address and is skipped. On a local network, running with `sudo`
  lets nmap use ARP, which is far more reliable. To assess a host the sweep
  missed, scan it directly as a single target (single-target scans use `-Pn`
  and never depend on discovery).

**HTML report - always complete.** Written on every run regardless of the
terminal mode, to `reports/report_<target>_<timestamp>.html` **inside the
directory you ran the command from** (like nmap's `-oX`), or wherever `-o`
points. Use `--no-html` to skip it.

| Option | Meaning |
|---|---|
| `-p, --ports` / `--top-ports N` | which ports to scan (default: nmap's top 1000 TCP ports) |
| `-T 0-5` | nmap timing template (default 4 for a single host, 3 for a network) |
| `--timeout SECONDS` | abort the nmap run after this long (default 1800; per host for a network) |
| `--host-delay SECONDS` | network scans: pause between hosts (default 1) |
| `--max-range-size N` | network scans: refuse ranges with more than N addresses (default 1024) |
| `--no-vulners` | don't run the `vulners` script |
| `--vuln-scripts` | also run nmap's `vuln` category, **excluding** `exploit` and `dos` scripts |
| `--nvd` | also query the NVD API |
| `--msf-check` | label CVEs with known Metasploit modules (see below) |
| `-v, --verbose, --full` | print the full detailed breakdown instead of the short summary |
| `-o FILE` / `--no-html` | HTML report path / skip the HTML report |
| `--max-cves N` | max CVEs listed in the terminal: in total for the short summary, per service with `--verbose` (default 10; HTML shows all) |

Exit codes: `0` success, `1` scan error (for a network: discovery failed, or
hosts were found but none could be scanned), `2` refused (bad target / no authorisation).

Run the offline unit tests (no network, no scanning):

```bash
python -m unittest discover -s tests -v
```

### Optional: Metasploit "known tooling" labels

Off by default. With `--msf-check`, the tool asks a **local** Metasploit RPC
daemon whether any module references each CVE, purely to add a
"known tooling exists" label that helps you prioritise patching.

```bash
pipx inject can msgpack                # or install with '.[msf]'
msfrpcd -P choose-a-password -a 127.0.0.1
export MSF_RPC_PASSWORD=choose-a-password     # MSF_RPC_USER defaults to "msf"
can 192.168.56.101 --i-have-authorization --msf-check
```

It only ever calls `auth.login`, `module.search` and `auth.logout`; the client
in `msf_lookup.py` rejects every other RPC method. If Metasploit, `msgpack`
or the password is missing, the step is skipped with a warning and the rest of
the report is unaffected.

## Architecture

```
can/
├── cli.py              Entry point. Parses arguments and runs the stages in order.
├── authorization.py    Legal notice, target validation, allowlist/flag/prompt, audit log.
├── scanner.py          Runs nmap (discovery sweep, and the per-host scan); parses XML into the data model.
├── cve_correlation.py  Interprets NSE script output; NVD API client; merges findings per CVE.
├── msf_lookup.py       OPTIONAL search-only Metasploit RPC client (lazily imported).
├── report_terminal.py  Terminal output: short summary (default) and --verbose breakdown.
├── report_html.py      Jinja2 HTML report writer (single-host and combined network report).
├── templates/
│   ├── report.html.j2          Single-host report.
│   ├── network_report.html.j2  Combined network report (overview + a section per host).
│   ├── _macros.j2              Blocks both reports share (severity tiles, per-service CVE tables).
│   └── _style.j2               The shared stylesheet.
└── models.py           Dataclasses shared by every stage (Service, Vulnerability, ...).
pyproject.toml          Packaging: dependencies and the `can` console entry point.
tests/                  Offline unit tests + a sample nmap XML fixture.
```

**Data flow.** Every stage communicates through the dataclasses in
`models.py`, and no stage imports another stage – only `cli.py` knows the order:

1. `authorization.validate_target()` + `authorize()` → a safe, in-scope target.
2. `scanner.run_scan()` → a `HostResult` holding `Service` objects (port, product, version, CPEs, raw NSE script output).
3. `cve_correlation.correlate_from_scripts()` and `correlate_from_nvd()` → attach `Vulnerability` objects to each `Service`, merged by CVE ID with their sources recorded.
4. `msf_lookup.label_known_tooling()` → fills `Vulnerability.msf_modules` (optional).
5. `report_terminal.render_summary()` (or `render_terminal()` with `--verbose`) and `report_html.render_html()` → present a `ScanReport`.

**Network scans reuse all of this.** `cli.HostAssessor` wraps steps 2-4 for
one host. A single-target run calls it once; a network run calls
`scanner.discover_hosts()` and then calls it once per live host, collecting the
resulting `ScanReport`s in a `NetworkReport`. A host is therefore assessed
identically in both modes, and one NVD client (cache + rate-limit clock) is
shared across the whole run.

**Extending it.** Because stages only share the data model, additions are local:
a JSON/CSV exporter is a new `report_*.py` plus two lines in `cli.py`; another
CVE source is a new function that calls `_add_vulnerability()`; support for
another NSE script goes in `correlate_from_scripts()`.

## Design choices and limitations

Why it works the way it does:

- **A global command keeps its files in per-user locations.** Since `can` runs from any directory, the audit log lives in `~/.local/state/can/` and a per-user allowlist in `~/.config/can/` (both honour `XDG_STATE_HOME` / `XDG_CONFIG_HOME`). Reports are the exception: like nmap's output files, they go in the current directory.
- **Short by default.** The compact summary shows a one-line version of the legal notice; the full notice appears with `--verbose`. The summary always states how many CVEs it left out, so short is never mistaken for complete.
- **`subprocess` + XML parsing** rather than the `python-nmap` wrapper: fewer dependencies, and you can see exactly how nmap is invoked and parsed. The command is passed as an argument list (no shell), and the target/port strings are strictly validated, so they can't inject nmap options.
- **`vulners` on, `vuln` scripts off by default.** `vulners` is a pure lookup. The `vuln` category sends extra probes to the target and is slower, so it's opt-in, and even then scripts tagged `exploit` or `dos` are excluded to keep the tool detection-only.
- **NVD is opt-in (`--nvd`).** Without an API key NVD allows 5 requests per 30 s, so the client spaces requests 6 s apart (0.6 s with `NVD_API_KEY`), backs off and retries on HTTP 403/429/503, and on persistent failure keeps the results it has and adds a warning. Lookups use the service's CPE; if nmap produced no CPE it falls back to a keyword search, labelled `nvd-keyword` because it is less precise.
- **Merging.** A CVE reported by several sources appears once, listing all sources. NVD's score and description take precedence.
- **CVSS preference** from NVD: v3.1 → v3.0 → v4.0 → v2. Scores from `vulners` come without a version and are banded with the standard thresholds (9.0+ critical, 7.0+ high, 4.0+ medium, below that low).
- **Ordering.** Services are sorted by their highest CVSS score, then port; CVEs within a service by score, highest first, unscored last.
- **Only CVE identifiers are kept** from `vulners`; its other bulletin types (including exploit-archive entries) are discarded.
- **CIDR is the only multi-host syntax.** It is unambiguous and can be checked mathematically against the allowlist ("is this range entirely inside an authorised network?"). A `/32` is treated as a plain single target.
- **Network scans are sequential by design** - simpler to follow, and it keeps traffic on the network (and requests to vulners/NVD) at single-host levels. The cost is time: a /24 with many live hosts can take a long while.
- **TCP only, no root needed.** Unprivileged nmap uses a TCP connect scan. UDP and OS detection are out of scope.
- **Reports are self-contained.** The HTML has inline CSS, loads nothing from the network, supports light/dark mode and printing, and escapes all scanned text (banners are attacker-controlled).

Limitations to keep in mind when reading results:

- **Version matching produces false positives.** Distributions backport fixes without changing the upstream version string, so "OpenSSH 8.9 is listed as affected" does not prove your patched Ubuntu build is. Treat findings as leads to verify.
- **No findings is not proof of safety.** Services whose version nmap couldn't identify get no correlation, and misconfigurations or unpublished flaws are invisible to this approach.
- **Privacy.** `vulners` sends the detected product/version (CPE) to vulners.com, and `--nvd` sends it to nvd.nist.gov. Use `--no-vulners` and omit `--nvd` for a fully offline scan (you'll get ports and versions but no CVEs).
- `reports/` and `allowlist.txt` are in `.gitignore` because they describe systems you tested.
