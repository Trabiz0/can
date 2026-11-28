"""can - network reconnaissance and vulnerability *assessment*.

This package identifies and reports known vulnerabilities for services found
on a single authorised host, or on each live host of an authorised network. It contains NO exploitation capability by
design: every module either observes (scan), looks things up (correlate), or
presents results (report).

Pipeline (see cli.py for the wiring):

    authorization  ->  scanner  ->  cve_correlation  ->  [msf_lookup]  ->  reporting
"""

__version__ = "1.0.0"
