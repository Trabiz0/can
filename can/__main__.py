"""Lets you run the package directly:  python -m can <target> ..."""

import sys

from .cli import main

sys.exit(main())
