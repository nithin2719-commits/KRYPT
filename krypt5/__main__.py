"""`python -m krypt5` — launch the KRYPT TUI, or a one-shot with `-p`."""
from __future__ import annotations

import sys


def main():
    args = sys.argv[1:]
    if args and args[0] in ("-p", "--print"):
