"""Deterministic decode-ladder ("magic") — crack layered encodings with no LLM.

A huge share of crypto/misc challenges are just nested transforms: base64 of gzip
of rot13, hex of a xor, etc. A weak model loops forever on these; a breadth-first
search over common reversible transforms cracks them instantly and for free. This
runs in the pre-pass before any brain is consulted, so these are 'instant' wins.
"""
from __future__ import annotations

import base64
import bz2
import codecs
import gzip
import re
import zlib
from collections import Counter, deque
from typing import Optional

from .tools import DEFAULT_FLAG_RE, extract_flags

MAX_OUT = 2_000_000


def _printable_ratio(d: bytes) -> float:
