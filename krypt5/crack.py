"""GPU-accelerated cracking — uses the RTX GPU via hashcat, plus john for files.

The agent calls this with a ```crack block (a hash, or a path to a locked
zip/rar/pdf). Hashes go to hashcat on the GPU (CUDA); archive/file passwords go
through *2john -> john. rockyou is the default wordlist. Bounded by a timeout so
a slow mode can't hang the solve.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

