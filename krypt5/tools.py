"""Tools the agent loop can run, in-process and under KRYPT's control.

Shell and Python execute in the challenge workdir with a timeout and output cap.
A denylist refuses catastrophic commands (rm -rf /, mkfs, fork bombs, …) — this
is a CTF helper on the user's own files, not a hardened sandbox, but it should
never nuke the machine because a 7B model hallucinated.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
