"""Anti-debug bypass and binary patcher for CTF ELF binaries."""
from __future__ import annotations

import os
import shutil
from typing import Any


def patch_anti_debug(binary_path: str, workdir: str = "") -> dict[str, Any]:
    """Detect and patch ptrace anti-debugging and alarm timeout checks."""
    try:
        from pwn import ELF
    except ImportError:
        return {"patched": False, "output": "pwntools not available for patching."}

    try:
        elf = ELF(binary_path, checksec=False)
    except Exception as e:
        return {"patched": False, "output": f"Could not parse ELF: {e}"}

    if elf.arch not in ("amd64", "i386"):
        return {"patched": False, "output": f"Auto anti-debug patching not supported for arch '{elf.arch}'."}

    targets = [fn for fn in ("alarm", "ptrace", "sleep", "usleep") if fn in elf.plt]
    if not targets:
        return {"patched": False, "output": "No alarm() or ptrace() anti-debug routines found to patch."}

    patches_applied: list[str] = []
    target_workdir = workdir if workdir else os.path.dirname(binary_path)
    os.makedirs(target_workdir, exist_ok=True)
    patched_path = os.path.join(target_workdir, os.path.basename(binary_path) + ".patched")

    # Copy binary to patch target only when patchable symbols exist
    shutil.copy2(binary_path, patched_path)
    p_elf = ELF(patched_path, checksec=False)

    for fn in targets:
        p_elf.write(p_elf.plt[fn], b"\x31\xc0\xc3")
        patches_applied.append(f"Patched {fn}() in PLT to ret 0")

    p_elf.save(patched_path)
    os.chmod(patched_path, 0o755)
    return {
        "patched": True,
        "patched_file": patched_path,
        "patches": patches_applied,
        "output": "\n".join(patches_applied),
    }
