"""Deterministic RSA specialist — the decode-ladder's equivalent for the single
most common CTF crypto category.

A weak brain fumbles the number theory (wrong modular inverse, forgets lcm, loops
on Fermat). This module parses n/e/c (and p/q/d/dp, PEM public keys, ciphertext in
.bin/.enc files) straight out of the challenge text and files, then runs the
standard attack suite with correct, fast arithmetic:

  given factors · small-e e-th root (+k·n) · Fermat close primes · Pollard p-1 ·
  Pollard rho · sympy factorint (budgeted) · factordb lookup · Wiener small-d ·
  common-modulus · Håstad broadcast · shared-factor batch-GCD · dp CRT-leak.

