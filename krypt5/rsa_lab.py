"""Deterministic RSA specialist — the decode-ladder's equivalent for the single
most common CTF crypto category.

A weak brain fumbles the number theory (wrong modular inverse, forgets lcm, loops
on Fermat). This module parses n/e/c (and p/q/d/dp, PEM public keys, ciphertext in
.bin/.enc files) straight out of the challenge text and files, then runs the
