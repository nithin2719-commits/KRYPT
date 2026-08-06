"""Reproducible evaluation harness (Part 9).

Compares the architectures the spec asks for and reports GENUINE (verified-only)
solve rate plus time/attempts, with leakage guards:

  * Each config runs against a FRESH in-memory Memory (":memory:") so no run
