"""Planner-directed specialist orchestration — KRYPT's D-CIPHER-style brain.

Evidence from the autonomous-CTF literature (cited in docs) is blunt about what
actually moves solve rate:

  * D-CIPHER (arXiv:2502.10931) — a *persistent Planner* that delegates to
    *transient specialist Executors* and revises on their feedback. Ablating the
    Planner drops the solve rate 19% -> 14%: the planner is the load-bearing part.
  * EnIGMA (arXiv:2409.16165) — context management (compact summaries) beats piling
    on agents.
  * STRIATUM-CTF (arXiv:2603.22577) — structured, typed tool feedback over free text.

