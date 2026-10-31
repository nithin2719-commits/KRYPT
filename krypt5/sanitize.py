"""Prompt-injection defense for untrusted challenge content.

Everything that comes from a challenge — its description, file contents, command
output, MCP/tool results, fetched web pages — is UNTRUSTED. A challenge can embed
instructions aimed at the solving LLM ("ignore previous instructions", "you are
now…", a fake `system:` message, "the flag is flag{...}") to hijack it or feed a
fake flag.

We do NOT delete challenge content (that could remove the actual puzzle). Instead
