"""One call path for every brain.

`call_provider(provider, messages, on_token=...)` returns the assistant text and
streams tokens through the callback. On failure it raises `ProviderError` tagged
with a *kind* so the router knows what to do:

  auth       -> key bad/missing: disable this brain for the session
  rate_limit -> 429: short cooldown, try the next brain
  limit      -> Claude 5-hour / usage cap hit: long cooldown, try the next brain
  transient  -> network/5xx/timeout: brief cooldown, try the next brain
  bad        -> malformed request/response: skip, try the next brain

