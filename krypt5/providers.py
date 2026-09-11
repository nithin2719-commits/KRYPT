"""One call path for every brain.

`call_provider(provider, messages, on_token=...)` returns the assistant text and
streams tokens through the callback. On failure it raises `ProviderError` tagged
with a *kind* so the router knows what to do:

