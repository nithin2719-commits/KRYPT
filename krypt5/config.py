"""Provider configuration for KRYPT's multi-brain router.

Every cloud brain here speaks the OpenAI /chat/completions format, so one code
path drives all of them and failover between them is lossless. Keys are read
from the environment and from ~/.config/krypt/keys.env (simple KEY=VALUE lines).
Priority / model overrides live in ~/.config/krypt/providers.json (optional).
