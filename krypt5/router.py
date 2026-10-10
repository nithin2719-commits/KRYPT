"""The Router owns the conversation and fails over between brains.

Because every provider is a stateless `messages -> text` function and the Router
holds the one true transcript, switching brains mid-conversation loses nothing:
the next brain sees the identical history. That is the whole "Claude's 5-hour
session died, keep going on NVIDIA with the same context" guarantee.

Policy on failure, by error kind:
  auth   -> disable the brain for the whole session
