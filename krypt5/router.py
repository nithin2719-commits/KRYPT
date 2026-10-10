"""The Router owns the conversation and fails over between brains.

Because every provider is a stateless `messages -> text` function and the Router
