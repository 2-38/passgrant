# Passgrant for Python

Python 3.10+ with no runtime dependencies. Install the wheel with pip, then use
`PassgrantAgentClient` for synchronous requests or `AsyncPassgrantAgentClient`
inside asyncio. Both accept the same agent key pair and mandate chain.

```python
import asyncio
from passgrant import AsyncPassgrantAgentClient

async def deploy(key_pair, chain, url):
    client = AsyncPassgrantAgentClient(key_pair, chain)
    task = asyncio.create_task(client.request(url, "POST", b"release"))
    return await task
```

HTTP 428 starts approval polling by default. Cancel the task to stop further
polls and replay. Cancellation cannot undo a request already sent or interrupt
a running urllib call. See the [agent guide](https://github.com/kandotrun/passgrant/blob/main/docs/agent-cancellation.md).
