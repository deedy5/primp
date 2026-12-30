# CDP browser requests

`cdp=True` routes the normal Python request API through a local Chrome or
Chromium browser over the Chrome DevTools Protocol (CDP). The browser performs
the request, executes JavaScript while processing the page, and returns the
result through the regular `Response` or `AsyncResponse` API.

## Requirements

The Python extension includes the CDP integration. A Chrome or Chromium
executable must be installed and available to the browser launcher on the host.

CDP request mode is configured when the client is created and applies to all
requests made by that client.

## Synchronous client

```python
import primp

client = primp.Client(cdp=True, timeout=30)
response = client.get("https://example.com")

print(response.status_code)
print(response.text)
```

## Asynchronous client

```python
import asyncio

import primp


async def main() -> None:
    async with primp.AsyncClient(cdp=True, timeout=30) as client:
        response = await client.get("https://example.com")
        print(response.status_code)
        print(response.text)


asyncio.run(main())
```

## CDP request behavior

CDP mode uses the regular `get`, `post`, `put`, `patch`, `delete`, `head`,
`options`, and `request` methods. Request headers, cookies, proxies, request
bodies, and total timeouts are forwarded to the browser through CDP.

The browser starts lazily on the first request. A client reuses one browser
process, while concurrent requests use separate tabs. The browser executes
JavaScript as part of handling the request, and navigation, page loading, and
request-body preparation are covered by the client's total `timeout`.

```python
client = primp.Client(cdp=True)
response = client.post(
    "https://example.com/api/submit",
    json={"name": "Ada"},
    headers={"X-Request-ID": "example"},
    cookies={"session": "abc"},
)
```

The browser's TLS and network behavior is controlled by Chrome or Chromium.
Client options such as `verify`, `https_only`, and `http2_only` configure the
normal HTTP transport and do not change the browser's own TLS stack.

Redirect settings are handled by the browser in CDP mode.

See [`examples/cdp.py`](../examples/cdp.py) for a complete synchronous and
asynchronous CDP request example.
