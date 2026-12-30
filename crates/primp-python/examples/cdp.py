"""Make requests through a local Chrome instance over CDP."""

import asyncio

import primp


def sync_example() -> None:
    client = primp.Client(cdp=True, timeout=30)
    response = client.get("https://example.com")
    print(response.status_code)
    print(response.text[:500])


async def async_example() -> None:
    async with primp.AsyncClient(cdp=True, timeout=30) as client:
        response = await client.get("https://example.com")
        print(response.status_code)
        print(response.text[:500])


if __name__ == "__main__":
    sync_example()
    asyncio.run(async_example())
