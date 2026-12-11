"""Smallest BoxLite check: start a micro-VM, run one command, print its output."""
import asyncio

import boxlite


async def main() -> None:
    async with boxlite.SimpleBox(image="python:slim") as box:
        result = await box.exec("python", "-c", "print('Hello from BoxLite!')")
        print(result.stdout)


if __name__ == "__main__":
    asyncio.run(main())
