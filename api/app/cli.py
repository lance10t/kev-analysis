"""CLI entrypoint for one-shot refresh: `python -m app.cli refresh`."""

import asyncio
import logging
import sys

from app.db import init_db
from app.pipeline.refresh import run_refresh

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s — %(message)s")


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] != "refresh":
        print("Usage: python -m app.cli refresh")
        sys.exit(1)
    init_db()
    result = asyncio.run(run_refresh())
    print(result)


if __name__ == "__main__":
    main()
