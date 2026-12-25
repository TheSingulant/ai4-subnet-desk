#!/usr/bin/env python3
"""Read-only: print the published subnet services for the given netuids on Bittensor mainnet.

Usage: python scripts/discover_chain.py 22 67 64 84
Needs the bittensor SDK (tested with 11.3.17). Reads chain state only; signs nothing, spends nothing.
"""
import asyncio, inspect, json, sys

import bittensor as bt


async def main():
    netuids = [int(x) for x in sys.argv[1:]] or [22, 67, 64, 84]
    c = bt.Subtensor("finney")
    if inspect.isawaitable(c):
        c = await c
    out = {}
    for n in netuids:
        r = c.subnets.services(netuid=n)
        if inspect.isawaitable(r):
            r = await r
        out[str(n)] = r or {}
    print(json.dumps(out, default=str))


asyncio.run(main())
