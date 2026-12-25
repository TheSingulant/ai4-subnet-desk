#!/usr/bin/env python3
"""Sign one HTTP request with btauth/1 using a Bittensor hotkey, and print the headers as JSON.

Reads one JSON object on stdin: {"method": "POST", "path": "/search?x=1", "body_b64": "...", "receiver": "5..."}
Environment:
  BT_WALLET_NAME, BT_WALLET_HOTKEY, BT_WALLET_PATH   a local bittensor wallet (hotkey must be sr25519)
  BT_HOTKEY_URI                                     or a development URI such as //Alice (testing only)

The private key never leaves this process. Only the signed headers are printed.
Needs the bittensor SDK >= 11.3.5 (bittensor.http_auth).
"""
import base64, json, os, sys

import bittensor as bt


def load_wallet():
    uri = os.environ.get("BT_HOTKEY_URI")
    if uri:
        from bittensor_core import Keypair
        return Keypair.create_from_uri(uri)
    name = os.environ.get("BT_WALLET_NAME")
    if not name:
        raise SystemExit("no wallet configured: set BT_WALLET_NAME or BT_HOTKEY_URI")
    kwargs = {"name": name, "hotkey": os.environ.get("BT_WALLET_HOTKEY", "default")}
    if os.environ.get("BT_WALLET_PATH"):
        kwargs["path"] = os.environ["BT_WALLET_PATH"]
    return bt.Wallet(**kwargs)


def main():
    req = json.load(sys.stdin)
    body = base64.b64decode(req.get("body_b64") or "")
    headers = bt.http_auth.sign(
        load_wallet(),
        method=req["method"].upper(),
        path=req["path"],
        body=body,
        receiver_ss58=req.get("receiver"),
    )
    json.dump(headers, sys.stdout)


if __name__ == "__main__":
    main()
