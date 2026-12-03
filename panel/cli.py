from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from . import certgen, core, store as db
from . import settings as cfg

log = logging.getLogger("vpnd.cli")


async def _run(args: argparse.Namespace) -> int:
    if args.command == "ensure-core":
        result = await core.ensure_core()
        print(f"core {result.version} {result.message}".strip())
        return 0
    if args.command == "install-core":
        result = await core.download_core(args.version or None)
        await core.ensure_config()
        print(f"core {result.version} {result.message}".strip())
        return 0
    if args.command == "ensure-cert":
        inventory = await db.list_inventory()
        cert, key, status = certgen.ensure_cert(
            force=args.force, extra_addresses=[item.address for item in inventory]
        )
        print(f"cert {status} {cert} {key}")
        return 0
    if args.command == "setup-url":
        values = await db.get_all_settings()
        if values.get("admin_password_hash"):
            return 0
        token = values.get("setup_token", "")
        if not token:
            return 1
        addresses = [
            a for a in certgen.panel_addresses() if a not in certgen.LOOPBACK
        ] or ["127.0.0.1"]
        for address in addresses:
            host = f"[{address}]" if ":" in address else address
            print(f"https://{host}:{cfg.PANEL_PORT}/setup?token={token}")
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(prog="panel.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("ensure-core", help="install the core if missing")
    install = sub.add_parser("install-core", help="download and install the core")
    install.add_argument("--version", default="", help="release tag, default latest")
    ensure_cert = sub.add_parser(
        "ensure-cert", help="generate the panel TLS certificate if missing or stale"
    )
    ensure_cert.add_argument("--force", action="store_true")
    sub.add_parser(
        "setup-url", help="print the one-time setup URL while no password is set"
    )

    args = parser.parse_args(argv)
    db.init_store_sync()
    try:
        return asyncio.run(_run(args))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
