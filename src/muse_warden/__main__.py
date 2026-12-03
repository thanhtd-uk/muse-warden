"""CLI entrypoint for muse-warden: serve | keygen | hash-password."""

from __future__ import annotations

import argparse
import getpass
import logging
import sys

import uvicorn

from .config import Settings
from .crypto import generate_master_key, hash_password_scrypt


def _cmd_keygen(_args: argparse.Namespace) -> int:
    print(generate_master_key())
    return 0


def _cmd_hash_password(args: argparse.Namespace) -> int:
    password = args.password
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("Admin password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Error: passwords do not match.", file=sys.stderr)
                return 2
        else:
            password = sys.stdin.read().rstrip("\r\n")
    if not password:
        print("Error: password cannot be empty.", file=sys.stderr)
        return 2
    print(hash_password_scrypt(password))
    return 0


def _cmd_serve(_args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        settings = Settings()
    except Exception as exc:
        print(f"FATAL configuration error: {exc}", file=sys.stderr)
        return 2

    if settings.warden_auth_mode == "none":
        logging.getLogger("muse_warden.security").warning(
            "==================================================================\n"
            "WARNING: WARDEN_AUTH_MODE=none IS ACTIVE! Admin UI/API has NO\n"
            "application-level authentication. Use ONLY for local lab or\n"
            "behind trusted localhost tunnel + Cloudflare Access!\n"
            "=================================================================="
        )

    from .api import create_app

    app = create_app(settings=settings)
    uvicorn.run(
        app,
        host=settings.warden_host,
        port=settings.warden_port,
        workers=1,
        log_level="info",
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="muse-warden")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="Run the muse-warden daemon and Web UI")
    sub.add_parser("keygen", help="Generate a new Fernet WARDEN_MASTER_KEY")
    hp = sub.add_parser("hash-password", help="Generate an scrypt hash for basic auth")
    hp.add_argument("--password", default="", help="Password (reads prompt/stdin if omitted)")

    args = parser.parse_args(argv)
    if args.command == "keygen":
        return _cmd_keygen(args)
    if args.command == "hash-password":
        return _cmd_hash_password(args)
    return _cmd_serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
