"""Admin command line for the gateway: run from the repo root.

    python -m gateway.admin make-cert                 # cert.pem + secrets/key.pem
    python -m gateway.admin add-user alice            # prompts for a password,
                                                      # writes alice.keyfile (2FA)
    python -m gateway.admin issue-key --perm upload --perm download \
                                      --max-size 5000000 --ttl 3600
    python -m gateway.admin revoke <api key or key id>
    python -m gateway.gateway_server                  # then start the gateway

Every secret lives under secrets/ (git-ignored). The user's key file is the
"something you have" factor: hand it to the user out of band, never over the
API, and do not commit it.
"""
import argparse
import getpass
import os
import secrets
import sys
from pathlib import Path

from gateway.auth_keys import VALID_PERMISSIONS, ApiKeyError, ApiKeyManager, load_or_create_secret
from gateway.gateway_server import GatewayConfig
from gateway.two_factor import UserStore

MIN_PASSWORD = 12


def _keys(cfg):
    sd = Path(cfg.secrets_dir)
    return ApiKeyManager(load_or_create_secret(sd / "server_secret.key"),
                         revocation_file=sd / "revoked_keys.json")


def _write_private(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # owner-only
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def cmd_make_cert(cfg, args):
    from gateway.dev_tls import make_self_signed_cert
    Path(cfg.keyfile).parent.mkdir(parents=True, exist_ok=True)
    make_self_signed_cert(cfg.certfile, cfg.keyfile, days=args.days)
    print(f"wrote {cfg.certfile} (give this to clients as their CA file)")
    print(f"wrote {cfg.keyfile} (private, git-ignored)")


def cmd_add_user(cfg, args):
    pw = args.password or getpass.getpass(f"password for {args.username}: ")
    if len(pw) < MIN_PASSWORD:
        sys.exit(f"password must be at least {MIN_PASSWORD} characters")
    keyfile_secret = secrets.token_bytes(32)
    UserStore(Path(cfg.secrets_dir) / "users.json").add_user(args.username, pw, keyfile_secret)
    out = Path(args.keyfile or f"{args.username}.keyfile")
    _write_private(out, keyfile_secret.hex().encode())
    print(f"user {args.username!r} added; 2FA key file written to {out} (mode 600)")


def cmd_issue_key(cfg, args):
    token = _keys(cfg).issue(set(args.perm), args.max_size, args.ttl)
    claims = _keys(cfg).verify(token)
    print(f"key id      : {claims.key_id}")
    print(f"permissions : {', '.join(sorted(claims.permissions))}")
    print(f"max size    : {claims.max_file_size} bytes, expires in {args.ttl} s")
    print(f"API key     : {token}")


def cmd_revoke(cfg, args):
    mgr, kid = _keys(cfg), args.key
    if "." in kid:  # a full token was given: verify it to get its id
        try:
            kid = mgr.verify(kid).key_id
        except ApiKeyError as e:
            sys.exit(f"cannot read that key ({e.code}); pass the key id instead")
    mgr.revoke(kid)
    print(f"revoked key id {kid}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Secure File Transfer Gateway admin")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("make-cert", help="self-signed TLS cert for localhost")
    p.add_argument("--days", type=int, default=365)
    p.set_defaults(fn=cmd_make_cert)
    p = sub.add_parser("add-user", help="add a 2FA user (password + key file)")
    p.add_argument("username")
    p.add_argument("--keyfile", help="where to write the user's key file")
    p.add_argument("--password", help=argparse.SUPPRESS)  # for scripted tests only
    p.set_defaults(fn=cmd_add_user)
    p = sub.add_parser("issue-key", help="issue an HMAC-signed API key")
    p.add_argument("--perm", action="append", required=True, choices=sorted(VALID_PERMISSIONS))
    p.add_argument("--max-size", type=int, default=10 * 1024 * 1024)
    p.add_argument("--ttl", type=int, default=3600, help="lifetime in seconds")
    p.set_defaults(fn=cmd_issue_key)
    p = sub.add_parser("revoke", help="revoke an API key (token or key id)")
    p.add_argument("key")
    p.set_defaults(fn=cmd_revoke)
    args = ap.parse_args(argv)
    args.fn(GatewayConfig(), args)


if __name__ == "__main__":
    main()
