"""Lightweight CLI for the Python 3 stdlib passgrant client (`python3 -m passgrant`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import PassgrantAgentClient
from .crypto import AgentKeyPair, compute_jwk_thumbprint


def _cmd_keygen(_args: argparse.Namespace) -> int:
    pair = AgentKeyPair.generate()
    output = {
        "jkt": pair.jkt,
        "publicJwk": pair.public_jwk,
        "privateJwk": pair.to_private_jwk(),
    }
    print(json.dumps(output, indent=2))
    return 0


def _cmd_thumbprint(args: argparse.Namespace) -> int:
    jwk = json.loads(Path(args.jwk_file).read_text("utf-8"))
    print(compute_jwk_thumbprint(jwk))
    return 0


def _cmd_attenuate(args: argparse.Namespace) -> int:
    parent_key = AgentKeyPair.from_private_jwk(json.loads(Path(args.parent_key).read_text("utf-8")))
    chain = json.loads(Path(args.chain).read_text("utf-8"))
    child_pub = json.loads(Path(args.child_public_jwk).read_text("utf-8"))
    client = PassgrantAgentClient(parent_key, chain)
    res = client.delegate_sub_mandate(
        child_public_jwk=child_pub,
        scopes=args.scope or [],
        step_up_scopes=args.step_up_scope or [],
        expires_at=args.expires_at,
    )
    print(json.dumps(res["childChain"], indent=2))
    return 0


def _cmd_request(args: argparse.Namespace) -> int:
    key = AgentKeyPair.from_private_jwk(json.loads(Path(args.key).read_text("utf-8")))
    chain = json.loads(Path(args.chain).read_text("utf-8"))
    client = PassgrantAgentClient(key, chain)

    def on_approval(info: dict) -> None:
        print(
            f"[passgrant] Step-up approval required: code={info['verificationCode']} url={info['approvalUrl']}",
            file=sys.stderr,
        )

    headers = {}
    if args.body is not None:
        headers["Content-Type"] = args.content_type
    resp = client.request(
        url=args.url,
        method=args.method,
        body=args.body,
        headers=headers,
        auto_wait_for_approval=not args.no_wait,
        on_approval_required=on_approval,
    )
    print(resp.text())
    return 0 if 200 <= resp.status < 300 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m passgrant", description="Passgrant stdlib CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Generate a new Ed25519 agent keypair JWK")
    p_keygen.set_defaults(func=_cmd_keygen)

    p_tp = sub.add_parser("thumbprint", help="Compute RFC 7638 JWK thumbprint")
    p_tp.add_argument("jwk_file", help="Path to public or private JWK JSON file")
    p_tp.set_defaults(func=_cmd_thumbprint)

    p_att = sub.add_parser("attenuate", help="Issue an offline attenuated Sub-Mandate chain")
    p_att.add_argument("--parent-key", required=True, help="Parent agent private JWK JSON file")
    p_att.add_argument("--chain", required=True, help="Parent MandateChain JSON file")
    p_att.add_argument("--child-public-jwk", required=True, help="Child agent public JWK JSON file")
    p_att.add_argument("--scope", action="append", default=[], help="Allowed scope (repeatable)")
    p_att.add_argument("--step-up-scope", action="append", default=[], help="Step-up scope (repeatable)")
    p_att.add_argument("--expires-at", type=int, required=True, help="Unix timestamp expiry")
    p_att.set_defaults(func=_cmd_attenuate)

    p_req = sub.add_parser("request", help="Send a Mandate + DPoP signed HTTP request")
    p_req.add_argument("url", help="Target URL")
    p_req.add_argument("--key", required=True, help="Leaf agent private JWK JSON file")
    p_req.add_argument("--chain", required=True, help="MandateChain JSON file")
    p_req.add_argument("--method", default="GET", help="HTTP method")
    p_req.add_argument("--body", default=None, help="Request body string")
    p_req.add_argument("--content-type", default="application/json", help="Content-Type header")
    p_req.add_argument("--no-wait", action="store_true", help="Return immediately on HTTP 428")
    p_req.set_defaults(func=_cmd_request)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
