"""Passgrant Python 3 standard-library-only client SDK."""

from .base64url import b64url_decode, b64url_encode
from .async_client import AsyncPassgrantAgentClient
from .client import AgentResponse, PassgrantAgentClient
from .crypto import (
    DOMAIN_ACTION_V1,
    DOMAIN_DPOP_V1,
    DOMAIN_MANDATE_V1,
    DOMAIN_VCODE_V1,
    AgentKeyPair,
    compute_action_digest,
    compute_body_hash,
    compute_jwk_thumbprint,
    compute_mandate_digest,
    derive_verification_code,
    mandate_signing_input,
)
from .dpop import create_dpop_proof, dpop_signing_input, normalize_htu, verify_dpop_proof_signature
from .ed25519 import generate_seed, public_key_from_seed, sign, verify
from .jcs import canonicalize_json
from .mandate import (
    PassgrantError,
    assert_constraints_attenuated,
    assert_monotonic_attenuation,
    decode_mandate_chain_header,
    encode_mandate_chain_header,
    issue_sub_mandate,
)

__all__ = [
    "AgentKeyPair",
    "AgentResponse",
    "AsyncPassgrantAgentClient",
    "DOMAIN_ACTION_V1",
    "DOMAIN_DPOP_V1",
    "DOMAIN_MANDATE_V1",
    "DOMAIN_VCODE_V1",
    "PassgrantAgentClient",
    "PassgrantError",
    "assert_constraints_attenuated",
    "assert_monotonic_attenuation",
    "b64url_decode",
    "b64url_encode",
    "canonicalize_json",
    "compute_action_digest",
    "compute_body_hash",
    "compute_jwk_thumbprint",
    "compute_mandate_digest",
    "create_dpop_proof",
    "decode_mandate_chain_header",
    "derive_verification_code",
    "dpop_signing_input",
    "encode_mandate_chain_header",
    "generate_seed",
    "issue_sub_mandate",
    "mandate_signing_input",
    "normalize_htu",
    "public_key_from_seed",
    "sign",
    "verify",
    "verify_dpop_proof_signature",
]
