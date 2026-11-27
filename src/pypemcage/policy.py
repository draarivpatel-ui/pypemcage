"""Immutable security policy and named presets for pypemcage."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Tuple

from ._immutable import harden_frozen_dataclass
from .errors import ERROR_CODES as ERROR
from .errors import PemCageError

_ALLOWED_SIGNATURES = (
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
    "1.2.840.113549.1.1.10",
    "1.2.840.10045.4.3.2",
    "1.2.840.10045.4.3.3",
    "1.2.840.10045.4.3.4",
    "1.3.101.112",
    "1.3.101.113",
)

_ALLOWED_EC_CURVES = (
    "1.2.840.10045.3.1.7",
    "1.3.132.0.34",
    "1.3.132.0.35",
)


def _tuple_of_strings(value: object, name: str) -> Tuple[str, ...]:
    if value is None:
        return tuple()
    if isinstance(value, str) or not isinstance(value, (tuple, list, set, frozenset)):
        raise PemCageError(ERROR["INVALID_POLICY"], name + " must be a collection of strings")
    output = []
    for item in value:
        if type(item) is not str or not item:
            raise PemCageError(ERROR["INVALID_POLICY"], name + " must contain only non-empty strings")
        output.append(item)
    return tuple(dict.fromkeys(output))


@harden_frozen_dataclass
@dataclass(frozen=True)
class PemPolicy:
    """Immutable resource, parsing, cryptographic, and chain validation policy."""
    __slots__ = ("__weakref__",)

    max_bytes: int = 1024 * 1024
    max_blocks: int = 16
    max_block_bytes: int = 256 * 1024
    max_depth: int = 32
    max_nodes: int = 20000
    max_findings: int = 1000
    max_chain_length: int = 8
    reject_private_keys: bool = True
    allow_encrypted_pem: bool = False
    clock_skew_seconds: int = 300
    max_leaf_validity_days: int = 398
    require_san: bool = True
    allow_self_signed: bool = False
    allow_incomplete_chain: bool = False
    allow_wildcards: bool = True
    min_rsa_bits: int = 2048
    max_rsa_bits: int = 8192
    min_rsa_exponent: int = 65537
    allow_dsa: bool = False
    allow_unknown_signature_algorithms: bool = False
    expect_leaf: bool = True
    now: Optional[datetime] = None
    allowed_signature_oids: Tuple[str, ...] = _ALLOWED_SIGNATURES
    allowed_ec_curves: Tuple[str, ...] = _ALLOWED_EC_CURVES

    def __post_init__(self) -> None:
        integer_fields = (
            ("max_bytes", self.max_bytes, 1, 64 * 1024 * 1024),
            ("max_blocks", self.max_blocks, 1, 1024),
            ("max_block_bytes", self.max_block_bytes, 1, 16 * 1024 * 1024),
            ("max_depth", self.max_depth, 1, 512),
            ("max_nodes", self.max_nodes, 1, 1000000),
            ("max_findings", self.max_findings, 0, 100000),
            ("max_chain_length", self.max_chain_length, 1, 64),
            ("clock_skew_seconds", self.clock_skew_seconds, 0, 86400),
            ("max_leaf_validity_days", self.max_leaf_validity_days, 1, 36500),
            ("min_rsa_bits", self.min_rsa_bits, 512, 16384),
            ("max_rsa_bits", self.max_rsa_bits, 1024, 32768),
            ("min_rsa_exponent", self.min_rsa_exponent, 3, 4294967295),
        )
        for name, value, minimum, maximum in integer_fields:
            if type(value) is not int or value < minimum or value > maximum:
                raise PemCageError(
                    ERROR["INVALID_POLICY"],
                    name + " must be an integer between " + str(minimum) + " and " + str(maximum),
                    None,
                    {"field": name},
                )
        boolean_fields = (
            "reject_private_keys",
            "allow_encrypted_pem",
            "require_san",
            "allow_self_signed",
            "allow_incomplete_chain",
            "allow_wildcards",
            "allow_dsa",
            "allow_unknown_signature_algorithms",
            "expect_leaf",
        )
        for name in boolean_fields:
            if type(getattr(self, name)) is not bool:
                raise PemCageError(ERROR["INVALID_POLICY"], name + " must be a boolean", None, {"field": name})
        if self.min_rsa_bits > self.max_rsa_bits:
            raise PemCageError(ERROR["INVALID_POLICY"], "min_rsa_bits cannot exceed max_rsa_bits")
        if self.now is not None:
            if type(self.now) is not datetime:
                raise PemCageError(ERROR["INVALID_POLICY"], "now must be a datetime or None")
            if self.now.tzinfo is None or self.now.utcoffset() is None:
                raise PemCageError(ERROR["INVALID_POLICY"], "now must be timezone aware")
            object.__setattr__(self, "now", self.now.astimezone(timezone.utc))
        object.__setattr__(self, "allowed_signature_oids", _tuple_of_strings(self.allowed_signature_oids, "allowed_signature_oids"))
        object.__setattr__(self, "allowed_ec_curves", _tuple_of_strings(self.allowed_ec_curves, "allowed_ec_curves"))


STRICT_POLICY = PemPolicy()

MTLS_POLICY = PemPolicy(
    max_blocks=4,
    max_chain_length=4,
    require_san=True,
    allow_wildcards=False,
    allow_incomplete_chain=False,
    clock_skew_seconds=60,
)

IDP_POLICY = PemPolicy(
    require_san=False,
    allow_incomplete_chain=True,
    max_chain_length=4,
    clock_skew_seconds=300,
)

CA_POLICY = PemPolicy(
    expect_leaf=False,
    require_san=False,
    allow_self_signed=True,
    max_leaf_validity_days=3650,
    max_chain_length=8,
)

_POLICIES = {
    "strict": STRICT_POLICY,
    "mtls": MTLS_POLICY,
    "idp": IDP_POLICY,
    "ca": CA_POLICY,
}


def get_policy(name: str) -> PemPolicy:
    """Return a named immutable policy preset."""
    if type(name) is not str:
        raise PemCageError(ERROR["INVALID_POLICY"], "policy name must be a string")
    key = name.strip().lower()
    try:
        return _POLICIES[key]
    except KeyError as error:
        raise PemCageError(
            ERROR["INVALID_POLICY"],
            "unknown policy preset",
            None,
            {"name": key, "available": tuple(sorted(_POLICIES))},
        ) from error
