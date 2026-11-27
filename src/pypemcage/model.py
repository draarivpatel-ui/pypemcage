"""Immutable public result model for pypemcage."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple

from ._immutable import harden_frozen_dataclass


def freeze_value(value: Any, depth: int = 0, active: Optional[set] = None) -> Any:
    """Recursively freeze containers without retaining mutable cycles or leaks."""
    if depth > 40:
        return "<truncated>"
    if active is None:
        active = set()
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        identity = id(value)
        if identity in active:
            return "<cycle>"
        active.add(identity)
        try:
            if isinstance(value, Mapping):
                return MappingProxyType({key: freeze_value(item, depth + 1, active) for key, item in value.items()})
            if isinstance(value, (list, tuple)):
                return tuple(freeze_value(item, depth + 1, active) for item in value)
            return frozenset(freeze_value(item, depth + 1, active) for item in value)
        finally:
            active.discard(identity)
    return value


def plain_value(value: Any) -> Any:
    """Convert frozen public containers back to plain JSON compatible values."""
    if isinstance(value, Mapping):
        return {str(key): plain_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [plain_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((plain_value(item) for item in value), key=repr)
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, datetime):
        return value.isoformat()
    return value


@harden_frozen_dataclass
@dataclass(frozen=True)
class PemCageFinding:
    """One machine readable security or structural finding."""
    __slots__ = ("__weakref__",)

    code: str
    message: str
    severity: str = "high"
    offset: Optional[int] = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", freeze_value(dict(self.details)))

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.offset is not None:
            output["offset"] = self.offset
        if self.details:
            output["details"] = plain_value(self.details)
        return output


@harden_frozen_dataclass
@dataclass(frozen=True)
class PemBlock:
    """One validated PEM block."""
    __slots__ = ("__weakref__",)

    label: str
    der: bytes
    start_offset: int
    end_offset: int
    start_line: int
    end_line: int
    headers: Tuple[Tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "der", bytes(self.der))
        object.__setattr__(self, "headers", tuple(tuple(item) for item in self.headers))

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "der_sha256": self.sha256,
            "der_bytes": len(self.der),
            "start_offset": self.start_offset,
            "end_offset": self.end_offset,
            "start_line": self.start_line,
            "end_line": self.end_line,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class PemParseResult:
    """Validated PEM parse output."""
    __slots__ = ("__weakref__",)

    blocks: Tuple[PemBlock, ...]
    input_bytes: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "blocks", tuple(self.blocks))

    def __iter__(self) -> Iterator[PemBlock]:
        return iter(self.blocks)

    def __len__(self) -> int:
        return len(self.blocks)

    def __getitem__(self, index: int) -> PemBlock:
        return self.blocks[index]

    def to_dict(self) -> Dict[str, Any]:
        return {"input_bytes": self.input_bytes, "blocks": [block.to_dict() for block in self.blocks]}


@harden_frozen_dataclass
@dataclass(frozen=True)
class PemAuditReport:
    """Non mutating PEM firewall report."""
    __slots__ = ("__weakref__",)

    safe: bool
    findings: Tuple[PemCageFinding, ...] = field(default_factory=tuple)
    blocks: Tuple[PemBlock, ...] = field(default_factory=tuple)
    input_bytes: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "blocks", tuple(self.blocks))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "input_bytes": self.input_bytes,
            "findings": [finding.to_dict() for finding in self.findings],
            "blocks": [block.to_dict() for block in self.blocks],
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class DerNode:
    """One immutable ASN.1 DER TLV node."""
    __slots__ = ("__weakref__",)

    tag_class: int
    constructed: bool
    tag_number: int
    offset: int
    header_length: int
    content_offset: int
    content_length: int
    end: int
    depth: int
    buffer: bytes = field(default=b"", repr=False, compare=False)
    children: Tuple["DerNode", ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "buffer", bytes(self.buffer))
        object.__setattr__(self, "children", tuple(self.children))

    @property
    def content(self) -> bytes:
        return self.buffer[self.content_offset:self.end]

    @property
    def universal(self) -> bool:
        return self.tag_class == 0

    @property
    def context_specific(self) -> bool:
        return self.tag_class == 2

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tag_class": self.tag_class,
            "constructed": self.constructed,
            "tag_number": self.tag_number,
            "offset": self.offset,
            "content_length": self.content_length,
            "depth": self.depth,
            "children": len(self.children),
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class DerParseResult:
    """Validated DER parse output."""
    __slots__ = ("__weakref__",)

    root: DerNode
    node_count: int
    max_depth_observed: int
    input_bytes: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root": self.root.to_dict(),
            "node_count": self.node_count,
            "max_depth_observed": self.max_depth_observed,
            "input_bytes": self.input_bytes,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class DerAuditReport:
    """Non mutating DER firewall report."""
    __slots__ = ("__weakref__",)

    safe: bool
    findings: Tuple[PemCageFinding, ...] = field(default_factory=tuple)
    root: Optional[DerNode] = None
    node_count: int = 0
    max_depth_observed: int = 0
    input_bytes: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "input_bytes": self.input_bytes,
            "node_count": self.node_count,
            "max_depth_observed": self.max_depth_observed,
            "findings": [finding.to_dict() for finding in self.findings],
            "root": self.root.to_dict() if self.root is not None else None,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class CertificateExtension:
    """One decoded X.509 extension."""
    __slots__ = ("__weakref__",)

    oid: str
    critical: bool
    value: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", bytes(self.value))

    def to_dict(self) -> Dict[str, Any]:
        return {"oid": self.oid, "critical": self.critical, "value_bytes": len(self.value)}


@harden_frozen_dataclass
@dataclass(frozen=True)
class CertificateInfo:
    """Structural public information decoded from an X.509 certificate."""
    __slots__ = ("__weakref__",)

    version: int
    serial_number: int
    signature_algorithm_oid: str
    signature_algorithm_name: str
    issuer_der: bytes
    subject_der: bytes
    not_before: datetime
    not_after: datetime
    public_key_algorithm_oid: str
    public_key_algorithm_name: str
    public_key_bits: int
    public_key_exponent: Optional[int]
    ec_curve_oid: Optional[str]
    is_ca: bool
    path_length: Optional[int]
    basic_constraints_present: bool
    basic_constraints_critical: bool
    key_usage_present: bool
    key_usage_critical: bool
    key_usage: Tuple[str, ...]
    extended_key_usage_present: bool
    extended_key_usage_critical: bool
    extended_key_usage: Tuple[str, ...]
    extensions: Tuple[CertificateExtension, ...]
    san_dns: Tuple[str, ...]
    san_ips: Tuple[str, ...]
    fingerprint_sha256: str
    der_bytes: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer_der", bytes(self.issuer_der))
        object.__setattr__(self, "subject_der", bytes(self.subject_der))
        object.__setattr__(self, "key_usage", tuple(self.key_usage))
        object.__setattr__(self, "extended_key_usage", tuple(self.extended_key_usage))
        object.__setattr__(self, "extensions", tuple(self.extensions))
        object.__setattr__(self, "san_dns", tuple(self.san_dns))
        object.__setattr__(self, "san_ips", tuple(self.san_ips))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "serial_number": str(self.serial_number),
            "signature_algorithm_oid": self.signature_algorithm_oid,
            "signature_algorithm_name": self.signature_algorithm_name,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "public_key_algorithm_oid": self.public_key_algorithm_oid,
            "public_key_algorithm_name": self.public_key_algorithm_name,
            "public_key_bits": self.public_key_bits,
            "public_key_exponent": self.public_key_exponent,
            "ec_curve_oid": self.ec_curve_oid,
            "is_ca": self.is_ca,
            "path_length": self.path_length,
            "basic_constraints_present": self.basic_constraints_present,
            "basic_constraints_critical": self.basic_constraints_critical,
            "key_usage_present": self.key_usage_present,
            "key_usage_critical": self.key_usage_critical,
            "key_usage": list(self.key_usage),
            "extended_key_usage_present": self.extended_key_usage_present,
            "extended_key_usage_critical": self.extended_key_usage_critical,
            "extended_key_usage": list(self.extended_key_usage),
            "extensions": [extension.to_dict() for extension in self.extensions],
            "san_dns": list(self.san_dns),
            "san_ips": list(self.san_ips),
            "fingerprint_sha256": self.fingerprint_sha256,
            "der_bytes": self.der_bytes,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class CertificateAuditReport:
    """Non mutating X.509 certificate audit report."""
    __slots__ = ("__weakref__",)

    safe: bool
    findings: Tuple[PemCageFinding, ...] = field(default_factory=tuple)
    certificate: Optional[CertificateInfo] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "certificate": self.certificate.to_dict() if self.certificate is not None else None,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class ChainAuditReport:
    """Non mutating X.509 chain audit report."""
    __slots__ = ("__weakref__",)

    safe: bool
    findings: Tuple[PemCageFinding, ...] = field(default_factory=tuple)
    certificates: Tuple[CertificateInfo, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "certificates", tuple(self.certificates))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "certificates": [certificate.to_dict() for certificate in self.certificates],
        }
