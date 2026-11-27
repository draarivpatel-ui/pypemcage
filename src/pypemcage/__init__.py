"""Zero dependency PEM, ASN.1 DER, and X.509 security firewall."""
from .der import audit_der, is_safe_der, parse_der, validate_der
from .errors import ERROR_CODES, PYPEMCAGE_ERROR_CODES, PemCageError
from .model import (
    CertificateAuditReport,
    CertificateExtension,
    CertificateInfo,
    ChainAuditReport,
    DerAuditReport,
    DerNode,
    DerParseResult,
    PemAuditReport,
    PemBlock,
    PemCageFinding,
    PemParseResult,
)
from .pem import audit_pem, is_safe_pem, parse_pem, validate_pem
from .policy import CA_POLICY, IDP_POLICY, MTLS_POLICY, STRICT_POLICY, PemPolicy, get_policy
from .x509 import (
    audit_certificate,
    audit_chain,
    is_safe_certificate,
    is_safe_chain,
    validate_certificate,
    validate_chain,
)

__version__ = "1.0.0"

__all__ = (
    "CA_POLICY",
    "ERROR_CODES",
    "IDP_POLICY",
    "MTLS_POLICY",
    "PYPEMCAGE_ERROR_CODES",
    "STRICT_POLICY",
    "CertificateAuditReport",
    "CertificateExtension",
    "CertificateInfo",
    "ChainAuditReport",
    "DerAuditReport",
    "DerNode",
    "DerParseResult",
    "PemAuditReport",
    "PemBlock",
    "PemCageError",
    "PemCageFinding",
    "PemParseResult",
    "PemPolicy",
    "__version__",
    "audit_certificate",
    "audit_chain",
    "audit_der",
    "audit_pem",
    "get_policy",
    "is_safe_certificate",
    "is_safe_chain",
    "is_safe_der",
    "is_safe_pem",
    "parse_der",
    "parse_pem",
    "validate_certificate",
    "validate_chain",
    "validate_der",
    "validate_pem",
)
