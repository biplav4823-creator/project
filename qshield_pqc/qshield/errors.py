class QShieldError(Exception):
    """Base class for expected QShield failures."""


class FormatError(QShieldError):
    """An input file is malformed, unsupported, or truncated."""


class IntegrityError(QShieldError):
    """Cryptographic authentication or signature verification failed."""


class TrustError(QShieldError):
    """A cryptographic key did not match the expected trusted identity."""


class BackendError(QShieldError):
    """A required cryptographic primitive is unavailable."""
