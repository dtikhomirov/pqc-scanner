class PQCScannerError(Exception):
    """Base exception for pqc-scanner."""


class ScanError(PQCScannerError):
    """A scan could not be completed."""


class TargetError(PQCScannerError):
    """A target could not be parsed or resolved."""


class CaptureError(PQCScannerError):
    """A packet capture could not be parsed."""
