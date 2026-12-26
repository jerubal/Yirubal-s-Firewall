"""Active fingerprinting, vhost replay, and traffic governance (FR-10, FR-12, FR-18)."""

from .fingerprint import WEB_SCHEMES, FingerprintResult, fingerprint_port
from .ratelimit import TrafficGovernor
from .vhost import (
    NormalizedResponse,
    VhostReplayResult,
    compute_dynamic_line_mask,
    is_material_difference,
    normalize_response,
    replay_vhosts_for_port,
)

__all__ = [
    "FingerprintResult",
    "NormalizedResponse",
    "TrafficGovernor",
    "VhostReplayResult",
    "WEB_SCHEMES",
    "compute_dynamic_line_mask",
    "fingerprint_port",
    "is_material_difference",
    "normalize_response",
    "replay_vhosts_for_port",
]
