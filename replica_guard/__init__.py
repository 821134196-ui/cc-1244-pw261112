"""Release-copy verification for staging replicas before they enter a live pool.

A replica that was started against the isolated test ingress is *not* the same
replica that will serve production: promotion swaps the port mapping, the
egress proxy and the service-discovery domain.  A pre-flight pass only means
anything when every check is bound to the exact configuration and container
identity it was performed against, and when the thing that gets released is
that same physical container.
"""

from .attest import (
    Attestation,
    ChainBreak,
    Identity,
    build_attestation,
    reissue,
    verify_attestation_against,
)
from .canon import fingerprint, preview
from .config import ConfigDelta, Diff, compare_configs, diff, value_at
from .preflight import (
    CONTROL_PROFILE,
    Check,
    CheckFailed,
    CheckKind,
    Evidence,
    PreflightReport,
    PreflightRunner,
    ProbeResult,
    ProbeTarget,
    ReleaseGuard,
    ReplicaKey,
    ReverificationComparison,
    RunnerError,
    Verdict,
    compare_reverification,
    full_reverify,
    reverify,
)
from .rollout import (
    PROMOTION_PATHS,
    STRATEGIES,
    Placement,
    PromotionError,
    PromotionOutcome,
    PromotionPlan,
    execute_plan,
    plan,
    simulate_promotion,
)

__all__ = [
    "Attestation",
    "CONTROL_PROFILE",
    "ChainBreak",
    "Check",
    "CheckFailed",
    "CheckKind",
    "ConfigDelta",
    "Diff",
    "Evidence",
    "Identity",
    "PROMOTION_PATHS",
    "STRATEGIES",
    "Placement",
    "PreflightReport",
    "PreflightRunner",
    "ProbeResult",
    "ProbeTarget",
    "PromotionError",
    "PromotionOutcome",
    "PromotionPlan",
    "ReleaseGuard",
    "ReplicaKey",
    "ReverificationComparison",
    "RunnerError",
    "Verdict",
    "build_attestation",
    "compare_configs",
    "compare_reverification",
    "diff",
    "execute_plan",
    "fingerprint",
    "full_reverify",
    "plan",
    "preview",
    "reissue",
    "reverify",
    "simulate_promotion",
    "value_at",
    "verify_attestation_against",
]
