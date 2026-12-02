"""Promotion plans: the concrete swap of port mapping, egress and discovery.

A plan is data, so it can be rendered, diffed and simulated before anything
moves.  It encodes the production rewrite and the re-verification strategy
(full vs. selective) so the same object can be executed by a test and by the
release tooling.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence, Tuple

from .attest import Attestation, ChainBreak, Identity
from .config import diff
from .preflight import (
    Check,
    PreflightReport,
    ReleaseGuard,
    ReplicaKey,
    ReverificationComparison,
    RunnerError,
    compare_reverification,
    full_reverify,
    reverify,
)


class PromotionError(Exception):
    """Promotion refused for a reason other than an attestation chain break."""


@dataclass(frozen=True)
class Placement:
    """Where a replica sits and how it reaches the outside world."""

    profile: str
    host: str
    port: int
    egress_proxy: str
    discovery_domain: str

    def __post_init__(self) -> None:
        if not self.profile:
            raise ValueError("placement profile is required")
        if not (0 < self.port < 65536):
            raise ValueError(f"invalid port {self.port}")

    def render(self) -> str:
        return (f"{self.profile}: {self.host}:{self.port} "
                f"egress={self.egress_proxy} domain={self.discovery_domain}")


# The only config leaves promotion may rewrite.  Anything else appearing in a
# plan's diff means the plan is doing more than a placement swap.
PROMOTION_PATHS: Tuple[str, ...] = (
    "port_mapping.container_port",
    "port_mapping.host",
    "egress_proxy.url",
    "service_discovery.domain",
)

STRATEGIES = ("full", "selective")


@dataclass(frozen=True)
class PromotionPlan:
    staged: Placement
    live: Placement
    strategy: str = "full"

    def __post_init__(self) -> None:
        if self.strategy not in STRATEGIES:
            raise ValueError(f"strategy must be one of {STRATEGIES}, got {self.strategy!r}")
        if self.staged.profile == self.live.profile:
            raise ValueError(
                "staged and live placements share a profile; promotion must move "
                "the replica onto a different ingress"
            )

    def staged_config(self, base: Mapping[str, Any]) -> dict:
        return _place(base, self.staged)

    def live_config(self, base: Mapping[str, Any]) -> dict:
        return _place(base, self.live)

    def render(self, base: Mapping[str, Any]) -> str:
        from .config import diff as _diff

        changes = _diff(self.staged_config(base), self.live_config(base))
        return "\n".join([
            f"promotion plan ({self.strategy} re-verification)",
            f"  {self.staged.render()}",
            f"  -> {self.live.render()}",
            changes.render(),
        ])


def _under_allowlist(path: str) -> bool:
    """True only for a changed leaf strictly under one of PROMOTION_PATHS.

    A whole-subtree change (``egress_proxy``) is not allowed: it could hide
    additions next to the field the plan is supposed to swap.
    """
    for allowed in PROMOTION_PATHS:
        if path == allowed or path.startswith(allowed + "."):
            return True
    return False


def plan(staged: Placement, live: Placement, strategy: str = "full") -> PromotionPlan:
    return PromotionPlan(staged=staged, live=live, strategy=strategy)


def _place(base: Mapping[str, Any], placement: Placement) -> dict:
    out = copy.deepcopy(dict(base))
    out.setdefault("port_mapping", {})
    out.setdefault("egress_proxy", {})
    out.setdefault("service_discovery", {})
    out["port_mapping"]["host"] = placement.host
    out["port_mapping"]["container_port"] = placement.port
    out["egress_proxy"]["url"] = placement.egress_proxy
    out["service_discovery"]["domain"] = placement.discovery_domain
    return out


@dataclass
class PromotionOutcome:
    """What happened when a plan was executed."""

    plan: PromotionPlan
    report: PreflightReport
    attestation: Optional[Attestation]
    comparison: Optional[ReverificationComparison] = None
    blocked_reason: str = ""

    @property
    def released(self) -> bool:
        return self.attestation is not None and not self.blocked_reason

    def render(self) -> str:
        if not self.released:
            return f"BLOCKED: {self.blocked_reason}"
        head = "RELEASED (selective re-verification)" if self.strategy_selective \
            else "RELEASED (full re-verification)"
        if self.comparison is not None:
            return head + "\n" + self.comparison.render()
        return head

    @property
    def strategy_selective(self) -> bool:
        return self.plan.strategy == "selective"


def execute_plan(plan: PromotionPlan, staged_report: PreflightReport,
                 live_identity: Identity, checks: Sequence[Check], *,
                 base_config: Optional[Mapping[str, Any]] = None,
                 max_evidence_age: Optional[float] = None,
                 valid_for: Optional[float] = None,
                 now: Optional[float] = None) -> PromotionOutcome:
    """Move a verified staged replica onto the live placement.

    The staged report's attestation authorises the *staged* config only.  We
    re-verify against the live config and live ingress, re-attest, and only
    then check that the physical container is still the one we checked.
    """
    base = dict(base_config) if base_config is not None else dict(staged_report.config)
    live_config = plan.live_config(base)

    # The promotion rewrite is a placement swap.  Anything else that differs
    # from the staged config is drift this plan did not author, and must be
    # rejected before a probe or a reused verdict can launder it through.
    drift = diff(staged_report.config, live_config)
    unexpected = tuple(
        path for path in drift.paths if not _under_allowlist(path)
    )
    if unexpected:
        return PromotionOutcome(
            plan=plan, report=staged_report, attestation=None,
            comparison=None,
            blocked_reason=("config differs from the verified staged config at "
                            "paths outside the promotion allow-list: "
                            + ", ".join(unexpected)),
        )

    comparison: Optional[ReverificationComparison] = None
    blocked = ""
    report: Optional[PreflightReport] = None

    if plan.strategy == "full":
        report = full_reverify(live_identity, live_config, plan.live.profile, checks,
                               valid_for=valid_for, now=now)
        comparison = compare_reverification(staged_report, live_config,
                                            plan.live.profile, checks=checks,
                                            max_evidence_age=max_evidence_age, now=now)
    else:
        try:
            report = reverify(staged_report, live_identity, live_config,
                              plan.live.profile, checks,
                              max_evidence_age=max_evidence_age,
                              valid_for=valid_for, now=now)
            comparison = compare_reverification(staged_report, live_config,
                                                plan.live.profile, checks=checks,
                                                max_evidence_age=max_evidence_age, now=now)
        except RunnerError as exc:
            blocked = str(exc)

    if blocked:
        return PromotionOutcome(plan=plan, report=staged_report, attestation=None,
                                comparison=comparison, blocked_reason=blocked)

    assert report is not None
    if not report.verdicts_passed:
        failures = "; ".join(f"{v.name}: {v.detail}" for v in report.failed)
        return PromotionOutcome(plan=plan, report=report, attestation=None,
                                comparison=comparison,
                                blocked_reason=f"re-verification failed: {failures}")

    guard = ReleaseGuard(report)
    live = ReplicaKey(identity=live_identity, config=live_config,
                      profile=plan.live.profile)
    try:
        attestation = guard.require_release(live, now=now)
    except ChainBreak as exc:
        return PromotionOutcome(plan=plan, report=report, attestation=None,
                                comparison=comparison, blocked_reason=str(exc.reason))

    return PromotionOutcome(plan=plan, report=report, attestation=attestation,
                            comparison=comparison)


def simulate_promotion(plan: PromotionPlan, staged_report: PreflightReport,
                       live_identity: Identity, checks: Sequence[Check], *,
                       base_config: Optional[Mapping[str, Any]] = None,
                       max_evidence_age: Optional[float] = None,
                       now: Optional[float] = None) -> str:
    """Render the decision without applying anything."""
    outcome = execute_plan(plan, staged_report, live_identity, checks,
                           base_config=base_config,
                           max_evidence_age=max_evidence_age, now=now)
    return outcome.render()


__all__ = [
    "PROMOTION_PATHS",
    "STRATEGIES",
    "Placement",
    "PromotionError",
    "PromotionOutcome",
    "PromotionPlan",
    "execute_plan",
    "plan",
    "simulate_promotion",
]
