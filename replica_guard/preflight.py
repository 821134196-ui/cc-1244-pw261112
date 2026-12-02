"""Pre-flight checks bound to config paths, replica identity and ingress profile.

A check's pass is only ever evidence for the exact leaves in ``paths``, the
exact container in ``identity_key``, and the exact ingress in ``target``.
Everything below exists to keep those three bindings from being quietly lost.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping, Optional, Sequence, Tuple

from .attest import (
    Attestation,
    ChainBreak,
    Identity,
    build_attestation,
    verify_attestation_against,
)
from .canon import fingerprint
from .config import Diff, value_at

CONTROL_PROFILE = "control"
"""Pseudo-profile for checks that read the orchestrator, not the ingress."""


class CheckKind(str, Enum):
    HEALTH = "health"
    READINESS = "readiness"
    IDENTITY = "identity"
    VERSION = "version"
    EGRESS = "egress"
    DISCOVERY = "discovery"
    POLICY = "policy"
    DEPENDENCIES = "dependencies"


class CheckFailed(Exception):
    """A check ran and its expectation was not met."""


class RunnerError(Exception):
    """A check could not be executed, or the requested run would be dishonest."""


@dataclass(frozen=True)
class ProbeTarget:
    """Concrete endpoint a check talks to.

    ``profile`` is part of the evidence: a pass recorded through ``test`` is
    not a pass through ``live``, even if both reach the same process today.
    """

    profile: str
    host: str
    port: int
    path: str = "/"

    def url(self) -> str:
        return f"{self.profile}://{self.host}:{self.port}{self.path}"


@dataclass(frozen=True)
class ProbeResult:
    healthy: bool
    detail: str = ""
    observed: Mapping[str, Any] = field(default_factory=dict)


ProbeFn = Callable[[ProbeTarget], ProbeResult]


@dataclass(frozen=True)
class Evidence:
    """The full binding under which one verdict was produced."""

    config_hash: str
    identity_key: str
    profile: str
    observed: Mapping[str, Any]
    target_url: str
    at: float

    def describe(self) -> str:
        ic = self.identity_key.split(":", 1)[-1][:10]
        ch = self.config_hash.split(":", 1)[-1][:10]
        return f"{self.profile}@{self.target_url} replica={ic} config={ch}"


@dataclass
class Check:
    name: str
    kind: CheckKind
    paths: Tuple[str, ...]
    target: ProbeTarget
    probe: ProbeFn
    expect: Optional[Callable[[Mapping[str, Any]], Optional[str]]] = None
    """Validate observed config values; return a reason to reject, else ``None``.

    Receives only the values at ``paths``, so a check cannot silently depend on
    config it did not declare.
    """
    ingress_sensitive: bool = True
    """False means the verdict does not depend on which ingress is mapped.

    Those are the only verdicts eligible for reuse when the ingress profile
    changes; everything else must be re-run through the new mapping.
    """
    last: Optional[Evidence] = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("check name is required")
        if not self.paths:
            raise ValueError(f"check {self.name!r} must bind at least one config path")
        if not self.ingress_sensitive and self.target.profile != CONTROL_PROFILE:
            raise ValueError(
                f"check {self.name!r} is not ingress-sensitive but targets "
                f"{self.target.profile!r}, not {CONTROL_PROFILE!r}"
            )
        if self.ingress_sensitive and self.target.profile == CONTROL_PROFILE:
            raise ValueError(
                f"ingress-sensitive check {self.name!r} cannot target the control plane"
            )

    def bind(self, config: Mapping[str, Any], identity: Identity,
             now: Optional[float] = None) -> Evidence:
        try:
            observed = {path: value_at(config, path) for path in self.paths}
        except KeyError as exc:
            raise CheckFailed(
                f"config is missing bound path {exc.args[0]!r}; the check cannot "
                "be satisfied by absence"
            ) from exc
        return Evidence(
            config_hash=fingerprint(config),
            identity_key=identity.key(),
            profile=self.target.profile,
            observed=observed,
            target_url=self.target.url(),
            at=now if now is not None else time.time(),
        )


@dataclass(frozen=True)
class Verdict:
    name: str
    kind: CheckKind
    paths: Tuple[str, ...]
    ingress_sensitive: bool
    passed: bool
    detail: str
    target_url: str
    at: float

    def describe(self) -> str:
        mark = "ok" if self.passed else "FAIL"
        return f"[{mark}] {self.name} ({self.kind.value}) via {self.target_url}: {self.detail}"


@dataclass
class PreflightReport:
    replica: Identity
    profile: str
    config_hash: str
    ran_at: float
    attestation: Optional[Attestation]
    verdicts: Tuple[Verdict, ...] = ()
    config: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def verdicts_passed(self) -> bool:
        return bool(self.verdicts) and all(v.passed for v in self.verdicts)

    @property
    def passed(self) -> bool:
        return self.verdicts_passed and self.attestation is not None

    @property
    def failed(self) -> Tuple[Verdict, ...]:
        return tuple(v for v in self.verdicts if not v.passed)

    def describe(self) -> str:
        head = (
            f"preflight {self.profile} replica={self.replica.container_id[:12]} "
            f"config={self.config_hash.split(':')[-1][:12]} -> "
            f"{'PASS' if self.passed else 'FAIL'}"
        )
        return "\n".join([head] + [f"  {v.describe()}" for v in self.verdicts])


def _evaluate(check: Check, evidence: Evidence) -> Verdict:
    try:
        if check.expect is not None:
            reason = check.expect(evidence.observed)
            if reason:
                raise CheckFailed(reason)
        result = check.probe(check.target)
    except CheckFailed as exc:
        return Verdict(check.name, check.kind, check.paths, check.ingress_sensitive,
                       False, str(exc), evidence.target_url, evidence.at)
    except Exception as exc:  # a probe that throws is not a pass
        return Verdict(check.name, check.kind, check.paths, check.ingress_sensitive,
                       False, f"probe error: {exc}", evidence.target_url, evidence.at)
    if not result.healthy:
        return Verdict(check.name, check.kind, check.paths, check.ingress_sensitive,
                       False, result.detail or "probe reported unhealthy",
                       evidence.target_url, evidence.at)
    return Verdict(check.name, check.kind, check.paths, check.ingress_sensitive,
                   True, result.detail or "ok", evidence.target_url, evidence.at)


class PreflightRunner:
    """Run checks and mint an attestation only on a fully-bound pass."""

    def run(self, identity: Identity, config: Mapping[str, Any], profile: str,
            checks: Sequence[Check], *, valid_for: Optional[float] = None,
            now: Optional[float] = None) -> PreflightReport:
        self._validate(checks, profile)
        verdicts = []
        for check in checks:
            try:
                evidence = check.bind(config, identity, now=now)
            except CheckFailed as exc:
                # A check whose bound path vanished cannot be bound at all; it
                # fails rather than silently not running.
                evidence = Evidence(
                    config_hash=fingerprint(config),
                    identity_key=identity.key(),
                    profile=check.target.profile,
                    observed={},
                    target_url=check.target.url(),
                    at=now if now is not None else time.time(),
                )
                check.last = evidence
                verdicts.append(Verdict(
                    check.name, check.kind, check.paths, check.ingress_sensitive,
                    False, str(exc), evidence.target_url, evidence.at,
                ))
                continue
            check.last = evidence
            verdicts.append(_evaluate(check, evidence))

        report = PreflightReport(
            replica=identity,
            profile=profile,
            config_hash=fingerprint(config),
            ran_at=now if now is not None else time.time(),
            attestation=None,
            verdicts=tuple(verdicts),
            config=copy.deepcopy(dict(config)),
        )
        if report.verdicts_passed:
            report.attestation = build_attestation(
                identity, config, profile, valid_for=valid_for, now=now
            )
        return report

    @staticmethod
    def _validate(checks: Sequence[Check], profile: str) -> None:
        if not checks:
            raise RunnerError("no checks supplied; an empty pre-flight is not a pass")
        names = [check.name for check in checks]
        if len(set(names)) != len(names):
            raise RunnerError("duplicate check names in pre-flight")
        for check in checks:
            expected = profile if check.ingress_sensitive else CONTROL_PROFILE
            if check.target.profile != expected:
                raise RunnerError(
                    f"check {check.name!r} targets profile {check.target.profile!r} "
                    f"but this run is {profile!r}; a verdict may not cross ingress profiles"
                )


@dataclass(frozen=True)
class ReplicaKey:
    """The replica we believe we checked, plus the config/profile we expect live."""

    identity: Identity
    config: Mapping[str, Any]
    profile: str

    @property
    def config_hash(self) -> str:
        return fingerprint(self.config)


class ReleaseGuard:
    """Scope release to exactly the attested replica, config and profile."""

    def __init__(self, report: PreflightReport):
        self.report = report

    def require_release(self, live: ReplicaKey, now: Optional[float] = None) -> Attestation:
        if self.report.attestation is None:
            raise ChainBreak("pre-flight did not pass; there is no attestation to release")
        verify_attestation_against(
            self.report.attestation, live.identity, live.config, live.profile, now=now
        )
        return self.report.attestation


# ---------------------------------------------------------------------------
# full vs. selective re-verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReverificationComparison:
    diff: Diff
    profile_changed: bool
    affected: Tuple[Verdict, ...]
    unaffected: Tuple[Verdict, ...]
    uncovered: Tuple[str, ...]
    stale: Tuple[Verdict, ...]
    sufficient: bool
    reason: str

    @property
    def affected_names(self) -> Tuple[str, ...]:
        return tuple(v.name for v in self.affected)

    @property
    def unaffected_names(self) -> Tuple[str, ...]:
        return tuple(v.name for v in self.unaffected)

    def render(self) -> str:
        lines = [self.diff.render()]
        if self.profile_changed:
            lines.append("  ingress profile changed: every ingress-sensitive check re-runs")
        lines.append(f"  re-run ({len(self.affected)}): {', '.join(self.affected_names) or '-'}")
        lines.append(f"  reuse ({len(self.unaffected)}): {', '.join(self.unaffected_names) or '-'}")
        if self.uncovered:
            lines.append(f"  UNBOUND changed paths: {', '.join(self.uncovered)}")
        if self.stale:
            lines.append(
                f"  stale verdicts: {', '.join(v.name for v in self.stale)}"
            )
        lines.append(f"  selective sufficient: {self.sufficient} — {self.reason}")
        return "\n".join(lines)


def _covers(binding: str, changed: str) -> bool:
    """Does one path affect the other?

    Either direction matters: a check bound to ``egress_proxy`` is affected by a
    change to ``egress_proxy.url``, and a check bound to ``app.version`` is
    affected when a whole ``app`` subtree is replaced.
    """
    return (
        changed == binding
        or changed.startswith(binding + ".")
        or binding.startswith(changed + ".")
    )


def _covered_by_supplied_checks(report: PreflightReport, checks: Sequence[Check],
                                changed: Sequence[str]) -> Tuple[str, ...]:
    """Changed leaves bound by no supplied check — nobody would look at them."""
    bindings = {path for check in checks for path in check.paths}
    return tuple(path for path in changed if not any(
        _covers(binding, path) for binding in bindings
    ))


def compare_reverification(report: PreflightReport, after: Mapping[str, Any],
                           profile: Optional[str] = None, *,
                           checks: Optional[Sequence[Check]] = None,
                           max_evidence_age: Optional[float] = None,
                           now: Optional[float] = None) -> ReverificationComparison:
    """Work out what must be re-checked after a config/ingress change.

    Reuse is denied when any changed leaf is bound by no check (a selective
    re-run would release config nobody looked at) or when the evidence being
    reused is older than the caller is willing to trust.

    ``checks`` is the set to be supplied for the re-run.  When omitted, the
    report's own bindings are used for the coverage test; passing the actual
    re-run set is stricter, because the report may bind a path through a check
    that has since been deleted.
    """
    from .config import diff as _diff

    current = now if now is not None else time.time()
    if report.config_hash != fingerprint(report.config):
        raise RunnerError(
            "report config does not match its recorded hash; refusing to reason "
            "about selective reuse"
        )

    delta = _diff(report.config, after, report.config_hash, fingerprint(after))
    changed = delta.paths
    profile_changed = profile is not None and profile != report.profile

    report_bindings = {path for verdict in report.verdicts for path in verdict.paths}
    uncovered = tuple(path for path in changed if not any(
        _covers(binding, path) for binding in report_bindings
    ))
    if checks is not None:
        uncovered = _covered_by_supplied_checks(report, checks, changed)

    stale = tuple(
        verdict for verdict in report.verdicts
        if max_evidence_age is not None and current - verdict.at > max_evidence_age
    )
    stale_names = {v.name for v in stale}

    affected, unaffected = [], []
    for verdict in report.verdicts:
        touched = any(_covers(path, changed_path) for path in verdict.paths
                      for changed_path in changed)
        if touched or (profile_changed and verdict.ingress_sensitive) \
                or verdict.name in stale_names:
            affected.append(verdict)
        else:
            unaffected.append(verdict)

    if uncovered:
        sufficient = False
        reason = ("changed paths are not bound by any check; a selective re-run "
                  "would leave them unverified")
    elif not unaffected:
        sufficient = True
        reason = "nothing is reusable, so this is already a full re-run"
    else:
        sufficient = True
        reason = "every changed path is covered by a check being re-run"

    if not delta.changed and not profile_changed and not stale:
        reason = "config, profile and evidence age all unchanged"

    return ReverificationComparison(
        diff=delta,
        profile_changed=profile_changed,
        affected=tuple(affected),
        unaffected=tuple(unaffected),
        uncovered=uncovered,
        stale=stale,
        sufficient=sufficient,
        reason=reason,
    )


def full_reverify(identity: Identity, config: Mapping[str, Any], profile: str,
                  checks: Sequence[Check], *, valid_for: Optional[float] = None,
                  now: Optional[float] = None) -> PreflightReport:
    """Run every check through the target ingress; no verdict is carried over."""
    return PreflightRunner().run(identity, config, profile, checks,
                                 valid_for=valid_for, now=now)


def _assert_reusable(report: PreflightReport, identity: Identity) -> None:
    """Refuse to carry a verdict onto a replica it was not produced on.

    Config consistency for the reused paths is already guaranteed by
    :func:`compare_reverification` — a verdict that binds a changed path is in
    ``affected`` and therefore re-run.  Identity is the remaining escape hatch:
    the same report must not be re-applied to another container.
    """
    if report.replica.key() != identity.key():
        raise RunnerError(
            "the pre-flight report belongs to a different replica; its verdicts "
            "cannot be reused for this container"
        )


def reverify(report: PreflightReport, identity: Identity, config: Mapping[str, Any],
             profile: str, checks: Sequence[Check], *,
             max_evidence_age: Optional[float] = None,
             valid_for: Optional[float] = None,
             now: Optional[float] = None) -> PreflightReport:
    """Re-run only what the change calls into question, then re-attest.

    Raises :class:`RunnerError` when a selective run would be unsound; callers
    must then fall back to :func:`full_reverify`.
    """
    comparison = compare_reverification(
        report, config, profile, checks=checks,
        max_evidence_age=max_evidence_age, now=now
    )
    if not comparison.sufficient:
        raise RunnerError(
            "selective re-verification refused: " + comparison.reason
            + (f" (unbound: {', '.join(comparison.uncovered)})" if comparison.uncovered else "")
        )

    by_name = {check.name: check for check in checks}
    rerun_names = [v.name for v in comparison.affected]
    for name in rerun_names:
        if name not in by_name:
            raise RunnerError(f"check {name!r} must be re-run but was not supplied")

    reused = tuple(
        verdict for verdict in report.verdicts
        if verdict.name not in rerun_names
    )
    _assert_reusable(report, identity)

    rerun_report = PreflightRunner().run(
        identity, config, profile, [by_name[name] for name in rerun_names],
        valid_for=valid_for, now=now,
    )
    if not rerun_report.verdicts_passed:
        return rerun_report

    combined = reused + rerun_report.verdicts
    combined_report = PreflightReport(
        replica=identity,
        profile=profile,
        config_hash=fingerprint(config),
        ran_at=rerun_report.ran_at,
        attestation=None,
        verdicts=combined,
        config=copy.deepcopy(dict(config)),
    )
    if combined_report.verdicts_passed:
        combined_report.attestation = build_attestation(
            identity, config, profile, valid_for=valid_for, now=now
        )
    return combined_report


__all__ = [
    "CONTROL_PROFILE",
    "Check",
    "CheckFailed",
    "CheckKind",
    "Evidence",
    "PreflightReport",
    "PreflightRunner",
    "ProbeResult",
    "ProbeTarget",
    "ReleaseGuard",
    "ReplicaKey",
    "ReverificationComparison",
    "RunnerError",
    "Verdict",
    "compare_reverification",
    "full_reverify",
    "reverify",
]
