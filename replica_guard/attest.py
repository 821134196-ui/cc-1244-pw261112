"""Container identity and config attestations.

A pre-flight result is bound to:

* the *physical* replica — container id, image digest, start time — so a
  different container cannot present the same name and inherit the checks;
* the *configuration fingerprint* — so editing config after the last check
  invalidates it;
* the *ingress profile* (test vs. live) — so a pass recorded against the
  isolated test entry point cannot be presented after the mapping has been
  swapped for the production one.

A short-lived attestation additionally records when the replica last reported
its own config; if the replica keeps running past that report we cannot know
what it is doing now, so the attestation expires.  That is deliberately
conservative: silence is not evidence of safety.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .canon import fingerprint


class ChainBreak(Exception):
    """The thing being released is not the thing that was checked."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Identity:
    """Who a container physically is, independent of its scheduling name."""

    container_id: str
    image_digest: str
    started_at: float
    revision: str

    def __post_init__(self) -> None:
        if not self.container_id:
            raise ValueError("container_id is required")
        if not self.image_digest:
            raise ValueError("image_digest is required")

    def key(self) -> str:
        # Revision and start time deliberately included: a restarted container
        # with the same id is not the replica we checked.
        return fingerprint(
            {
                "container_id": self.container_id,
                "image_digest": self.image_digest,
                "started_at": self.started_at,
                "revision": self.revision,
            }
        )

    def same_replica(self, other: "Identity") -> bool:
        return self.key() == other.key()


@dataclass(frozen=True)
class Attestation:
    identity_key: str
    config_hash: str
    profile: str
    issued_at: float
    valid_until: Optional[float]

    @property
    def expired(self) -> bool:
        return self.valid_until is not None and time.time() >= self.valid_until

    def is_live(self, now: Optional[float] = None) -> bool:
        if self.valid_until is None:
            return True
        return (now if now is not None else time.time()) < self.valid_until

    def describe(self) -> str:
        until = "no expiry" if self.valid_until is None else f"until {self.valid_until:.0f}"
        return (
            f"attestation(replica={_short(self.identity_key)}, "
            f"config={_short(self.config_hash)}, profile={self.profile}, {until})"
        )


def _short(value: str) -> str:
    return value.split(":", 1)[-1][:12]


def build_attestation(identity: Identity, config: object, profile: str,
                      valid_for: Optional[float] = None,
                      now: Optional[float] = None) -> Attestation:
    """Mint an attestation for one replica + one config + one ingress profile.

    ``valid_for`` should be the time until the replica is next due to report
    its live config.  ``None`` means no time bound is enforced for this run.
    """
    issued = now if now is not None else time.time()
    valid_until = None if valid_for is None else issued + valid_for
    return Attestation(
        identity_key=identity.key(),
        config_hash=fingerprint(config),
        profile=profile,
        issued_at=issued,
        valid_until=valid_until,
    )


def verify_attestation_against(attestation: Attestation, identity: Identity,
                               config: object, profile: str,
                               now: Optional[float] = None) -> None:
    """Raise :class:`ChainBreak` unless the attestation still describes reality."""
    if attestation.identity_key != identity.key():
        raise ChainBreak(
            "replica identity changed since checks ran: the attestation "
            "belongs to a different container, image or start time"
        )
    if attestation.profile != profile:
        raise ChainBreak(
            f"attestation was issued for profile {attestation.profile!r} but the "
            f"replica is being released on {profile!r}; re-run checks on the target profile"
        )
    current_hash = fingerprint(config)
    if attestation.config_hash != current_hash:
        raise ChainBreak(
            f"config changed since checks ran: checked {_short(attestation.config_hash)}, "
            f"now {_short(current_hash)}"
        )
    if not attestation.is_live(now):
        raise ChainBreak(
            f"attestation expired at {attestation.valid_until:.0f}; the replica has not "
            "reported a matching config recently enough to trust it"
        )


def reissue(attestation: Attestation, identity: Identity, config: object,
            profile: str, valid_for: Optional[float] = None,
            now: Optional[float] = None) -> Attestation:
    """Create a new attestation without touching the old one's verdicts.

    Used only after checks have been re-run for the new profile/config.
    """
    if attestation.identity_key != identity.key():
        raise ChainBreak("cannot re-issue an attestation for a different replica")
    return build_attestation(identity, config, profile, valid_for, now)


__all__ = [
    "Attestation",
    "ChainBreak",
    "Identity",
    "build_attestation",
    "reissue",
    "verify_attestation_against",
]
