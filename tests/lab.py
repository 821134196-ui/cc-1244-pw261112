"""A simulated deployment environment for exercising the release guard.

Everything is in-process and observable: the "replica" is a dict of endpoints,
the probes read it, and tests can mutate egress/discovery between the staging
pass and promotion to demonstrate exactly the failure this package prevents.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Mapping, Optional

from replica_guard import (
    CONTROL_PROFILE,
    Check,
    CheckKind,
    Identity,
    Placement,
    ProbeResult,
    ProbeTarget,
    plan,
)


def _ok(detail: str = "ok", observed: Optional[Mapping[str, Any]] = None) -> ProbeResult:
    return ProbeResult(healthy=True, detail=detail, observed=observed or {})


def _bad(detail: str) -> ProbeResult:
    return ProbeResult(healthy=False, detail=detail)


@dataclass
class Replica:
    """The synthetic replica.  ``endpoints`` is what probes actually read."""

    identity: Identity
    endpoints: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def endpoint(self, name: str) -> Dict[str, Any]:
        try:
            return self.endpoints[name]
        except KeyError:
            raise RuntimeError(f"endpoint {name!r} unavailable on {self.identity.container_id}")


@dataclass
class Lab:
    """One staged and one live placement over the same physical replica."""

    replica: Replica
    staged: Placement
    live: Placement
    version: str = "2026.11.3"

    def staged_config(self, extra: Optional[Mapping[str, Any]] = None) -> dict:
        config = {
            "port_mapping": {"host": self.staged.host, "container_port": self.staged.port},
            "egress_proxy": {"url": self.staged.egress_proxy},
            "service_discovery": {"domain": self.staged.discovery_domain},
            "app": {"version": self.version, "replica_class": "release-copy"},
        }
        if extra:
            _deep_update(config, extra)
        return config

    def live_config(self, extra: Optional[Mapping[str, Any]] = None) -> dict:
        config = self.staged_config(extra)
        return plan(self.staged, self.live).live_config(config)

    # -- probe shims -------------------------------------------------------

    def health_probe(self) -> ProbeResult:
        return _ok("listen socket accepting")

    def egress_probe(self, target: ProbeTarget) -> ProbeResult:
        egress = self.replica.endpoint("egress")
        # Two independent facts: the replica must be *configured* for the proxy
        # the placement says, and that proxy must actually be reachable.  A
        # probe that only dials the placement's proxy would pass while the
        # replica still talks to the staging proxy (or vice versa).
        if egress["configured_url"] != target.host:
            return _bad(
                f"replica egress is configured for {egress['configured_url']!r}, "
                f"placement expects {target.host!r}"
            )
        state = egress["proxies"].get(target.host, "unknown")
        if state != "reachable":
            return _bad(f"egress proxy {target.host} not reachable ({state})")
        return _ok(f"egress {target.host} reachable")

    def discovery_probe(self, target: ProbeTarget) -> ProbeResult:
        discovery = self.replica.endpoint("discovery")
        if discovery["registered_domain"] != target.host:
            return _bad(
                f"replica registered under {discovery['registered_domain']!r}, "
                f"expected {target.host!r}"
            )
        if not discovery["resolvable"]:
            return _bad(f"domain {target.host!r} does not resolve")
        return _ok(f"domain {target.host} -> {discovery['address']}")

    def identity_probe(self, target: ProbeTarget,
                       expected: Optional[Identity] = None) -> ProbeResult:
        ident = self.replica.endpoint("identity")
        expected = expected or self.replica.identity
        if ident["container_id"] != expected.container_id:
            return _bad(
                f"probed container {ident['container_id']} is not "
                f"{expected.container_id}"
            )
        if ident["image_digest"] != expected.image_digest:
            return _bad(
                f"container {ident['container_id']} runs image "
                f"{ident['image_digest'][:19]}, expected {expected.image_digest[:19]}"
            )
        return _ok(f"container {ident['container_id']} image {ident['image_digest'][:19]}")

    def version_probe(self, target: ProbeTarget) -> ProbeResult:
        ident = self.replica.endpoint("identity")
        if ident["version"] != self.version:
            return _bad(f"running {ident['version']}, expected {self.version}")
        return _ok(f"version {self.version}")

    # -- the check set -----------------------------------------------------

    def checks(self, placement: Placement,
               identity: Optional[Identity] = None) -> list[Check]:
        """All release checks, bound to the given placement's ingress.

        ``identity`` is the container the control plane *claims* is serving.
        The identity probe compares it to the container actually answering, so
        a claim about the wrong container fails the check even when the process
        is healthy.
        """
        profile = placement.profile
        expected = identity or self.replica.identity
        return [
            Check(
                name="listen-health",
                kind=CheckKind.HEALTH,
                paths=("port_mapping.host", "port_mapping.container_port"),
                target=ProbeTarget(profile, placement.host, placement.port, "/healthz"),
                probe=lambda _t: self.health_probe(),
                expect=lambda observed: _expect_port(observed),
                # Health is probed through the mapped ingress; it must be re-run
                # when the mapping moves.
                ingress_sensitive=True,
            ),
            Check(
                name="image-identity",
                kind=CheckKind.IDENTITY,
                paths=("app.replica_class",),
                target=ProbeTarget(CONTROL_PROFILE, "orchestrator", 0, "/containers",),
                probe=lambda target: self.identity_probe(target, expected),
                ingress_sensitive=False,
            ),
            Check(
                name="version-conformance",
                kind=CheckKind.VERSION,
                paths=("app.version",),
                target=ProbeTarget(CONTROL_PROFILE, "orchestrator", 0, "/containers",),
                probe=lambda _t: self.version_probe(_t),
                ingress_sensitive=False,
            ),
            Check(
                name="egress-proxy",
                kind=CheckKind.EGRESS,
                paths=("egress_proxy.url",),
                target=ProbeTarget(profile, placement.egress_proxy, 3128, "/status"),
                probe=self.egress_probe,
                expect=lambda observed: _expect_nonempty(observed, "egress_proxy.url"),
                ingress_sensitive=True,
            ),
            Check(
                name="discovery-registration",
                kind=CheckKind.DISCOVERY,
                paths=("service_discovery.domain",),
                target=ProbeTarget(profile, placement.discovery_domain, 53, "/resolve"),
                probe=self.discovery_probe,
                expect=lambda observed: _expect_nonempty(observed, "service_discovery.domain"),
                ingress_sensitive=True,
            ),
        ]


def _expect_port(observed: Mapping[str, Any]) -> Optional[str]:
    port = observed.get("port_mapping.container_port")
    host = observed.get("port_mapping.host")
    if not isinstance(port, int) or not (0 < port < 65536):
        return f"mapped port {port!r} is not a usable TCP port"
    if not host:
        return f"mapped host {host!r} is empty"
    return None


def _expect_nonempty(observed: Mapping[str, Any], path: str) -> Optional[str]:
    value = observed.get(path)
    if not isinstance(value, str) or not value.strip():
        return f"{path} is empty or not a string: {value!r}"
    return None


def _deep_update(target: Dict[str, Any], patch: Mapping[str, Any]) -> None:
    for key, value in patch.items():
        if isinstance(value, Mapping) and isinstance(target.get(key), dict):
            _deep_update(target[key], value)
        else:
            target[key] = copy.deepcopy(value)


# -- helpers used by tests and demos --------------------------------------


def make_lab(container_id: str = "ctr-7f3a9c01", image_digest: str = "sha256:" + "ab" * 32,
             started_at: float = 1_700_000_000.0, revision: str = "2026.11.3",
             version: str = "2026.11.3") -> Lab:
    identity = Identity(
        container_id=container_id,
        image_digest=image_digest,
        started_at=started_at,
        revision=revision,
    )
    staged = Placement(
        profile="test",
        host="127.0.0.1",
        port=18080,
        egress_proxy="egress.test.internal:3128",
        discovery_domain="replicas.test.internal",
    )
    live = Placement(
        profile="live",
        host="10.40.0.21",
        port=443,
        egress_proxy="egress.prod.internal:3128",
        discovery_domain="replicas.pool.internal",
    )
    replica = Replica(
        identity=identity,
        endpoints={
            "identity": {
                "container_id": container_id,
                "image_digest": image_digest,
                "version": version,
            },
            "egress": {
                "configured_url": staged.egress_proxy,
                "proxies": {staged.egress_proxy: "reachable"},
            },
            "discovery": {
                "registered_domain": staged.discovery_domain,
                "resolvable": True,
                "address": "127.0.0.1",
            },
        },
    )
    return Lab(replica=replica, staged=staged, live=live, version=version)


def promote_egress(replica: Replica, *, url: str, state: str = "reachable") -> None:
    """Rewire the replica's egress to ``url`` and record whether it answers."""
    replica.endpoints["egress"] = {
        "configured_url": url,
        "proxies": {url: state},
    }


def promote_egress_env(replica: Replica, *, url: str, state: str = "reachable") -> None:
    """Change the proxy in the environment *without* the replica picking it up."""
    replica.endpoints["egress"]["proxies"][url] = state


def register_domain(replica: Replica, domain: str, *, resolvable: bool = True,
                    address: str = "10.40.0.21") -> None:
    replica.endpoints["discovery"].update(
        registered_domain=domain, resolvable=resolvable, address=address
    )


def live_identity(identity: Identity, **changes: Any) -> Identity:
    return replace(identity, **changes)
