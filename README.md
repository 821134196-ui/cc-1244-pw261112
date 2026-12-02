# replica_guard — release-copy verification

A pre-launch verifier for release-copy replicas that must move from an isolated
test ingress into a production pool.

The replica that passes staging is **not** the replica that serves production:
promotion swaps its **port mapping**, **egress proxy** and **service-discovery
domain**. A green pre-flight therefore proves nothing on its own, and a replica
that has not been re-checked against its live configuration must never receive
production traffic.

## What it guarantees

| Guarantee | Where it lives |
| --- | --- |
| Every check declares the config leaves it verifies (`paths`) | `preflight.Check` |
| Every verdict records the config hash, container identity and ingress it was produced on | `preflight.Evidence` |
| A pass mints an attestation for exactly one replica + config + profile | `attest.build_attestation` |
| Release re-checks identity, config, profile and freshness | `attest.verify_attestation_against` |
| A staging pass cannot authorise a live release | `tests/...::test_staging_pass_cannot_be_released_on_live_profile` |
| Promotion may rewrite only the placement leaves | `rollout.PROMOTION_PATHS`, `execute_plan` |
| Selective re-verification refuses when a changed leaf is unbound or evidence is stale | `preflight.reverify` |

A healthy process is never sufficient: a probe that throws, a bound path that
has disappeared, an empty check list, or a replica registered under the wrong
domain all produce a failure rather than a pass.

## Concepts

- **Identity** — container id, image digest, start time and revision. A restart
  or rebuild is a different replica even if the name is reused.
- **Config binding** — each verdict is bound to the leaves it observed, not to
  "the config" in general, so only the checks affected by a change need to run
  again.
- **Attestation** — a short-lived token naming the replica key, config hash and
  ingress profile. Optionally expires (`valid_for`), because silence from the
  replica is not evidence of safety.
- **Placement** — ingress profile, host, port, egress proxy and discovery
  domain. Promotion is the rewrite from one placement to another.

## Usage

```python
from replica_guard import PreflightRunner, plan, execute_plan

staged_report = PreflightRunner().run(
    identity, staged_config, "test", checks_for(staged_placement),
    valid_for=600,
)
assert staged_report.passed           # test ingress only — not release approval

result = execute_plan(
    plan(staged_placement, live_placement, strategy="selective"),
    staged_report,
    live_identity,
    checks_for(live_placement),
)
if result.released:
    route_traffic(result.attestation)
else:
    print(result.blocked_reason)
```

`strategy="full"` re-runs every check through the live ingress.
`strategy="selective"` re-runs only checks bound to changed leaves and carries
the rest, but refuses if any changed leaf is bound by no check (it would be
released unverified) or if carried evidence is older than `max_evidence_age`.
Control-plane checks (`ingress_sensitive=False`, profile `control`) are the only
ones eligible for reuse across an ingress change.

## Full vs. selective re-verification

Given a staged pass and the promotion rewrite, selective reports:

```
4 config change(s):
  ~ egress_proxy.url: 'egress.test.internal:3128' -> 'egress.prod.internal:3128'
  ~ port_mapping.container_port: 18080 -> 443
  ~ port_mapping.host: '127.0.0.1' -> '10.40.0.21'
  ~ service_discovery.domain: 'replicas.test.internal' -> 'replicas.pool.internal'
  ingress profile changed: every ingress-sensitive check re-runs
  re-run (3): listen-health, egress-proxy, discovery-registration
  reuse (2): image-identity, version-conformance
  selective sufficient: True — every changed path is covered by a check being re-run
```

Full re-runs all five. Both reach the same verdict on a correct promotion; the
selective path saves probes and, crucially, states precisely which leaves the
new verdicts cover.

## Demonstration

```bash
python3 -m demo.release_copy_demo     # end-to-end scenario, no network
python3 -m unittest discover -s tests -t . -v
```

The demo covers:

1. Staging pass on the test ingress (explicitly not release approval).
2. The promotion rewrite, rendered as a config diff.
3. **Egress proxy changed after the checks**: the live proxy is down. Both
   strategies block; the selective path catches it by re-running only the
   affected check.
4. **Healthy proxy, unwired replica**: the proxy answers, but the replica still
   points at the staging proxy. The egress probe compares placement to the
   replica's actual configuration, so this blocks too.
5. A correct promotion: both strategies release; selective shows which checks
   ran vs. were reused.
6. A feature-flag change that no check binds: drift outside the promotion
   allow-list blocks both strategies, and selective additionally reports the
   unbound path up front rather than implying it was covered.

## Layout

```
replica_guard/
  canon.py      type-safe canonical hashing (1, True and "1" do not collide)
  config.py     leaf-level config diff and path resolution
  attest.py     identity, attestation minting and verification
  preflight.py  checks, evidence, runner, full/selective re-verification
  rollout.py    placements, promotion plans, guarded execution
tests/          synthetic lab + behavioural tests (unittest, no deps)
demo/           end-to-end demonstration
```

## Non-goals

- It does not talk to Docker, Kubernetes or a real proxy; probes are injected
  callables so the same logic runs in tests and in production adapters.
- It does not decide *what* to probe; checks are supplied by the deployment
  code, but they cannot silently widen beyond their declared config bindings.
- `valid_for=None` disables attestation expiry. Use a bounded value in
  production so a replica that stops reporting its config cannot be released
  indefinitely.
