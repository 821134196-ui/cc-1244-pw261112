"""End-to-end demonstration of the release-copy verifier.

Scenario:
  1. A release-copy replica is started against the isolated test ingress and
     passes pre-flight.  That pass is deliberately *not* treated as release
     approval.
  2. Promotion swaps the port mapping, egress proxy and discovery domain.
  3. In the first attempt, the live egress proxy is down.  Full and selective
     re-verification both block, and only the affected checks need to run for
     the selective path to catch it.
  4. In the second attempt, a healthy but *unwired* proxy is added and the
     replica is never pointed at it; again both paths block.
  5. Third attempt: everything is wired correctly.  Full and selective both
     release, and we print exactly which checks ran vs. were reused.
  6. A fourth attempt tampers with a config path no check binds (a feature
     flag).  Both strategies block, because neither can produce evidence for a
     leaf nothing probes — and selective additionally says so up front rather
     than pretending the re-run covered it.

Run:  python3 -m demo.release_copy_demo
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from replica_guard import (  # noqa: E402
    PreflightRunner,
    compare_reverification,
    execute_plan,
    plan,
)
from tests.lab import (  # noqa: E402
    make_lab,
    promote_egress,
    promote_egress_env,
    register_domain,
)

NOW_PREFLIGHT = 1_700_000_100.0
NOW_PROMOTE = 1_700_000_200.0


def rule(title: str) -> None:
    print(f"\n{'=' * 78}\n{title}\n{'=' * 78}")


def attempt(lab, staged_report, label: str) -> None:
    rule(label)
    for strategy in ("full", "selective"):
        outcome = execute_plan(
            plan(lab.staged, lab.live, strategy=strategy),
            staged_report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=NOW_PROMOTE,
        )
        verdict = "RELEASED" if outcome.released else "BLOCKED"
        print(f"\n-- {strategy} re-verification: {verdict}")
        if outcome.released:
            assert outcome.comparison is not None
            print(outcome.comparison.render())
        else:
            print(f"   reason: {outcome.blocked_reason}")


def main() -> int:
    lab = make_lab()

    rule("1. pre-flight against the isolated test ingress")
    staged = PreflightRunner().run(
        lab.replica.identity,
        lab.staged_config(),
        lab.staged.profile,
        lab.checks(lab.staged),
        valid_for=600.0,
        now=NOW_PREFLIGHT,
    )
    print(staged.describe())
    print()
    print("staged attestation:", staged.attestation.describe())
    print("NOTE: this authorises the test ingress only; it is not release approval.")

    rule("2. what promotion rewrites")
    print(plan(lab.staged, lab.live, "selective").render(lab.staged_config()))

    # -- attempt A: proxy rewired, but the production proxy is down ----------
    promote_egress(lab.replica, url=lab.live.egress_proxy, state="unreachable")
    register_domain(lab.replica, lab.live.discovery_domain)
    attempt(lab, staged, "3. egress proxy down after the checks ran")

    # -- attempt B: proxy healthy, replica still points at the test proxy ----
    lab = make_lab()
    staged = PreflightRunner().run(
        lab.replica.identity, lab.staged_config(), "test",
        lab.checks(lab.staged), valid_for=600.0, now=NOW_PREFLIGHT,
    )
    promote_egress_env(lab.replica, url=lab.live.egress_proxy, state="reachable")
    register_domain(lab.replica, lab.live.discovery_domain)
    attempt(lab, staged, "4. healthy proxy, but the replica was never rewired")

    # -- attempt C: correct promotion ---------------------------------------
    lab = make_lab()
    staged = PreflightRunner().run(
        lab.replica.identity, lab.staged_config(), "test",
        lab.checks(lab.staged), valid_for=600.0, now=NOW_PREFLIGHT,
    )
    promote_egress(lab.replica, url=lab.live.egress_proxy, state="reachable")
    register_domain(lab.replica, lab.live.discovery_domain)
    attempt(lab, staged, "5. correct promotion")

    # -- attempt D: unbound config drift ------------------------------------
    lab = make_lab()
    staged = PreflightRunner().run(
        lab.replica.identity, lab.staged_config(), "test",
        lab.checks(lab.staged), valid_for=600.0, now=NOW_PREFLIGHT,
    )
    promote_egress(lab.replica, url=lab.live.egress_proxy, state="reachable")
    register_domain(lab.replica, lab.live.discovery_domain)
    drifted = lab.live_config({"app": {"feature_flags": {"new_checkout": True}}})
    rule("6. a config path no check binds changed during promotion")
    comparison = compare_reverification(staged, drifted, "live")
    print(comparison.render())
    selective = execute_plan(
        plan(lab.staged, lab.live, strategy="selective"),
        staged,
        lab.replica.identity,
        lab.checks(lab.live),
        base_config=drifted,
        now=NOW_PROMOTE,
    )
    print(f"\nselective: {'RELEASED' if selective.released else 'BLOCKED'}"
          f"{'' if selective.released else ' — ' + selective.blocked_reason}")
    full = execute_plan(
        plan(lab.staged, lab.live, strategy="full"),
        staged,
        lab.replica.identity,
        lab.checks(lab.live),
        base_config=drifted,
        now=NOW_PROMOTE,
    )
    print(f"full: {'RELEASED' if full.released else 'BLOCKED'}"
          f"{'' if full.released else ' — ' + full.blocked_reason}")

    rule("7. cost comparison")
    clean = make_lab()
    staged_clean = PreflightRunner().run(
        clean.replica.identity, clean.staged_config(), "test",
        clean.checks(clean.staged), valid_for=600.0, now=NOW_PREFLIGHT,
    )
    promote_egress(clean.replica, url=clean.live.egress_proxy)
    register_domain(clean.replica, clean.live.discovery_domain)
    cmp = compare_reverification(staged_clean, clean.live_config(), "live")
    print(f"all checks          : {len(staged_clean.verdicts)}")
    print(f"selective re-runs   : {len(cmp.affected)} ({', '.join(cmp.affected_names)})")
    print(f"reused              : {len(cmp.unaffected)} ({', '.join(cmp.unaffected_names)})")
    print(f"full re-runs        : {len(staged_clean.verdicts)} (all)")
    print()
    print("same verdict on the correct case, fewer probes; selective additionally")
    print("refuses when a changed path is unbound (case 6).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
