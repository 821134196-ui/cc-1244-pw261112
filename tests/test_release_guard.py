"""Behavioural tests for the release-copy verifier.

Run with:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from replica_guard import (  # noqa: E402
    ChainBreak,
    Check,
    CheckKind,
    PreflightRunner,
    ProbeTarget,
    ReleaseGuard,
    ReplicaKey,
    RunnerError,
    build_attestation,
    compare_reverification,
    execute_plan,
    fingerprint,
    full_reverify,
    plan,
    reverify,
    simulate_promotion,
    verify_attestation_against,
)
from tests.lab import (  # noqa: E402
    live_identity,
    make_lab,
    promote_egress,
    promote_egress_env,
    register_domain,
)


def staged_pass(lab, *, extra=None, valid_for=None, now=1_700_000_100.0):
    runner = PreflightRunner()
    return runner.run(
        lab.replica.identity,
        lab.staged_config(extra),
        lab.staged.profile,
        lab.checks(lab.staged),
        valid_for=valid_for,
        now=now,
    )


def make_live_ready(lab, *, egress_url=None):
    """Apply what a correct promotion does to the synthetic replica."""
    promote_egress(lab.replica, url=egress_url or lab.live.egress_proxy)
    register_domain(lab.replica, lab.live.discovery_domain)


class PreflightBindingTests(unittest.TestCase):
    def test_pass_is_bound_to_config_identity_and_profile(self):
        lab = make_lab()
        report = staged_pass(lab)
        self.assertTrue(report.passed, report.describe())
        self.assertIsNotNone(report.attestation)
        self.assertEqual(report.attestation.profile, "test")
        self.assertEqual(report.attestation.config_hash, fingerprint(lab.staged_config()))
        self.assertEqual(report.attestation.identity_key, lab.replica.identity.key())
        # The runner stamps every check it executed with its binding.
        checks = lab.checks(lab.staged)
        PreflightRunner().run(
            lab.replica.identity, lab.staged_config(), "test", checks
        )
        for check in checks:
            self.assertIsNotNone(check.last)
            self.assertEqual(check.last.profile, check.target.profile)

    def test_healthy_process_with_wrong_config_does_not_pass(self):
        lab = make_lab()
        config = lab.staged_config({"port_mapping": {"container_port": 0}})
        report = PreflightRunner().run(
            lab.replica.identity, config, "test", lab.checks(lab.staged)
        )
        self.assertFalse(report.passed)
        self.assertIsNone(report.attestation)
        self.assertIn("listen-health", [v.name for v in report.failed])

    def test_probe_exception_is_a_failure_not_a_pass(self):
        lab = make_lab()

        def boom(_target):
            raise TimeoutError("probe timed out")

        checks = [Check(
            name="explodes",
            kind=CheckKind.HEALTH,
            paths=("port_mapping.container_port",),
            target=ProbeTarget("test", "127.0.0.1", 18080),
            probe=boom,
        )]
        report = PreflightRunner().run(
            lab.replica.identity, lab.staged_config(), "test", checks
        )
        self.assertFalse(report.passed)
        self.assertIn("probe error", report.failed[0].detail)

    def test_missing_bound_path_fails_instead_of_vanishing(self):
        lab = make_lab()
        config = lab.staged_config()
        del config["egress_proxy"]
        report = PreflightRunner().run(
            lab.replica.identity, config, "test", lab.checks(lab.staged)
        )
        self.assertFalse(report.passed)
        self.assertIn("egress-proxy", [v.name for v in report.failed])
        self.assertIn("missing bound path", report.failed[0].detail)

    def test_empty_preflight_is_not_a_pass(self):
        lab = make_lab()
        with self.assertRaises(RunnerError):
            PreflightRunner().run(lab.replica.identity, lab.staged_config(), "test", [])

    def test_check_targeting_wrong_profile_is_rejected(self):
        lab = make_lab()
        checks = lab.checks(lab.staged)
        report_checks = [
            replace(c, target=replace(c.target, profile="live")) if c.name == "listen-health"
            else c for c in checks
        ]
        with self.assertRaises(RunnerError):
            PreflightRunner().run(
                lab.replica.identity, lab.staged_config(), "test", report_checks
            )

    def test_staging_pass_cannot_be_released_on_live_profile(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        guard = ReleaseGuard(report)
        live_key = ReplicaKey(
            identity=lab.replica.identity,
            config=lab.live_config(),
            profile="live",
        )
        with self.assertRaises(ChainBreak) as ctx:
            guard.require_release(live_key)
        self.assertIn("re-run checks on the target profile", ctx.exception.reason)

    def test_release_through_staged_config_alone_is_still_blocked_after_promotion(self):
        # The staged attestation must not authorise the live config even though
        # the physical replica is unchanged.
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        with self.assertRaises(ChainBreak):
            ReleaseGuard(report).require_release(ReplicaKey(
                identity=lab.replica.identity,
                config=lab.live_config(),
                profile="test",
            ))


class IdentityChainTests(unittest.TestCase):
    def _attestation(self, lab, **identity_changes):
        identity = live_identity(lab.replica.identity, **identity_changes) \
            if identity_changes else lab.replica.identity
        return build_attestation(identity, lab.staged_config(), "test", now=1_700_000_100.0)

    def test_different_container_id_is_rejected(self):
        lab = make_lab()
        att = self._attestation(lab)
        impostor = live_identity(lab.replica.identity, container_id="ctr-impostor")
        with self.assertRaises(ChainBreak) as ctx:
            verify_attestation_against(att, impostor, lab.staged_config(), "test")
        self.assertIn("replica identity changed", ctx.exception.reason)

    def test_restart_same_id_is_rejected(self):
        lab = make_lab()
        att = self._attestation(lab)
        restarted = live_identity(lab.replica.identity, started_at=1_700_002_000.0)
        with self.assertRaises(ChainBreak):
            verify_attestation_against(att, restarted, lab.staged_config(), "test")

    def test_rebuilt_image_is_rejected(self):
        lab = make_lab()
        att = self._attestation(lab)
        rebuilt = live_identity(lab.replica.identity, image_digest="sha256:" + "cd" * 32)
        with self.assertRaises(ChainBreak):
            verify_attestation_against(att, rebuilt, lab.staged_config(), "test")

    def test_config_tamper_after_checks_is_rejected(self):
        lab = make_lab()
        att = self._attestation(lab)
        tampered = lab.staged_config()
        tampered["egress_proxy"]["url"] = "attacker.example:3128"
        with self.assertRaises(ChainBreak) as ctx:
            verify_attestation_against(att, lab.replica.identity, tampered, "test")
        self.assertIn("config changed since checks ran", ctx.exception.reason)

    def test_expired_attestation_is_rejected(self):
        lab = make_lab()
        att = build_attestation(lab.replica.identity, lab.staged_config(), "test",
                                valid_for=30.0, now=1000.0)
        with self.assertRaises(ChainBreak) as ctx:
            verify_attestation_against(att, lab.replica.identity,
                                       lab.staged_config(), "test", now=1031.0)
        self.assertIn("expired", ctx.exception.reason)

    def test_type_confusion_does_not_collapse_configs(self):
        # A config that differs only by JSON type must not share a fingerprint.
        a = {"port_mapping": {"container_port": 443}}
        b = {"port_mapping": {"container_port": "443"}}
        c = {"port_mapping": {"container_port": True}}
        self.assertNotEqual(fingerprint(a), fingerprint(b))
        self.assertNotEqual(fingerprint(a), fingerprint(c))
        self.assertNotEqual(fingerprint(b), fingerprint(c))

    def test_key_order_does_not_change_fingerprint(self):
        self.assertEqual(
            fingerprint({"a": 1, "b": {"c": 2, "d": 3}}),
            fingerprint({"b": {"d": 3, "c": 2}, "a": 1}),
        )


class PromotionTests(unittest.TestCase):
    def test_full_promotion_succeeds_when_live_replica_is_correct(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        outcome = execute_plan(
            plan(lab.staged, lab.live, strategy="full"),
            report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertTrue(outcome.released, outcome.render())
        self.assertEqual(outcome.attestation.profile, "live")

    def test_egress_changed_after_checks_blocks_selective_promotion(self):
        """The demo case: the egress proxy is swapped after the staging pass.

        Selective re-verification re-runs the affected egress check, which
        observes the live proxy is unreachable, so promotion is blocked.  The
        stale "egress ok" from staging is never reused.
        """
        lab = make_lab()
        report = staged_pass(lab)
        self.assertTrue(report.passed)

        # Promotion rewires the proxy, but the live proxy is actually down.
        # Health and discovery re-registered fine, so only the affected egress
        # check can catch this — and it must, or the failure ships silently.
        promote_egress(lab.replica, url=lab.live.egress_proxy, state="unreachable")
        register_domain(lab.replica, lab.live.discovery_domain)
        outcome = execute_plan(
            plan(lab.staged, lab.live, strategy="selective"),
            report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertFalse(outcome.released)
        self.assertIn("egress-proxy", outcome.blocked_reason)
        self.assertIn("not reachable", outcome.blocked_reason)

    def test_affected_path_comparison_is_what_short_circuits_release(self):
        lab = make_lab()
        report = staged_pass(lab)
        live_config = lab.live_config()
        comparison = compare_reverification(report, live_config, "live")
        self.assertTrue(comparison.profile_changed)
        self.assertIn("egress-proxy", comparison.affected_names)
        self.assertIn("discovery-registration", comparison.affected_names)
        self.assertIn("listen-health", comparison.affected_names)
        # Control-plane checks are independent of the ingress mapping and are
        # only reused when the caller explicitly attests to their freshness —
        # here we make the reuse boundary visible without claiming freshness.
        self.assertIn("image-identity", [v.name for v in report.verdicts])
        self.assertTrue(comparison.sufficient)

    def test_discovery_not_reregistered_blocks_promotion(self):
        lab = make_lab()
        report = staged_pass(lab)
        promote_egress(lab.replica, url=lab.live.egress_proxy)
        # Forget to re-register the discovery domain.
        outcome = execute_plan(
            plan(lab.staged, lab.live, strategy="selective"),
            report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertFalse(outcome.released)
        self.assertIn("discovery-registration", outcome.blocked_reason)

    def test_proxy_healthy_but_replica_still_points_at_staging_is_blocked(self):
        # The most insidious case: the production proxy answers health checks,
        # but the replica never had its egress rewired.  A probe that only asks
        # "is the proxy up?" would pass; ours compares placement to the
        # replica's actual configured egress.
        lab = make_lab()
        report = staged_pass(lab)
        promote_egress_env(lab.replica, url=lab.live.egress_proxy, state="reachable")
        register_domain(lab.replica, lab.live.discovery_domain)
        outcome = execute_plan(
            plan(lab.staged, lab.live, strategy="selective"),
            report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertFalse(outcome.released)
        self.assertIn("configured for", outcome.blocked_reason)

    def test_unbound_config_change_makes_selective_reverification_insufficient(self):
        lab = make_lab()
        report = staged_pass(lab)
        live_config = lab.live_config()
        live_config["app"]["feature_flags"] = {"new_checkout": True}
        comparison = compare_reverification(report, live_config, "live")
        self.assertFalse(comparison.sufficient)
        self.assertIn("app.feature_flags.new_checkout", comparison.uncovered)

        make_live_ready(lab)
        with self.assertRaises(RunnerError):
            reverify(report, lab.replica.identity, live_config, "live", lab.checks(lab.live))

    def test_drift_outside_the_promotion_allow_list_blocks_both_strategies(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        drifted = lab.live_config({"app": {"feature_flags": {"new_checkout": True}}})
        for strategy in ("full", "selective"):
            outcome = execute_plan(
                plan(lab.staged, lab.live, strategy=strategy),
                report,
                lab.replica.identity,
                lab.checks(lab.live),
                base_config=drifted,
                now=1_700_000_200.0,
            )
            self.assertFalse(outcome.released, strategy)
            self.assertIn("outside the promotion allow-list", outcome.blocked_reason)

    def test_wrong_container_is_blocked_at_release(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        # A different live pod answers the control-plane identity read; the
        # identity verdict itself fails against that pod, before attestation.
        impostor = live_identity(lab.replica.identity, container_id="ctr-other")
        outcome = execute_plan(
            plan(lab.staged, lab.live, strategy="full"),
            report,
            impostor,
            lab.checks(lab.live, identity=impostor),
            now=1_700_000_200.0,
        )
        self.assertFalse(outcome.released)
        self.assertIn("image-identity", outcome.blocked_reason)

    def test_identity_swap_after_checks_is_blocked_by_attestation(self):
        # If the config and probes are otherwise fine, the attestation still
        # pins the exact container: a restarted replica cannot inherit a pass.
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        live_config = lab.live_config()
        restarted = live_identity(lab.replica.identity, started_at=1_700_000_150.0)
        # Mint a live attestation against the original replica, then try to
        # release it for the restarted one.
        from replica_guard import build_attestation
        att = build_attestation(lab.replica.identity, live_config, "live",
                                now=1_700_000_200.0)
        with self.assertRaises(ChainBreak) as ctx:
            verify_attestation_against(att, restarted, live_config, "live")
        self.assertIn("identity changed", ctx.exception.reason)

    def test_same_profile_plan_is_rejected(self):
        lab = make_lab()
        with self.assertRaises(ValueError):
            plan(lab.staged, replace(lab.live, profile=lab.staged.profile))

    def test_plan_render_shows_all_three_swaps(self):
        lab = make_lab()
        text = plan(lab.staged, lab.live).render(lab.staged_config())
        self.assertIn("egress_proxy.url", text)
        self.assertIn("service_discovery.domain", text)
        self.assertIn("port_mapping.container_port", text)


class FullVersusSelectiveTests(unittest.TestCase):
    def test_selective_reruns_only_affected_checks(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        live_config = lab.live_config()

        comparison = compare_reverification(report, live_config, "live")
        self.assertEqual(
            set(comparison.affected_names),
            {"listen-health", "egress-proxy", "discovery-registration"},
        )
        self.assertEqual(
            set(comparison.unaffected_names),
            {"image-identity", "version-conformance"},
        )

        selective = reverify(
            report, lab.replica.identity, live_config, "live", lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertTrue(selective.passed, selective.describe())
        # The carried-over verdicts keep their original evidence timestamps.
        carried = [v for v in selective.verdicts if v.name == "version-conformance"]
        self.assertEqual(carried[0].at, 1_700_000_100.0)
        fresh = [v for v in selective.verdicts if v.name == "egress-proxy"]
        self.assertEqual(fresh[0].at, 1_700_000_200.0)

    def test_selective_does_not_hide_a_failure_in_an_affected_path(self):
        lab = make_lab()
        report = staged_pass(lab)
        # Health via live ingress fails: the app only listens on the test port.
        lab.replica.endpoints["listen_fails_on"] = "live"  # not read by probe; use egress instead
        promote_egress(lab.replica, url=lab.live.egress_proxy, state="unreachable")
        register_domain(lab.replica, lab.live.discovery_domain)
        result = reverify(
            report, lab.replica.identity, lab.live_config(), "live",
            lab.checks(lab.live), now=1_700_000_200.0,
        )
        self.assertFalse(result.passed)
        self.assertEqual({v.name for v in result.failed}, {"egress-proxy"})

    def test_selective_matches_full_on_the_clean_case(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        live_config = lab.live_config()
        selective = reverify(report, lab.replica.identity, live_config, "live",
                             lab.checks(lab.live), now=1_700_000_200.0)
        full = full_reverify(lab.replica.identity, live_config, "live",
                             lab.checks(lab.live), now=1_700_000_200.0)
        self.assertTrue(selective.passed)
        self.assertTrue(full.passed)
        self.assertEqual({v.name for v in selective.verdicts},
                         {v.name for v in full.verdicts})
        self.assertEqual(selective.attestation.config_hash,
                         full.attestation.config_hash)

    def test_full_reverify_is_insensitive_to_prior_report(self):
        lab = make_lab()
        # No staging report at all: a full re-verification must still be able
        # to authorise release on its own.
        make_live_ready(lab)
        full = full_reverify(lab.replica.identity, lab.live_config(), "live",
                             lab.checks(lab.live), now=1_700_000_200.0)
        self.assertTrue(full.passed)
        self.assertEqual(full.attestation.profile, "live")

    def test_selective_refuses_when_evidence_is_stale(self):
        lab = make_lab()
        report = staged_pass(lab, now=1_000.0)
        # A run recorded long ago must not carry verdicts into a release, even
        # when the config itself is byte-identical.
        comparison = compare_reverification(
            report, lab.staged_config(), "test",
            max_evidence_age=60.0, now=2_000.0,
        )
        self.assertEqual(len(comparison.stale), len(report.verdicts))
        self.assertFalse(comparison.unaffected)

    def test_selective_refuses_to_carry_verdicts_to_another_container(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        restarted = live_identity(lab.replica.identity, started_at=1_700_000_150.0)
        with self.assertRaises(RunnerError) as ctx:
            reverify(report, restarted, lab.live_config(), "live",
                     lab.checks(lab.live), now=1_700_000_200.0)
        self.assertIn("different replica", str(ctx.exception))

    def test_subtree_replacement_affects_checks_bound_beneath_it(self):
        # Replacing all of egress_proxy (not just .url) must invalidate the
        # check that binds egress_proxy.url; otherwise the old verdict would be
        # reused against a config it never saw.
        lab = make_lab()
        report = staged_pass(lab)
        live_config = lab.live_config()
        live_config["egress_proxy"] = {
            "url": lab.live.egress_proxy,
            "tls": {"verify": False},
        }
        comparison = compare_reverification(report, live_config, "live")
        self.assertIn("egress-proxy", comparison.affected_names)

    def test_check_bound_to_a_path_deleted_from_the_run_set_is_uncovered(self):
        lab = make_lab()
        report = staged_pass(lab)
        live_config = lab.live_config()
        del live_config["service_discovery"]
        supplied = [c for c in lab.checks(lab.live) if c.name != "discovery-registration"]
        comparison = compare_reverification(
            report, live_config, "live", checks=supplied
        )
        self.assertFalse(comparison.sufficient)
        self.assertIn("service_discovery.domain", comparison.uncovered)

    def test_selective_diff_report_names_the_paths(self):
        lab = make_lab()
        report = staged_pass(lab)
        comparison = compare_reverification(report, lab.live_config(), "live")
        text = comparison.render()
        self.assertIn("egress_proxy.url", text)
        self.assertIn("'egress.test.internal:3128' -> 'egress.prod.internal:3128'", text)
        self.assertIn("re-run", text)


class SimulationTests(unittest.TestCase):
    def test_simulate_reports_blocked_reason_without_raising(self):
        lab = make_lab()
        report = staged_pass(lab)
        text = simulate_promotion(
            plan(lab.staged, lab.live, strategy="selective"),
            report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertTrue(text.startswith("BLOCKED:"), text)
        self.assertIn("egress-proxy", text)

    def test_simulate_reports_released_when_everything_is_ready(self):
        lab = make_lab()
        report = staged_pass(lab)
        make_live_ready(lab)
        text = simulate_promotion(
            plan(lab.staged, lab.live, strategy="selective"),
            report,
            lab.replica.identity,
            lab.checks(lab.live),
            now=1_700_000_200.0,
        )
        self.assertIn("RELEASED", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
