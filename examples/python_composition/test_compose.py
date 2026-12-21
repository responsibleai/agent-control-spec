# Copyright (c) Microsoft. All rights reserved.

"""Run with python -m unittest discover -s examples/python_composition -v."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import io
import re
import subprocess
import sys
import unittest

from agent_control_spec import (
    AGENT_HOOKS_SPEC,
    AcsInterceptor,
    ActivatedPolicy,
    Decision,
)
from compose import EXAMPLE, SequentialHookHost, make_host, refund, refund_request

ROOT = EXAMPLE.parents[1]
REPOSITORY_BLOB = "https://github.com/responsibleai/agent-control-spec/blob/main/"


def documentation_targets(text):
    return re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", text)


def context(order_id="A-1001", amount=40):
    return refund_request("c1", order_id, amount)


class SdkTests(unittest.TestCase):
    def assert_documentation_targets_exist(self, path, text):
        for target in documentation_targets(text):
            if target.startswith(REPOSITORY_BLOB):
                resolved = ROOT / target.removeprefix(REPOSITORY_BLOB)
            elif target.startswith("https://"):
                continue
            else:
                resolved = path.parent / target
            self.assertTrue(resolved.resolve().exists(), target)

    def test_activation_reuse_and_unbound_point(self):
        policy = ActivatedPolicy(str(EXAMPLE / "limits.yaml"))
        self.assertEqual(policy.intervention_points, ("pre_tool_call",))
        self.assertTrue(policy.governs("pre_tool_call"))
        self.assertFalse(policy.governs("input"))
        for amount, decision in ((40, Decision.ALLOW), (150, Decision.TRANSFORM)):
            with self.subTest(amount=amount):
                ctx = context(amount=amount)
                original = copy.deepcopy(ctx)
                verdict = policy.evaluate("pre_tool_call", ctx)
                self.assertEqual(verdict.decision, decision)
                self.assertEqual(ctx, original)
        input_request = {
            "spec": AGENT_HOOKS_SPEC,
            "timestamp": "2026-01-01T00:00:00Z",
            "interception_point": "input",
            "input": {"role": "user", "content": "hello"},
        }
        self.assertEqual(
            policy.evaluate("input", input_request).reason,
            "runtime_error:intervention_point_unknown",
        )
        self.assertEqual(
            policy.evaluate("input", context()).reason,
            "runtime_error:request_invalid",
        )
        with self.assertRaises(ValueError):
            policy.evaluate("typo", context())

    def test_loading_and_serialization_errors_propagate(self):
        with self.assertRaises(ValueError):
            ActivatedPolicy(str(EXAMPLE / "missing.yaml"))
        policy = ActivatedPolicy(str(EXAMPLE / "limits.yaml"))
        with self.assertRaises(TypeError):
            policy.evaluate("pre_tool_call", {"not_json": object()})
        interceptor = AcsInterceptor(str(EXAMPLE / "limits.yaml"))
        with self.assertRaises(TypeError):
            interceptor.intercept(context(amount=object()))

    def test_interceptor_unknown_and_missing_points_return_denials(self):
        interceptor = AcsInterceptor(str(EXAMPLE / "limits.yaml"))
        for point in ("typo", None):
            with self.subTest(point=point):
                ctx = context()
                if point is None:
                    del ctx["interception_point"]
                else:
                    ctx["interception_point"] = point
                verdict = interceptor.intercept(ctx)
                self.assertEqual(verdict.decision, Decision.DENY)
                self.assertEqual(
                    verdict.reason, "runtime_error:intervention_point_unknown"
                )

    def test_sdk_readme_python_blocks(self):
        readme = (ROOT / "sdk/python/README.md").read_text()
        runtime, separator, _ = readme.partition("## Authoring inspection\n")
        self.assertTrue(separator)
        before_async, separator, remaining = runtime.partition(
            "## Async hosts and partial-policy scope\n"
        )
        self.assertTrue(separator)
        _, separator, activation = remaining.partition(
            "## Activating a policy version\n"
        )
        self.assertTrue(separator)
        runtime = before_async + "\n" + activation
        blocks = re.findall(r"```python\n(.*?)\n```", runtime, re.DOTALL)
        self.assertEqual(len(blocks), 5)
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "\n\n".join(blocks)
                + "\nassert policy.evaluate('pre_tool_call', context).transform == "
                "{'args': {'order_id': 'A-1001', 'amount': 100}}\n",
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertIn("'decision': 'allow'", result.stdout)
        self.assertIn("'decision': 'transform'", result.stdout)
        self.assertIn("'amount': 100", result.stdout)

    def test_sdk_readme_async_block(self):
        readme = (ROOT / "sdk/python/README.md").read_text()
        _, separator, remaining = readme.partition(
            "## Async hosts and partial-policy scope\n"
        )
        self.assertTrue(separator)
        section, separator, _ = remaining.partition("## Activating a policy version\n")
        self.assertTrue(separator)
        blocks = re.findall(r"```python\n(.*?)\n```", section, re.DOTALL)
        self.assertEqual(len(blocks), 1)
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import asyncio\n"
                + blocks[0]
                + "\nassert asyncio.run(serve()) == {'order_id': 'A-1001', 'amount': 100}\n",
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_sdk_readme_authoring_block(self):
        readme = (ROOT / "sdk/python/README.md").read_text()
        _, separator, authoring = readme.partition("## Authoring inspection\n")
        self.assertTrue(separator)
        blocks = re.findall(r"```python\n(.*?)\n```", authoring, re.DOTALL)
        self.assertEqual(len(blocks), 1)
        subprocess.run(
            [sys.executable, "-c", blocks[0] + "\nassert module\n"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_documentation_links(self):
        for relative in (
            "sdk/python/README.md",
            "docs/ACS-AND-AGENT-HOOKS.md",
            "examples/python_composition/README.md",
        ):
            path = ROOT / relative
            self.assert_documentation_targets_exist(path, path.read_text())

    def test_link_check_includes_paths_with_fragments(self):
        path = ROOT / "docs/ACS-AND-AGENT-HOOKS.md"
        self.assert_documentation_targets_exist(
            path, "[activation](../sdk/python/README.md#activating-a-policy-version)"
        )
        self.assertEqual(
            documentation_targets("[missing](missing-file.md#heading)"),
            ["missing-file.md"],
        )
        with self.assertRaises(AssertionError):
            self.assert_documentation_targets_exist(
                path, "[missing](missing-file.md#heading)"
            )

    def test_sdk_readme_links_work_from_pypi(self):
        path = ROOT / "sdk/python/README.md"
        targets = documentation_targets(path.read_text())
        self.assertGreaterEqual(len(targets), 3)
        for target in targets:
            self.assertTrue(target.startswith("https://"), target)
        self.assert_documentation_targets_exist(path, path.read_text())

    def test_example_readme_names_the_consumer_baseline(self):
        requirements = (EXAMPLE / "requirements.txt").read_text()
        match = re.search(r"^agent-control-spec==(\S+)$", requirements, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertIn(f"ACS `{match.group(1)}`", (EXAMPLE / "README.md").read_text())

    def test_composition_guide_is_a_complete_integration(self):
        guide = (ROOT / "docs/ACS-AND-AGENT-HOOKS.md").read_text()
        blocks = re.findall(r"```python\n(.*?)\n```", guide, re.DOTALL)
        self.assertEqual(len(blocks), 5)
        instrument = (
            "\nfrom unittest.mock import Mock\n"
            "issue_refund = Mock(wraps=issue_refund)\n"
        )
        assertions = (
            "\nassert issue_refund.call_count == 2\n"
            "assert issue_refund.call_args_list[0].kwargs == "
            "{'order_id': 'A-1001', 'amount': 40}\n"
            "assert issue_refund.call_args_list[1].kwargs == "
            "{'order_id': 'A-1003', 'amount': 100}\n"
            "try:\n"
            "    asyncio.run(guarded_refund('bad-json', 'A-1001', object()))\n"
            "except TypeError:\n"
            "    pass\n"
            "else:\n"
            "    raise AssertionError('unserializable arguments must propagate an error')\n"
            "assert issue_refund.call_count == 2\n"
            "assert len(ledger) == 2\n"
        )
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "\n\n".join(blocks[:-1]) + instrument + blocks[-1] + assertions,
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertIn("allow allow True", result.stdout)
        self.assertIn("deny deny False", result.stdout)
        self.assertIn("transform transform True", result.stdout)
        self.assertIn("[('limits', 'transform'), ('orders', 'allow')]", result.stdout)


class CompositionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.host = make_host()
        self.ledger = []

    async def test_both_allow(self):
        record = await refund(self.host, context(), self.ledger)
        self.assertTrue(record.proceeds)
        self.assertEqual(record.verdict.decision, Decision.ALLOW)
        self.assertEqual(
            [(v.name, v.decision) for v in record.verdicts],
            [("limits", Decision.ALLOW), ("orders", Decision.ALLOW)],
        )
        self.assertEqual(self.ledger, [{"order_id": "A-1001", "amount": 40}])
        self.assertEqual(record.profile, "sequential/run_all")

    async def test_second_control_deny_prevents_invocation(self):
        record = await refund(self.host, context(order_id="blocked-order"), self.ledger)
        self.assertFalse(record.proceeds)
        self.assertEqual(record.verdict.reason, "order_not_permitted")
        self.assertEqual(
            [v.decision for v in record.verdicts], [Decision.ALLOW, Decision.DENY]
        )
        self.assertEqual(self.ledger, [])

    async def test_transform_folds_into_second_evaluation_and_operation(self):
        ctx = context(order_id="A-1003", amount=150)
        original_args = copy.deepcopy(ctx["tool_call"]["args"])
        record = await refund(self.host, ctx, self.ledger)
        self.assertTrue(record.proceeds)
        self.assertEqual(record.verdict.decision, Decision.TRANSFORM)
        self.assertEqual(
            [v.decision for v in record.verdicts], [Decision.TRANSFORM, Decision.ALLOW]
        )
        self.assertEqual(original_args["amount"], 150)
        self.assertEqual(record.effective_args["amount"], 100)
        self.assertEqual(self.ledger, [{"order_id": "A-1003", "amount": 100}])

    async def test_transform_then_deny_still_prevents_invocation(self):
        record = await refund(
            self.host, context(order_id="blocked-order", amount=150), self.ledger
        )
        self.assertFalse(record.proceeds)
        self.assertEqual(
            [v.decision for v in record.verdicts], [Decision.TRANSFORM, Decision.DENY]
        )
        self.assertEqual(self.ledger, [])

    async def test_parallel_profile_does_not_fold_transform(self):
        host = make_host(profile="parallel/strictest")
        record = await refund(host, context(amount=150), self.ledger)
        self.assertFalse(record.proceeds)
        self.assertEqual(record.verdict.reason, "order_not_permitted")
        self.assertEqual(self.ledger, [])

    async def test_nested_args_transform_and_parallel_transform_semantics(self):
        # Nested dict args must deep-thaw without TypeError on MappingProxyType.
        nested_req = refund_request("nested-1", "A-1001", 150)
        nested_req["tool_call"]["args"]["metadata"] = {"channel": {"region": "us-east"}}
        record = await refund(self.host, nested_req, self.ledger)
        self.assertTrue(record.proceeds)
        self.assertEqual(record.effective_args["amount"], 100)
        self.assertEqual(
            record.effective_args["metadata"], {"channel": {"region": "us-east"}}
        )

        # Parallel profile with a single transforming control applies that transform.
        single_parallel = SequentialHookHost(
            [("limits", AcsInterceptor(str(EXAMPLE / "limits.yaml")))],
            profile="parallel/strictest",
        )
        single_record = await refund(single_parallel, context(amount=150), [])
        self.assertTrue(single_record.proceeds)
        self.assertEqual(single_record.effective_args["amount"], 100)

        # Parallel profile with two transforming controls denies with transform_conflict.
        conflict_parallel = SequentialHookHost(
            [
                ("limits_a", AcsInterceptor(str(EXAMPLE / "limits.yaml"))),
                ("limits_b", AcsInterceptor(str(EXAMPLE / "limits.yaml"))),
            ],
            profile="parallel/strictest",
        )
        conflict_record = await refund(conflict_parallel, context(amount=150), [])
        self.assertFalse(conflict_record.proceeds)
        self.assertEqual(
            conflict_record.verdict.reason, "host_error:transform_conflict"
        )

    async def test_invalid_amounts_fail_closed(self):
        for amount in (-1, 0, True, "40", None):
            with self.subTest(amount=amount):
                record = await refund(self.host, context(amount=amount), self.ledger)
                self.assertFalse(record.proceeds)
                self.assertEqual(record.verdict.reason, "amount_invalid")
                self.assertEqual(len(record.verdicts), 2)
        self.assertEqual(self.ledger, [])

    async def test_evaluation_error_denies_and_other_control_still_runs(self):
        def broken_policy(_invocation):
            raise RuntimeError("deterministic test failure")

        host = SequentialHookHost(
            [
                (
                    "broken",
                    AcsInterceptor(
                        str(EXAMPLE / "limits.yaml"), policy_dispatcher=broken_policy
                    ),
                ),
                ("orders", AcsInterceptor(str(EXAMPLE / "orders.yaml"))),
            ]
        )
        record = await refund(host, context(), self.ledger)
        self.assertFalse(record.proceeds)
        self.assertEqual(
            record.verdict.reason, "runtime_error:policy_invocation_failed"
        )
        self.assertEqual([v.name for v in record.verdicts], ["broken", "orders"])
        self.assertEqual(record.verdicts[1].decision, Decision.ALLOW)
        self.assertEqual(self.ledger, [])

    async def test_unbound_point_never_reaches_operation(self):
        ctx = {
            "spec": AGENT_HOOKS_SPEC,
            "timestamp": "2026-01-01T00:00:00Z",
            "interception_point": "input",
            "input": {"role": "user", "content": "hello"},
        }
        record = await refund(self.host, ctx, self.ledger)
        self.assertFalse(record.proceeds)
        self.assertEqual(
            record.verdict.reason, "runtime_error:intervention_point_unknown"
        )
        self.assertEqual(len(record.verdicts), 2)
        self.assertEqual(self.ledger, [])

    async def test_unserializable_input_raises_without_effect_or_record(self):
        with self.assertRaises(TypeError):
            await refund(self.host, context(amount=object()), self.ledger)
        self.assertEqual(self.ledger, [])
        self.assertEqual(len(self.host.results), 0)

    async def test_record_buffer_is_bounded_and_can_be_drained(self):
        for number in range(500):
            ctx = refund_request(str(number), "A-1001", 40)
            await refund(self.host, ctx, self.ledger)
            await asyncio.sleep(0)
        self.assertEqual(len(self.host.results), 100)
        self.assertEqual(self.host.records_dropped, 400)
        drained = self.host.take_records()
        self.assertEqual([r.sequence for r in drained], list(range(400, 500)))
        self.assertEqual(len(self.host.results), 0)
        self.assertEqual(len(self.ledger), 500)

    async def test_draining_each_call_retains_no_copies_and_drops_nothing(self):
        for number in range(500):
            ctx = refund_request(str(number), "A-1001", 40)
            record = await refund(self.host, ctx, self.ledger)
            self.assertEqual(self.host.take_records(), [record])
            self.assertEqual(len(self.host.results), 0)
            await asyncio.sleep(0)
        self.assertEqual(self.host.records_dropped, 0)

    async def test_liftable_deny_blocks_without_approval_resolver(self):
        def needs_review(_invocation):
            return {"decision": "escalate", "reason": "review_required"}

        host = SequentialHookHost(
            [
                (
                    "review",
                    AcsInterceptor(
                        str(EXAMPLE / "limits.yaml"), policy_dispatcher=needs_review
                    ),
                ),
                ("orders", AcsInterceptor(str(EXAMPLE / "orders.yaml"))),
            ]
        )
        blocked = await refund(host, context(), self.ledger)
        self.assertFalse(blocked.proceeds)
        self.assertEqual(blocked.verdict.decision, Decision.DENY)
        self.assertEqual(blocked.verdict.approval, {})
        self.assertEqual(self.ledger, [])

    async def test_invalid_transform_fails_closed_at_projection(self):
        def invalid_transform(_invocation):
            return {
                "decision": "transform",
                "transform": {"path": "$target.missing", "value": 1},
            }

        host = SequentialHookHost(
            [
                (
                    "invalid",
                    AcsInterceptor(
                        str(EXAMPLE / "limits.yaml"),
                        policy_dispatcher=invalid_transform,
                    ),
                ),
                ("orders", AcsInterceptor(str(EXAMPLE / "orders.yaml"))),
            ]
        )
        record = await refund(host, context(), self.ledger)
        self.assertFalse(record.proceeds)
        self.assertEqual(record.verdict.reason, "runtime_error:policy_output_invalid")
        self.assertEqual(self.ledger, [])

    async def test_full_example(self):
        from compose import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            await main(self.host)
        self.assertIn("deny: combined=deny, proceeds=False", output.getvalue())
        self.assertIn("transform: combined=transform, proceeds=True", output.getvalue())
        self.assertEqual(len(self.host.results), 0)
        self.assertEqual(self.host.records_dropped, 0)


if __name__ == "__main__":
    unittest.main()
