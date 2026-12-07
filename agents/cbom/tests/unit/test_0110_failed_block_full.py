"""0110 (user, 2026-12-04: "yes"): the readiness block always has every key.

When the policy file fails to load (F2), the block used to be the short form
`{status, scope, policy: null, in_scope_total, ready, not_ready, document}`. Now every
reader gets the same keys in every case: the policy is `null` (none was loaded, so there is no
`{id, sha256}` to name) and the tallies are present and empty. A failed run with a policy
keeps its own block (counts per policy class, all zero).
"""

from __future__ import annotations

from typing import Any

from _agent_events import RSA_SOURCE, new_repo, result_of, run_agent, write

import cbom_agent.core.policy as core_policy
from cbom_agent.core.assemble import QUANTUM_KEYS, failed_result
from cbom_agent.core.policy import load_policy

EMPTY_TALLIES = {
    "in_scope_total": 0, "ready": 0, "not_ready": 0, "counts": {}, "by_function": {},
    "quantum": dict.fromkeys(QUANTUM_KEYS, 0), "shor_vulnerable_key_establishment": 0,
    "libraries": 0, "incomplete_sources": [], "incomplete_sources_total": 0,
}


def test_without_a_policy_the_block_has_every_key_of_the_full_one() -> None:
    full = failed_result(load_policy(), scope="full").pqc_readiness
    bare = failed_result(None, scope="full").pqc_readiness
    assert list(bare) == list(full)


def test_without_a_policy_the_tallies_are_empty_and_no_policy_is_named() -> None:
    out = failed_result(None, scope="changed-files")
    assert out.pqc_readiness == {"status": "failed", "scope": "changed-files", "policy": None,
                                 **EMPTY_TALLIES, "document": "not_built"}
    assert (out.findings, out.score, out.document) == ([], 0, None)


def test_with_a_policy_the_failed_block_counts_every_class_at_zero() -> None:
    policy = load_policy()
    block = failed_result(policy, scope="full").pqc_readiness
    assert block["counts"] == dict.fromkeys(policy.class_ids, 0)
    assert block["policy"] == {"id": policy.id, "sha256": policy.sha256}


def test_the_agent_sends_the_full_block_when_the_policy_fails_to_load(
    neutral_dir: Any, monkeypatch: Any,
) -> None:
    root = new_repo(neutral_dir)
    write(root, "app/k0.py", RSA_SOURCE)

    def bad(*_args: Any, **_kwargs: Any) -> Any:
        raise core_policy.PolicyError("malformed policy pqc_policy.json: KeyError")

    monkeypatch.setattr(core_policy, "_vendored", bad)
    monkeypatch.setattr(core_policy, "_load", bad)
    block = result_of(run_agent(root))["pqc_readiness"]
    assert block == {"status": "failed", "scope": "full", "policy": None, **EMPTY_TALLIES,
                     "document": "not_built"}
