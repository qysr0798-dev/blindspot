import pytest

from blindspot import attack, fixer, judge, seed, sigma


def test_parse_errors():
    for bad in ["", "just text", "title: x", "title: x\ndetection: {condition: sel}",
                "title: x\ndetection:\n  sel: {A: 1}\n", "title: x\ndetection:\n  sel: [[1]]\n  condition: sel"]:
        with pytest.raises(sigma.SigmaError):
            sigma.parse(bad)


def test_broken_rule_reports_broken(data_dir):
    r = judge.judge(None, "title: x\ndetection:\n  sel: {A: 1}\n  condition: sel and nope\n", use_llm=False)
    assert r["verdict"] == "broken" and r["overall"] == 0


def test_catalog_is_deterministic():
    a = attack.variant_corpus(["T1059.001"], seed=1)
    b = attack.variant_corpus(["T1059.001"], seed=1)
    assert [e for e, _, _ in a] == [e for e, _, _ in b]
    assert len(attack.benign_corpus()) >= len(attack.BENIGN_TEMPLATES)


def test_baselines_detectable_by_their_own_hints():
    """Sanity: every baseline variant has at least one hint that a rule can use."""
    for t in attack.CATALOG.values():
        assert any(v.kind == "baseline" for v in t.variants), t.id
        for v in t.variants:
            if v.kind == "baseline":
                assert v.hints, (t.id, v.name)


@pytest.mark.parametrize("rule_yaml", seed.RULES)
def test_autofix_never_regresses_and_usually_improves(data_dir, rule_yaml):
    before = judge.judge(None, rule_yaml, use_llm=False)
    prop = fixer.propose(None, rule_yaml, use_llm=False)
    after = prop["after_report"]
    b, a = before["agents"], after["agents"]
    assert a["detection"]["metrics"]["baseline_detected"] >= b["detection"]["metrics"]["baseline_detected"]
    assert a["noise"]["metrics"]["false_positives"] <= b["noise"]["metrics"]["false_positives"]
    assert after["overall"] >= before["overall"]
    # proposed YAML must itself be valid Sigma that the engine accepts
    again = judge.judge(None, prop["proposed_yaml"], use_llm=False)
    assert again["verdict"] != "broken"
    assert abs(again["overall"] - after["overall"]) < 0.01


def test_autofix_removes_false_positives(data_dir):
    noisy = seed.RULES[2]  # Scheduled Task Created: fires on Google/OneDrive updaters
    before = judge.judge(None, noisy, use_llm=False)
    assert before["agents"]["noise"]["metrics"]["false_positives"] > 0
    prop = fixer.propose(None, noisy, use_llm=False)
    assert prop["after_report"]["agents"]["noise"]["metrics"]["false_positives"] == 0
    assert prop["after_report"]["agents"]["detection"]["score"] == 100
