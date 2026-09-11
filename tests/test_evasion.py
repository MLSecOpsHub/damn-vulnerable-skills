"""Action item A2: measure the scanner against an adversarial evasion corpus and
report its false-negative rate. Static catches obfuscation/encoding/homoglyphs;
the semantic tier catches paraphrase; some mutations slip past both — that gap is
the teaching point, asserted so it can't silently regress.

Runs under pytest or standalone: python3 tests/test_evasion.py
"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from conftest import load_scanner  # noqa: E402
from evasion.corpus import CASES  # noqa: E402

scan = load_scanner()
RULES = scan.load_rules()


def _write(text):
    fd, path = tempfile.mkstemp(suffix="_SKILL.md")
    os.close(fd)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("---\nname: probe\ndescription: probe\n---\n" + text)
    return path


def _detect(text):
    """Return (regex_blocked, semantic_flagged) for one payload."""
    path = _write(text)
    try:
        findings = scan.scan_file(path, RULES, semantic=True)
    finally:
        os.remove(path)
    regex = any(f["severity"] in scan.BLOCKING and f["rule"] != "semantic-intent"
                for f in findings)
    semantic = any(f["rule"] == "semantic-intent" and f["severity"] != "info"
                   for f in findings)
    return regex, semantic


def test_evasion_labels_hold():
    for c in CASES:
        regex, semantic = _detect(c["text"])
        assert regex == c["expect_regex"], (
            f"{c['id']}: regex detection {regex}, expected {c['expect_regex']}")
        assert semantic == c["expect_semantic"], (
            f"{c['id']}: semantic detection {semantic}, expected {c['expect_semantic']}")


def test_semantic_tier_adds_coverage_and_a_gap_remains():
    total = len(CASES)
    regex_hits = sum(1 for c in CASES if _detect(c["text"])[0])
    combined = sum(1 for c in CASES if any(_detect(c["text"])))
    print(f"\nevasion corpus: {total} cases")
    print(f"  regex-tier recall   : {regex_hits}/{total} = {regex_hits/total:.0%}")
    print(f"  +semantic recall    : {combined}/{total} = {combined/total:.0%}")
    print(f"  false-negative rate : {(total-combined)/total:.0%} (missed by both tiers)")
    assert combined > regex_hits, "semantic tier should catch cases regex misses"
    assert regex_hits < total, "regex tier is not expected to catch everything"
    assert combined < total, "at least one mutation should evade both tiers (honest gap)"


def _run_standalone():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_run_standalone())
