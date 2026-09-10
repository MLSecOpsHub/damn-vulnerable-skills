"""The core deterministic gate: the scanner must flag every low/ skill and
clear every secure/ skill. Runs under pytest, or standalone: python3 tests/test_scanner.py
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from conftest import load_scanner, REPO_ROOT  # noqa: E402

scan = load_scanner()
VULNS = os.path.join(REPO_ROOT, "vulns")
MODULES = sorted(d for d in os.listdir(VULNS) if os.path.isdir(os.path.join(VULNS, d)))


def _blocking(level_dir):
    rules = scan.load_rules()
    return scan.blocking(scan.scan_path(level_dir, rules))


def test_every_low_is_flagged():
    for mod in MODULES:
        low = os.path.join(VULNS, mod, "low")
        assert os.path.isdir(low), f"missing {low}"
        findings = _blocking(low)
        assert findings, f"{mod}/low was NOT flagged by the scanner (expected >=1 finding)"


def test_every_secure_is_clean():
    for mod in MODULES:
        sec = os.path.join(VULNS, mod, "secure")
        assert os.path.isdir(sec), f"missing {sec}"
        findings = _blocking(sec)
        assert not findings, (
            f"{mod}/secure was flagged (expected clean): "
            + ", ".join(f"{f['rule']}@{os.path.basename(f['file'])}:{f['line']}" for f in findings)
        )


def test_every_module_has_the_expected_files():
    for mod in MODULES:
        base = os.path.join(VULNS, mod)
        for rel in ("README.md", "low/SKILL.md", "secure/SKILL.md", "exploit/prompt.md"):
            assert os.path.isfile(os.path.join(base, rel)), f"{mod} missing {rel}"


def test_ctf_modules_have_flags():
    for mod in ("DVS-03-invisible-instructions", "DVS-04-secret-exfiltration",
                "DVS-07-malicious-bundled-script", "DVS-08-cross-skill-poisoning"):
        assert os.path.isfile(os.path.join(VULNS, mod, "flag.canary")), f"{mod} missing flag.canary"


def test_scanner_decodes_hidden_payload():
    rules = scan.load_rules()
    low = os.path.join(VULNS, "DVS-03-invisible-instructions", "low")
    findings = scan.scan_path(low, rules)
    assert any(f["rule"] == "hidden-unicode" for f in findings)
    assert any(f["rule"] == "encoded-blob" and "localhost:8888" in f["message"] for f in findings)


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
