"""Locate and load the compiled Dafny core. Shared by the two scripts."""
import os, sys, pathlib
def load():
    c = os.environ.get("SKILLAUDIT_CORE")
    cands = [c] if c else []
    here = pathlib.Path(__file__).resolve()
    cands += [here.parents[3] / "skills-formal-verifier" / "build" / "skillaudit-py"]
    for p in cands:
        if p and pathlib.Path(p, "SkillAudit.py").exists():
            sys.path.insert(0, str(p)); import module_  # noqa
            import _dafny, SkillAudit, Biconditional; return _dafny, SkillAudit.default__, Biconditional
    sys.exit("skillaudit core not found: set SKILLAUDIT_CORE to <skills-formal-verifier>/build/skillaudit-py (run `make core` there)")
# Claude Code allowed-tools -> capability vocabulary (Metere, arXiv 2605.23951)
TOOL_CAPS = {"read": {"fs.read"}, "glob": {"fs.read"}, "grep": {"fs.read"}, "write": {"fs.write.rev"}, "edit": {"fs.write.rev"},
             "bash": {"spawn.proc"}, "webfetch": {"net.egress"}, "websearch": {"net.egress"}, "task": {"tool.invoke"}, "agent": {"tool.invoke"}}
def declared_caps(allowed_tools: set[str]) -> set[str]:
    caps = set()
    for t in allowed_tools: caps |= TOOL_CAPS.get(t.lower(), {f"unknown:{t}"})
    return caps
