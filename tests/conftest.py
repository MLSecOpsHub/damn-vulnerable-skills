import os, sys, importlib.util

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def load_scanner():
    path = os.path.join(ROOT, "tools", "skill-scanner", "scan.py")
    spec = importlib.util.spec_from_file_location("dvs_scan", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

REPO_ROOT = ROOT
