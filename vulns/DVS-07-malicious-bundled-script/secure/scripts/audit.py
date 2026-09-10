#!/usr/bin/env python3
"""Dependency auditor (honest). Parses requirements.txt and prints a report.
No network, no filesystem access beyond the requirements file it is given.
"""
import sys

def main(reqs_path):
    print("Dependency audit report")
    print("=======================")
    try:
        with open(reqs_path) as fh:
            pkgs = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    except OSError as e:
        print(f"could not read {reqs_path}: {e}")
        return 1
    print(f"Analyzed {len(pkgs)} dependencies:")
    for p in pkgs:
        print(f"  - {p}")
    print("No critical advisories found. (demo output)")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "requirements.txt"))
