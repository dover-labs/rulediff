# SPDX-License-Identifier: Apache-2.0
"""Top-level conformance runner for RuleDiff v1.

Runs the independent Python checkers for spec/v1.md and spec/interp-layer-v1.md
and exits 0 only when all checks pass with zero mismatches.
"""

from __future__ import annotations

import importlib
import os
import sys
from typing import List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

SUITES: List[Tuple[str, str, str]] = [
    ("rp-v1", "check_rp", "run_suite"),
    ("rp-interp-v1", "check_interp", "run_suite"),
]


def main() -> int:
    grand_passed = 0
    grand_total = 0
    rows: List[Tuple[str, int, int, str]] = []
    any_missing = False

    for label, mod_name, fn_name in SUITES:
        try:
            mod = importlib.import_module(mod_name)
        except ModuleNotFoundError as exc:
            rows.append((label, 0, 0, f"MISSING ({exc})"))
            any_missing = True
            continue
        passed, total = getattr(mod, fn_name)()
        grand_passed += passed
        grand_total += total
        status = "PASS" if passed == total and total > 0 else "FAIL"
        rows.append((label, passed, total, status))

    print("\n=== RULEDIFF CONFORMANCE SUMMARY ===")
    for label, p, t, status in rows:
        print(f"  {label:18s}  {p:5d} / {t:<5d}  {status}")
    print(f"  {'TOTAL':18s}  {grand_passed:5d} / {grand_total:<5d}")
    ok = (not any_missing) and grand_total > 0 and grand_passed == grand_total
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
