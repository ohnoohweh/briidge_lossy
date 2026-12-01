#!/usr/bin/env python3
"""Fail when the published runtime option type matrix has product drift.

The companion report continues to show product-specific missing options for
review. This guard makes a newly introduced TYPE-MISMATCH row an actionable CI
failure, preserving the current zero-mismatch baseline across Swift
iOS/macOS/Linux and Python macOS/Linux/Windows.
"""
from __future__ import annotations

import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from report_runtime_option_type_matrix import rows


def mismatch_rows() -> list[tuple[str, tuple[str, ...], str]]:
    """Return type mismatches, excluding existing product-specific absences."""
    return [row for row in rows() if row[2] == "**TYPE-MISMATCH**"]


def main() -> int:
    mismatches = mismatch_rows()
    if not mismatches:
        print("Runtime option type matrix guard passed.")
        return 0

    sys.stderr.write("Runtime option type mismatches detected:\n")
    for key, values, status in mismatches:
        sys.stderr.write(f"  {key}: {status} ({', '.join(values)})\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
