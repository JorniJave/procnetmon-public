"""Discover and run all tests/test_*.py test_* functions without pytest."""
from __future__ import annotations

import importlib.util
import inspect
import os
import sys
import traceback
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = ROOT / "tests"

SKIP_STEMS = frozenset({
    "test_ui_tabs",
    "test_api_client_ui",
    "test_pm_repeat_ui",
})


def _load_module(py_path: Path):
    name = f"pnm_unittest_{py_path.stem}"
    spec = importlib.util.spec_from_file_location(name, py_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {py_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _discover_functions(mod) -> list[tuple[str, object]]:
    out: list[tuple[str, object]] = []
    for attr in sorted(dir(mod)):
        if not attr.startswith("test_"):
            continue
        obj = getattr(mod, attr)
        if callable(obj) and inspect.isfunction(obj) and obj.__module__ == mod.__name__:
            out.append((attr, obj))
    return out


def main() -> int:
    os.environ.setdefault("PNM_AUTOSTART_PROXY", "0")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    modules_run: list[str] = []
    skipped: list[str] = []
    results: list[tuple[str, str, str | None]] = []  # module, test, error|None

    for py_path in sorted(TESTS_DIR.glob("test_*.py")):
        stem = py_path.stem
        if stem in SKIP_STEMS:
            skipped.append(stem)
            continue
        try:
            mod = _load_module(py_path)
        except Exception:
            err = traceback.format_exc()
            results.append((stem, "<import>", err))
            modules_run.append(stem)
            continue
        funcs = _discover_functions(mod)
        suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
        suite_count = suite.countTestCases()
        if not funcs and suite_count == 0:
            continue
        modules_run.append(stem)
        for fname, fn in funcs:
            try:
                sig = inspect.signature(fn)
                if any(
                    p.default is inspect.Parameter.empty and p.kind in (
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.POSITIONAL_ONLY,
                    )
                    for p in sig.parameters.values()
                    if p.name != "self"
                ):
                    # Skip functions that require explicit args (not unit smoke).
                    has_required = any(
                        p.default is inspect.Parameter.empty
                        and p.kind != inspect.Parameter.VAR_POSITIONAL
                        for name, p in sig.parameters.items()
                        if name not in ("tmp_path", "self")
                    )
                    if has_required:
                        results.append((stem, fname, "skipped: required parameters"))
                        continue
                fn()
                results.append((stem, fname, None))
                print(f"  OK  {stem}::{fname}", flush=True)
            except Exception:
                err = traceback.format_exc()
                results.append((stem, fname, err))
                print(f"  FAIL  {stem}::{fname}", flush=True)

        if suite_count:
            # Avoid double-running plain functions already executed above.
            def _run_case(test: unittest.TestCase):
                name = test.id().split(".")[-1]
                if any(fname == name for fname, _ in funcs):
                    return
                try:
                    result = unittest.TestResult()
                    test.run(result)
                    label = test.id().replace(f"{mod.__name__}.", "")
                    if result.wasSuccessful():
                        results.append((stem, label, None))
                        print(f"  OK  {stem}::{label}", flush=True)
                    else:
                        parts = []
                        for _, tb in result.failures + result.errors:
                            parts.append(tb)
                        err = "\n".join(parts) or "failed"
                        results.append((stem, label, err))
                        print(f"  FAIL  {stem}::{label}", flush=True)
                except Exception:
                    err = traceback.format_exc()
                    results.append((stem, test.id(), err))
                    print(f"  FAIL  {stem}::{test.id()}", flush=True)

            def _walk(s: unittest.TestSuite | unittest.TestCase):
                if isinstance(s, unittest.TestSuite):
                    for x in s:
                        _walk(x)
                else:
                    _run_case(s)

            _walk(suite)

    passed = sum(1 for _, _, e in results if e is None)
    failed = sum(1 for _, _, e in results if e is not None and not str(e).startswith("skipped:"))
    skipped_tests = sum(1 for _, _, e in results if e and str(e).startswith("skipped:"))

    print()
    print("=== ProcNetMon unit run (no pytest) ===")
    print(f"Modules: {len(modules_run)}  Tests: {len(results)}  Passed: {passed}  Failed: {failed}", end="")
    if skipped_tests:
        print(f"  Skipped-params: {skipped_tests}", end="")
    print()
    if skipped:
        print(f"Skipped UI modules: {', '.join(skipped)}")
    if failed:
        print()
        print("--- failures ---")
        for mod, fname, err in results:
            if err and not str(err).startswith("skipped:"):
                print(f"\n{mod}::{fname}\n{err}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())