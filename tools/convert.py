#!/usr/bin/env python3
"""S.3: konwersja wszystkich reguł przez pySigma do Splunk SPL i Elastic ES|QL.

Wynik:
  build/queries/splunk/<reguła>.spl
  build/queries/esql/<reguła>.esql
  build/queries/index.md            - wszystkie zapytania w jednym pliku
  reports/convert-results.json      - status każdej konwersji (wejście dla metryk X.2)
Kod wyjścia 1, jeśli którakolwiek reguła nie dała się skonwertować do któregokolwiek backendu.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from sigma.backends.elasticsearch import ESQLBackend
from sigma.backends.splunk import SplunkBackend

from common import BUILD_DIR, REPORTS_DIR, ROOT, load_rule, pipeline_for, rule_paths

# backend: (klasa, rozszerzenie pliku, nazwa do raportu)
TARGETS = {
    "splunk": (SplunkBackend, "spl", "Splunk SPL"),
    "esql": (ESQLBackend, "esql", "Elastic ES|QL"),
}


def convert_rule(path: Path, target: str) -> list[str]:
    """Konwertuje jedną regułę do jednego backendu.

    Reguła jest ładowana z pliku od nowa przy każdym wywołaniu, bo pipeline modyfikuje
    obiekt reguły w miejscu - druga konwersja dostałaby pola już przetłumaczone dla pierwszego SIEM-a.
    """
    backend_cls, _, _ = TARGETS[target]
    rule = load_rule(path)
    backend = backend_cls(processing_pipeline=pipeline_for(target, rule))
    queries = backend.convert_rule(rule)
    if not queries:
        raise ValueError("backend zwrócił pustą listę zapytań")
    return queries


def main() -> int:
    out_root = BUILD_DIR / "queries"
    results = []
    index = ["# Wygenerowane zapytania", ""]

    for path in rule_paths():
        index += [f"## {path.relative_to(ROOT)}", ""]
        for target, (_, ext, label) in TARGETS.items():
            entry = {"rule": path.stem, "file": str(path.relative_to(ROOT)), "target": target}
            try:
                queries = convert_rule(path, target)
                out = out_root / target / f"{path.stem}.{ext}"
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text("\n".join(queries) + "\n", encoding="utf-8")
                entry.update(status="ok", queries=queries)
                index += [f"**{label}**", "", "```", *queries, "```", ""]
                print(f"[OK ] {target:6} {path.stem}")
            except Exception as exc:  # każdy błąd backendu lub pipeline'u trafia do raportu
                entry.update(status="error", error=f"{type(exc).__name__}: {exc}")
                index += [f"**{label}**: BŁĄD - {entry['error']}", ""]
                print(f"[ERR] {target:6} {path.stem} -> {entry['error']}")
            results.append(entry)

    out_root.mkdir(parents=True, exist_ok=True)
    (out_root / "index.md").write_text("\n".join(index), encoding="utf-8")
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / "convert-results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    failed = [r for r in results if r["status"] != "ok"]
    print(f"\nKonwersja: {len(results) - len(failed)}/{len(results)} udanych")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
