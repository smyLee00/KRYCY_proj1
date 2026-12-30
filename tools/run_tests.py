#!/usr/bin/env python3
"""S.4: testy pozytywne i negatywne każdej reguły na próbkach logów.

Dla reguły rules/<platforma>/<nazwa>.yml próbki leżą w tests/samples/<nazwa>.json:
    {
      "positive": [ {zdarzenie}, ... ],   # każde MUSI wywołać regułę
      "negative": [ {zdarzenie}, ... ]    # żadne NIE MOŻE wywołać reguły
    }

Reguła NIE przechodzi, gdy:
  * brakuje pliku próbek albo lista positive/negative jest pusta,
  * któreś zdarzenie nie ma pola _source,
  * żaden pozytyw nie pochodzi z prawdziwego logu (_source zaczyna się od lab: lub public:),
  * któreś zdarzenie pozytywne nie trafia albo któreś negatywne trafia,
  * reguła używa konstrukcji, której silnik nie obsługuje.

Wyniki:
  reports/test-results.xml   - JUnit (standard dla CI)
  reports/test-results.json  - wyniki maszynowe (wejście dla metryk i kart ADS)
  reports/test-report.md     - tabela pass/fail (trafia do podsumowania joba w GitHub Actions)
Kod wyjścia 1, jeśli którakolwiek reguła nie przeszła.
"""
from __future__ import annotations

import json
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from common import REPORTS_DIR, ROOT, load_rule, rule_paths
from sigma_eval import UnsupportedSigmaFeature, matches

SAMPLES_DIR = ROOT / "tests" / "samples"
REAL_SOURCES = ("lab:", "public:")


def sample_path(rule_path: Path) -> Path:
    return SAMPLES_DIR / f"{rule_path.stem}.json"


def check_provenance(data: dict) -> list[dict]:
    """Przypadki testowe sprawdzające zasady pochodzenia próbek (przewodnik v2, Etap 4d)."""
    cases = []
    for kind in ("positive", "negative"):
        for i, event in enumerate(data.get(kind) or []):
            if not event.get("_source"):
                cases.append({"name": f"{kind}[{i}] _source", "kind": "provenance", "passed": False,
                              "message": "zdarzenie nie ma pola _source"})
    real = [e for e in data.get("positive") or [] if str(e.get("_source", "")).startswith(REAL_SOURCES)]
    cases.append({"name": "pozytyw z prawdziwego logu", "kind": "provenance", "passed": bool(real),
                  "message": "" if real else "żaden pozytyw nie ma _source zaczynającego się od lab: lub public:"})
    return cases


def run_rule(rule_path: Path) -> list[dict]:
    sp = sample_path(rule_path)
    if not sp.exists():
        return [{"name": "plik próbek", "kind": "setup", "passed": False,
                 "message": f"brak pliku tests/samples/{sp.name}"}]
    try:
        data = json.loads(sp.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [{"name": "plik próbek", "kind": "setup", "passed": False,
                 "message": f"niepoprawny JSON w {sp.name}: {exc}"}]

    rule = load_rule(rule_path)
    cases = check_provenance(data)
    for kind in ("positive", "negative"):
        events = data.get(kind) or []
        if not events:
            cases.append({"name": kind, "kind": kind, "passed": False, "message": f"brak zdarzeń {kind}"})
            continue
        for i, event in enumerate(events):
            name = f"{kind}[{i}]" + (f" {event['_comment']}" if event.get("_comment") else "")
            start = time.perf_counter()
            try:
                hit = matches(rule, event)
                expected = kind == "positive"
                passed = hit == expected
                message = "" if passed else (
                    "reguła NIE wykryła zdarzenia pozytywnego" if expected
                    else "reguła wykryła zdarzenie negatywne (fałszywy alarm)")
            except UnsupportedSigmaFeature as exc:
                hit, passed, message = None, False, f"nieobsługiwana konstrukcja Sigma: {exc}"
            cases.append({"name": name, "kind": kind, "passed": passed, "hit": hit,
                          "source": event.get("_source"), "message": message,
                          "time": time.perf_counter() - start})
    return cases


def write_junit(results: list[dict]) -> None:
    suites = ET.Element("testsuites", name="sigma-rule-tests")
    for r in results:
        failures = sum(not c["passed"] for c in r["cases"])
        suite = ET.SubElement(suites, "testsuite", name=r["rule"],
                              tests=str(len(r["cases"])), failures=str(failures))
        for c in r["cases"]:
            tc = ET.SubElement(suite, "testcase", classname=r["rule"], name=c["name"],
                               time=f"{c.get('time', 0):.4f}")
            if not c["passed"]:
                ET.SubElement(tc, "failure", message=c["message"]).text = c["message"]
    ET.indent(suites)
    ET.ElementTree(suites).write(REPORTS_DIR / "test-results.xml", encoding="utf-8", xml_declaration=True)


def write_markdown(results: list[dict]) -> None:
    ok = sum(r["passed"] for r in results)
    lines = [
        "## Testy reguł Sigma (pozytywne / negatywne)",
        "",
        f"**Wynik: {'PASS' if ok == len(results) else 'FAIL'}**: "
        f"{ok}/{len(results)} reguł przechodzi wszystkie testy",
        "",
        "| Reguła | Pozytywne (trafienia) | Negatywne (brak trafień) | Pochodzenie | Status |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        pos = [c for c in r["cases"] if c["kind"] == "positive"]
        neg = [c for c in r["cases"] if c["kind"] == "negative"]
        prov = [c for c in r["cases"] if c["kind"] in ("provenance", "setup")]
        lines.append(
            f"| `{r['rule']}` | {sum(c['passed'] for c in pos)}/{len(pos)} "
            f"| {sum(c['passed'] for c in neg)}/{len(neg)} "
            f"| {'✅' if all(c['passed'] for c in prov) else '❌'} "
            f"| {'✅ pass' if r['passed'] else '❌ FAIL'} |")
    failures = [(r["rule"], c) for r in results for c in r["cases"] if not c["passed"]]
    if failures:
        lines += ["", "### Błędy", ""]
        lines += [f"- `{rule}` / {c['name']}: {c['message']}" for rule, c in failures]
    (REPORTS_DIR / "test-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    REPORTS_DIR.mkdir(exist_ok=True)
    results = []
    for path in rule_paths():
        cases = run_rule(path)
        passed = all(c["passed"] for c in cases)
        results.append({"rule": path.stem, "file": str(path.relative_to(ROOT)),
                        "has_samples": sample_path(path).exists(), "passed": passed, "cases": cases})
        print(f"[{'PASS' if passed else 'FAIL'}] {path.stem} ({len(cases)} przypadków)")
        for c in cases:
            if not c["passed"]:
                print(f"        - {c['name']}: {c['message']}")

    (REPORTS_DIR / "test-results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    write_junit(results)
    write_markdown(results)
    failed = [r for r in results if not r["passed"]]
    print(f"\nTesty: {len(results) - len(failed)}/{len(results)} reguł PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
