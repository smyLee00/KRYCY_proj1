#!/usr/bin/env python3
"""S.6: karty ADS (Palantir Alerting and Detection Strategy) generowane z metadanych reguł.

Skąd bierze się każda sekcja karty:
  Goal                         <- description
  Categorization               <- tags attack.* (taktyki i techniki z linkami do ATT&CK)
  Strategy Abstract            <- ads.strategy + blok detection reguły
  Technical Context            <- logsource + ads.technical_context + zapytania SPL i ES|QL (Etap 3)
  Blind Spots and Assumptions  <- ads.blind_spots
  False Positives              <- falsepositives
  Validation                   <- tests/samples/<reguła>.json (zdarzenia z _source) + wynik testu (Etap 5)
  Priority                     <- level
  Response                     <- ads.response
  Additional Resources         <- references

Wynik: build/ads/<reguła>.md oraz build/ads/README.md (indeks).
Kod wyjścia 1, jeśli którejś regule brakuje wymaganych metadanych - CI wymusza pełną dokumentację.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from common import BUILD_DIR, REPORTS_DIR, ROOT, load_rule, rule_paths
from convert import TARGETS, convert_rule

SAMPLES_DIR = ROOT / "tests" / "samples"
REQUIRED_ADS = ("strategy", "technical_context", "blind_spots", "response")
PRIORITY = {
    "critical": "Critical: natychmiastowa reakcja, możliwa aktywna kompromitacja.",
    "high": "High: obsługa w bieżącej zmianie SOC.",
    "medium": "Medium: analiza w ciągu dnia roboczego.",
    "low": "Low: przegląd okresowy.",
    "informational": "Informational: kontekst dla innych alertów.",
}


def attack_tags(rule) -> tuple[list[str], list[str]]:
    """(taktyki, techniki) z tagów attack.* reguły."""
    tactics, techniques = [], []
    for tag in rule.tags:
        if tag.namespace != "attack":
            continue
        if tag.name[:1].lower() == "t" and tag.name[1:2].isdigit():
            techniques.append(tag.name.upper())
        else:
            tactics.append(tag.name.lower())
    return tactics, techniques


def technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def missing_metadata(rule) -> list[str]:
    missing = [f for f in ("description", "falsepositives", "level", "references") if not getattr(rule, f)]
    if not attack_tags(rule)[1]:
        missing.append("tags (attack.tXXXX)")
    ads = rule.custom_attributes.get("ads") or {}
    missing += [f"ads.{key}" for key in REQUIRED_ADS if not str(ads.get(key) or "").strip()]
    return missing


def load_test_results() -> dict:
    path = REPORTS_DIR / "test-results.json"
    if not path.exists():
        return {}
    return {r["rule"]: r for r in json.loads(path.read_text(encoding="utf-8"))}


def test_summary(result: dict | None) -> str:
    if result is None:
        return "brak wyników (uruchom `make test` przed `make ads`)"
    pos = [c for c in result["cases"] if c["kind"] == "positive"]
    neg = [c for c in result["cases"] if c["kind"] == "negative"]
    return (f"{'PASS' if result['passed'] else 'FAIL'}: pozytywne {sum(c['passed'] for c in pos)}/{len(pos)}, "
            f"negatywne {sum(c['passed'] for c in neg)}/{len(neg)}")


def render(path: Path, rule, test_result: dict | None) -> str:
    ads = rule.custom_attributes["ads"]
    tactics, techniques = attack_tags(rule)
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    detection = yaml.safe_dump(raw["detection"], sort_keys=False, allow_unicode=True).strip()
    ls = rule.logsource
    logsource = ", ".join(f"{k}: `{v}`" for k, v in
                          (("product", ls.product), ("category", ls.category), ("service", ls.service)) if v)
    level = rule.level.name.lower()

    samples_file = SAMPLES_DIR / f"{path.stem}.json"
    samples = json.loads(samples_file.read_text(encoding="utf-8")) if samples_file.exists() else {}

    out = [
        f"# ADS: {rule.title}",
        "",
        "| Pole | Wartość |",
        "|---|---|",
        f"| ID reguły | `{rule.id}` |",
        f"| Plik | `{path.relative_to(ROOT)}` |",
        f"| Status | {rule.status.name.lower() if rule.status else '-'} |",
        f"| Autor | {rule.author or '-'} |",
        f"| Data | {rule.date or '-'} |",
        "",
        "## Goal", "", rule.description, "",
        "## Categorization", "",
        *[f"- Taktyka: `{t}`" for t in tactics],
        *[f"- Technika: [{t}]({technique_url(t)})" for t in techniques],
        "",
        "## Strategy Abstract", "", ads["strategy"], "",
        "Logika detekcji (blok `detection` reguły Sigma):", "", "```yaml", detection, "```", "",
        "## Technical Context", "", f"Źródło logów: {logsource}", "", ads["technical_context"], "",
        "Zapytania wygenerowane przez pySigma:", "",
    ]
    for target, (_, _, label) in TARGETS.items():
        try:
            out += [f"**{label}**", "", "```", *convert_rule(path, target), "```", ""]
        except Exception as exc:  # karta powstaje nawet przy błędzie konwersji, błąd jest widoczny w treści
            out += [f"**{label}**: konwersja nieudana: {exc}", ""]
    out += [
        "## Blind Spots and Assumptions", "", ads["blind_spots"], "",
        "## False Positives", "", *[f"- {fp}" for fp in rule.falsepositives], "",
        "## Validation", "",
        f"Testy regresyjne: `tests/samples/{path.stem}.json`, uruchamiane w CI przy każdym pull requeście. "
        f"Ostatni wynik: **{test_summary(test_result)}**.", "",
        "| Rodzaj | Opis | Pochodzenie (`_source`) |",
        "|---|---|---|",
    ]
    for kind, label in (("positive", "pozytyw"), ("negative", "negatyw")):
        for event in samples.get(kind) or []:
            out.append(f"| {label} | {event.get('_comment', '-')} | `{event.get('_source', 'BRAK')}` |")
    first = next(iter(samples.get("positive") or []), None)
    if first:
        example = {k: v for k, v in first.items() if not k.startswith("_") and v is not None}
        out += ["", "Przykładowe zdarzenie, które musi wywołać regułę:", "",
                "```json", json.dumps(example, indent=2, ensure_ascii=False), "```"]
    out += [
        "",
        "## Priority", "", PRIORITY.get(level, level), "",
        "## Response", "", ads["response"], "",
        "## Additional Resources", "", *[f"- {ref}" for ref in rule.references], "",
    ]
    return "\n".join(out)


def main() -> int:
    out_dir = BUILD_DIR / "ads"
    out_dir.mkdir(parents=True, exist_ok=True)
    results = load_test_results()
    index = ["# Karty ADS", "", "| Reguła | Poziom | Techniki ATT&CK | Testy | Karta |", "|---|---|---|---|---|"]
    errors = 0
    for path in rule_paths():
        rule = load_rule(path)
        missing = missing_metadata(rule)
        if missing:
            print(f"[ERR] {path.stem}: brak metadanych: {', '.join(missing)}")
            errors += 1
            continue
        result = results.get(path.stem)
        (out_dir / f"{path.stem}.md").write_text(render(path, rule, result), encoding="utf-8")
        _, techniques = attack_tags(rule)
        status = "-" if result is None else ("✅" if result["passed"] else "❌")
        index.append(f"| {rule.title} | {rule.level.name.lower()} | {', '.join(techniques)} | {status} "
                     f"| [{path.stem}.md]({path.stem}.md) |")
        print(f"[OK ] {path.stem}")
    (out_dir / "README.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    print(f"\nKarty ADS: {len(index) - 4} wygenerowanych, {errors} błędów")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
