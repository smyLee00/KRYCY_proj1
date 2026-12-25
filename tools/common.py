"""Wspólne funkcje: ścieżki repozytorium, ładowanie reguł i dobór pipeline'ów pySigma."""
from __future__ import annotations

from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
PIPELINES_DIR = ROOT / "pipelines"
BUILD_DIR = ROOT / "build"
REPORTS_DIR = ROOT / "reports"


def rule_paths() -> list[Path]:
    """Wszystkie pliki reguł: rules/**/*.yml, posortowane."""
    return sorted(RULES_DIR.rglob("*.yml"))


def load_rule(path: Path) -> SigmaRule:
    """Ładuje regułę z pliku. Każdy plik zawiera dokładnie jedną regułę."""
    rules = SigmaCollection.from_yaml(Path(path).read_text(encoding="utf-8")).rules
    if len(rules) != 1:
        raise ValueError(f"{path}: oczekiwano jednej reguły, znaleziono {len(rules)}")
    return rules[0]


def _file_pipeline(name: str) -> ProcessingPipeline:
    path = PIPELINES_DIR / name
    if not path.exists():
        raise FileNotFoundError(f"brak pliku pipeline'u {path.relative_to(ROOT)}")
    return ProcessingPipeline.from_yaml(path.read_text(encoding="utf-8"))


def pipeline_for(target: str, rule: SigmaRule) -> ProcessingPipeline:
    """Dobiera pipeline przetwarzania do backendu (splunk/esql) i platformy reguły.

    splunk: Windows -> sysmon + splunk_windows      Linux -> pipelines/splunk_linux.yml
    esql:   Windows -> sysmon + ecs_windows + pipelines/esql_windows.yml
            Linux   -> pipelines/esql_linux.yml
    """
    installed = InstalledSigmaPlugins.autodiscover().pipelines
    product = (rule.logsource.product or "").lower()
    if target == "splunk":
        if product == "windows":
            return installed["sysmon"]() + installed["splunk_windows"]()
        if product == "linux":
            return _file_pipeline("splunk_linux.yml")
    elif target == "esql":
        if product == "windows":
            return installed["sysmon"]() + installed["ecs_windows"]() + _file_pipeline("esql_windows.yml")
        if product == "linux":
            return _file_pipeline("esql_linux.yml")
    raise ValueError(f"brak pipeline'u dla target={target}, product={product or '(puste)'}")
