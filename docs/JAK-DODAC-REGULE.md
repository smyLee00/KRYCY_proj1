# Jak dodać regułę

Każda reguła to **dwa pliki**. CI (lint, konwersja, testy, karty ADS) jest czerwone, dopóki oba nie są kompletne.

## 1. Reguła: `rules/<windows|linux>/<nazwa>.yml`

Nazwa pliku małymi literami, z podkreśleniami, np. `proc_creation_win_mshta_remote.yml`.
Wzór: `rules/windows/proc_creation_win_certutil_download.yml`.

Pola obowiązkowe:

| Pole | Co wpisać |
|---|---|
| `title` | krótki tytuł po angielsku |
| `id` | nowy UUID: `python -c "import uuid; print(uuid.uuid4())"`; nigdy nie kopiuj z innej reguły |
| `status` | `test` |
| `description` | 1–2 zdania: co wykrywa i dlaczego to podejrzane |
| `references` | co najmniej jeden link (ATT&CK, LOLBAS, reguła SigmaHQ, jeśli adaptujecie) |
| `author`, `date` | zespół, data `RRRR-MM-DD` |
| `tags` | taktyka i technika ATT&CK, np. `attack.defense-evasion`, `attack.t1218.005` |
| `logsource` | np. `category: process_creation` + `product: windows` albo `product: linux` + `service: auditd` |
| `detection` | selekcje i `condition` |
| `falsepositives` | kiedy alarm może być fałszywy |
| `level` | `low` / `medium` / `high` / `critical` |
| `ads:` | blok z czterema polami poniżej |

Blok `ads:` (z niego powstaje karta ADS; brak któregoś pola = czerwony job `docs`):

```yaml
ads:
  strategy: Jak reguła wykrywa zachowanie (1-3 zdania).
  technical_context: Jakiej telemetrii wymaga (np. Sysmon EID 1; dla auditd - dokładna reguła auditctl).
  blind_spots: Czego reguła NIE zobaczy (inne narzędzia, brak telemetrii, obejścia).
  response: Co ma zrobić analityk po alarmie.
```

YAML: wcięcia **spacjami** (2 na poziom), nigdy tabulatorami.

## 2. Próbki: `tests/samples/<ta sama nazwa co reguła>.json`

```json
{
  "positive": [
    {"_source": "public:evtx-attack-samples:<ścieżka pliku>", "_comment": "co się dzieje", "EventID": 1, "Image": "...", "CommandLine": "..."}
  ],
  "negative": [
    {"_source": "handcrafted-from:<źródło oryginału>:<co zmieniono>", "_comment": "prawie pasuje, ale nie powinno", "EventID": 1, "Image": "...", "CommandLine": "..."}
  ]
}
```

Zasady (sprawdzane automatycznie):
- **każde** zdarzenie ma `_source`;
- co najmniej **jeden pozytyw z prawdziwego logu**: `_source` zaczyna się od `lab:` albo `public:`;
- `handcrafted-from:` = prawdziwe zdarzenie ze zmienionym jednym polem (dozwolone, głównie dla negatywów);
- zdarzeń wymyślonych od zera nie używamy;
- celuj w **2 pozytywy i 2 negatywy**. Dobry negatyw *prawie* pasuje: ten sam program bez kluczowego argumentu albo ten sam argument w innym programie.

Wartości `_source`:

| Wartość | Znaczenie |
|---|---|
| `public:evtx-attack-samples:<ścieżka>` | zbiór EVTX-ATTACK-SAMPLES |
| `public:otrf:<dataset>` | zbiór OTRF Security-Datasets |
| `lab:atomic:T1105#7:2026-12-30` | nasze laboratorium, test Atomic Red Team |
| `lab:manual:<opis>:2026-12-30` | nasze laboratorium, ręczna akcja |
| `handcrafted-from:<źródło>:<zmiana>` | prawdziwe zdarzenie z jedną zmianą |

Zdarzenia z plików EVTX wyciąga narzędzie:

```bash
python tools/evtx_to_json.py <plik.evtx> --event-id 1 --contains <słowo> \
    --source "public:evtx-attack-samples:<ścieżka>"
```

## 3. Sprawdź lokalnie i wyślij

```bash
make all            # albo: make all OFFLINE=1 bez internetu
git switch -c rule/<nazwa>
git add rules tests/samples
git commit -m "rule: <nazwa>"
git push -u origin rule/<nazwa>
```

Potem pull request. Merge dopiero, gdy wszystkie joby są zielone.
Jeśli AI pomagało przy regule albo próbkach, dopisz wpis do `docs/ai-log.md`.
