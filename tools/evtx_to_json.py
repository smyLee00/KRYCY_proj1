#!/usr/bin/env python3
"""Etap 4c: zamiana pliku EVTX na spłaszczone zdarzenia JSON (jedno zdarzenie na linię).

Przykłady:
  # wszystkie zdarzenia Sysmon EID 1 zawierające "certutil", z oznaczeniem pochodzenia
  python tools/evtx_to_json.py sysmon.evtx --event-id 1 --contains certutil \
      --source "lab:atomic:T1105#7:2026-12-27"

  # zapis do pliku
  python tools/evtx_to_json.py Security.evtx --event-id 1102 --out wynik.jsonl

Każde zdarzenie dostaje pola:
  - z sekcji System: EventID, Channel, Provider_Name, Computer
  - z EventData: każde <Data Name="X"> jako pole X (Image, CommandLine, ...)
  - z UserData: liście elementu (np. SubjectUserName w zdarzeniu 1102)
  - metadane (prefiks "_", ignorowane przez silnik testów): _source, _time, _record_id
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _local(tag: str) -> str:
    """'{namespace}Nazwa' -> 'Nazwa'."""
    return tag.rsplit("}", 1)[-1]


def flatten(xml: str) -> dict:
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    provider = system.find("e:Provider", NS)
    created = system.find("e:TimeCreated", NS)
    event = {
        "EventID": int(system.findtext("e:EventID", namespaces=NS)),
        "Channel": system.findtext("e:Channel", namespaces=NS),
        "Provider_Name": provider.get("Name") if provider is not None else None,
        "Computer": system.findtext("e:Computer", namespaces=NS),
        "_time": created.get("SystemTime") if created is not None else None,
        "_record_id": int(system.findtext("e:EventRecordID", namespaces=NS) or 0),
    }
    # EventData: <Data Name="Image">...</Data>
    unnamed = 0
    for data in root.iterfind("e:EventData/e:Data", NS):
        name = data.get("Name")
        if name:
            event[name] = data.text
        elif data.text is not None:  # starsze zdarzenia mają Data bez nazwy
            event[f"Data_{unnamed}"] = data.text
            unnamed += 1
    # UserData: <UserData><LogFileCleared><SubjectUserName>...</SubjectUserName></LogFileCleared></UserData>
    user_data = root.find("e:UserData", NS)
    if user_data is not None:
        for leaf in user_data.iter():
            if len(leaf) == 0 and leaf.text is not None and leaf is not user_data:
                event.setdefault(_local(leaf.tag), leaf.text)
    return event


def iter_events(path: str):
    with Evtx(path) as log:
        for record in log.records():
            try:
                yield flatten(record.xml())
            except Exception as exc:  # uszkodzony rekord nie może zatrzymać całego eksportu
                print(f"[warn] pominięto rekord: {exc}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("evtx", help="plik .evtx")
    ap.add_argument("--event-id", type=int, action="append", help="zostaw tylko te EventID (można powtórzyć)")
    ap.add_argument("--contains", action="append",
                    help="zostaw zdarzenia, w których dowolne pole zawiera ten tekst (bez rozróżniania wielkości liter)")
    ap.add_argument("--source", help="wartość pola _source, np. lab:atomic:T1105#7:2026-12-27")
    ap.add_argument("--out", help="plik wyjściowy .jsonl (domyślnie: standardowe wyjście)")
    args = ap.parse_args()

    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    count = 0
    for event in iter_events(args.evtx):
        if args.event_id and event["EventID"] not in args.event_id:
            continue
        if args.contains:
            text = " ".join(str(v) for k, v in event.items() if not k.startswith("_")).lower()
            if not all(c.lower() in text for c in args.contains):
                continue
        event["_source"] = args.source or f"file:{args.evtx}"
        out.write(json.dumps(event, ensure_ascii=False) + "\n")
        count += 1
    if args.out:
        out.close()
    print(f"zapisano {count} zdarzeń", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
