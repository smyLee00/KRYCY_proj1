"""S.4: silnik dopasowania reguł Sigma do zdarzeń JSON.

Reguła jest parsowana przez pySigma (te same modyfikatory i warunki co przy konwersji),
a następnie drzewo warunku jest ewaluowane bezpośrednio na słowniku zdarzenia.
Dzięki temu testy nie wymagają działającego Splunka ani Elasticsearcha.

Semantyka zgodna ze specyfikacją Sigma:
  * zwykłe łańcuchy porównywane są BEZ rozróżniania wielkości liter (wyjątek: |cased),
  * '*' i '?' to wildcardy; contains/startswith/endswith pySigma zamienia na wildcardy,
  * |re  to wyrażenie regularne (re.search); bez flagi |i ROZRÓŻNIA wielkość liter,
  * keywords (wartość bez pola) to podciąg w dowolnej wartości zdarzenia,
  * brak pola w zdarzeniu = brak dopasowania (wyjątek: wartość null),
  * pola zaczynające się od "_" to metadane próbki (_source, _comment) - silnik ich nie widzi.

Każda konstrukcja, której silnik nie zna, rzuca UnsupportedSigmaFeature:
test ma się wtedy nie udać, a nie przejść po cichu.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)


class UnsupportedSigmaFeature(Exception):
    """Konstrukcja Sigma, której silnik nie obsługuje."""


_MISSING = object()  # znacznik "pola nie ma w zdarzeniu" (inny niż wartość null)


def strip_metadata(event: dict) -> dict:
    """Usuwa pola metadanych próbki (prefiks '_')."""
    return {k: v for k, v in event.items() if not k.startswith("_")}


def _get_field(event: dict, field: str) -> Any:
    """Wartość pola; obsługuje też notację kropkową dla zagnieżdżonych słowników."""
    if field in event:
        return event[field]
    current: Any = event
    for part in field.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


def _string_to_regex(value: SigmaString) -> re.Pattern:
    """SigmaString -> skompilowany regex do fullmatch."""
    parts = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:
            raise UnsupportedSigmaFeature(f"element łańcucha {part!r} (np. placeholder) nie jest obsługiwany")
    flags = re.DOTALL
    # SigmaCasedString to podklasa SigmaString, więc sprawdzamy ją jawnie
    if not isinstance(value, SigmaCasedString):
        flags |= re.IGNORECASE
    return re.compile("".join(parts), flags)


def _match_value(value: Any, actual: Any) -> bool:
    """Czy wartość z reguły pasuje do wartości pola zdarzenia."""
    if isinstance(actual, list):  # pole wielowartościowe: wystarczy jedna pasująca wartość
        return any(_match_value(value, a) for a in actual)

    if isinstance(value, SigmaExpansion):  # np. wynik |windash: kilka wariantów, OR
        return any(_match_value(v, actual) for v in value.values)

    if isinstance(value, SigmaNull):
        return actual is None or actual is _MISSING
    if actual is _MISSING or actual is None:
        return False

    if isinstance(value, SigmaString):  # obejmuje też SigmaCasedString
        return _string_to_regex(value).fullmatch(str(actual)) is not None

    if isinstance(value, SigmaNumber):  # EventID bywa w JSON liczbą albo tekstem
        try:
            return float(actual) == float(value.number)
        except (TypeError, ValueError):
            return str(actual) == str(value.number)

    if isinstance(value, SigmaBool):
        if isinstance(actual, bool):
            return actual == value.boolean
        return str(actual).lower() == str(value.boolean).lower()

    if isinstance(value, SigmaRegularExpression):
        # value.regexp to SigmaString, nie str; value.compile() niczego nie zwraca.
        flags = 0
        for flag in value.flags:
            flags |= value.sigma_to_python_flags[flag]
        return re.search(str(value.regexp), str(actual), flags) is not None

    if isinstance(value, SigmaCompareExpression):  # |lt |lte |gt |gte
        try:
            a, n = float(actual), float(value.number.number)
        except (TypeError, ValueError):
            return False
        return {
            CompareOperators.LT: a < n,
            CompareOperators.LTE: a <= n,
            CompareOperators.GT: a > n,
            CompareOperators.GTE: a >= n,
            CompareOperators.NEQ: a != n,
        }[value.op]

    if isinstance(value, SigmaCIDRExpression):  # |cidr
        try:
            return ipaddress.ip_address(str(actual)) in value.network
        except ValueError:
            return False

    raise UnsupportedSigmaFeature(f"typ wartości {type(value).__name__} nie jest obsługiwany")


def _iter_values(obj: Any):
    """Wszystkie wartości zdarzenia jako tekst (do keywords), także zagnieżdżone."""
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_values(v)
    elif obj is not None:
        yield str(obj)


def _as_contains(value: SigmaString) -> SigmaString:
    """Keyword to podciąg: dokleja '*' z obu stron (jak robią to backendy)."""
    if not value.startswith(SpecialChars.WILDCARD_MULTI):
        value = SpecialChars.WILDCARD_MULTI + value
    if not value.endswith(SpecialChars.WILDCARD_MULTI):
        value = value + SpecialChars.WILDCARD_MULTI
    return value


def _evaluate(node: Any, event: dict) -> bool:
    if isinstance(node, ConditionAND):
        return all(_evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match_value(node.value, _get_field(event, node.field))
    if isinstance(node, ConditionValueExpression):
        value = node.value
        if isinstance(value, SigmaString):
            value = _as_contains(value)
        return any(_match_value(value, text) for text in _iter_values(event))
    raise UnsupportedSigmaFeature(f"węzeł warunku {type(node).__name__} nie jest obsługiwany")


def matches(rule: SigmaRule, event: dict) -> bool:
    """True, jeśli zdarzenie spełnia którykolwiek z warunków reguły.

    Metadane (pola z prefiksem '_') są usuwane przed oceną, więc słowo z _comment
    nie może wywołać trafienia przez keywords.
    """
    clean = strip_metadata(event)
    return any(_evaluate(cond.parsed, clean) for cond in rule.detection.parsed_condition)
