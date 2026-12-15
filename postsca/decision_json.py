"""Preserve JSON number values in authorization decision maps."""
from copy import deepcopy
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import json
import math
from numbers import Number


class _NumericToken(str):
    """An original number token awaiting its field's decoding policy."""


@dataclass(frozen=True)
class _ExtendedDecimal(Number):
    """A nonzero value outside libmpdec's representable exponent range."""
    coefficient: str
    exponent: int
    token: str = field(compare=False, repr=False)

    def __repr__(self):
        # Schema diagnostics can display original tokens without formatting
        # an exponent whose digit count exceeds the runtime's int limit.
        return self.token


def _decision_number(token):
    try:
        ordinary = Decimal(token)
    except InvalidOperation:
        pass
    else:
        if ordinary.is_finite():
            return ordinary

    # Canonicalize without arithmetic on the value or expanding the power
    # of ten. Parsing the exponent itself via Decimal avoids CPython's limit
    # on int(string) for long exponents. It contains only signed integer digits.
    mantissa, _, power = token.lower().partition("e")
    whole, _, fraction = mantissa.lstrip("-").partition(".")
    digits = (whole + fraction).lstrip("0")
    if not digits:
        return Decimal(0)
    significant = digits.rstrip("0")
    exponent = int(Decimal(power or "0")) + len(digits) - len(significant) - len(fraction)
    negative = mantissa.startswith("-")
    # Trailing zeros in the original may have pushed the written exponent
    # out of range even though its shortest representation fits Decimal.
    try:
        compact = Decimal((int(negative), tuple(map(int, significant)), exponent))
    except (InvalidOperation, OverflowError):
        pass
    else:
        if compact.is_finite():
            return compact
    return _ExtendedDecimal(("-" if negative else "") + significant, exponent, str(token))


def _decision_sources(document):
    """Locate decision maps in profile and wire conditions before schema validation."""
    if not isinstance(document, dict):
        return
    groups = [[document.get("condition")], document.get("related_conditions")]
    scenarios = document.get("scenarios")
    if isinstance(scenarios, list):
        groups.extend(s.get("conditions") for s in scenarios if isinstance(s, dict))
    for group in groups:
        if not isinstance(group, list):
            continue
        for condition in group:
            if not isinstance(condition, dict) or condition.get("kind") != "authorization":
                continue
            parameters = condition.get("parameters")
            source = parameters.get("decision_source") if isinstance(parameters, dict) else None
            if isinstance(source, dict):
                yield source


def decision_validation_view(document):
    """Interpret in-memory floats by the actual number tokens emitted by dump_request."""
    replacements = {}
    for source in _decision_sources(document):
        for key in ("allowed", "denied"):
            values = source.get(key)
            if isinstance(values, list) and any(isinstance(v, float) for v in values):
                if id(source) not in replacements:
                    replacements[id(source)] = source.copy()
                replacements[id(source)][key] = [
                    _decision_number(dump_request(v)) if isinstance(v, float) else v for v in values
                ]
    return deepcopy(document, replacements) if replacements else document


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_constant(value):
    raise ValueError(f"Non-finite JSON number: {value}")


def load_exact_document(raw):
    """Decode observation values without rounding a number or accepting duplicate keys."""
    return json.loads(raw, parse_int=_decision_number, parse_float=_decision_number,
                      parse_constant=_reject_constant, object_pairs_hook=_unique)


def load_decision_document(raw):
    """Read a profile or wire request, keeping existing types for unrelated fields."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    doc = json.loads(raw, parse_int=_NumericToken, parse_float=_NumericToken,
                     parse_constant=_reject_constant, object_pairs_hook=_unique)
    exact_arrays = {id(source[key]) for source in _decision_sources(doc)
                    for key in ("allowed", "denied") if isinstance(source.get(key), list)}

    def restore_types(value, decision=False):
        if isinstance(value, _NumericToken):
            if decision:
                return _decision_number(value)
            if not any(marker in value for marker in ".eE"):
                return int(value)
            result = float(value)
            if not math.isfinite(result):
                raise ValueError("Non-finite JSON number")
            return result
        if isinstance(value, list):
            exact = id(value) in exact_arrays
            for i, item in enumerate(value):
                value[i] = restore_types(item, decision=exact)
        elif isinstance(value, dict):
            for key, item in value.items():
                value[key] = restore_types(item)
        return value

    return restore_types(doc)


def dump_request(value):
    """Serialize an already validated wire request with exact numeric tokens."""
    if isinstance(value, _ExtendedDecimal):
        return value.token
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Non-finite JSON number")
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(dump_request(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(json.dumps(key) + ": " + dump_request(item) for key, item in value.items()) + "}"
    return json.dumps(value, allow_nan=False)
