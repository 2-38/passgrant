"""RFC 8785 JSON Canonicalization Scheme (JCS) in pure Python stdlib."""

from __future__ import annotations

import json
import math
from typing import Any


def _format_es6_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 JCS does not permit NaN or Infinity")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))

    # Match ES6 Number.prototype.toString for standard finite floats
    sign = "-" if value < 0 else ""
    av = abs(value)
    # Python repr(float) gives shortest round-trip decimal representation (David Gay / Ryū)
    s = repr(av)
    if "e" in s or "E" in s:
        mantissa, exp_str = s.lower().split("e")
        exp = int(exp_str)
    else:
        if "." in s:
            int_part, frac_part = s.split(".")
            frac_part = frac_part.rstrip("0")
        else:
            int_part, frac_part = s, ""
        digits = (int_part + frac_part).lstrip("0")
        if not digits:
            return "0"
        if int_part != "0":
            exp = len(int_part) - 1
        else:
            leading_zeros = len(frac_part) - len(frac_part.lstrip("0"))
            exp = -(leading_zeros + 1)
        mantissa = digits[0] + (("." + digits[1:]) if len(digits) > 1 else "")

    digits_only = mantissa.replace(".", "").rstrip("0")
    if not digits_only:
        return "0"
    k = len(digits_only)
    n = exp + 1

    if k <= n <= 21:
        return f"{sign}{digits_only}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits_only[:n]}.{digits_only[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits_only}"
    exp_out = n - 1
    exp_sign = "+" if exp_out >= 0 else "-"
    if k == 1:
        return f"{sign}{digits_only}e{exp_sign}{abs(exp_out)}"
    return f"{sign}{digits_only[0]}.{digits_only[1:]}e{exp_sign}{abs(exp_out)}"


def canonicalize_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_es6_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_json(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 Section 3.2.3: sort keys by UTF-16 code units
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        parts = [
            f"{json.dumps(k, ensure_ascii=False)}:{canonicalize_json(value[k])}"
            for k in keys
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported value type for JCS canonicalization: {type(value).__name__}")
