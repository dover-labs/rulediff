# SPDX-License-Identifier: Apache-2.0
"""Shared primitives for RuleDiff v1 conformance checkers.

Implements spec/v1.md sec. 2 conventions using Python standard library only:
- Canonical UTF-8 JSON encoding (bytewise key order, no floats)
- Domain-separated SHA-256 digests and record identifiers
- Strict Ed25519 verification (canonical A/R, S < L, no small-order points, cofactorless)
- Canonical standard base64 decoding (zero unused padding bits)
- Strict RFC 3339 UTC timestamps, ISO 8601 durations, and decimal integer strings
"""

from __future__ import annotations

import base64
import calendar
from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Dict, Optional, Set, Tuple


_U64_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")
_DUR_RE = re.compile(
    r"^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$"
)
_HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")
_ID_OBJ_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_ID_ACTOR_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,63}$")


class CanonicalError(ValueError):
    pass


def _escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_str(value: Any) -> str:
    """Return canonical JSON string with object keys ordered by UTF-8 bytes."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise CanonicalError("floating-point numbers have no canonical form")
    if isinstance(value, str):
        return _escape_str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_str(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalError("object keys must be strings")
            items.append((k.encode("utf-8"), k, v))
        items.sort(key=lambda t: t[0])
        return "{" + ",".join(f"{_escape_str(k)}:{canonical_str(v)}" for _, k, v in items) + "}"
    raise CanonicalError(f"unsupported value type: {type(value).__name__}")


def canonical(value: Any) -> bytes:
    return canonical_str(value).encode("utf-8")


def digest(ns: str, major: int, kind: str, value: Any) -> str:
    prefix = f"{ns}/v{major}/{kind}".encode("ascii") + b"\x00"
    h = hashlib.sha256(prefix + canonical(value)).hexdigest()
    return f"sha256:{h}"


def digest_bytes(ns: str, major: int, kind: str, raw: bytes) -> str:
    prefix = f"{ns}/v{major}/{kind}".encode("ascii") + b"\x00"
    return "sha256:" + hashlib.sha256(prefix + raw).hexdigest()


def parse_schema(schema: Any) -> Optional[Tuple[str, str, int]]:
    """Parse '<ns>.<kind>/<major>' into (ns, kind, major)."""
    if not isinstance(schema, str) or "." not in schema or "/" not in schema:
        return None
    left, ver_s = schema.rsplit("/", 1)
    if not _U64_RE.match(ver_s):
        return None
    ver = int(ver_s)
    if ver < 1:
        return None
    ns, kind = left.split(".", 1)
    if not ns or not kind:
        return None
    return ns, kind, ver


def record_body(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in record.items() if k not in ("sig", "sig_set")}


def record_id(ns: str, major: int, record: Dict[str, Any]) -> str:
    parsed = parse_schema(record.get("schema"))
    if not parsed or parsed[0] != ns or parsed[2] != major:
        raise ValueError(f"record schema does not match {ns}.*/{major}")
    return digest(ns, major, parsed[1], record_body(record))


def sig_message(ns: str, major: int, rec_id: str) -> bytes:
    return f"{ns}/v{major}/sig".encode("ascii") + b"\x00" + rec_id.encode("ascii")


_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENT = (0, 1, 1, 0)


def _ed_add(p1, p2):
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2
    A = (Y1 - X1) * (Y2 - X2) % _P
    B = (Y1 + X1) * (Y2 + X2) % _P
    C = 2 * T1 * T2 * _D % _P
    Dd = 2 * Z1 * Z2 % _P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _ed_mul(k: int, pt):
    q = _IDENT
    while k > 0:
        if k & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        k >>= 1
    return q


def _ed_eq(p1, p2) -> bool:
    X1, Y1, Z1, _ = p1
    X2, Y2, Z2, _ = p2
    return (X1 * Z2 - X2 * Z1) % _P == 0 and (Y1 * Z2 - Y2 * Z1) % _P == 0


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _ed_encode(pt) -> bytes:
    X, Y, Z, _ = pt
    zi = pow(Z, _P - 2, _P)
    x, y = X * zi % _P, Y * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def ed_decode_canonical(b: bytes):
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    pt = (x, y, 1, x * y % _P)
    if _ed_encode(pt) != b:
        return None
    return pt


def ed_is_small_order(pt) -> bool:
    return _ed_eq(_ed_mul(8, pt), _IDENT)


_By = 4 * pow(5, _P - 2, _P) % _P
_Bx = _recover_x(_By, 0)
_BASE = (_Bx, _By, 1, _Bx * _By % _P)

_PUBKEY_CACHE: Dict[bytes, Optional[Tuple[int, int, int, int]]] = {}
_VERIFY_CACHE: Dict[Tuple[bytes, bytes, bytes], Tuple[bool, str]] = {}


def _get_valid_pubkey(pub: bytes):
    if pub in _PUBKEY_CACHE:
        return _PUBKEY_CACHE[pub]
    pt = ed_decode_canonical(pub)
    if pt is None or ed_is_small_order(pt):
        _PUBKEY_CACHE[pub] = None
        return None
    _PUBKEY_CACHE[pub] = pt
    return pt


def verify_ed25519_strict(pub: bytes, msg: bytes, sig: bytes) -> Tuple[bool, str]:
    if len(pub) != 32:
        return False, "public key is not 32 bytes"
    if len(sig) != 64:
        return False, "signature is not 64 bytes"
    key = (pub, msg, sig)
    if key in _VERIFY_CACHE:
        return _VERIFY_CACHE[key]

    A = _get_valid_pubkey(pub)
    if A is None:
        res = (False, "public key is non-canonical or small-order")
        _VERIFY_CACHE[key] = res
        return res
    Rb = sig[:32]
    R = ed_decode_canonical(Rb)
    if R is None:
        res = (False, "R is not a canonical point encoding")
        _VERIFY_CACHE[key] = res
        return res
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        res = (False, "S is not canonical (S >= L)")
        _VERIFY_CACHE[key] = res
        return res
    if ed_is_small_order(R):
        res = (False, "R has small order")
        _VERIFY_CACHE[key] = res
        return res
    k = int.from_bytes(hashlib.sha512(Rb + pub + msg).digest(), "little") % _L
    if not _ed_eq(_ed_mul(S, _BASE), _ed_add(R, _ed_mul(k, A))):
        res = (False, "cofactorless equation [S]B = R + [k]A failed")
        _VERIFY_CACHE[key] = res
        return res
    res = (True, "ok")
    _VERIFY_CACHE[key] = res
    return res


def parse_hex(s: Any, nbytes: int) -> Optional[bytes]:
    if not isinstance(s, str) or len(s) != 2 * nbytes or not _HEX_LOWER_RE.match(s):
        return None
    return bytes.fromhex(s)


def is_valid_pubkey_hex(pub_hex: Any) -> bool:
    b = parse_hex(pub_hex, 32)
    if b is None:
        return False
    return _get_valid_pubkey(b) is not None


def key_id_of_hex(pub_hex: str) -> str:
    b = parse_hex(pub_hex, 32)
    if b is None:
        raise ValueError("invalid 32-byte lowercase hex public key")
    return "ed25519:" + hashlib.sha256(b).hexdigest()


def b64decode_canonical(s: Any, expected_len: Optional[int] = None) -> Optional[bytes]:
    if not isinstance(s, str):
        return None
    try:
        raw = base64.b64decode(s.encode("ascii"), validate=True)
    except Exception:
        return None
    if base64.b64encode(raw).decode("ascii") != s:
        return None
    if expected_len is not None and len(raw) != expected_len:
        return None
    return raw


def check_sig_obj(
    sig_obj: Any, ns: str, major: int, rec_id: str, kid_to_pub: Dict[str, bytes]
) -> Tuple[bool, str, Optional[str]]:
    """Verify one signature object {alg, key_id, value}. Returns (ok, reason, key_id)."""
    if not isinstance(sig_obj, dict) or set(sig_obj.keys()) != {"alg", "key_id", "value"}:
        return False, "malformed signature object", None
    if sig_obj.get("alg") != "ed25519":
        return False, "signature alg must be ed25519", None
    kid = sig_obj.get("key_id")
    if not isinstance(kid, str):
        return False, "signature key_id must be string", None
    sig_raw = b64decode_canonical(sig_obj.get("value"), expected_len=64)
    if sig_raw is None:
        return False, "signature value is not canonical 64-byte base64", kid
    pub = kid_to_pub.get(kid)
    if pub is None:
        return False, f"unknown signer key_id {kid}", kid
    ok, reason = verify_ed25519_strict(pub, sig_message(ns, major, rec_id), sig_raw)
    return ok, reason, kid


def verify_sig_set_collect(
    sig_set: Any,
    ns: str,
    major: int,
    rec_id: str,
    kid_to_pub: Dict[str, bytes],
) -> Tuple[bool, str, Set[str]]:
    """Verify every signature in sig_set and return the set of distinct verified key_ids."""
    if not isinstance(sig_set, list) or len(sig_set) == 0:
        return False, "sig_set must be a non-empty list", set()
    verified: Set[str] = set()
    for item in sig_set:
        ok, reason, kid = check_sig_obj(item, ns, major, rec_id, kid_to_pub)
        if not ok:
            return False, reason, set()
        assert kid is not None
        if kid in verified:
            return False, f"duplicate signer {kid} in sig_set", set()
        verified.add(kid)
    return True, "ok", verified


def parse_ts(s: Any) -> Optional[int]:
    if not isinstance(s, str):
        return None
    m = _TS_RE.match(s)
    if not m:
        return None
    y, mo, d, hh, mm, ss = (int(g) for g in m.groups())
    try:
        dt = datetime(y, mo, d, hh, mm, ss, tzinfo=timezone.utc)
    except ValueError:
        return None
    return calendar.timegm(dt.timetuple())


def fmt_ts(epoch_sec: int) -> str:
    return datetime.fromtimestamp(epoch_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_duration(s: Any) -> Optional[int]:
    """Parse ISO 8601 duration with Y=365d, M=30d, W=7d, D=1d."""
    if not isinstance(s, str) or s in ("P", "PT") or s.endswith("T"):
        return None
    m = _DUR_RE.match(s)
    if not m or not any(g is not None for g in m.groups()):
        return None
    years, months, weeks, days, hours, mins, secs = (
        int(g) if g is not None else 0 for g in m.groups()
    )
    return (
        years * 365 * 86400
        + months * 30 * 86400
        + weeks * 7 * 86400
        + days * 86400
        + hours * 3600
        + mins * 60
        + secs
    )


def parse_u64_str(s: Any) -> Optional[int]:
    if not isinstance(s, str) or not _U64_RE.match(s):
        return None
    val = int(s)
    if val >= (1 << 64):
        return None
    return val


def is_obj_id(s: Any) -> bool:
    return isinstance(s, str) and bool(_ID_OBJ_RE.match(s))


def is_actor_id(s: Any) -> bool:
    return isinstance(s, str) and bool(_ID_ACTOR_RE.match(s))


def is_sha256_id(s: Any) -> bool:
    return isinstance(s, str) and s.startswith("sha256:") and parse_hex(s[7:], 32) is not None


if __name__ == "__main__":
    assert canonical_str({"b": 1, "a": [True, None, "x"]}) == '{"a":[true,null,"x"],"b":1}'
    assert parse_ts("2027-02-01T12:00:00Z") == 1801483200
    assert fmt_ts(1801483200) == "2027-02-01T12:00:00Z"
    assert parse_duration("P1Y2M3D") == (365 + 60 + 3) * 86400
    assert parse_u64_str("0") == 0
    assert parse_u64_str("01") is None
    print("common.py self-tests: OK")
