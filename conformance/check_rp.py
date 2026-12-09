#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Python conformance checker for RuleDiff v1 (spec/v1.md).

Built from spec/v1.md, testvectors/v1/, and conformance/common.py.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import glob
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# Ensure sibling common.py is importable whether invoked as script or module
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import common  # noqa: E402


NS = "rp"
MAJOR = 1

_ISSUER_ID_RE = re.compile(r"^[A-Z][A-Z0-9-]{1,31}$")
_INSTRUMENT_RE = re.compile(r"^[A-Z][A-Z0-9]{0,15}$")

TERM_KINDS = frozenset({"action", "activity", "attribute", "concept"})
PARAM_KINDS = frozenset({"amount", "count", "days", "ratio_bp", "set"})
NUMERIC_PARAM_KINDS = frozenset({"amount", "count", "days", "ratio_bp"})
OB_KINDS = frozenset({
    "must_do",
    "must_not",
    "must_obtain",
    "must_keep",
    "must_report",
    "must_disclose",
    "must_implement",
})
TIERS = frozenset({"executable", "parameterized", "principle"})
TIER_WEIGHT = {"executable": 3, "parameterized": 2, "principle": 1}
EVIDENCES = frozenset({"filing", "log", "control", "attestation", "record"})
PRED_OPS = frozenset({"<", "<=", ">", ">=", "==", "!="})
OBJ_KINDS = ("term", "class", "parameter", "obligation")
OBJ_KIND_ORDER = {"term": 0, "class": 1, "parameter": 2, "obligation": 3}
DIFF_KIND_ORDER = {
    "term": 0,
    "class": 1,
    "parameter": 2,
    "obligation": 3,
    "reach": 4,
    "entrenchment": 5,
}
GUARDS_VALUES = frozenset({"loosening", "any"})

DOMAIN_DISPLAY: Dict[str, str] = {
    "autorizacao": "AUTORIZAÇÃO",
    "capital": "CAPITAL E RESERVAS",
    "pld_ft": "PLD-FT",
    "reporte": "REPORTE REGULATÓRIO",
    "governanca": "GOVERNANÇA E PESSOAS",
    "custodia": "CUSTÓDIA E SEGREGAÇÃO",
    "tributacao": "TRIBUTAÇÃO",
    "protecao_cliente": "PROTEÇÃO AO CLIENTE",
    "privacidade": "PRIVACIDADE E DADOS",
    "seguranca": "SEGURANÇA E TECNOLOGIA",
    "sancoes": "SANÇÕES E PENALIDADES",
    "prazos": "PRAZOS",
}
DOMAINS = frozenset(DOMAIN_DISPLAY.keys())



@dataclass
class EntrenchmentRule:
    majority_bp: int
    delay: int
    members: int


@dataclass
class Issuer:
    id: str
    name: str
    rank: int
    instruments: Set[str]
    keys: Dict[str, bytes]  # key_id -> raw 32-byte pubkey
    threshold: int
    entrenchment: Optional[EntrenchmentRule] = None


@dataclass
class ObjEntry:
    obj: Dict[str, Any]
    owner: str
    act: str

    def clone(self) -> "ObjEntry":
        return ObjEntry(obj=copy.deepcopy(self.obj), owner=self.owner, act=self.act)


@dataclass
class Finding:
    code: str
    path: str
    ref: Optional[str]
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"code": self.code, "path": self.path, "detail": self.detail}
        if self.ref is not None:
            d["ref"] = self.ref
        return d

    def key(self) -> Tuple[str, str, Optional[str]]:
        return (self.code, self.path, self.ref)


@dataclass
class EnactedAct:
    act: Dict[str, Any]
    act_id: str
    issuer: str
    in_force_from: int
    published_at: int
    entered_at: int
    lapsed: bool = False

    def timeline_key(self) -> Tuple[int, int, str]:
        return (self.in_force_from, self.published_at, self.act_id)


class Body:
    """Consolidated body of rules at a point in the timeline."""

    def __init__(self) -> None:
        self.terms: Dict[str, ObjEntry] = {}
        self.classes: Dict[str, ObjEntry] = {}
        self.parameters: Dict[str, ObjEntry] = {}
        self.obligations: Dict[str, ObjEntry] = {}
        self.entrenched: Set[Tuple[str, str]] = set()
        self.guards: Dict[str, str] = {}  # obligation id -> "loosening" | "any"
        # entrenched obligation id -> { exception_id -> set of recorded class ids }
        self.excepted: Dict[str, Dict[str, Set[str]]] = {}

    def clone(self) -> "Body":
        b = Body()
        b.terms = {k: v.clone() for k, v in self.terms.items()}
        b.classes = {k: v.clone() for k, v in self.classes.items()}
        b.parameters = {k: v.clone() for k, v in self.parameters.items()}
        b.obligations = {k: v.clone() for k, v in self.obligations.items()}
        b.entrenched = set(self.entrenched)
        b.guards = dict(self.guards)
        b.excepted = {
            oid: {eid: set(cset) for eid, cset in emap.items()}
            for oid, emap in self.excepted.items()
        }
        return b

    def map_for(self, kind: str) -> Dict[str, ObjEntry]:
        if kind == "term":
            return self.terms
        if kind == "class":
            return self.classes
        if kind == "parameter":
            return self.parameters
        if kind == "obligation":
            return self.obligations
        raise KeyError(f"unknown object kind: {kind}")

    def get(self, kind: str, obj_id: str) -> Optional[ObjEntry]:
        return self.map_for(kind).get(obj_id)

    def bound_classes(self, subject: str) -> Set[str]:
        """Return subject and all its descendants in this body (cycle-safe)."""
        if subject not in self.classes:
            return set()
        # Build children adjacency map
        children: Dict[str, List[str]] = {}
        for cid, entry in self.classes.items():
            parent = entry.obj.get("parent")
            if parent is not None:
                children.setdefault(parent, []).append(cid)
        result: Set[str] = set()
        stack = [subject]
        while stack:
            cur = stack.pop()
            if cur in result:
                continue
            result.add(cur)
            for ch in children.get(cur, ()):
                if ch not in result:
                    stack.append(ch)
        return result

    def ancestors_and_self(self, cid: str) -> Set[str]:
        res: Set[str] = set()
        cur: Optional[str] = cid
        while cur is not None and cur in self.classes and cur not in res:
            res.add(cur)
            cur = self.classes[cur].obj.get("parent")
        return res

    def class_on_same_chain(self, c1: str, c2: str) -> bool:
        if c1 not in self.classes or c2 not in self.classes:
            return c1 == c2
        return c2 in self.ancestors_and_self(c1) or c1 in self.ancestors_and_self(c2)



def _is_nonempty_str(v: Any) -> bool:
    return isinstance(v, str) and len(v) > 0


def _is_canonicalizable(v: Any) -> bool:
    try:
        common.canonical(v)
        return True
    except (common.CanonicalError, UnicodeEncodeError, TypeError, ValueError):
        return False


def _validate_pred(pred: Any) -> bool:
    if pred == "always":
        return True
    if not isinstance(pred, dict):
        return False
    keys = set(pred.keys())
    if keys == {"activity"}:
        return common.is_obj_id(pred["activity"])
    if keys == {"attr", "op", "param"}:
        return (
            common.is_obj_id(pred["attr"])
            and isinstance(pred["op"], str)
            and pred["op"] in PRED_OPS
            and common.is_obj_id(pred["param"])
        )
    if keys == {"attr", "op", "value"}:
        return (
            common.is_obj_id(pred["attr"])
            and isinstance(pred["op"], str)
            and pred["op"] in PRED_OPS
            and common.parse_u64_str(pred["value"]) is not None
        )
    if keys == {"all"}:
        sub = pred["all"]
        return isinstance(sub, list) and len(sub) >= 1 and all(_validate_pred(x) for x in sub)
    if keys == {"any"}:
        sub = pred["any"]
        return isinstance(sub, list) and len(sub) >= 1 and all(_validate_pred(x) for x in sub)
    if keys == {"not"}:
        return _validate_pred(pred["not"])
    return False


def _pred_terms_and_params(pred: Any, terms_out: Set[str], params_out: Set[str]) -> None:
    if pred == "always":
        return
    if "activity" in pred:
        terms_out.add(pred["activity"])
    elif "attr" in pred:
        terms_out.add(pred["attr"])
        if "param" in pred:
            params_out.add(pred["param"])
    elif "all" in pred:
        for sub in pred["all"]:
            _pred_terms_and_params(sub, terms_out, params_out)
    elif "any" in pred:
        for sub in pred["any"]:
            _pred_terms_and_params(sub, terms_out, params_out)
    elif "not" in pred:
        _pred_terms_and_params(pred["not"], terms_out, params_out)


def _ob_terms_read(ob: Dict[str, Any]) -> Set[str]:
    terms: Set[str] = {ob["action"]}
    params: Set[str] = set()
    _pred_terms_and_params(ob["applies_if"], terms, params)
    return terms


def _ob_params_read(ob: Dict[str, Any]) -> Set[str]:
    terms: Set[str] = set()
    params: Set[str] = set()
    _pred_terms_and_params(ob["applies_if"], terms, params)
    if "deadline" in ob:
        dl = ob["deadline"]
        if "within_days" in dl:
            params.add(dl["within_days"])
        elif "every_days" in dl:
            params.add(dl["every_days"])
    if "choice" in ob:
        params.add(ob["choice"]["min"])
        params.add(ob["choice"]["max"])
    return params


def _term_without_label(term_obj: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in term_obj.items() if k != "label"}


def _exc_surface_obj(exc_obj: Dict[str, Any], target_oid: str) -> Dict[str, Any]:
    """Exception object surface for weakening and reach diff (omits text and overrides)."""
    return {k: v for k, v in exc_obj.items() if k not in ("text", "overrides")}


def _param_stricter_dirs(ob: Dict[str, Any], is_exception: bool) -> Dict[str, Set[str]]:
    """Map each parameter read by ob to the set of stricter directions ('up', 'down', 'none')."""
    dirs: Dict[str, Set[str]] = {}

    def add(p: str, d: str) -> None:
        dirs.setdefault(p, set()).add(d)

    if "deadline" in ob:
        dl = ob["deadline"]
        p = dl.get("within_days") or dl.get("every_days")
        if p is not None:
            add(p, "none" if is_exception else "down")

    if "choice" in ob:
        ch = ob["choice"]
        if is_exception:
            add(ch["min"], "none")
            add(ch["max"], "none")
        else:
            add(ch["min"], "up")
            add(ch["max"], "down")

    def walk(pred: Any, pol: int) -> None:
        if pred == "always":
            return
        if "activity" in pred:
            return
        if "attr" in pred:
            if "param" in pred:
                p = pred["param"]
                op = pred["op"]
                if op in (">", ">="):
                    # holds in more cases as p falls
                    add(p, "down" if pol > 0 else "up")
                elif op in ("<", "<="):
                    # holds in more cases as p rises
                    add(p, "up" if pol > 0 else "down")
                else:
                    add(p, "none")
            return
        if "all" in pred:
            for sub in pred["all"]:
                walk(sub, pol)
            return
        if "any" in pred:
            for sub in pred["any"]:
                walk(sub, pol)
            return
        if "not" in pred:
            walk(pred["not"], -pol)

    walk(ob["applies_if"], -1 if is_exception else 1)
    return dirs


def _eval_pred(
    pred: Any,
    activities: Set[str],
    attrs: Dict[str, int],
    body: Body,
    missing_out: Set[str],
) -> str:
    """Evaluate predicate three-valued ('true', 'false', 'unknown') and collect ALL missing attrs."""
    if pred == "always":
        return "true"
    if "activity" in pred:
        return "true" if pred["activity"] in activities else "false"
    if "attr" in pred:
        attr_id = pred["attr"]
        if attr_id not in attrs:
            missing_out.add(attr_id)
            return "unknown"
        lhs = attrs[attr_id]
        if "param" in pred:
            p_entry = body.parameters[pred["param"]]
            rhs = int(p_entry.obj["value"])
        else:
            rhs = int(pred["value"])
        op = pred["op"]
        if op == "<":
            ok = lhs < rhs
        elif op == "<=":
            ok = lhs <= rhs
        elif op == ">":
            ok = lhs > rhs
        elif op == ">=":
            ok = lhs >= rhs
        elif op == "==":
            ok = lhs == rhs
        elif op == "!=":
            ok = lhs != rhs
        else:
            raise ValueError(f"unknown op {op}")
        return "true" if ok else "false"
    if "all" in pred:
        vals = [_eval_pred(sub, activities, attrs, body, missing_out) for sub in pred["all"]]
        if "false" in vals:
            return "false"
        if "unknown" in vals:
            return "unknown"
        return "true"
    if "any" in pred:
        vals = [_eval_pred(sub, activities, attrs, body, missing_out) for sub in pred["any"]]
        if "true" in vals:
            return "true"
        if "unknown" in vals:
            return "unknown"
        return "false"
    if "not" in pred:
        v = _eval_pred(pred["not"], activities, attrs, body, missing_out)
        if v == "true":
            return "false"
        if v == "false":
            return "true"
        return "unknown"
    raise ValueError("invalid pred")



def _validate_term_schema(obj: Any) -> Optional[str]:
    if not isinstance(obj, dict):
        return "term must be an object"
    keys = set(obj.keys())
    if not {"id", "kind", "label", "text"}.issubset(keys):
        return "term missing required member"
    if not keys.issubset({"id", "kind", "label", "text", "unit"}):
        return "term has unknown member"
    if not common.is_obj_id(obj["id"]):
        return "invalid term id"
    kind = obj["kind"]
    if not isinstance(kind, str) or kind not in TERM_KINDS:
        return "invalid term kind"
    if not _is_nonempty_str(obj["label"]):
        return "invalid term label"
    if not _is_nonempty_str(obj["text"]):
        return "invalid term text"
    if kind == "attribute":
        if "unit" not in obj or not _is_nonempty_str(obj["unit"]):
            return "attribute term requires unit"
    else:
        if "unit" in obj:
            return "non-attribute term must not have unit"
    return None


def _validate_class_schema(obj: Any) -> Optional[str]:
    if not isinstance(obj, dict):
        return "class must be an object"
    keys = set(obj.keys())
    if not {"id", "label", "text"}.issubset(keys):
        return "class missing required member"
    if not keys.issubset({"id", "label", "text", "parent"}):
        return "class has unknown member"
    if not common.is_obj_id(obj["id"]):
        return "invalid class id"
    if not _is_nonempty_str(obj["label"]):
        return "invalid class label"
    if not _is_nonempty_str(obj["text"]):
        return "invalid class text"
    if "parent" in obj and not common.is_obj_id(obj["parent"]):
        return "invalid class parent"
    return None


def _validate_parameter_schema(obj: Any) -> Optional[str]:
    if not isinstance(obj, dict):
        return "parameter must be an object"
    keys = set(obj.keys())
    if keys != {"id", "kind", "unit", "value", "domain", "text"}:
        return "parameter members do not match schema"
    if not common.is_obj_id(obj["id"]):
        return "invalid parameter id"
    if not isinstance(obj["kind"], str) or obj["kind"] not in PARAM_KINDS:
        return "invalid parameter kind"
    if not isinstance(obj["unit"], str):
        return "invalid parameter unit"
    if not isinstance(obj["domain"], str) or obj["domain"] not in DOMAINS:
        return "invalid parameter domain"
    if not _is_nonempty_str(obj["text"]):
        return "invalid parameter text"
    # Note: parameter.value format is checked by C10, NOT schema!
    return None


def _validate_parameter_value(kind: str, value: Any) -> Optional[str]:
    if kind in NUMERIC_PARAM_KINDS:
        if common.parse_u64_str(value) is None:
            return f"parameter value must be integer string for kind {kind}"
        return None
    if kind == "set":
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            return "set parameter value must be list of strings"
        for i in range(len(value) - 1):
            if not (value[i] < value[i + 1]):
                return "set parameter value must be sorted and distinct"
        return None
    return "unknown parameter kind"


def _validate_obligation_schema(obj: Any) -> Optional[str]:
    if not isinstance(obj, dict):
        return "obligation must be an object"
    keys = set(obj.keys())
    req = {"id", "kind", "action", "subject", "applies_if", "tier", "domain", "evidence", "text"}
    opt = {"deadline", "choice", "overrides"}
    if not req.issubset(keys):
        return "obligation missing required member"
    if not keys.issubset(req | opt):
        return "obligation has unknown member"
    if not common.is_obj_id(obj["id"]):
        return "invalid obligation id"
    if not isinstance(obj["kind"], str) or obj["kind"] not in OB_KINDS:
        return "invalid obligation kind"
    if not common.is_obj_id(obj["action"]):
        return "invalid obligation action"
    if not common.is_obj_id(obj["subject"]):
        return "invalid obligation subject"
    if not _validate_pred(obj["applies_if"]):
        return "invalid applies_if predicate"
    if not isinstance(obj["tier"], str) or obj["tier"] not in TIERS:
        return "invalid obligation tier"
    if not isinstance(obj["domain"], str) or obj["domain"] not in DOMAINS:
        return "invalid obligation domain"
    if not isinstance(obj["evidence"], str) or obj["evidence"] not in EVIDENCES:
        return "invalid obligation evidence"
    if not _is_nonempty_str(obj["text"]):
        return "invalid obligation text"
    if "deadline" in obj:
        dl = obj["deadline"]
        if not isinstance(dl, dict) or set(dl.keys()) not in ({"within_days"}, {"every_days"}):
            return "invalid deadline"
        p = dl.get("within_days") if "within_days" in dl else dl.get("every_days")
        if not common.is_obj_id(p):
            return "invalid deadline parameter id"
    if "choice" in obj:
        ch = obj["choice"]
        if not isinstance(ch, dict) or set(ch.keys()) != {"min", "max"}:
            return "invalid choice"
        if not common.is_obj_id(ch["min"]) or not common.is_obj_id(ch["max"]):
            return "invalid choice parameter id"
    if "overrides" in obj:
        ov = obj["overrides"]
        if not isinstance(ov, list) or len(ov) == 0 or not all(common.is_obj_id(x) for x in ov):
            return "invalid overrides"
        if len(set(ov)) != len(ov):
            return "duplicate id in overrides"
    return None


def _validate_op_schema(op: Any) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    """Validate an operation's closed schema.
    Returns (error_msg, op_name, target_kind, target_id).
    """
    if not isinstance(op, dict) or not isinstance(op.get("op"), str):
        return "operation must be object with string op", None, None, None
    op_name = op["op"]
    keys = set(op.keys())
    if op_name == "put_term":
        if keys != {"op", "term"}:
            return "put_term has wrong members", None, None, None
        err = _validate_term_schema(op["term"])
        if err:
            return err, None, None, None
        return None, op_name, "term", op["term"]["id"]
    if op_name == "put_class":
        if keys != {"op", "class"}:
            return "put_class has wrong members", None, None, None
        err = _validate_class_schema(op["class"])
        if err:
            return err, None, None, None
        return None, op_name, "class", op["class"]["id"]
    if op_name == "put_parameter":
        if keys != {"op", "parameter"}:
            return "put_parameter has wrong members", None, None, None
        err = _validate_parameter_schema(op["parameter"])
        if err:
            return err, None, None, None
        return None, op_name, "parameter", op["parameter"]["id"]
    if op_name == "put_obligation":
        if keys != {"op", "obligation"}:
            return "put_obligation has wrong members", None, None, None
        err = _validate_obligation_schema(op["obligation"])
        if err:
            return err, None, None, None
        return None, op_name, "obligation", op["obligation"]["id"]
    if op_name in ("revoke_term", "revoke_class", "revoke_parameter", "revoke_obligation"):
        if keys != {"op", "id"} or not common.is_obj_id(op["id"]):
            return f"{op_name} has wrong members or invalid id", None, None, None
        kind = op_name.split("_", 1)[1]
        return None, op_name, kind, op["id"]
    if op_name == "entrench":
        if not keys.issubset({"op", "target", "guards"}) or "target" not in keys:
            return "entrench has wrong members", None, None, None
        tgt = op["target"]
        if not isinstance(tgt, dict) or set(tgt.keys()) != {"kind", "id"}:
            return "entrench target malformed", None, None, None
        if tgt["kind"] not in OBJ_KINDS or not common.is_obj_id(tgt["id"]):
            return "entrench target kind or id invalid", None, None, None
        if "guards" in op:
            if tgt["kind"] != "obligation":
                return "guards is only allowed on an obligation's entrenchment", None, None, None
            if not isinstance(op["guards"], str) or op["guards"] not in GUARDS_VALUES:
                return "invalid guards value", None, None, None
        return None, op_name, tgt["kind"], tgt["id"]
    if op_name == "disentrench":
        if keys != {"op", "target"}:
            return "disentrench has wrong members", None, None, None
        tgt = op["target"]
        if not isinstance(tgt, dict) or set(tgt.keys()) != {"kind", "id"}:
            return "disentrench target malformed", None, None, None
        if tgt["kind"] not in OBJ_KINDS or not common.is_obj_id(tgt["id"]):
            return "disentrench target kind or id invalid", None, None, None
        return None, op_name, tgt["kind"], tgt["id"]
    return f"unknown op {op_name}", None, None, None



class RpLedger:
    """RuleDiff v1 ledger (spec/v1.md)."""

    def __init__(self) -> None:
        self.network: Optional[str] = None
        self.genesis_accepted: bool = False
        self.last_accepted_time: Optional[int] = None
        self.issuers: Dict[str, Issuer] = {}
        self.census_sources: Dict[str, bytes] = {}  # key_id -> raw 32-byte pubkey
        self.census_at: Optional[int] = None
        self.census_counts: Dict[str, int] = {}
        self.enacted: List[EnactedAct] = []

    # Public entrypoint

    def append(self, time_str: Any, record: Any) -> Dict[str, Any]:
        """Process one ledger entry {time, record}.
        Returns {"accepted": bool, "reason"?: str, "findings"?: list, "outputs": list}.
        """
        entry_ts = common.parse_ts(time_str)
        if entry_ts is None:
            return {"accepted": False, "reason": "invalid entry time", "outputs": []}
        if self.last_accepted_time is not None and entry_ts < self.last_accepted_time:
            return {"accepted": False, "reason": "entry time before last accepted entry", "outputs": []}
        if not isinstance(record, dict):
            return {"accepted": False, "reason": "record must be an object", "outputs": []}
        if not _is_canonicalizable(record):
            return {"accepted": False, "reason": "record has no canonical form", "outputs": []}

        schema = record.get("schema")
        parsed = common.parse_schema(schema)
        if parsed is None or parsed[0] != NS or parsed[2] != MAJOR:
            return {"accepted": False, "reason": f"unknown schema {schema!r}", "outputs": []}
        kind = parsed[1]

        if not self.genesis_accepted:
            if kind != "genesis":
                return {"accepted": False, "reason": "record before genesis", "outputs": []}
            return self._handle_genesis(entry_ts, record)

        if kind == "genesis":
            return {"accepted": False, "reason": "duplicate genesis", "outputs": []}

        if record.get("network") != self.network:
            return {"accepted": False, "reason": "record names another network", "outputs": []}

        if kind == "issuer-keys":
            return self._handle_issuer_keys(entry_ts, record)
        if kind == "census":
            return self._handle_census(entry_ts, record)
        if kind == "act":
            return self._handle_act(entry_ts, record)
        return {"accepted": False, "reason": f"unknown schema {schema!r}", "outputs": []}

    # Record handlers

    def _handle_genesis(self, entry_ts: int, rec: Dict[str, Any]) -> Dict[str, Any]:
        if set(rec.keys()) != {"schema", "network", "created_at", "issuers", "census_sources", "sig_set"}:
            return {"accepted": False, "reason": "genesis has wrong members", "outputs": []}
        network = rec["network"]
        if not _is_nonempty_str(network):
            return {"accepted": False, "reason": "invalid network", "outputs": []}
        created_ts = common.parse_ts(rec["created_at"])
        if created_ts is None or created_ts > entry_ts:
            return {"accepted": False, "reason": "invalid created_at", "outputs": []}
        issuers_raw = rec["issuers"]
        census_raw = rec["census_sources"]
        if not isinstance(issuers_raw, list) or len(issuers_raw) == 0:
            return {"accepted": False, "reason": "issuers must be non-empty list", "outputs": []}
        if not isinstance(census_raw, list):
            return {"accepted": False, "reason": "census_sources must be list", "outputs": []}

        issuers: Dict[str, Issuer] = {}
        all_issuer_keys: Dict[str, bytes] = {}
        key_owner: Dict[str, str] = {}

        for ir in issuers_raw:
            if not isinstance(ir, dict):
                return {"accepted": False, "reason": "issuer must be object", "outputs": []}
            ikeys = set(ir.keys())
            req = {"id", "name", "rank", "instruments", "keys", "threshold"}
            if not req.issubset(ikeys) or not ikeys.issubset(req | {"entrenchment"}):
                return {"accepted": False, "reason": "issuer has wrong members", "outputs": []}
            iid = ir["id"]
            if not isinstance(iid, str) or not _ISSUER_ID_RE.match(iid):
                return {"accepted": False, "reason": f"invalid issuer id {iid!r}", "outputs": []}
            if iid in issuers:
                return {"accepted": False, "reason": f"duplicate issuer id {iid}", "outputs": []}
            if not _is_nonempty_str(ir["name"]):
                return {"accepted": False, "reason": "invalid issuer name", "outputs": []}
            rank = common.parse_u64_str(ir["rank"])
            if rank is None:
                return {"accepted": False, "reason": "invalid issuer rank", "outputs": []}
            insts = ir["instruments"]
            if not isinstance(insts, list) or len(insts) == 0:
                return {"accepted": False, "reason": "instruments must be non-empty list", "outputs": []}
            inst_set: Set[str] = set()
            for code in insts:
                if not isinstance(code, str) or not _INSTRUMENT_RE.match(code):
                    return {"accepted": False, "reason": f"invalid instrument code {code!r}", "outputs": []}
                if code in inst_set:
                    return {"accepted": False, "reason": f"duplicate instrument {code}", "outputs": []}
                inst_set.add(code)
            keys_list = ir["keys"]
            if not isinstance(keys_list, list) or len(keys_list) == 0:
                return {"accepted": False, "reason": "issuer keys must be non-empty list", "outputs": []}
            issuer_kmap: Dict[str, bytes] = {}
            for kh in keys_list:
                if not common.is_valid_pubkey_hex(kh):
                    return {"accepted": False, "reason": "invalid or small-order or non-canonical issuer key", "outputs": []}
                kid = common.key_id_of_hex(kh)
                if kid in issuer_kmap or kid in all_issuer_keys:
                    return {"accepted": False, "reason": f"duplicate issuer key {kid}", "outputs": []}
                raw = bytes.fromhex(kh)
                issuer_kmap[kid] = raw
                all_issuer_keys[kid] = raw
                key_owner[kid] = iid
            thresh = common.parse_u64_str(ir["threshold"])
            if thresh is None or thresh < 1 or thresh > len(issuer_kmap):
                return {"accepted": False, "reason": "invalid issuer threshold", "outputs": []}
            erule: Optional[EntrenchmentRule] = None
            if "entrenchment" in ir:
                er = ir["entrenchment"]
                if not isinstance(er, dict) or set(er.keys()) != {"majority_bp", "delay", "members"}:
                    return {"accepted": False, "reason": "malformed entrenchment rule", "outputs": []}
                mbp = common.parse_u64_str(er["majority_bp"])
                dur = common.parse_duration(er["delay"])
                mem = common.parse_u64_str(er["members"])
                if mbp is None or mbp < 1 or mbp > 10000:
                    return {"accepted": False, "reason": "invalid majority_bp", "outputs": []}
                if dur is None:
                    return {"accepted": False, "reason": "invalid delay duration", "outputs": []}
                if mem is None or mem < 1:
                    return {"accepted": False, "reason": "invalid entrenchment members", "outputs": []}
                erule = EntrenchmentRule(majority_bp=mbp, delay=dur, members=mem)
            issuers[iid] = Issuer(
                id=iid,
                name=ir["name"],
                rank=rank,
                instruments=inst_set,
                keys=issuer_kmap,
                threshold=thresh,
                entrenchment=erule,
            )

        census_map: Dict[str, bytes] = {}
        for kh in census_raw:
            if not common.is_valid_pubkey_hex(kh):
                return {"accepted": False, "reason": "invalid or small-order or non-canonical census key", "outputs": []}
            kid = common.key_id_of_hex(kh)
            if kid in census_map:
                return {"accepted": False, "reason": f"duplicate census key {kid}", "outputs": []}
            if kid in all_issuer_keys:
                return {"accepted": False, "reason": f"census key belongs to issuer {key_owner[kid]}", "outputs": []}
            census_map[kid] = bytes.fromhex(kh)

        rec_id = common.record_id(NS, MAJOR, rec)
        ok, reason, verified = common.verify_sig_set_collect(rec["sig_set"], NS, MAJOR, rec_id, all_issuer_keys)
        if not ok:
            return {"accepted": False, "reason": f"genesis signature failed: {reason}", "outputs": []}

        for iid, issuer in issuers.items():
            cnt = sum(1 for kid in verified if kid in issuer.keys)
            if cnt < issuer.threshold:
                return {"accepted": False, "reason": f"genesis lacks threshold for issuer {iid}", "outputs": []}

        self.network = network
        self.genesis_accepted = True
        self.last_accepted_time = entry_ts
        self.issuers = issuers
        self.census_sources = census_map
        return {"accepted": True, "outputs": []}

    def _handle_issuer_keys(self, entry_ts: int, rec: Dict[str, Any]) -> Dict[str, Any]:
        if set(rec.keys()) != {"schema", "network", "issuer", "keys", "threshold", "at", "sig_set"}:
            return {"accepted": False, "reason": "issuer-keys has wrong members", "outputs": []}
        iid = rec["issuer"]
        if not isinstance(iid, str) or iid not in self.issuers:
            return {"accepted": False, "reason": f"unknown issuer {iid!r}", "outputs": []}
        at_ts = common.parse_ts(rec["at"])
        if at_ts is None or at_ts > entry_ts:
            return {"accepted": False, "reason": "invalid or future at timestamp", "outputs": []}
        keys_list = rec["keys"]
        if not isinstance(keys_list, list) or len(keys_list) == 0:
            return {"accepted": False, "reason": "keys must be non-empty list", "outputs": []}

        other_keys: Set[str] = set(self.census_sources.keys())
        for oid, other in self.issuers.items():
            if oid != iid:
                other_keys.update(other.keys.keys())

        new_kmap: Dict[str, bytes] = {}
        for kh in keys_list:
            if not common.is_valid_pubkey_hex(kh):
                return {"accepted": False, "reason": "invalid or small-order or non-canonical key", "outputs": []}
            kid = common.key_id_of_hex(kh)
            if kid in new_kmap:
                return {"accepted": False, "reason": f"duplicate key {kid}", "outputs": []}
            if kid in other_keys:
                return {"accepted": False, "reason": f"key {kid} belongs to another issuer or census source", "outputs": []}
            new_kmap[kid] = bytes.fromhex(kh)

        thresh = common.parse_u64_str(rec["threshold"])
        if thresh is None or thresh < 1 or thresh > len(new_kmap):
            return {"accepted": False, "reason": "invalid threshold", "outputs": []}

        issuer = self.issuers[iid]
        combined: Dict[str, bytes] = dict(issuer.keys)
        combined.update(new_kmap)

        rec_id = common.record_id(NS, MAJOR, rec)
        ok, reason, verified = common.verify_sig_set_collect(rec["sig_set"], NS, MAJOR, rec_id, combined)
        if not ok:
            return {"accepted": False, "reason": f"issuer-keys signature failed: {reason}", "outputs": []}

        cur_cnt = sum(1 for kid in verified if kid in issuer.keys)
        new_cnt = sum(1 for kid in verified if kid in new_kmap)
        if cur_cnt < issuer.threshold:
            return {"accepted": False, "reason": "lacks current threshold signatures", "outputs": []}
        if new_cnt < thresh:
            return {"accepted": False, "reason": "lacks new threshold signatures", "outputs": []}

        issuer.keys = new_kmap
        issuer.threshold = thresh
        self.last_accepted_time = entry_ts
        return {"accepted": True, "outputs": []}

    def _handle_census(self, entry_ts: int, rec: Dict[str, Any]) -> Dict[str, Any]:
        if set(rec.keys()) != {"schema", "network", "at", "counts", "source", "sig"}:
            return {"accepted": False, "reason": "census has wrong members", "outputs": []}
        at_ts = common.parse_ts(rec["at"])
        if at_ts is None or at_ts > entry_ts:
            return {"accepted": False, "reason": "invalid or future census at", "outputs": []}
        if self.census_at is not None and at_ts < self.census_at:
            return {"accepted": False, "reason": "census at before previous census", "outputs": []}
        if not _is_nonempty_str(rec["source"]):
            return {"accepted": False, "reason": "invalid census source", "outputs": []}
        counts_raw = rec["counts"]
        if not isinstance(counts_raw, dict):
            return {"accepted": False, "reason": "census counts must be object", "outputs": []}
        counts: Dict[str, int] = {}
        for k, v in counts_raw.items():
            if not common.is_obj_id(k):
                return {"accepted": False, "reason": f"invalid class id {k!r} in census", "outputs": []}
            iv = common.parse_u64_str(v)
            if iv is None:
                return {"accepted": False, "reason": f"invalid count for {k}", "outputs": []}
            counts[k] = iv

        rec_id = common.record_id(NS, MAJOR, rec)
        ok, reason, _ = common.check_sig_obj(rec["sig"], NS, MAJOR, rec_id, self.census_sources)
        if not ok:
            return {"accepted": False, "reason": f"census signature failed: {reason}", "outputs": []}

        self.census_at = at_ts
        self.census_counts = counts
        self.last_accepted_time = entry_ts
        return {"accepted": True, "outputs": []}

    def _validate_act_structure(self, rec: Dict[str, Any]) -> Optional[str]:
        """Validate top-level structure of rp.act/1 before any checks (sec. 5.3)."""
        req = {
            "schema",
            "network",
            "act_id",
            "issuer",
            "instrument",
            "number",
            "year",
            "status",
            "published_at",
            "in_force_from",
            "ops",
            "sig_set",
        }
        opt = {"purpose", "enactment", "text"}
        keys = set(rec.keys())
        if not req.issubset(keys) or not keys.issubset(req | opt):
            return "act has missing or unknown top-level members"
        if not _is_nonempty_str(rec["act_id"]):
            return "invalid act_id"
        if not isinstance(rec["issuer"], str):
            return "invalid issuer"
        if not isinstance(rec["instrument"], str):
            return "invalid instrument"
        if common.parse_u64_str(rec["number"]) is None:
            return "invalid number"
        if common.parse_u64_str(rec["year"]) is None:
            return "invalid year"
        if rec["status"] not in ("proposed", "enacted"):
            return "invalid status"
        if common.parse_ts(rec["published_at"]) is None:
            return "invalid published_at"
        if common.parse_ts(rec["in_force_from"]) is None:
            return "invalid in_force_from"
        if not isinstance(rec["ops"], list):
            return "ops must be a list"
        if not isinstance(rec["sig_set"], list):
            return "sig_set must be a list"
        if "text" in rec and not isinstance(rec["text"], str):
            return "text must be a string"
        if "purpose" in rec:
            p = rec["purpose"]
            if not isinstance(p, dict) or set(p.keys()) != {"objective", "indicators"}:
                return "malformed purpose"
            if not _is_nonempty_str(p["objective"]):
                return "invalid purpose objective"
            if not isinstance(p["indicators"], list):
                return "purpose indicators must be a list"
            for ind in p["indicators"]:
                if not isinstance(ind, dict) or set(ind.keys()) != {
                    "id",
                    "metric",
                    "source",
                    "baseline",
                    "target",
                    "direction",
                    "review_at",
                }:
                    return "malformed purpose indicator"
                if not common.is_obj_id(ind["id"]):
                    return "invalid indicator id"
                for fld in ("metric", "source", "baseline", "target"):
                    if not _is_nonempty_str(ind[fld]):
                        return f"invalid indicator {fld}"
                if ind["direction"] not in ("increase", "decrease"):
                    return "invalid indicator direction"
                if common.parse_ts(ind["review_at"]) is None:
                    return "invalid indicator review_at"
        if "enactment" in rec:
            en = rec["enactment"]
            if not isinstance(en, dict) or set(en.keys()) != {
                "body",
                "members",
                "votes_for",
                "votes_against",
                "abstentions",
                "record_ref",
            }:
                return "malformed enactment"
            if not _is_nonempty_str(en["body"]) or not _is_nonempty_str(en["record_ref"]):
                return "invalid enactment body or record_ref"
            m = common.parse_u64_str(en["members"])
            vf = common.parse_u64_str(en["votes_for"])
            va = common.parse_u64_str(en["votes_against"])
            ab = common.parse_u64_str(en["abstentions"])
            if m is None or vf is None or va is None or ab is None:
                return "invalid enactment counts"
            if m < 1 or vf + va + ab > m:
                return "enactment vote counts exceed members or members < 1"
        return None

    def _meets_rule(self, act: Dict[str, Any], issuer_id: str, entered_at: int) -> bool:
        issuer = self.issuers.get(issuer_id)
        if issuer is None or issuer.entrenchment is None:
            return False
        en = act.get("enactment")
        if en is None:
            return False
        rule = issuer.entrenchment
        members = int(en["members"])
        votes_for = int(en["votes_for"])
        if members != rule.members:
            return False
        if votes_for * 10000 < members * rule.majority_bp:
            return False
        eff_ts = common.parse_ts(act["in_force_from"])
        assert eff_ts is not None
        if eff_ts - entered_at < rule.delay:
            return False
        return True

    def _rank(self, issuer_id: str) -> int:
        return self.issuers[issuer_id].rank

    def _reach_objects(self, body: Body, oid: str) -> Set[Tuple[str, str]]:
        """Every object (kind, id) named by entrenched obligation oid's reach in body."""
        if ("obligation", oid) not in body.entrenched or oid not in body.obligations:
            return set()
        ob = body.obligations[oid].obj
        objs: Set[Tuple[str, str]] = set()
        for cid in body.bound_classes(ob["subject"]):
            objs.add(("class", cid))
        for tid in _ob_terms_read(ob):
            objs.add(("term", tid))
        for pid in _ob_params_read(ob):
            objs.add(("parameter", pid))
        emap = body.excepted.get(oid, {})
        for eid, rec_classes in emap.items():
            if not rec_classes or eid not in body.obligations:
                continue
            objs.add(("obligation", eid))
            e_ob = body.obligations[eid].obj
            for cid in rec_classes:
                objs.add(("class", cid))
            for tid in _ob_terms_read(e_ob):
                objs.add(("term", tid))
            for pid in _ob_params_read(e_ob):
                objs.add(("parameter", pid))
        return objs

    def _weakens(self, b0: Body, b1: Body, oid: str, guard: str) -> bool:
        """Return True iff b1 weakens entrenched obligation oid relative to b0 under guard."""
        ob = b0.obligations[oid].obj
        c0 = b0.bound_classes(ob["subject"])
        c1 = b1.bound_classes(ob["subject"])
        # 1. Class removed from duty's reach
        if not c0.issubset(c1):
            return True
        # 2. Bound class redefined
        for cid in c0:
            if b0.classes[cid].obj["text"] != b1.classes[cid].obj["text"]:
                return True
        # 3. Term read by duty missing or redefined
        for tid in _ob_terms_read(ob):
            if tid not in b1.terms or _term_without_label(b0.terms[tid].obj) != _term_without_label(b1.terms[tid].obj):
                return True

        # 4. Exceptions (compared over c0, the classes bound before the act)
        active0: Dict[str, Set[str]] = {}
        for eid, rec in b0.excepted.get(oid, {}).items():
            r = rec & c0
            if r and eid in b0.obligations and oid in b0.obligations[eid].obj.get("overrides", []):
                active0[eid] = r

        active1: Dict[str, Set[str]] = {}
        for eid, rec in b1.excepted.get(oid, {}).items():
            r = rec & c0
            if r and eid in b1.obligations and oid in b1.obligations[eid].obj.get("overrides", []):
                active1[eid] = r

        surviving_excs: List[str] = []
        for eid, r1 in active1.items():
            if eid not in active0:
                # Exception added
                return True
            r0 = active0[eid]
            if r1 != r0:
                # Exception recorded classes changed
                return True
            e0 = b0.obligations[eid].obj
            e1 = b1.obligations[eid].obj
            if _exc_surface_obj(e0, oid) != _exc_surface_obj(e1, oid):
                return True
            # Exception terms redefined
            for tid in _ob_terms_read(e0):
                if tid not in b1.terms or _term_without_label(b0.terms[tid].obj) != _term_without_label(b1.terms[tid].obj):
                    return True
            surviving_excs.append(eid)

        # 5. Parameter values read by duty and surviving active exceptions
        dirs = _param_stricter_dirs(ob, is_exception=False)
        for eid in surviving_excs:
            edirs = _param_stricter_dirs(b0.obligations[eid].obj, is_exception=True)
            for p, dset in edirs.items():
                dirs.setdefault(p, set()).update(dset)

        for pid, dset in dirs.items():
            if pid not in b0.parameters or pid not in b1.parameters:
                return True
            p0 = b0.parameters[pid].obj
            p1 = b1.parameters[pid].obj
            v0 = p0["value"]
            v1 = p1["value"]
            if v0 == v1:
                continue
            if guard == "any":
                return True
            # guard == "loosening"
            if p0["kind"] not in NUMERIC_PARAM_KINDS or p1["kind"] not in NUMERIC_PARAM_KINDS:
                return True
            i0 = common.parse_u64_str(v0)
            i1 = common.parse_u64_str(v1)
            if i0 is None or i1 is None:
                return True
            if dset == {"up"}:
                if i1 < i0:
                    return True
            elif dset == {"down"}:
                if i1 > i0:
                    return True
            else:
                # 'none' or conflicting {'up', 'down'}
                return True

        return False

    def _update_excepted(
        self,
        body_before: Body,
        body_after: Body,
        act: Dict[str, Any],
        entered_at: int,
        applied_puts: Set[Tuple[str, str]],
        applied_entrenches: Set[Tuple[str, str]],
    ) -> None:
        """Update body_after.excepted according to sec. 5.1 item 5."""
        act_issuer = act["issuer"]
        act_rank = self._rank(act_issuer)
        new_excepted: Dict[str, Dict[str, Set[str]]] = {}

        for kind, oid in body_after.entrenched:
            if kind != "obligation" or oid not in body_after.obligations:
                continue
            ob_entry = body_after.obligations[oid]
            ob_owner = ob_entry.owner
            owner_rank = self._rank(ob_owner)
            bound_after_o = body_after.bound_classes(ob_entry.obj["subject"])
            bound_before_o = (
                body_before.bound_classes(body_before.obligations[oid].obj["subject"])
                if oid in body_before.obligations
                else set()
            )
            act_touched_o = ("obligation", oid) in applied_puts or ("obligation", oid) in applied_entrenches
            may_weaken_o = (
                (act_issuer == ob_owner and self._meets_rule(act, ob_owner, entered_at))
                or act_rank > owner_rank
            )
            prev_map = body_before.excepted.get(oid, {})
            omap: Dict[str, Set[str]] = {}

            for eid, e_entry in body_after.obligations.items():
                if oid not in e_entry.obj.get("overrides", []):
                    continue
                bound_after_e = body_after.bound_classes(e_entry.obj["subject"])
                both_after = bound_after_o & bound_after_e
                if act_touched_o:
                    rec = both_after
                elif ("obligation", eid) in applied_puts:
                    if may_weaken_o:
                        rec = both_after
                    else:
                        old_e = body_before.obligations.get(eid)
                        if (
                            old_e is None
                            or oid not in old_e.obj.get("overrides", [])
                            or _exc_surface_obj(old_e.obj, oid) != _exc_surface_obj(e_entry.obj, oid)
                        ):
                            rec = both_after & bound_before_o
                        else:
                            rec = prev_map.get(eid, set()) & both_after
                else:
                    rec = prev_map.get(eid, set()) & both_after

                if rec:
                    omap[eid] = rec

            if omap:
                new_excepted[oid] = omap

        body_after.excepted = new_excepted

    def _check_body(self, body: Body) -> List[Finding]:
        """Run C4, C5 (overrides), C6, C7 on a body, returning sorted body findings."""
        findings: List[Finding] = []
        seen_keys: Set[Tuple[str, str, Optional[str]]] = set()

        def emit(code: str, path: str, ref: Optional[str], detail: str) -> None:
            k = (code, path, ref)
            if k not in seen_keys:
                seen_keys.add(k)
                findings.append(Finding(code, path, ref, detail))

        # Classes: C4 undefined parent, C4 cycle
        for cid, entry in body.classes.items():
            parent = entry.obj.get("parent")
            if parent is not None:
                if parent not in body.classes:
                    emit("undefined", f"class:{cid}", f"class:{parent}", f"undefined parent class {parent}")
                else:
                    # Check if cid's parent chain loops
                    visited = {cid}
                    cur: Optional[str] = parent
                    while cur is not None and cur in body.classes:
                        if cur in visited:
                            emit("cycle", f"class:{cid}", None, f"class {cid} parent chain loops")
                            break
                        visited.add(cur)
                        cur = body.classes[cur].obj.get("parent")

        # Obligations: C4, C5 overrides, C7
        for oid, entry in body.obligations.items():
            ob = entry.obj
            path = f"obligation:{oid}"

            # action
            act_t = ob["action"]
            if act_t not in body.terms:
                emit("undefined", path, f"term:{act_t}", f"undefined action term {act_t}")
            elif body.terms[act_t].obj["kind"] != "action":
                emit("kind", path, f"term:{act_t}", f"term {act_t} is not an action")

            # subject
            subj = ob["subject"]
            if subj not in body.classes:
                emit("undefined", path, f"class:{subj}", f"undefined subject class {subj}")

            # applies_if
            def check_pred(pred: Any) -> None:
                if pred == "always":
                    return
                if "activity" in pred:
                    t = pred["activity"]
                    if t not in body.terms:
                        emit("undefined", path, f"term:{t}", f"undefined activity term {t}")
                    elif body.terms[t].obj["kind"] != "activity":
                        emit("kind", path, f"term:{t}", f"term {t} is not an activity")
                    return
                if "attr" in pred:
                    a = pred["attr"]
                    a_ok = False
                    if a not in body.terms:
                        emit("undefined", path, f"term:{a}", f"undefined attribute term {a}")
                    elif body.terms[a].obj["kind"] != "attribute":
                        emit("kind", path, f"term:{a}", f"term {a} is not an attribute")
                    else:
                        a_ok = True
                    if "param" in pred:
                        p = pred["param"]
                        p_ok = False
                        if p not in body.parameters:
                            emit("undefined", path, f"parameter:{p}", f"undefined parameter {p}")
                        elif body.parameters[p].obj["kind"] not in NUMERIC_PARAM_KINDS:
                            emit("kind", path, f"parameter:{p}", f"parameter {p} is not numeric")
                        else:
                            p_ok = True
                        if a_ok and p_ok:
                            if body.terms[a].obj["unit"] != body.parameters[p].obj["unit"]:
                                emit("unit", path, f"parameter:{p}", f"unit mismatch between {a} and {p}")
                    return
                if "all" in pred:
                    for s in pred["all"]:
                        check_pred(s)
                elif "any" in pred:
                    for s in pred["any"]:
                        check_pred(s)
                elif "not" in pred:
                    check_pred(pred["not"])

            check_pred(ob["applies_if"])

            # deadline
            if "deadline" in ob:
                dl = ob["deadline"]
                p = dl.get("within_days") or dl.get("every_days")
                assert p is not None
                if p not in body.parameters:
                    emit("undefined", path, f"parameter:{p}", f"undefined deadline parameter {p}")
                elif body.parameters[p].obj["kind"] != "days":
                    emit("kind", path, f"parameter:{p}", f"deadline parameter {p} is not days")

            # choice
            choice_valid_comparable = False
            pmin = pmax = None
            if "choice" in ob:
                pmin = ob["choice"]["min"]
                pmax = ob["choice"]["max"]
                min_ok = max_ok = False
                if pmin not in body.parameters:
                    emit("undefined", path, f"parameter:{pmin}", f"undefined choice min {pmin}")
                elif body.parameters[pmin].obj["kind"] not in NUMERIC_PARAM_KINDS:
                    emit("kind", path, f"parameter:{pmin}", f"choice min {pmin} is not numeric")
                else:
                    min_ok = True
                if pmax not in body.parameters:
                    emit("undefined", path, f"parameter:{pmax}", f"undefined choice max {pmax}")
                elif body.parameters[pmax].obj["kind"] not in NUMERIC_PARAM_KINDS:
                    emit("kind", path, f"parameter:{pmax}", f"choice max {pmax} is not numeric")
                else:
                    max_ok = True
                if min_ok and max_ok:
                    if body.parameters[pmin].obj["kind"] != body.parameters[pmax].obj["kind"]:
                        emit("kind", path, f"parameter:{pmin}", f"choice parameters {pmin} and {pmax} have different kinds")
                    else:
                        choice_valid_comparable = True

            # overrides: C4 undefined, C5 owner
            for toid in ob.get("overrides", []):
                if toid not in body.obligations:
                    emit("undefined", path, f"obligation:{toid}", f"undefined overridden obligation {toid}")
                else:
                    my_owner = entry.owner
                    t_owner = body.obligations[toid].owner
                    if my_owner != t_owner and self._rank(my_owner) <= self._rank(t_owner):
                        emit("owner", path, f"obligation:{toid}", f"{my_owner} cannot override {toid} owned by {t_owner}")

            # C7 tier rules
            tier = ob["tier"]
            if tier == "executable":
                if "choice" in ob:
                    emit("tier", path, None, "executable obligation must not have choice")
                if ob["kind"] == "must_report" and "deadline" not in ob:
                    emit("tier", path, None, "executable must_report obligation requires deadline")
            elif tier == "parameterized":
                if "choice" not in ob:
                    emit("tier", path, None, "parameterized obligation requires choice")
                elif choice_valid_comparable and pmin is not None and pmax is not None:
                    vmin = common.parse_u64_str(body.parameters[pmin].obj["value"])
                    vmax = common.parse_u64_str(body.parameters[pmax].obj["value"])
                    if vmin is not None and vmax is not None and vmin > vmax:
                        emit("tier", path, f"parameter:{pmin}", f"choice min {pmin} exceeds max {pmax}")
            elif tier == "principle":
                if "choice" in ob:
                    emit("tier", path, None, "principle obligation must not have choice")
                if "deadline" in ob:
                    emit("tier", path, None, "principle obligation must not have deadline")

            # Check choice min <= max per spec sec. 5.2 C7.
            if tier != "parameterized" and choice_valid_comparable and pmin is not None and pmax is not None:
                vmin = common.parse_u64_str(body.parameters[pmin].obj["value"])
                vmax = common.parse_u64_str(body.parameters[pmax].obj["value"])
                if vmin is not None and vmax is not None and vmin > vmax:
                    emit("tier", path, f"parameter:{pmin}", f"choice min {pmin} exceeds max {pmax}")

        # C6 polarity conflicts
        oids = sorted(body.obligations.keys())
        for i in range(len(oids)):
            o1 = oids[i]
            ob1 = body.obligations[o1].obj
            pol1 = ob1["kind"] == "must_not"
            ov1 = set(ob1.get("overrides", []))
            for j in range(i + 1, len(oids)):
                o2 = oids[j]
                ob2 = body.obligations[o2].obj
                if ob1["action"] != ob2["action"]:
                    continue
                pol2 = ob2["kind"] == "must_not"
                if pol1 == pol2:
                    continue
                if o2 in ov1 or o1 in ob2.get("overrides", []):
                    continue
                if body.class_on_same_chain(ob1["subject"], ob2["subject"]):
                    emit("conflict", f"obligation:{o2}", f"obligation:{o1}", f"polarity conflict with {o1}")

        # C6 override cycles (Tarjan's SCC)
        index_counter = [0]
        indices: Dict[str, int] = {}
        lowlink: Dict[str, int] = {}
        stack: List[str] = []
        on_stack: Set[str] = set()
        sccs: List[List[str]] = []

        def strongconnect(v: str) -> None:
            indices[v] = index_counter[0]
            lowlink[v] = index_counter[0]
            index_counter[0] += 1
            stack.append(v)
            on_stack.add(v)
            for w in body.obligations[v].obj.get("overrides", []):
                if w not in body.obligations:
                    continue
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp: List[str] = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                sccs.append(comp)

        for oid in oids:
            if oid not in indices:
                strongconnect(oid)

        for comp in sccs:
            comp_set = set(comp)
            if len(comp) > 1 or (len(comp) == 1 and comp[0] in body.obligations[comp[0]].obj.get("overrides", [])):
                greatest = max(comp)
                targets_in_comp = [
                    w for w in body.obligations[greatest].obj.get("overrides", []) if w in comp_set
                ]
                smallest_ref = min(targets_in_comp)
                emit(
                    "conflict",
                    f"obligation:{greatest}",
                    f"obligation:{smallest_ref}",
                    f"override cycle component containing {greatest}",
                )

        def sort_key(f: Finding) -> Tuple[int, str, str, str]:
            k, oid_s = f.path.split(":", 1)
            return (OBJ_KIND_ORDER[k], oid_s, f.code, f.ref or "")

        findings.sort(key=sort_key)
        return findings

    def _simulate_lapses_from_body(
        self,
        body_after_takeover: Body,
        takeover_issuer_rank: int,
        later_acts: Sequence[EnactedAct],
    ) -> Set[str]:
        """Find strictly-lower later acts that lapse (directly or in cascade) given body_after_takeover."""
        lapsed: Set[str] = set()
        sim_body = body_after_takeover.clone()
        for la in later_acts:
            pre_body_keys = {f.key() for f in self._check_body(sim_body)}
            next_body, op_f, reach_f, body_f, _ = self._apply_and_check_single_act(
                sim_body,
                la.act,
                la.entered_at,
                is_candidate=False,
                later_acts=(),
            )
            new_body_f = [f for f in body_f if f.key() not in pre_body_keys]
            all_f = op_f + reach_f + new_body_f
            if all_f:
                if self._rank(la.issuer) < takeover_issuer_rank:
                    lapsed.add(la.act_id)
                    continue
                # Not strictly lower: does not lapse, keep progressing
                sim_body = next_body
            else:
                sim_body = next_body
        return lapsed

    def _peer_takeover_qualifying(
        self,
        body_before_act: Body,
        cur_body: Body,
        act: Dict[str, Any],
        entered_at: int,
        op: Dict[str, Any],
        kind: str,
        obj_id: str,
        is_candidate: bool,
        later_acts: Sequence[EnactedAct],
    ) -> List[str]:
        """Return sorted list of peer entrenched obligation ids that refuse this takeover."""
        act_issuer = act["issuer"]
        act_rank = self._rank(act_issuer)
        qualifying: Set[str] = set()

        def check_body_for_peer(b: Body) -> None:
            for ek, oid in b.entrenched:
                if ek != "obligation" or oid not in b.obligations:
                    continue
                ob_owner = b.obligations[oid].owner
                if ob_owner != act_issuer and self._rank(ob_owner) == act_rank:
                    if (kind, obj_id) in self._reach_objects(b, oid):
                        qualifying.add(oid)

        check_body_for_peer(body_before_act)
        check_body_for_peer(cur_body)

        if is_candidate and later_acts:
            # Find strictly-lower later acts that this takeover makes lapse.
            tentative = cur_body.clone()
            self._apply_op_unchecked(tentative, op, act)
            self._update_excepted(
                body_before_act,
                tentative,
                act,
                entered_at,
                applied_puts={(kind, obj_id)} if op["op"].startswith("put_") else set(),
                applied_entrenches=set(),
            )
            lapsed_by_takeover = self._simulate_lapses_from_body(tentative, act_rank, later_acts)

            # Replay later acts on baseline (without the takeover's act, and without acts it makes lapse)
            race_body = body_before_act.clone()
            for la in later_acts:
                if la.act_id in lapsed_by_takeover:
                    continue
                race_body, _, _, _, _ = self._apply_and_check_single_act(
                    race_body,
                    la.act,
                    la.entered_at,
                    is_candidate=False,
                    later_acts=(),
                )
                check_body_for_peer(race_body)

        return sorted(qualifying)

    def _apply_op_unchecked(self, body: Body, op: Dict[str, Any], act: Dict[str, Any]) -> None:
        """Apply an already-validated operation to body."""
        op_name = op["op"]
        issuer = act["issuer"]
        act_id = act["act_id"]
        if op_name.startswith("put_"):
            kind = op_name.split("_", 1)[1]
            obj = copy.deepcopy(op[kind])
            oid = obj["id"]
            omap = body.map_for(kind)
            existing = omap.get(oid)
            if existing is not None and existing.owner != issuer:
                # Higher rank takeover transfers ownership and ends previous owner's entrenchment
                body.entrenched.discard((kind, oid))
                if kind == "obligation":
                    body.guards.pop(oid, None)
                    body.excepted.pop(oid, None)
            omap[oid] = ObjEntry(obj=obj, owner=issuer, act=act_id)
        elif op_name.startswith("revoke_"):
            kind = op_name.split("_", 1)[1]
            oid = op["id"]
            body.map_for(kind).pop(oid, None)
            body.entrenched.discard((kind, oid))
            if kind == "obligation":
                body.guards.pop(oid, None)
                body.excepted.pop(oid, None)
        elif op_name == "entrench":
            tgt = op["target"]
            kind, oid = tgt["kind"], tgt["id"]
            body.entrenched.add((kind, oid))
            if kind == "obligation":
                if "guards" in op:
                    body.guards[oid] = op["guards"]
                elif oid not in body.guards:
                    body.guards[oid] = "loosening"
        elif op_name == "disentrench":
            tgt = op["target"]
            kind, oid = tgt["kind"], tgt["id"]
            body.entrenched.discard((kind, oid))
            if kind == "obligation":
                body.guards.pop(oid, None)
                body.excepted.pop(oid, None)

    def _apply_and_check_single_act(
        self,
        body_before: Body,
        act: Dict[str, Any],
        entered_at: int,
        is_candidate: bool,
        later_acts: Sequence[EnactedAct],
    ) -> Tuple[Body, List[Finding], List[Finding], List[Finding], Set[str]]:
        """Apply act's operations to a clone of body_before and run op checks, reach check, and body checks.
        Returns (body_after, op_findings, reach_findings, body_findings, weakened_oids_at_own_pos).
        """
        cur_body = body_before.clone()
        act_issuer = act["issuer"]
        act_rank = self._rank(act_issuer)
        op_findings: List[Finding] = []
        seen_content: Set[Tuple[str, str]] = set()
        seen_entrench: Set[Tuple[str, str]] = set()
        applied_puts: Set[Tuple[str, str]] = set()
        applied_entrenches: Set[Tuple[str, str]] = set()

        for i, op in enumerate(act["ops"]):
            opath = f"ops[{i}]"
            err, op_name, kind, obj_id = _validate_op_schema(op)
            if err is not None:
                op_findings.append(Finding("schema", opath, None, err))
                continue
            assert op_name is not None and kind is not None and obj_id is not None

            is_content = op_name.startswith("put_") or op_name.startswith("revoke_")
            if is_content:
                if (kind, obj_id) in seen_content:
                    op_findings.append(Finding("duplicate", opath, None, f"duplicate operation on {kind}:{obj_id}"))
                    continue
                seen_content.add((kind, obj_id))
            else:
                if (kind, obj_id) in seen_entrench:
                    op_findings.append(Finding("duplicate", opath, None, f"duplicate entrenchment op on {kind}:{obj_id}"))
                    continue
                seen_entrench.add((kind, obj_id))

            existing = cur_body.get(kind, obj_id)

            # owner (rank) check
            if existing is not None and existing.owner != act_issuer and act_rank <= self._rank(existing.owner):
                op_findings.append(
                    Finding("owner", opath, None, f"{act_issuer} does not outrank {existing.owner} for {kind}:{obj_id}")
                )
                continue

            if op_name.startswith("put_"):
                if kind == "parameter":
                    pobj = op["parameter"]
                    perr = _validate_parameter_value(pobj["kind"], pobj["value"])
                    if perr is not None:
                        op_findings.append(Finding("parameter", opath, None, perr))
                        continue
                    if existing is not None:
                        if existing.obj["kind"] != pobj["kind"] or existing.obj["unit"] != pobj["unit"]:
                            op_findings.append(
                                Finding("parameter", opath, None, f"parameter {obj_id} changed kind or unit")
                            )
                            continue
                # C9 entrenched
                if existing is not None:
                    if existing.owner == act_issuer and (kind, obj_id) in cur_body.entrenched:
                        if not self._meets_rule(act, act_issuer, entered_at):
                            op_findings.append(
                                Finding("entrenched", opath, None, f"{kind}:{obj_id} is entrenched")
                            )
                            continue
                    elif existing.owner != act_issuer:
                        # Peer takeover check
                        qual = self._peer_takeover_qualifying(
                            body_before,
                            cur_body,
                            act,
                            entered_at,
                            op,
                            kind,
                            obj_id,
                            is_candidate,
                            later_acts,
                        )
                        if qual:
                            op_findings.append(
                                Finding(
                                    "entrenched",
                                    opath,
                                    f"obligation:{qual[0]}",
                                    f"peer takeover of {kind}:{obj_id} read by entrenched obligation:{qual[0]}",
                                )
                            )
                            continue
                self._apply_op_unchecked(cur_body, op, act)
                applied_puts.add((kind, obj_id))

            elif op_name.startswith("revoke_"):
                if existing is None:
                    op_findings.append(Finding("undefined", opath, None, f"cannot revoke missing {kind}:{obj_id}"))
                    continue
                if existing.owner == act_issuer and (kind, obj_id) in cur_body.entrenched:
                    if not self._meets_rule(act, act_issuer, entered_at):
                        op_findings.append(Finding("entrenched", opath, None, f"{kind}:{obj_id} is entrenched"))
                        continue
                elif existing.owner != act_issuer:
                    qual = self._peer_takeover_qualifying(
                        body_before,
                        cur_body,
                        act,
                        entered_at,
                        op,
                        kind,
                        obj_id,
                        is_candidate,
                        later_acts,
                    )
                    if qual:
                        op_findings.append(
                            Finding(
                                "entrenched",
                                opath,
                                f"obligation:{qual[0]}",
                                f"peer takeover revoke of {kind}:{obj_id} read by entrenched obligation:{qual[0]}",
                            )
                        )
                        continue
                self._apply_op_unchecked(cur_body, op, act)

            elif op_name == "entrench":
                if existing is None:
                    op_findings.append(Finding("undefined", opath, None, f"cannot entrench missing {kind}:{obj_id}"))
                    continue
                if existing.owner != act_issuer:
                    op_findings.append(Finding("owner", opath, None, f"only owner may entrench {kind}:{obj_id}"))
                    continue
                if self.issuers[act_issuer].entrenchment is None:
                    op_findings.append(Finding("entrenched", opath, None, f"issuer {act_issuer} has no entrenchment rule"))
                    continue
                if not self._meets_rule(act, act_issuer, entered_at):
                    op_findings.append(Finding("entrenched", opath, None, f"entrenching {kind}:{obj_id} requires rule"))
                    continue
                self._apply_op_unchecked(cur_body, op, act)
                applied_entrenches.add((kind, obj_id))

            elif op_name == "disentrench":
                if existing is None or (kind, obj_id) not in cur_body.entrenched:
                    op_findings.append(Finding("undefined", opath, None, f"{kind}:{obj_id} is not entrenched"))
                    continue
                if existing.owner != act_issuer:
                    op_findings.append(Finding("owner", opath, None, f"only owner may disentrench {kind}:{obj_id}"))
                    continue
                if not self._meets_rule(act, act_issuer, entered_at):
                    op_findings.append(Finding("entrenched", opath, None, f"disentrenching {kind}:{obj_id} requires rule"))
                    continue
                self._apply_op_unchecked(cur_body, op, act)

        # Update recorded exception classes
        self._update_excepted(body_before, cur_body, act, entered_at, applied_puts, applied_entrenches)

        # Reach check over entrenched obligations left unchanged, by id
        reach_findings: List[Finding] = []
        weakened_oids: Set[str] = set()
        entrenched_oids = sorted(oid for k, oid in body_before.entrenched if k == "obligation")
        for oid in entrenched_oids:
            if ("obligation", oid) not in cur_body.entrenched:
                continue
            if oid not in body_before.obligations or oid not in cur_body.obligations:
                continue
            if (
                body_before.obligations[oid].obj != cur_body.obligations[oid].obj
                or body_before.obligations[oid].owner != cur_body.obligations[oid].owner
            ):
                continue
            owner_id = body_before.obligations[oid].owner
            bound = (
                (act_issuer == owner_id and not self._meets_rule(act, owner_id, entered_at))
                or act_rank < self._rank(owner_id)
            )
            if not bound:
                continue
            guard = body_before.guards.get(oid, "loosening")
            if self._weakens(body_before, cur_body, oid, guard):
                reach_findings.append(
                    Finding("entrenched", f"obligation:{oid}", None, f"act weakens entrenched obligation:{oid}")
                )
                weakened_oids.add(oid)

        body_findings = self._check_body(cur_body)
        return cur_body, op_findings, reach_findings, body_findings, weakened_oids

    def _active_enacted_sorted(self) -> List[EnactedAct]:
        return sorted((a for a in self.enacted if not a.lapsed), key=lambda a: a.timeline_key())

    def _replay_up_to(self, acts: Sequence[EnactedAct]) -> Body:
        body = Body()
        for ea in acts:
            body, _, _, _, _ = self._apply_and_check_single_act(
                body,
                ea.act,
                ea.entered_at,
                is_candidate=False,
                later_acts=(),
            )
        return body

    def _handle_act(self, entry_ts: int, rec: Dict[str, Any]) -> Dict[str, Any]:
        struct_err = self._validate_act_structure(rec)
        if struct_err is not None:
            return {"accepted": False, "reason": struct_err, "outputs": []}

        act_digest = common.record_id(NS, MAJOR, rec)
        findings: List[Finding] = []
        has_c1 = False

        # C1: signature
        iid = rec["issuer"]
        if iid not in self.issuers:
            f = Finding("signature", "act", None, f"unknown issuer {iid}")
            return {
                "accepted": False,
                "reason": f"{f.code} at {f.path}: {f.detail}",
                "findings": [f.to_dict()],
                "outputs": [],
            }
        issuer = self.issuers[iid]
        if rec["instrument"] not in issuer.instruments:
            findings.append(Finding("signature", "act", None, f"instrument {rec['instrument']} not allowed for {iid}"))
            has_c1 = True

        sig_set = rec["sig_set"]
        verified_kids: Set[str] = set()
        bad_sig_reason: Optional[str] = None
        for sig_obj in sig_set:
            ok, reason, kid = common.check_sig_obj(sig_obj, NS, MAJOR, act_digest, issuer.keys)
            if not ok:
                bad_sig_reason = reason
                break
            assert kid is not None
            if kid in verified_kids:
                bad_sig_reason = f"duplicate signer {kid}"
                break
            verified_kids.add(kid)
        if bad_sig_reason is not None:
            findings.append(Finding("signature", "act", None, bad_sig_reason))
            has_c1 = True
        elif len(verified_kids) < issuer.threshold:
            findings.append(
                Finding("signature", "act", None, f"only {len(verified_kids)} valid signatures, need {issuer.threshold}")
            )
            has_c1 = True

        # C2: act_id
        expected_id = f"{rec['issuer']}-{rec['instrument']}-{rec['number']}-{rec['year']}"
        if rec["act_id"] != expected_id:
            findings.append(Finding("act_id", "act", None, f"act_id {rec['act_id']} != {expected_id}"))
        pub_year = rec["published_at"][:4]
        if int(rec["year"]) != int(pub_year):
            findings.append(Finding("act_id", "act", None, f"year {rec['year']} != published_at year {pub_year}"))
        if any(ea.act_id == rec["act_id"] for ea in self.enacted):
            findings.append(Finding("act_id", "act", None, f"act_id {rec['act_id']} already enacted"))

        # C3: time
        pub_ts = common.parse_ts(rec["published_at"])
        eff_ts = common.parse_ts(rec["in_force_from"])
        assert pub_ts is not None and eff_ts is not None
        if pub_ts > entry_ts:
            findings.append(Finding("time", "act", None, "published_at is after entry time"))
        if eff_ts <= entry_ts:
            findings.append(Finding("time", "act", None, "in_force_from is not strictly after entry time"))

        # C8: purpose
        touches_ob = any(
            isinstance(op, dict) and op.get("op") in ("put_obligation", "revoke_obligation")
            for op in rec["ops"]
        )
        if touches_ob:
            if "purpose" not in rec:
                findings.append(Finding("purpose", "act", None, "act touching obligations requires purpose"))
            else:
                inds = rec["purpose"]["indicators"]
                if len(inds) == 0:
                    findings.append(Finding("purpose", "act", None, "purpose requires at least one indicator"))
                else:
                    seen_ind_ids: Set[str] = set()
                    for ind in inds:
                        if ind["id"] in seen_ind_ids:
                            findings.append(Finding("purpose", "act", None, f"duplicate indicator id {ind['id']}"))
                        seen_ind_ids.add(ind["id"])
                        rev_ts = common.parse_ts(ind["review_at"])
                        assert rev_ts is not None
                        if rev_ts <= eff_ts:
                            findings.append(
                                Finding("purpose", "act", None, f"indicator {ind['id']} review_at not after in_force_from")
                            )

        # Position in timeline
        cand_key = (eff_ts, pub_ts, rec["act_id"])
        active_acts = self._active_enacted_sorted()
        before_acts = [a for a in active_acts if a.timeline_key() <= cand_key]
        later_acts = [a for a in active_acts if a.timeline_key() > cand_key]

        body_before = self._replay_up_to(before_acts)
        body_after, op_f, reach_f, body_f, weakened_own = self._apply_and_check_single_act(
            body_before,
            rec,
            entry_ts,
            is_candidate=True,
            later_acts=later_acts,
        )
        findings.extend(op_f)
        findings.extend(reach_f)
        findings.extend(body_f)

        # Replay later acts for C11, lapses, and pending weakenings
        lapses: List[str] = []
        c11_finding: Optional[Finding] = None
        pending_weaken_finding: Optional[Finding] = None

        base_body = body_before.clone()
        with_body = body_after.clone()
        cand_rank = self._rank(iid)
        entrenched_at_cand = sorted(oid for k, oid in body_before.entrenched if k == "obligation")

        for la in later_acts:
            pre_body_keys = {f.key() for f in self._check_body(with_body)}
            next_with, l_op_f, l_reach_f, l_body_f, _ = self._apply_and_check_single_act(
                with_body,
                la.act,
                la.entered_at,
                is_candidate=False,
                later_acts=(),
            )
            new_l_body_f = [f for f in l_body_f if f.key() not in pre_body_keys]
            l_all_f = l_op_f + l_reach_f + new_l_body_f

            if l_all_f:
                if self._rank(la.issuer) < cand_rank:
                    # Strictly lower act lapses; excluded from BOTH timelines
                    lapses.append(la.act_id)
                    continue
                if c11_finding is None:
                    first = l_all_f[0]
                    c11_finding = Finding(
                        "breaks_pending",
                        "act",
                        f"act:{la.act_id}",
                        f"breaks pending {la.act_id}: {first.code} at {first.path}: {first.detail}",
                    )
                with_body = next_with
                base_body, _, _, _, _ = self._apply_and_check_single_act(
                    base_body,
                    la.act,
                    la.entered_at,
                    is_candidate=False,
                    later_acts=(),
                )
            else:
                with_body = next_with
                base_body, _, _, _, _ = self._apply_and_check_single_act(
                    base_body,
                    la.act,
                    la.entered_at,
                    is_candidate=False,
                    later_acts=(),
                )
                # Check pending weakenings at this point
                if pending_weaken_finding is None:
                    for oid in entrenched_at_cand:
                        if oid in weakened_own:
                            continue
                        if ("obligation", oid) not in base_body.entrenched or ("obligation", oid) not in with_body.entrenched:
                            continue
                        if oid not in base_body.obligations or oid not in with_body.obligations:
                            continue
                        if (
                            base_body.obligations[oid].obj != with_body.obligations[oid].obj
                            or base_body.obligations[oid].owner != with_body.obligations[oid].owner
                        ):
                            continue
                        owner_id = base_body.obligations[oid].owner
                        bound = (
                            (iid == owner_id and not self._meets_rule(rec, owner_id, entry_ts))
                            or cand_rank < self._rank(owner_id)
                        )
                        if not bound:
                            continue
                        guard = body_before.guards.get(oid, "loosening")
                        if self._weakens(base_body, with_body, oid, guard):
                            pending_weaken_finding = Finding(
                                "entrenched",
                                f"obligation:{oid}",
                                f"act:{la.act_id}",
                                f"weakens entrenched obligation:{oid} once {la.act_id} takes effect",
                            )
                            break

        if c11_finding is not None:
            findings.append(c11_finding)
        if pending_weaken_finding is not None:
            findings.append(pending_weaken_finding)

        findings_dicts = [f.to_dict() for f in findings]

        # Acceptance decision (sec. 5.3)
        if has_c1:
            first = findings[0]
            return {
                "accepted": False,
                "reason": f"{first.code} at {first.path}: {first.detail}",
                "findings": findings_dicts,
                "outputs": [],
            }

        if rec["status"] == "enacted" and findings:
            first = findings[0]
            return {
                "accepted": False,
                "reason": f"{first.code} at {first.path}: {first.detail}",
                "findings": findings_dicts,
                "outputs": [],
            }

        # Accepted (clean enacted act OR proposed act without C1)
        changes = self._compute_diff(body_before, body_after, causes_acts=None)
        name = self._compute_impact_name(rec["act_id"], changes, body_before, body_after)
        report = {
            "schema": "rp.report/1",
            "act_id": rec["act_id"],
            "act_digest": act_digest,
            "status": rec["status"],
            "in_force_from": rec["in_force_from"],
            "findings": findings_dicts,
            "lapses": lapses,
            "changes": changes,
            "name": name,
        }

        if rec["status"] == "enacted":
            lapsed_set = set(lapses)
            for ea in self.enacted:
                if ea.act_id in lapsed_set:
                    ea.lapsed = True
            self.enacted.append(
                EnactedAct(
                    act=copy.deepcopy(rec),
                    act_id=rec["act_id"],
                    issuer=iid,
                    in_force_from=eff_ts,
                    published_at=pub_ts,
                    entered_at=entry_ts,
                    lapsed=False,
                )
            )

        self.last_accepted_time = entry_ts
        return {
            "accepted": True,
            "findings": findings_dicts,
            "outputs": [report],
        }

    # Derived views (sec. 6)

    def _exc_surface_for_diff(self, body: Body, oid: str, ob_after: Dict[str, Any], eid: str) -> Optional[Dict[str, Any]]:
        """Compute exception surface {object, classes, terms} for reach diff (sec. 6.1)."""
        if eid not in body.obligations:
            return None
        e_ob = body.obligations[eid].obj
        if oid not in e_ob.get("overrides", []):
            return None
        if ("obligation", oid) in body.entrenched:
            rec_classes = sorted(body.excepted.get(oid, {}).get(eid, set()))
            if not rec_classes:
                return None
            class_ids = rec_classes
        else:
            class_ids = sorted(body.bound_classes(e_ob["subject"]))
        classes = {
            cid: body.classes[cid].obj["text"]
            for cid in class_ids
            if cid in body.classes
        }
        terms = {
            tid: _term_without_label(body.terms[tid].obj)
            for tid in sorted(_ob_terms_read(e_ob))
            if tid in body.terms
        }
        return {
            "object": _exc_surface_obj(e_ob, oid),
            "classes": classes,
            "terms": terms,
        }

    def _compute_diff(
        self,
        body1: Body,
        body2: Body,
        causes_acts: Optional[List[EnactedAct]],
    ) -> List[Dict[str, Any]]:
        changes: List[Dict[str, Any]] = []

        # Helper to find which acts in causes_acts touched a target
        def acts_touching_content(kind: str, oid: str) -> List[str]:
            assert causes_acts is not None
            put_op = f"put_{kind}"
            rev_op = f"revoke_{kind}"
            res: List[str] = []
            for ea in causes_acts:
                for op in ea.act["ops"]:
                    on = op.get("op")
                    if on == put_op and op[kind]["id"] == oid:
                        res.append(ea.act_id)
                        break
                    if on == rev_op and op["id"] == oid:
                        res.append(ea.act_id)
                        break
            return res

        def acts_touching_any(kind: str, oid: str) -> List[str]:
            assert causes_acts is not None
            put_op = f"put_{kind}"
            rev_op = f"revoke_{kind}"
            res: List[str] = []
            for ea in causes_acts:
                for op in ea.act["ops"]:
                    on = op.get("op")
                    if on == put_op and op[kind]["id"] == oid:
                        res.append(ea.act_id)
                        break
                    if on == rev_op and op["id"] == oid:
                        res.append(ea.act_id)
                        break
                    if on in ("entrench", "disentrench") and op["target"]["kind"] == kind and op["target"]["id"] == oid:
                        res.append(ea.act_id)
                        break
            return res

        # 1. Object diffs (term, class, parameter, obligation)
        for kind in OBJ_KINDS:
            m1 = body1.map_for(kind)
            m2 = body2.map_for(kind)
            for oid in sorted(set(m1.keys()) | set(m2.keys())):
                e1 = m1.get(oid)
                e2 = m2.get(oid)
                if e1 is None and e2 is not None:
                    ch: Dict[str, Any] = {
                        "kind": kind,
                        "id": oid,
                        "change": "created",
                        "fields": [],
                        "substantive": True,
                    }
                    if kind == "obligation":
                        ob = e2.obj
                        ch["verb"] = "VEDA" if ob["kind"] == "must_not" else "EXIGE"
                        ch["domain"] = ob["domain"]
                        ch["subjects"] = [ob["subject"]]
                    elif kind == "parameter":
                        ch["verb"] = "FIXA"
                        ch["domain"] = e2.obj["domain"]
                        ch["subjects"] = self._param_subjects(body2, oid)
                    if causes_acts is not None:
                        ch["causes"] = acts_touching_content(kind, oid)
                    changes.append(ch)
                elif e1 is not None and e2 is None:
                    ch = {
                        "kind": kind,
                        "id": oid,
                        "change": "revoked",
                        "fields": [],
                        "substantive": True,
                    }
                    if kind == "obligation":
                        ob = e1.obj
                        ch["verb"] = "REVOGA"
                        ch["domain"] = ob["domain"]
                        ch["subjects"] = [ob["subject"]]
                    elif kind == "parameter":
                        ch["verb"] = "REVOGA"
                        ch["domain"] = e1.obj["domain"]
                        ch["subjects"] = self._param_subjects(body1, oid)
                    if causes_acts is not None:
                        ch["causes"] = acts_touching_content(kind, oid)
                    changes.append(ch)
                elif e1 is not None and e2 is not None:
                    fields: List[Dict[str, Any]] = []
                    all_keys = sorted(set(e1.obj.keys()) | set(e2.obj.keys()) | {"owner"})
                    for k in all_keys:
                        if k == "owner":
                            v1, v2 = e1.owner, e2.owner
                        else:
                            v1 = e1.obj.get(k, None)
                            v2 = e2.obj.get(k, None)
                        if v1 != v2:
                            fields.append({"path": k, "before": v1, "after": v2})
                    if not fields:
                        continue
                    changed_paths = {f["path"] for f in fields}
                    if kind in ("term", "class"):
                        substantive = not changed_paths.issubset({"label"})
                    else:
                        substantive = not changed_paths.issubset({"label", "text"})
                    ch = {
                        "kind": kind,
                        "id": oid,
                        "change": "changed",
                        "fields": fields,
                        "substantive": substantive,
                    }
                    if substantive and kind == "obligation":
                        ob2 = e2.obj
                        if changed_paths & {"kind", "action"}:
                            verb = "VEDA" if ob2["kind"] == "must_not" else "EXIGE"
                        elif changed_paths & {"subject", "applies_if", "choice", "overrides"}:
                            verb = "CONDICIONA"
                        else:
                            verb = "FIXA"
                        ch["verb"] = verb
                        ch["domain"] = ob2["domain"]
                        ch["subjects"] = [ob2["subject"]]
                    elif substantive and kind == "parameter":
                        p1, p2 = e1.obj, e2.obj
                        if p2["kind"] == "set":
                            s1, s2 = set(p1["value"]), set(p2["value"])
                            if s1 < s2:
                                verb = "AMPLIA"
                            elif s2 < s1:
                                verb = "REDUZ"
                            else:
                                verb = "FIXA"
                        else:
                            i1 = common.parse_u64_str(p1["value"])
                            i2 = common.parse_u64_str(p2["value"])
                            if i1 is None or i2 is None or i1 == i2:
                                verb = "FIXA"
                            elif self._param_used_as_deadline(body2, oid):
                                verb = "PRORROGA" if i2 > i1 else "ANTECIPA"
                            else:
                                verb = "ELEVA" if i2 > i1 else "REDUZ"
                        ch["verb"] = verb
                        ch["domain"] = p2["domain"]
                        ch["subjects"] = self._param_subjects(body2, oid)
                    if causes_acts is not None:
                        ch["causes"] = acts_touching_content(kind, oid)
                    changes.append(ch)

        # 2. Reach changes for obligations present in both bodies
        for oid in sorted(set(body1.obligations.keys()) & set(body2.obligations.keys())):
            ob2 = body2.obligations[oid].obj
            r_fields: List[Dict[str, Any]] = []
            c1 = sorted(body1.bound_classes(ob2["subject"]))
            c2 = sorted(body2.bound_classes(ob2["subject"]))
            c1_set, c2_set = set(c1), set(c2)

            diff_classes: Set[str] = c1_set ^ c2_set
            diff_terms: Set[str] = set()
            diff_excs: Set[str] = set()
            exc_diff_classes: Set[str] = set()
            exc_diff_terms: Set[str] = set()
            reach_subjects: Set[str] = set()

            if c1 != c2:
                r_fields.append({"path": "classes", "before": c1, "after": c2})
                reach_subjects.update(c1_set ^ c2_set)

            for cid in sorted(c1_set & c2_set):
                t1 = body1.classes[cid].obj["text"]
                t2 = body2.classes[cid].obj["text"]
                if t1 != t2:
                    r_fields.append({"path": f"class:{cid}", "before": t1, "after": t2})
                    diff_classes.add(cid)
                    reach_subjects.add(cid)

            term_changed = False
            for tid in sorted(_ob_terms_read(ob2)):
                td1 = _term_without_label(body1.terms[tid].obj) if tid in body1.terms else None
                td2 = _term_without_label(body2.terms[tid].obj) if tid in body2.terms else None
                if td1 != td2:
                    r_fields.append({"path": f"term:{tid}", "before": td1, "after": td2})
                    diff_terms.add(tid)
                    term_changed = True
            if term_changed:
                reach_subjects.add(ob2["subject"])

            # Exceptions
            cand_eids: Set[str] = set()
            for eid, ee in body1.obligations.items():
                if oid in ee.obj.get("overrides", []):
                    cand_eids.add(eid)
            for eid, ee in body2.obligations.items():
                if oid in ee.obj.get("overrides", []):
                    cand_eids.add(eid)

            for eid in sorted(cand_eids):
                s1 = self._exc_surface_for_diff(body1, oid, ob2, eid)
                s2 = self._exc_surface_for_diff(body2, oid, ob2, eid)
                if s1 != s2:
                    r_fields.append({"path": f"exception:{eid}", "before": s1, "after": s2})
                    diff_excs.add(eid)
                    if s1 is not None:
                        reach_subjects.add(s1["object"]["subject"])
                    if s2 is not None:
                        reach_subjects.add(s2["object"]["subject"])
                    # Collect classes and terms in exception surface that differ (for causes)
                    ec1 = s1["classes"] if s1 is not None else {}
                    ec2 = s2["classes"] if s2 is not None else {}
                    for cid in set(ec1.keys()) | set(ec2.keys()):
                        if ec1.get(cid) != ec2.get(cid):
                            exc_diff_classes.add(cid)
                    et1 = s1["terms"] if s1 is not None else {}
                    et2 = s2["terms"] if s2 is not None else {}
                    for tid in set(et1.keys()) | set(et2.keys()):
                        if et1.get(tid) != et2.get(tid):
                            exc_diff_terms.add(tid)

            if not r_fields:
                continue

            r_fields.sort(key=lambda f: f["path"])
            changed_paths = {f["path"] for f in r_fields}
            verb = "FIXA" if changed_paths == {f"term:{ob2['action']}"} else "CONDICIONA"
            ch = {
                "kind": "reach",
                "id": oid,
                "change": "changed",
                "fields": r_fields,
                "substantive": True,
                "verb": verb,
                "domain": ob2["domain"],
                "subjects": sorted(reach_subjects),
            }
            if causes_acts is not None:
                all_c = diff_classes | exc_diff_classes
                all_t = diff_terms | exc_diff_terms
                causes: List[str] = []
                for ea in causes_acts:
                    matched = False
                    for op in ea.act["ops"]:
                        on = op.get("op")
                        if on == "put_class" and op["class"]["id"] in all_c:
                            matched = True
                        elif on == "revoke_class" and op["id"] in all_c:
                            matched = True
                        elif on == "put_term" and op["term"]["id"] in all_t:
                            matched = True
                        elif on == "revoke_term" and op["id"] in all_t:
                            matched = True
                        elif on == "put_obligation" and op["obligation"]["id"] in diff_excs:
                            matched = True
                        elif on == "revoke_obligation" and op["id"] in diff_excs:
                            matched = True
                        elif on in ("entrench", "disentrench") and op["target"]["kind"] == "obligation" and op["target"]["id"] == oid:
                            matched = True
                        if matched:
                            break
                    if matched:
                        causes.append(ea.act_id)
                ch["causes"] = causes
            changes.append(ch)

        # 3. Entrenchment changes
        all_ent = sorted(body1.entrenched | body2.entrenched, key=lambda t: f"{t[0]}:{t[1]}")
        for kind, oid in all_ent:
            eid = f"{kind}:{oid}"
            in1 = (kind, oid) in body1.entrenched
            in2 = (kind, oid) in body2.entrenched
            if not in1 and in2:
                ch = {
                    "kind": "entrenchment",
                    "id": eid,
                    "change": "created",
                    "fields": [],
                    "substantive": True,
                }
                if causes_acts is not None:
                    ch["causes"] = acts_touching_any(kind, oid)
                changes.append(ch)
            elif in1 and not in2:
                ch = {
                    "kind": "entrenchment",
                    "id": eid,
                    "change": "revoked",
                    "fields": [],
                    "substantive": True,
                }
                if causes_acts is not None:
                    ch["causes"] = acts_touching_any(kind, oid)
                changes.append(ch)
            elif in1 and in2 and kind == "obligation":
                g1 = body1.guards.get(oid, "loosening")
                g2 = body2.guards.get(oid, "loosening")
                if g1 != g2:
                    ch = {
                        "kind": "entrenchment",
                        "id": eid,
                        "change": "changed",
                        "fields": [{"path": "guards", "before": g1, "after": g2}],
                        "substantive": True,
                    }
                    if causes_acts is not None:
                        ch["causes"] = acts_touching_any(kind, oid)
                    changes.append(ch)

        changes.sort(key=lambda c: (DIFF_KIND_ORDER[c["kind"]], c["id"]))
        return changes

    def _param_subjects(self, body: Body, pid: str) -> List[str]:
        subjs: Set[str] = set()
        for entry in body.obligations.values():
            if pid in _ob_params_read(entry.obj):
                subjs.add(entry.obj["subject"])
        return sorted(subjs)

    def _param_used_as_deadline(self, body: Body, pid: str) -> bool:
        for entry in body.obligations.values():
            dl = entry.obj.get("deadline")
            if dl is not None:
                if dl.get("within_days") == pid or dl.get("every_days") == pid:
                    return True
        return False

    def _compute_impact_name(
        self,
        act_id: str,
        changes: List[Dict[str, Any]],
        body_before: Body,
        body_after: Body,
    ) -> str:
        pair_weights: Dict[Tuple[str, str, str], int] = {}
        for ch in changes:
            if "verb" not in ch:
                continue
            verb = ch["verb"]
            domain = ch["domain"]
            newness = 2 if ch["change"] == "created" else 1
            subjects = ch["subjects"] if ch["subjects"] else [""]
            for subj in subjects:
                count = self.census_counts.get(subj, 1) if subj else 1
                if ch["kind"] in ("obligation", "reach"):
                    b = body_before if ch["change"] == "revoked" else body_after
                    ob = b.obligations[ch["id"]].obj
                    tw = TIER_WEIGHT[ob["tier"]]
                else:
                    # parameter
                    b = body_before if ch["change"] == "revoked" else body_after
                    tws = [
                        TIER_WEIGHT[e.obj["tier"]]
                        for e in b.obligations.values()
                        if ch["id"] in _ob_params_read(e.obj) and e.obj["subject"] == subj
                    ]
                    tw = max(tws) if tws else 1
                key = (verb, domain, subj)
                pair_weights[key] = pair_weights.get(key, 0) + count * tw * newness

        if pair_weights:
            ordered = sorted(pair_weights.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1], kv[0][2]))
            parts: List[str] = []
            for (verb, domain, subj), _ in ordered:
                dom_disp = DOMAIN_DISPLAY[domain]
                if subj:
                    subj_disp = subj.upper().replace("_", " ")
                    parts.append(f"{verb} {dom_disp} ({subj_disp})")
                else:
                    parts.append(f"{verb} {dom_disp}")
            return f"{act_id}: " + "; ".join(parts)

        if any(ch["substantive"] for ch in changes):
            return f"{act_id}: ESTRUTURAL"
        return f"{act_id}: EDITORIAL"

    def body_at(self, t: int) -> Body:
        acts = [a for a in self._active_enacted_sorted() if a.in_force_from <= t]
        return self._replay_up_to(acts)

    def snapshot(self, at_str: str) -> Dict[str, Any]:
        t = common.parse_ts(at_str)
        if t is None:
            raise ValueError(f"invalid timestamp {at_str!r}")
        active_due = [a for a in self._active_enacted_sorted() if a.in_force_from <= t]
        body = self._replay_up_to(active_due)

        def fmt_map(m: Dict[str, ObjEntry]) -> Dict[str, Any]:
            return {
                k: {"object": copy.deepcopy(v.obj), "owner": v.owner, "act": v.act}
                for k, v in sorted(m.items())
            }

        entrenched_list = sorted(f"{k}:{oid}" for k, oid in body.entrenched)
        excepted_map: Dict[str, Dict[str, List[str]]] = {}
        for oid in sorted(body.excepted.keys()):
            emap = {
                eid: sorted(cset)
                for eid, cset in sorted(body.excepted[oid].items())
                if cset
            }
            if emap:
                excepted_map[oid] = emap

        guards_map: Dict[str, str] = {}
        for k, oid in sorted(body.entrenched, key=lambda x: f"{x[0]}:{x[1]}"):
            if k == "obligation" and body.guards.get(oid, "loosening") == "any":
                guards_map[f"obligation:{oid}"] = "any"

        lapsed_list = [
            a.act_id
            for a in sorted((x for x in self.enacted if x.lapsed and x.in_force_from <= t), key=lambda x: x.timeline_key())
        ]

        purposes_due: List[Dict[str, Any]] = []
        for a in active_due:
            p = a.act.get("purpose")
            if p is None:
                continue
            for ind in p["indicators"]:
                rev_ts = common.parse_ts(ind["review_at"])
                assert rev_ts is not None
                if rev_ts <= t:
                    purposes_due.append({
                        "act_id": a.act_id,
                        "indicator": ind["id"],
                        "review_at": ind["review_at"],
                    })
        purposes_due.sort(key=lambda x: (x["review_at"], x["act_id"], x["indicator"]))

        snap: Dict[str, Any] = {
            "at": common.fmt_ts(t),
            "terms": fmt_map(body.terms),
            "classes": fmt_map(body.classes),
            "parameters": fmt_map(body.parameters),
            "obligations": fmt_map(body.obligations),
            "entrenched": entrenched_list,
            "excepted": excepted_map,
            "lapsed": lapsed_list,
            "purposes_due": purposes_due,
        }
        if guards_map:
            snap["guards"] = guards_map
        snap["digest"] = common.digest(NS, MAJOR, "snapshot", snap)
        return snap

    def diff(self, from_str: str, to_str: str) -> List[Dict[str, Any]]:
        t1 = common.parse_ts(from_str)
        t2 = common.parse_ts(to_str)
        if t1 is None or t2 is None or not (t1 < t2):
            raise ValueError("diff requires valid timestamps with from < to")
        active = self._active_enacted_sorted()
        acts1 = [a for a in active if a.in_force_from <= t1]
        acts2 = [a for a in active if a.in_force_from <= t2]
        between = [a for a in active if t1 < a.in_force_from <= t2]
        b1 = self._replay_up_to(acts1)
        b2 = self._replay_up_to(acts2)
        return self._compute_diff(b1, b2, causes_acts=between)

    def query(self, q: Any) -> Dict[str, Any]:
        if not isinstance(q, dict) or set(q.keys()) != {"at", "class", "activities", "attrs"}:
            return {"refused": "malformed query"}
        at_ts = common.parse_ts(q["at"])
        if at_ts is None:
            return {"refused": "invalid query at"}
        q_class = q["class"]
        if not isinstance(q_class, str):
            return {"refused": "invalid query class"}
        acts_list = q["activities"]
        if not isinstance(acts_list, list) or not all(isinstance(x, str) for x in acts_list):
            return {"refused": "invalid query activities"}
        attrs_raw = q["attrs"]
        if not isinstance(attrs_raw, dict):
            return {"refused": "invalid query attrs"}
        attrs: Dict[str, int] = {}
        for k, v in attrs_raw.items():
            if not isinstance(k, str):
                return {"refused": "invalid attr key"}
            iv = common.parse_u64_str(v)
            if iv is None:
                return {"refused": f"invalid attr value for {k}"}
            attrs[k] = iv
        if self.last_accepted_time is None:
            return {"refused": "ledger has no genesis"}

        snap = self.snapshot(q["at"])
        body = self.body_at(at_ts)
        if q_class not in body.classes:
            return {"refused": f"unknown class {q_class} at {q['at']}"}

        activities = set(acts_list)
        anc = body.ancestors_and_self(q_class)
        in_scope = sorted(oid for oid, e in body.obligations.items() if e.obj["subject"] in anc)

        eval_val: Dict[str, str] = {}
        eval_missing: Dict[str, Set[str]] = {}
        for oid in in_scope:
            miss: Set[str] = set()
            eval_val[oid] = _eval_pred(body.obligations[oid].obj["applies_if"], activities, attrs, body, miss)
            eval_missing[oid] = miss

        applicable: List[Dict[str, Any]] = []
        undetermined: List[Dict[str, Any]] = []
        set_aside: List[Dict[str, Any]] = []

        for oid in in_scope:
            if eval_val[oid] == "false":
                continue
            is_ent = ("obligation", oid) in body.entrenched
            overriders: List[str] = []
            for xid in in_scope:
                if oid not in body.obligations[xid].obj.get("overrides", []):
                    continue
                if is_ent:
                    if q_class not in body.excepted.get(oid, {}).get(xid, set()):
                        continue
                overriders.append(xid)

            true_ov = sorted(xid for xid in overriders if eval_val[xid] == "true")
            unk_ov = sorted(xid for xid in overriders if eval_val[xid] == "unknown")

            if true_ov:
                set_aside.append({"obligation_id": oid, "by": true_ov})
            elif eval_val[oid] == "unknown" or unk_ov:
                miss = set(eval_missing[oid])
                for xid in unk_ov:
                    miss |= eval_missing[xid]
                item: Dict[str, Any] = {"obligation_id": oid, "missing": sorted(miss)}
                if unk_ov:
                    item["may_be_set_aside_by"] = unk_ov
                undetermined.append(item)
            else:
                ob = body.obligations[oid].obj
                params = {
                    pid: body.parameters[pid].obj["value"]
                    for pid in sorted(_ob_params_read(ob))
                    if pid in body.parameters
                }
                applicable.append({"obligation": copy.deepcopy(ob), "parameters": params})

        return {
            "at": common.fmt_ts(at_ts),
            "as_of": common.fmt_ts(self.last_accepted_time),
            "final": at_ts <= self.last_accepted_time,
            "snapshot_digest": snap["digest"],
            "applicable": applicable,
            "undetermined": undetermined,
            "set_aside": set_aside,
        }



def _strip_finding_details(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Strip free-text detail for comparison (code, path, ref must match strictly)."""
    out = []
    for f in findings:
        d = {"code": f["code"], "path": f["path"]}
        if "ref" in f and f["ref"] is not None:
            d["ref"] = f["ref"]
        out.append(d)
    return out


def _normalize_report(rep: Dict[str, Any]) -> Dict[str, Any]:
    r = copy.deepcopy(rep)
    if "findings" in r:
        r["findings"] = _strip_finding_details(r["findings"])
    return r


def _compare_entry(got: Dict[str, Any], exp: Dict[str, Any]) -> Optional[str]:
    if got["accepted"] != exp["accepted"]:
        return f"accepted mismatch: got={got['accepted']} exp={exp['accepted']} got_reason={got.get('reason')!r} exp_reason={exp.get('reason')!r}"
    if not exp["accepted"]:
        if "reason" not in got or not isinstance(got["reason"], str) or not got["reason"]:
            return "refused entry missing non-empty reason"
    else:
        if "reason" in got:
            return "accepted entry must not have reason"

    exp_has_f = "findings" in exp
    got_has_f = "findings" in got
    if exp_has_f != got_has_f:
        return f"findings presence mismatch: got={got_has_f} exp={exp_has_f}"
    if exp_has_f:
        gf = _strip_finding_details(got["findings"])
        ef = _strip_finding_details(exp["findings"])
        if gf != ef:
            return f"findings mismatch:\n  got: {json.dumps(gf)}\n  exp: {json.dumps(ef)}"

    got_out = [_normalize_report(o) for o in got["outputs"]]
    exp_out = [_normalize_report(o) for o in exp["outputs"]]
    if got_out != exp_out:
        return f"outputs mismatch:\n  got: {json.dumps(got_out, sort_keys=True)}\n  exp: {json.dumps(exp_out, sort_keys=True)}"
    return None


def _compare_query(got: Dict[str, Any], exp: Dict[str, Any]) -> Optional[str]:
    if "refused" in exp:
        if "refused" not in got or not isinstance(got["refused"], str) or not got["refused"]:
            return f"expected refused query, got {json.dumps(got)}"
        return None
    if got != exp:
        return f"query answer mismatch:\n  got: {json.dumps(got, sort_keys=True)}\n  exp: {json.dumps(exp, sort_keys=True)}"
    return None


def check_ledger_file(path: str, verbose: bool = False) -> Tuple[int, int, List[str]]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    fname = os.path.basename(path)
    ledger = RpLedger()
    entries = data["entries"]
    expect = data["expect"]
    assert len(entries) == len(expect["entries"]), f"{fname}: entries length mismatch"

    passed = 0
    total = 0
    errors: List[str] = []

    for idx, (entry, exp_entry) in enumerate(zip(entries, expect["entries"])):
        total += 1
        got = ledger.append(entry["time"], entry["record"])
        err = _compare_entry(got, exp_entry)
        if err is None:
            passed += 1
        else:
            note = entry.get("note", "")
            errors.append(f"[{fname}] entry[{idx}] ({note}): {err}")

    for idx, item in enumerate(expect.get("snapshots", [])):
        total += 1
        got_snap = ledger.snapshot(item["at"])
        if got_snap == item["snapshot"]:
            passed += 1
        else:
            errors.append(
                f"[{fname}] snapshot[{idx}] at {item['at']} mismatch:\n"
                f"  got: {json.dumps(got_snap, sort_keys=True)}\n"
                f"  exp: {json.dumps(item['snapshot'], sort_keys=True)}"
            )

    for idx, item in enumerate(expect.get("diffs", [])):
        total += 1
        got_diff = ledger.diff(item["from"], item["to"])
        if got_diff == item["changes"]:
            passed += 1
        else:
            errors.append(
                f"[{fname}] diff[{idx}] {item['from']}..{item['to']} mismatch:\n"
                f"  got: {json.dumps(got_diff, sort_keys=True)}\n"
                f"  exp: {json.dumps(item['changes'], sort_keys=True)}"
            )

    for idx, item in enumerate(expect.get("queries", [])):
        total += 1
        got_ans = ledger.query(item["query"])
        err = _compare_query(got_ans, item["answer"])
        if err is None:
            passed += 1
        else:
            errors.append(f"[{fname}] query[{idx}] mismatch: {err}")

    if verbose:
        print(f"  {fname}: {passed}/{total}")
    return passed, total, errors


def run_suite(vectors_dir: Optional[str] = None, verbose: bool = True) -> Tuple[int, int]:
    """Replay all v1 test vector ledgers and return (passed, total)."""
    if vectors_dir is None:
        vectors_dir = os.path.normpath(os.path.join(_THIS_DIR, "..", "testvectors", "v1", "ledgers"))
    paths = sorted(glob.glob(os.path.join(vectors_dir, "*.json")))
    if not paths:
        raise FileNotFoundError(f"no ledger files found in {vectors_dir}")

    total_passed = 0
    total_checks = 0
    all_errors: List[str] = []

    for p in paths:
        p_ok, p_tot, errs = check_ledger_file(p, verbose=verbose)
        total_passed += p_ok
        total_checks += p_tot
        all_errors.extend(errs)

    if verbose:
        for e in all_errors[:30]:
            print("FAIL:", e)
        if len(all_errors) > 30:
            print(f"... and {len(all_errors) - 30} more failures")
        print(f"TOTAL: {total_passed}/{total_checks} passed ({total_checks - total_passed} mismatches)")
    return total_passed, total_checks


if __name__ == "__main__":
    passed, total = run_suite(verbose=True)
    sys.exit(0 if passed == total else 1)
