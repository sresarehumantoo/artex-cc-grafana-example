"""Builders for draft artex.audit/v1 events.

This module is the single source of field names for the fixtures and the
replayer. Field names follow OpenTelemetry semantic conventions, with
ARTEX-only fields under artex.* and the alert fields under event.* and rule.*.
When the draft changes, edit schema/artex-audit-v1.schema.json and the
builders here, then run scripts/gen-fixtures.
"""

import hashlib
import os
import random
import time
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0.0-draft"
SERVICE_NAME = "artex-cc"

STREAMS = ("egress", "llm")
ACTIONS = {
    "egress": ("http", "tunnel", "tool_call", "hook", "alert", "heartbeat"),
    "llm": ("llm_request", "heartbeat"),
}

# OTel severity numbers: INFO=9, WARN=13, ERROR=17, FATAL=21.
SEVERITY = {"info": 9, "warning": 13, "critical": 17}

RULES = {
    "scope.out": ("Out-of-scope egress", "critical"),
    "dest.exfil": ("Known exfiltration or paste destination", "critical"),
    "secret.leak": ("Stored secret in outbound request", "critical"),
    "audit.tamper": ("Audit or traffic evidence removed", "critical"),
    "domain.new": ("First-seen registrable domain", "info"),
    "body.large": ("Large outbound request body", "warning"),
    "intent.none": ("Egress without a claimed intent", "warning"),
    "proxy.bypass": ("Command attempts to bypass the proxy", "warning"),
    "cmd.net": ("Raw network tool or DNS exfil pattern", "warning"),
}

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid(ts, rng):
    ms = int(ts.timestamp() * 1000)
    out = []
    for _ in range(10):
        out.append(_CROCKFORD[ms & 31])
        ms >>= 5
    return "".join(reversed(out)) + "".join(rng.choice(_CROCKFORD) for _ in range(16))


def iso(ts):
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def registered_domain(host):
    parts = host.split(".")
    if all(p.isdigit() for p in parts):
        return None
    return ".".join(parts[-2:])


class Emitter:
    """Stamps common fields and keeps per-stream sequence numbers."""

    def __init__(self, instance_id, version, rng=None):
        self.instance_id = instance_id
        self.version = version
        self.rng = rng or random.Random()
        self.seq = {s: 0 for s in STREAMS}
        self.counts = {}

    def base(self, ts, stream, action, kind="event", outcome=None, level="info", message=""):
        self.seq[stream] += 1
        key = (stream, action)
        self.counts[key] = self.counts.get(key, 0) + 1
        ev = {
            "timestamp": iso(ts),
            "severity_text": level.upper() if level != "warning" else "WARN",
            "message": message,
            "event": {
                "id": ulid(ts, self.rng),
                "sequence": self.seq[stream],
                "kind": kind,
                "module": "artex",
                "dataset": f"artex.{stream}",
                "action": action,
            },
            "service": {"name": SERVICE_NAME, "version": self.version, "instance": {"id": self.instance_id}},
            "artex": {"schema_version": SCHEMA_VERSION, "stream": stream},
        }
        if outcome:
            ev["event"]["outcome"] = outcome
        return ev


def attribution(ev, ctx):
    """ctx: engagement_id, task_id, intent_id, exploration_id, identity, session,
    agent_id, parent_agent_id (all optional). The agent keys match Claude Code's
    own telemetry attribute names."""
    if ctx.get("session"):
        ev["session"] = {"id": ctx["session"]}
    for k in ("agent_id", "parent_agent_id"):
        if ctx.get(k):
            ev[k] = ctx[k]
    for k in ("engagement_id", "task_id", "intent_id", "exploration_id", "identity"):
        if ctx.get(k):
            ev["artex"][k] = ctx[k]
    return ev


def _server(ev, host, port):
    ev["server"] = {"address": host}
    if port:
        ev["server"]["port"] = port


def http_event(em, ts, ctx, *, method, scheme, host, port, path, template, status,
               req_bytes, resp_bytes, duration_ms, in_scope, destination_class,
               scope_rule=None, policy_action="observe", signals=(),
               user_agent="curl/8.14.1", client_addr="127.0.0.1", exchange_id=None):
    full = f"{scheme}://{host}{'' if port in (80, 443) else ':' + str(port)}{path}"
    outcome = "failure" if status >= 500 or policy_action == "block" else "success"
    ev = em.base(ts, "egress", "http", outcome=outcome, message=f"{method} {full} {status}")
    ev["event"]["duration"] = int(duration_ms * 1_000_000)
    ev["url"] = {"full": full, "scheme": scheme, "domain": host, "path": path.split("?")[0]}
    _server(ev, host, port)
    ev["client"] = {"address": client_addr}
    ev["http"] = {
        "request": {"method": method, "body": {"size": req_bytes}},
        "response": {"status_code": status, "body": {"size": resp_bytes}},
    }
    ev["user_agent"] = {"original": user_agent}
    ev["artex"].update({
        "in_scope": in_scope,
        "destination_class": destination_class,
        "policy_action": policy_action,
        "url_template": template,
        "exchange_id": exchange_id or em.rng.randint(1000, 999999),
    })
    rd = registered_domain(host)
    if rd:
        ev["artex"]["registered_domain"] = rd
    if scope_rule:
        ev["artex"]["scope_rule"] = scope_rule
    if signals:
        ev["artex"]["signals"] = list(signals)
    return attribution(ev, ctx)


def tunnel_event(em, ts, ctx, *, host, port, reason, duration_ms, sent, received, in_scope):
    ev = em.base(ts, "egress", "tunnel", outcome="unknown",
                 message=f"CONNECT {host}:{port} tunneled unrecorded ({reason})")
    ev["event"]["duration"] = int(duration_ms * 1_000_000)
    _server(ev, host, port)
    ev["artex"].update({
        "in_scope": in_scope,
        "destination_class": "target" if in_scope else "other",
        "policy_action": "observe",
        "tunnel": {"reason": reason, "bytes_sent": sent, "bytes_received": received},
    })
    return attribution(ev, ctx)


def tool_call_event(em, ts, ctx, *, tool, outcome, duration_ms, mutating, args):
    ev = em.base(ts, "egress", "tool_call", outcome=outcome,
                 level="info" if outcome == "success" else "warning", message=f"tool {tool} {outcome}")
    ev["event"]["duration"] = int(duration_ms * 1_000_000)
    ev.setdefault("gen_ai", {})["tool"] = {"name": tool, "call": {"id": "call_" + ulid(ts, em.rng)[-12:].lower()}}
    ev["artex"]["tool"] = {"mutating": mutating, "args_sha256": sha256(args)}
    return attribution(ev, ctx)


def hook_event(em, ts, ctx, *, hook, tool, decision, command, dest_host=None):
    ev = em.base(ts, "egress", "hook", outcome="success" if decision == "allow" else "failure",
                 level="info" if decision == "allow" else "warning", message=f"{hook} {tool} {decision}")
    ev.setdefault("gen_ai", {})["tool"] = {"name": tool}
    ev["artex"]["hook"] = {"event": hook, "decision": decision, "command_sha256": sha256(command)}
    if dest_host:
        _server(ev, dest_host, None)
    return attribution(ev, ctx)


def alert_event(em, ts, ctx, *, rule_id, reason, cause, policy_action="observe"):
    name, level = RULES[rule_id]
    ev = em.base(ts, "egress", "alert", kind="alert", level=level, message=f"{name}: {reason}")
    ev["event"]["severity"] = SEVERITY[level]
    ev["event"]["reason"] = reason
    ev["rule"] = {"id": rule_id, "name": name, "ruleset": "artex"}
    ev["artex"]["policy_action"] = policy_action
    if cause:
        ev["artex"]["cause_event_id"] = cause["event"]["id"]
        for k in ("server", "url"):
            if k in cause:
                ev[k] = cause[k]
        for k in ("in_scope", "destination_class", "registered_domain"):
            if k in cause["artex"]:
                ev["artex"][k] = cause["artex"][k]
    return attribution(ev, ctx)


def heartbeat_event(em, ts, stream, *, uptime_s, interval_s=60, dropped=0, write_errors=0):
    total = sum(v for (s, _), v in em.counts.items() if s == stream)
    ev = em.base(ts, stream, "heartbeat", kind="metric", message=f"{stream} audit stream alive")
    ev["artex"]["heartbeat"] = {
        "interval_s": interval_s,
        "uptime_s": uptime_s,
        "events_total": total,
        "dropped_total": dropped,
        "write_errors_total": write_errors,
    }
    return ev


def llm_event(em, ts, ctx, *, model, status, duration_ms, ttft_ms, input_tokens,
              output_tokens, cache_read, cache_creation, finish_reason, error_type=None):
    ok = status < 400
    ev = em.base(ts, "llm", "llm_request", outcome="success" if ok else "failure",
                 level="info" if ok else "warning", message=f"POST /v1/messages {model} {status}")
    ev["event"]["duration"] = int(duration_ms * 1_000_000)
    ev["url"] = {"full": "https://api.anthropic.com/v1/messages", "scheme": "https",
                 "domain": "api.anthropic.com", "path": "/v1/messages"}
    _server(ev, "api.anthropic.com", 443)
    ev["http"] = {"request": {"method": "POST"}, "response": {"status_code": status}}
    gen = ev.setdefault("gen_ai", {})
    gen.update({"provider": {"name": "anthropic"}, "operation": {"name": "chat"},
                "request": {"model": model}})
    if ok:
        gen["response"] = {"model": model, "id": "msg_" + ulid(ts, em.rng).lower(),
                           "finish_reasons": [finish_reason]}
        gen["usage"] = {"input_tokens": input_tokens, "output_tokens": output_tokens}
        ev["artex"]["llm"] = {"cache_read_tokens": cache_read, "cache_creation_tokens": cache_creation,
                              "time_to_first_token_ms": ttft_ms}
    else:
        ev["error"] = {"type": error_type or str(status)}
    return attribution(ev, ctx)


def default_instance_id():
    return os.environ.get("ARTEX_INSTANCE_ID", "artex-demo-01")


def now():
    return datetime.fromtimestamp(time.time(), tz=timezone.utc)
