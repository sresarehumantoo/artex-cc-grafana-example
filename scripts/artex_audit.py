"""Builders for draft artex.audit/v1 records.

This module is the single source of field names for the fixtures and the
replayer. A record is a flat JSON object with dotted keys. The OTel log record
fields use their log data model names (time, severity_number, severity_text,
event_name, body), every other key is an OpenTelemetry semantic convention
attribute, and ARTEX-only attributes live under artex.*. When the draft
changes, edit schema/artex-audit-v1.schema.json and the builders here, then
run scripts/gen-fixtures.
"""

import hashlib
import hmac
import os
import random
import time
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0.0-draft"
SERVICE_VERSION = "0.7.2"
SERVICE_NAME = "artex-cc"

STREAMS = ("target", "agent", "anthropic")
EVENTS = {
    "target": ("http", "tunnel", "alert", "heartbeat"),
    "agent": ("tool_call", "hook", "alert", "heartbeat"),
    "anthropic": ("model_request", "alert", "heartbeat"),
}

# OTel log severity of the record itself. The five-level detection severity
# is artex.alert.severity; info and notice map to INFO, high and critical to ERROR.
SEVERITY = {
    "info": (9, "INFO"),
    "notice": (9, "INFO"),
    "warning": (13, "WARN"),
    "high": (17, "ERROR"),
    "critical": (17, "ERROR"),
}

# code: (description, category, default severity)
RULES = {
    "scope.out": ("Out-of-scope egress", "scope", "warning"),
    "domain.new": ("First-seen registrable domain", "scope", "info"),
    "dest.exfil": ("Known exfiltration or paste destination", "exfiltration", "high"),
    "body.large": ("Large outbound request body", "exfiltration", "warning"),
    "secret.leak": ("Stored secret in outbound request", "credential", "critical"),
    "audit.tamper": ("Audit or traffic evidence removed", "tamper", "high"),
    "proxy.bypass": ("Command bypasses the recording proxy", "evasion", "high"),
    "proxy.tunneled": ("Host passing through the proxy unrecorded", "visibility", "notice"),
    "tls.untrusted": ("Client does not trust the proxy CA", "visibility", "notice"),
    "cmd.net": ("Raw network tool or DNS exfiltration pattern", "network", "warning"),
    "intent.none": ("Activity without a claimed intent", "attribution", "info"),
}

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_HMAC_KEY = b"artex-example-install-key"


def ulid(ts, rng):
    ms = int(ts.timestamp() * 1000)
    out = []
    for _ in range(10):
        out.append(_CROCKFORD[ms & 31])
        ms >>= 5
    return "".join(reversed(out)) + "".join(rng.choice(_CROCKFORD) for _ in range(16))


def iso(ts):
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"


def parse_time(s):
    return datetime.strptime(s[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)


def keyed_hash(text):
    return hmac.new(_HMAC_KEY, text.encode(), hashlib.sha256).hexdigest()


def registered_domain(host):
    parts = host.split(".")
    if all(p.isdigit() for p in parts):
        return None
    return ".".join(parts[-2:])


class Emitter:
    """Stamps common fields and keeps per-stream sequence numbers."""

    def __init__(self, instance_id, version, rng=None, engagement_id=None):
        self.instance_id = instance_id
        self.version = version
        self.engagement_id = engagement_id
        self.rng = rng or random.Random()
        self.seq = {s: 0 for s in STREAMS}
        self.counts = {}

    def base(self, ts, stream, name, level="info", body=""):
        self.seq[stream] += 1
        self.counts[stream] = self.counts.get(stream, 0) + 1
        number, text = SEVERITY[level]
        ev = {
            "time": iso(ts),
            "severity_number": number,
            "severity_text": text,
            "event_name": f"artex.{name}",
            "body": body,
            "service.name": SERVICE_NAME,
            "service.version": self.version,
            "service.instance.id": self.instance_id,
        }
        if self.engagement_id:
            ev["artex.engagement_id"] = self.engagement_id
        ev.update({
            "log.record.uid": ulid(ts, self.rng),
            "artex.seq": self.seq[stream],
            "artex.schema_version": SCHEMA_VERSION,
            "artex.stream": stream,
        })
        return ev


def attribution(ev, ctx, trust):
    """ctx: task_id, intent_id, exploration_id, identity, session, agent_id,
    parent_agent_id (all optional). The agent keys are Claude Code's own
    telemetry attribute names. trust is verified for MCP and hook records,
    claimed for proxy records tagged by a proxy credential."""
    if ctx.get("session"):
        ev["session.id"] = ctx["session"]
    for k in ("agent_id", "parent_agent_id"):
        if ctx.get(k):
            ev[k] = ctx[k]
    for k in ("task_id", "intent_id", "exploration_id", "identity"):
        if ctx.get(k):
            ev[f"artex.{k}"] = ctx[k]
    verified = trust == "verified"
    if ctx.get("identity"):
        ev["artex.attribution.identity_source"] = "x_artex_identity" if verified else "proxy_credential"
        ev["artex.attribution.identity_trust"] = trust
    if ctx.get("agent_id"):
        ev["artex.attribution.agent_id_source"] = "hook" if verified else "proxy_credential"
        ev["artex.attribution.agent_id_trust"] = "reported" if verified else "claimed"
    return ev


def http_event(em, ts, ctx, *, method, scheme, host, port, path, template, status,
               req_bytes, resp_bytes, duration_ms, in_scope, destination_class,
               scope_rule=None, policy_action="observe", signals=(),
               user_agent="curl/8.14.1", client_addr="127.0.0.1"):
    full = f"{scheme}://{host}{'' if port in (80, 443) else ':' + str(port)}{path}"
    ev = em.base(ts, "target", "http", body=f"{method} {full} {status}")
    ev.update({
        "artex.duration_ns": int(duration_ms * 1_000_000),
        "http.request.method": method,
        "url.full": full,
        "url.scheme": scheme,
        "url.template": template,
        "server.address": host,
        "server.port": port,
        "client.address": client_addr,
        "http.request.body.size": req_bytes,
        "http.response.status_code": status,
        "http.response.body.size": resp_bytes,
        "user_agent.original": user_agent,
        "artex.in_scope": in_scope,
        "artex.destination_class": destination_class,
        "artex.policy_action": policy_action,
        "artex.exchange_id": f"{int(ts.timestamp())}-{em.rng.randint(0, 9999):04d}",
    })
    if status >= 500:
        ev["error.type"] = str(status)
    rd = registered_domain(host)
    if rd:
        ev["artex.registered_domain"] = rd
    if scope_rule:
        ev["artex.scope_rule"] = scope_rule
    if signals:
        ev["artex.signals"] = list(signals)
    return attribution(ev, ctx, "claimed")


def tunnel_event(em, ts, ctx, *, host, port, reason, duration_ms, sent, received, in_scope, signals=()):
    ev = em.base(ts, "target", "tunnel", body=f"CONNECT {host}:{port} tunneled unrecorded ({reason})")
    ev.update({
        "artex.duration_ns": int(duration_ms * 1_000_000),
        "server.address": host,
        "server.port": port,
        "artex.in_scope": in_scope,
        "artex.destination_class": "target" if in_scope else "other",
        "artex.policy_action": "observe",
        "artex.tunnel.reason": reason,
        "artex.tunnel.bytes_sent": sent,
        "artex.tunnel.bytes_received": received,
    })
    rd = registered_domain(host)
    if rd:
        ev["artex.registered_domain"] = rd
    if signals:
        ev["artex.signals"] = list(signals)
    return attribution(ev, ctx, "claimed")


def tool_call_event(em, ts, ctx, *, tool, ok, duration_ms, mutating, args, mcp_session):
    ev = em.base(ts, "agent", "tool_call", level="info" if ok else "warning",
                 body=f"tool {tool} {'ok' if ok else 'failed'}")
    ev.update({
        "artex.duration_ns": int(duration_ms * 1_000_000),
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": tool,
        "gen_ai.tool.call.id": "call_" + ulid(ts, em.rng)[-12:].lower(),
        "mcp.session.id": keyed_hash(mcp_session),
        "artex.tool.mutating": mutating,
        "artex.tool.args_hmac": keyed_hash(args),
    })
    if not ok:
        ev["error.type"] = "tool_error"
    return attribution(ev, ctx, "verified")


def hook_event(em, ts, ctx, *, hook, tool, decision, command, dest_host=None, signals=()):
    ev = em.base(ts, "agent", "hook", level="info" if decision == "allow" else "warning",
                 body=f"{hook} {tool} {decision}")
    ev.update({
        "gen_ai.tool.name": tool,
        "artex.hook.event_name": hook,
        "artex.hook.decision": decision,
        "artex.hook.command_hmac": keyed_hash(command),
    })
    if dest_host:
        ev["server.address"] = dest_host
    if signals:
        ev["artex.signals"] = list(signals)
    return attribution(ev, ctx, "verified")


_CONTEXT = ("server.address", "server.port", "url.full", "gen_ai.tool.name", "artex.in_scope",
            "artex.destination_class", "artex.registered_domain", "artex.exchange_id")


def alert_event(em, ts, ctx, *, rule_id, reason, subject, policy_action="observe", severity=None):
    """An alert goes in the stream of the record that triggered it."""
    description, category, default = RULES[rule_id]
    level = severity or default
    ev = em.base(ts, subject["artex.stream"], "alert", level=level, body=reason)
    ev.update({
        "security_rule.name": rule_id,
        "security_rule.description": description,
        "security_rule.category": category,
        "artex.alert.severity": level,
        "artex.subject_event_id": subject["log.record.uid"],
        "artex.policy_action": policy_action,
    })
    for k in _CONTEXT:
        if k in subject:
            ev[k] = subject[k]
    return attribution(ev, ctx, subject.get("artex.attribution.identity_trust", "claimed"))


def heartbeat_event(em, ts, stream, *, uptime_s, interval_s=60, dropped=0, write_errors=0):
    total = em.counts.get(stream, 0)
    ev = em.base(ts, stream, "heartbeat", body=f"{stream} audit stream alive")
    ev.update({
        "artex.heartbeat.interval_s": interval_s,
        "artex.heartbeat.uptime_s": uptime_s,
        "artex.heartbeat.events_total": total,
        "artex.heartbeat.dropped_total": dropped,
        "artex.heartbeat.write_errors_total": write_errors,
    })
    return ev


def model_request_event(em, ts, ctx, *, model, status, duration_ms, ttft_ms, input_tokens,
                        output_tokens, cache_read, cache_creation, finish_reason, error_type=None):
    ok = status < 400
    ev = em.base(ts, "anthropic", "model_request", level="info" if ok else "warning",
                 body=f"POST /v1/messages {model} {status}")
    ev.update({
        "artex.duration_ns": int(duration_ms * 1_000_000),
        "http.request.method": "POST",
        "url.full": "https://api.anthropic.com/v1/messages",
        "url.scheme": "https",
        "server.address": "api.anthropic.com",
        "server.port": 443,
        "http.response.status_code": status,
        "gen_ai.provider.name": "anthropic",
        "gen_ai.operation.name": "chat",
        "gen_ai.request.model": model,
        "artex.prompt.hmac": keyed_hash(f"prompt:{ttft_ms}:{input_tokens}"),
    })
    if ok:
        ev.update({
            "gen_ai.response.model": model,
            "gen_ai.response.id": "msg_" + ulid(ts, em.rng).lower(),
            "gen_ai.response.finish_reasons": [finish_reason],
            # The GenAI conventions count cached tokens inside input_tokens.
            "gen_ai.usage.input_tokens": input_tokens + cache_read + cache_creation,
            "gen_ai.usage.output_tokens": output_tokens,
            "gen_ai.usage.cache_read.input_tokens": cache_read,
            "gen_ai.usage.cache_creation.input_tokens": cache_creation,
            "artex.time_to_first_token_ns": int(ttft_ms * 1_000_000),
        })
    else:
        ev["error.type"] = error_type or str(status)
    return attribution(ev, ctx, "claimed")


def default_instance_id():
    return os.environ.get("ARTEX_INSTANCE_ID", "artex-demo-01")


def now():
    return datetime.fromtimestamp(time.time(), tz=timezone.utc)
