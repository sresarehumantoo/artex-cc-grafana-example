# Runbook

What to do when an ARTEX alert from this repo fires. The rules live in
[`loki/rules/fake/artex.yml`](../loki/rules/fake/artex.yml) and
[`prometheus/rules/artex.yml`](../prometheus/rules/artex.yml).

## ArtexOutOfScopeEgress

An agent reached a host outside the engagement scope (ARTEX rates `scope.out`
`warning` by default, so this does not page). Open the **ARTEX egress
audit** dashboard, find the request in the alert feed, and expand it for
`artex_task_id`, `agent_id` and `session_id`. Then:

1. If the host is legitimate tooling (a package registry, your OOB server),
   add it to ARTEX's infrastructure allow-list.
2. If it is a target the scope forgot, fix the scope in ARTEX.
3. Otherwise treat it as a possible prompt injection: stop the agent, look at
   the tool call and the page or response that preceded the request.

## ArtexExfilDestination

A request went to a paste, webhook or file-drop service. This is the usual
end state of a successful prompt injection. Stop the agent first, then read
the request in ARTEX (`artex.exchange_id` links to it) and the agent's last
few tool calls.

## ArtexSecretInRequest

A stored credential or token left ARTEX towards a host other than the one it
belongs to. Rotate the credential, then work back from the request the same
way as for an exfiltration alert.

## ArtexAuditTamper

Captured traffic was removed, for example with `traffic_clear`. The alert is
in the `agent` stream, next to the tool call that caused it. The audit
stream still holds the original events, so compare what Loki has for the
same period with what remains in ARTEX, and find out which agent called the
tool and why.

## ArtexHighSeverityDetection

A detector without an alert of its own fired at `high` or `critical`: usually
`proxy.bypass` (a command that disables or avoids the proxy) or `cmd.net` with
a DNS exfiltration shape, or any detector that correlation raised. Open the
alert in the feed on the **ARTEX agent activity** or **ARTEX egress audit**
dashboard, read `body` for the reason, and treat it like an exfiltration
alert: stop the agent and look at what preceded it.

## ArtexDetectionWarning

A `warning` detection such as `body.large` or `cmd.net`. Each is often benign
on its own. Look for a high or critical alert for the same agent around the
same time; if there is none, note it and move on.

## ArtexNewDomainBurst

Many first-seen domains in a short time. Normal during early reconnaissance,
worth a look late in an engagement when the target set should be stable.

## ArtexAuditStreamSilent

At least one of the three streams sent no heartbeat to Loki for 10 minutes.
Check, in order: ARTEX is running; `target.jsonl`, `agent.jsonl` and
`anthropic.jsonl` under `<data>/audit/` are still growing; the shipper (Alloy or
Promtail) can read them and is not reporting errors; the shipper can reach
Loki.

## ArtexDown

Prometheus cannot scrape ARTEX's metrics endpoint. ARTEX may be down, or the
metrics listener is bound to loopback while Prometheus runs elsewhere.

## ArtexCriticalDetection

The metrics view of the high and critical Loki alerts above, for setups that
alert from Prometheus only. Handle it as the matching `security_rule_name`
above.

## ArtexAuditDropping

ARTEX dropped audit events before writing them, so the trail has gaps. Usually
a full disk or a slow volume; check free space under the data directory.

## ArtexAuditWriteErrors

ARTEX could not write its audit file. Check free space and permissions on the
audit directory.

## ArtexExportFailing

More than 5% of records to an export sink failed. Check the sink's endpoint
and credentials.

## ArtexExportBacklog

The export queue keeps growing. The sink is slow or unreachable.

## ArtexIntentLeasesExpiring

Intent claims are timing out, which usually means agents are crashing or
stalling mid-intent. Look at the runner panel on the operations dashboard.

## ArtexRunnerErrors

Claude processes started by the web UI runner are exiting with errors. Check
ARTEX's log for the runner's stderr.
