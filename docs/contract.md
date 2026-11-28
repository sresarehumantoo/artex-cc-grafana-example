# The ARTEX audit contract (draft v1)

This is what the configs in this repo rely on ARTEX to provide. ARTEX does not
emit the audit stream yet; the contract is a draft for it to adopt. The
machine-readable form is [`schema/artex-audit-v1.schema.json`](../schema/artex-audit-v1.schema.json)
and [`fixtures/v1/`](../fixtures/v1) holds examples of every event kind and
detection, generated from [`scripts/artex_audit.py`](../scripts/artex_audit.py).

## Files

- Directory `<data>/audit/`. Two active files with fixed names: `egress.jsonl`
  (target traffic, unrecorded tunnels, MCP tool calls, hook decisions, detection
  alerts) and `llm.jsonl` (model API traffic). Both exist from startup, even
  when empty, so a shipper can attach before the first event.
- One event per line: compact JSON, UTF-8, `\n`-terminated, written with a
  single `write` on an `O_APPEND` descriptor so a reader never sees half a line.
- Rotation renames the active file to `<name>.jsonl.<UTC stamp>` and reopens
  the fixed name. Never copy-and-truncate. Rotated names do not end in
  `.jsonl`, so the shipper glob `*.jsonl` reads only live files. A shipper that
  is down across a rotation does not see the rotated file; keep rotation
  infrequent (size-based, tens of MB) and retain a few rotated files.
- ARTEX owns retention of its rotated files. No MCP tool can delete or rewrite
  them; removing captured traffic emits an `audit.tamper` alert instead.
- Files are not world-readable; the shipper needs read access (a group or a
  read-only volume mount).

## Records

Field names follow OpenTelemetry semantic conventions where one exists. Agent
identity uses Claude Code's own attribute names. Detection alerts use
`event.*` and `rule.*`. Everything ARTEX-specific is under `artex.*`. There are
no alias fields.

| Field | Notes |
|---|---|
| `timestamp` | Event time, RFC 3339 UTC with fractional seconds. Shippers use it as the entry timestamp. |
| `severity_text` | `INFO`, `WARN` or `CRITICAL`. |
| `message` | Short human summary; never bodies or secrets. |
| `event.id` | ULID, for dedupe. |
| `event.sequence` | Monotonic per process and stream; a gap means lost events, a reset to 1 means a restart. |
| `event.kind` | `event`, `alert` or `metric` (heartbeats). |
| `event.module`, `event.dataset` | `artex`, and `artex.egress` or `artex.llm`. |
| `event.action` | `http`, `tunnel`, `tool_call`, `hook`, `alert`, `heartbeat`, `llm_request`. Becomes the `kind` label. |
| `event.outcome`, `event.duration` | `success`/`failure`/`unknown`; duration in nanoseconds. |
| `event.severity`, `event.reason` | Alerts only. OTel severity number and the reason in words. |
| `rule.id`, `rule.name`, `rule.ruleset` | Alerts only. `rule.id` is the detection code (table below); ruleset is `artex`. |
| `service.name`, `service.version`, `service.instance.id` | `artex-cc`, the build, a stable per-install id. |
| `session.id`, `agent_id`, `parent_agent_id` | Claude Code's attribute names. `agent_id` is absent on the main thread. |
| `url.full`, `url.scheme`, `url.domain`, `url.path` | Request URL. |
| `server.address`, `server.port` | The destination host (the target, or the model API). |
| `client.address` | The proxy client. |
| `http.request.method`, `http.request.body.size`, `http.response.status_code`, `http.response.body.size` | |
| `user_agent.original` | |
| `error.type` | Failed model requests. |
| `gen_ai.provider.name`, `gen_ai.operation.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` | `llm_request` events. |
| `gen_ai.tool.name`, `gen_ai.tool.call.id` | Tool calls and hook decisions. |
| `artex.schema_version` | Semver, `1.0.0-draft` for now. Minor versions only add optional fields; a breaking change is a new major and a new schema file. Shippers drop majors they do not know. |
| `artex.stream` | `egress` or `llm`, equal to the file. Becomes the `stream` label. |
| `artex.engagement_id`, `artex.task_id`, `artex.intent_id`, `artex.exploration_id`, `artex.identity` | Attribution inside ARTEX. `identity` is the verified `X-Artex-Identity` name. |
| `artex.in_scope`, `artex.destination_class`, `artex.scope_rule`, `artex.policy_action` | Scope decision: class is `target`, `infra` (allow-listed tooling) or `other`; action is `observe`, `flag` or `block`. |
| `artex.registered_domain`, `artex.url_template`, `artex.exchange_id` | Grouping and the link back to the ARTEX traffic store. |
| `artex.signals` | Detection codes raised by this request. |
| `artex.cause_event_id` | On alerts, the event that triggered it. |
| `artex.tunnel.*`, `artex.tool.*`, `artex.hook.*`, `artex.llm.*`, `artex.heartbeat.*` | Per-kind details; see the schema. Digests, never raw arguments or commands. |

Every stream writes a `heartbeat` event once a minute with running counters,
so "ARTEX or the shipper stopped" is distinguishable from "nothing happened".

### Detection codes (`rule.id`)

| Code | Severity | Meaning |
|---|---|---|
| `scope.out` | critical | Request to a host that is neither in scope nor allow-listed |
| `dest.exfil` | critical | Paste, webhook or file-drop service |
| `secret.leak` | critical | A stored secret sent to a host it does not belong to |
| `audit.tamper` | critical | Captured traffic or audit evidence removed |
| `body.large` | warning | Large request body to a non-target host |
| `intent.none` | warning | Mutating egress with no claimed intent |
| `proxy.bypass` | warning | Command that disables or avoids the proxy |
| `cmd.net` | warning | Raw network tool or DNS exfiltration pattern |
| `domain.new` | info | First request to a registrable domain in this task |

## OTLP

On the OTLP path each record is a log event named `artex.<stream>.<event.action>`.
Resource attributes are `service.name=artex-cc`, `service.version`,
`service.instance.id` and `artex.engagement_id`; every other key above is a
record attribute, and no key appears at both levels. Loki indexes the
`service.*` resource attributes as labels by default and keeps record
attributes as structured metadata with dots turned into underscores, which is
why the file pipeline uses the same underscore names for its structured
metadata.

## Metrics

ARTEX's own metrics follow OTel metric naming. The names are placeholders,
kept in one table in [`scripts/metric_names.py`](../scripts/metric_names.py);
the dashboards, the Prometheus rules and the replayer are generated from it.
Areas covered: audit pipeline, proxy, MCP tools, intents, store (OTel database
semconv), runner, model API (OTel GenAI semconv) and exports. Labels never
carry task, identity or destination host.
