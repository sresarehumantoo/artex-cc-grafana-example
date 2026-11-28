# The ARTEX audit contract (draft v1)

This is what the configs in this repo rely on ARTEX to provide. ARTEX does not
emit the audit stream yet; the contract is a draft for it to adopt, and it
matches the schema section of ARTEX's
[egress audit plan](https://github.com/sresarehumantoo/ARTEX-CC/blob/main/docs/EGRESS_AUDIT_PLAN.md).
The machine-readable form is [`schema/artex-audit-v1.schema.json`](../schema/artex-audit-v1.schema.json)
and [`fixtures/v1/`](../fixtures/v1) holds examples of every event name and
detector, generated from [`scripts/artex_audit.py`](../scripts/artex_audit.py).

## Streams and files

| Stream | File | Contents |
|---|---|---|
| `target` | `target.jsonl` | Proxy exchanges to non-Anthropic hosts, unrecorded tunnels, alerts derived from them |
| `agent` | `agent.jsonl` | MCP tool calls and Claude Code hook events, alerts derived from them |
| `anthropic` | `anthropic.jsonl` | Claude Code's Anthropic API traffic; the credential is masked at capture |

- Directory `<data>/audit/`. All three active files exist from startup, even
  when empty, so a shipper can attach before the first record.
- One record per line: compact JSON, UTF-8, `\n`-terminated, written with a
  single `write` on an `O_APPEND` descriptor so a reader never sees half a line.
- Rotation renames the active file to `<stream>.jsonl.<UTC stamp>` and reopens
  the fixed name. Never copy-and-truncate. Rotated names do not end in
  `.jsonl`, so the shipper glob `*.jsonl` reads only live files. A shipper that
  is down across a rotation does not see the rotated file; keep rotation
  infrequent (size-based, tens of MB) and retain a few rotated files.
- ARTEX owns retention of its rotated files (7 days by default, per stream).
  No MCP tool can delete or rewrite them; removing captured traffic raises an
  `audit.tamper` alert instead.
- Files are not world-readable; the shipper needs read access (a group or a
  read-only volume mount).

## Records

A record is a flat JSON object with dotted keys, and `time` is the first key.
Each record is an OpenTelemetry log record: the log record's own fields use
their log data model names, and every other key is an attribute. Attribute
names follow OpenTelemetry semantic conventions where one exists, agent
identity uses Claude Code's own attribute names, and everything ARTEX-specific
is under `artex.*`. There are no alias fields.

### Log record fields

| Field | OTLP field | Notes |
|---|---|---|
| `time` | `Timestamp` | Event time, not write time. RFC 3339 UTC with nanoseconds. |
| `severity_number`, `severity_text` | `SeverityNumber`, `SeverityText` | `9 INFO`, `13 WARN` or `17 ERROR`. Alerts map their detection severity onto these (below). |
| `event_name` | `EventName` | `artex.http`, `artex.tunnel`, `artex.tool_call`, `artex.hook`, `artex.model_request`, `artex.alert`, `artex.heartbeat`. The shippers here strip `artex.` to make the `kind` label. |
| `body` | `Body` | Short human summary; for alerts, the reason. Never request or response content, never secrets. |
| `trace_id`, `span_id` | `TraceId`, `SpanId` | When an inbound W3C `traceparent` is known. |

### Resource attributes

`service.name` (`artex-cc`), `service.version`, `service.instance.id` (stable
per install) and `artex.engagement_id`. Every line in the file carries them;
on OTLP they are resource attributes and never repeated on the record.

### Record attributes

| Attribute | Notes |
|---|---|
| `log.record.uid` | ULID, for dedupe under at-least-once shipping. |
| `artex.seq` | Monotonic per process and stream; a gap means lost records, a reset to 1 means a restart. |
| `artex.schema_version` | Semver, `1.0.0-draft` for now. Minor versions only add optional fields; a breaking change is a new major and a new schema file. Shippers drop majors they do not know. |
| `artex.stream` | `target`, `agent` or `anthropic`, equal to the file. Becomes the `stream` label. |
| `artex.truncated` | Set when a field was cut to keep the line under the size cap. |
| `session.id`, `agent_id`, `parent_agent_id` | Claude Code's attribute names. `agent_id` is absent on the main thread. Never `gen_ai.agent.id` or ECS `agent.*`. |
| `artex.task_id`, `artex.intent_id`, `artex.exploration_id`, `artex.identity` | Attribution inside ARTEX. `identity` is the verified `X-Artex-Identity` name on agent records, and the claimed proxy tag on proxy records. |
| `artex.attribution.<field>_source`, `artex.attribution.<field>_trust` | Where an attribution field came from and how far to trust it: `server`, `verified`, `reported`, `claimed` or `none`. For example `artex.attribution.identity_trust`. |
| `mcp.session.id` | MCP session id, as a keyed hash. |
| `artex.duration_ns` | Duration in nanoseconds. |
| `http.request.method`, `url.full`, `url.scheme`, `url.template` | `url.full` is after redaction. `url.template` is the low-cardinality path template. |
| `server.address`, `server.port` | The destination host: the target, the model API, or the host a hook-seen command names. |
| `client.address` | The proxy client. |
| `http.request.body.size`, `http.response.status_code`, `http.response.body.size`, `user_agent.original` | |
| `error.type` | Set on failures: a 5xx response, a failed tool call, a failed model request. There is no separate outcome field. |
| `artex.in_scope`, `artex.destination_class`, `artex.scope_rule`, `artex.policy_action` | Scope decision: class is `target`, `infra` (allow-listed tooling) or `other`; action is `observe`, `flag` or `block`. |
| `artex.registered_domain`, `artex.exchange_id` | Grouping, and the id of the exchange in the ARTEX traffic store. |
| `artex.signals` | Detector codes this record raised. |
| `artex.tunnel.reason`, `artex.tunnel.bytes_sent`, `artex.tunnel.bytes_received` | `artex.tunnel` records. |
| `gen_ai.operation.name` | `execute_tool` on tool calls, `chat` on model requests. |
| `gen_ai.tool.name`, `gen_ai.tool.call.id` | Tool calls; hook records carry the tool name. |
| `artex.tool.mutating`, `artex.tool.args_hmac` | Tool calls. Keyed HMAC-SHA256, never the arguments. |
| `artex.hook.event_name`, `artex.hook.decision`, `artex.hook.command_hmac` | Hook records: Claude Code's `hook_event_name` (`PreToolUse`, `PostToolUse`), `allow` or `deny`, and a keyed hash of the command or URL. |
| `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons` | Model requests. |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_creation.input_tokens` | Input tokens include the cached ones, as the GenAI conventions ask. |
| `artex.time_to_first_token_ns` | Model requests. |
| `artex.prompt.hmac` | Model requests. Keyed HMAC-SHA256 of the prompt; prompts are never exported in clear by default. |
| `security_rule.name`, `security_rule.description`, `security_rule.category`, `security_rule.version`, `security_rule.reference` | Alerts. `name` is the detector code (table below); version and reference are optional. |
| `artex.alert.severity` | Alerts. `info`, `notice`, `warning`, `high` or `critical`, after correlation. |
| `artex.subject_event_id` | Alerts. The `log.record.uid` of the record that triggered it. |
| `artex.heartbeat.interval_s`, `.uptime_s`, `.events_total`, `.dropped_total`, `.write_errors_total` | Heartbeats. |

Alerts are records in the stream of the record that triggered them, and copy
its `server.*`, `url.full`, `gen_ai.tool.name`, scope and exchange fields so
an alert reads on its own. Every stream writes an `artex.heartbeat` record once
a minute with running counters, so "ARTEX or the shipper stopped" is
distinguishable from "nothing happened".

### Severity

`artex.alert.severity` is the detection level, and it drives routing. The
record's own OTel severity is coarser:

| `artex.alert.severity` | `severity_number` | `severity_text` |
|---|---|---|
| `info`, `notice` | 9 | `INFO` |
| `warning` | 13 | `WARN` |
| `high`, `critical` | 17 | `ERROR` |

Records that are not alerts are `INFO`, or `WARN` for a failed tool call, a
denied hook or a failed model request.

### Detectors (`security_rule.name`)

| Code | Category | Default severity | Meaning |
|---|---|---|---|
| `scope.out` | `scope` | warning | Request to a host that is neither in scope nor allow-listed |
| `domain.new` | `scope` | info | First request to a registrable domain in this task |
| `dest.exfil` | `exfiltration` | high | Paste, webhook, tunnel or request-capture service |
| `body.large` | `exfiltration` | warning | Large request body to a non-target host |
| `secret.leak` | `credential` | critical | A stored secret sent to a host it does not belong to |
| `audit.tamper` | `tamper` | high | Captured traffic or audit evidence removed |
| `proxy.bypass` | `evasion` | high | Command that disables or avoids the proxy |
| `proxy.tunneled` | `visibility` | notice | Interception failed and the host is passing unrecorded |
| `tls.untrusted` | `visibility` | notice | Client failing the proxy's TLS handshake |
| `cmd.net` | `network` | warning | Raw network tool; high for DNS exfiltration shapes |
| `intent.none` | `attribution` | info | Activity from an identity that holds no claimed intent |

Correlation can raise a severity, so route on `artex.alert.severity`, not on
the code.

## OTLP

On the OTLP path the log record fields above are the record's own fields, the
four resource attributes are resource attributes, and every other key is a
record attribute with the same name. No key appears at both levels. Each
stream uses its own instrumentation scope (`artex/audit/<stream>`). Loki
indexes the `service.*` resource attributes as labels by default and keeps
record attributes as structured metadata with dots turned into underscores
(`log_record_uid`, `security_rule_name`), which is why the file pipeline uses
the same underscore names for its structured metadata.

## Metrics

ARTEX's own metrics follow OTel metric naming. The names are placeholders,
kept in one table in [`scripts/metric_names.py`](../scripts/metric_names.py);
the dashboards, the Prometheus rules and the replayer are generated from it.
Areas covered: audit pipeline, proxy, MCP tools, intents, store (OTel database
semconv), runner, model API (OTel GenAI semconv) and exports. Labels never
carry task, identity or destination host.
