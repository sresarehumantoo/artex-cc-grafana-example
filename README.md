# ARTEX audit stream in Grafana

An example of shipping the [ARTEX-CC](https://github.com/sresarehumantoo/ARTEX-CC)
audit stream into Grafana Loki and Prometheus: an Alloy pipeline (and a Promtail
equivalent), four dashboards, Loki and Prometheus alert rules, and a standalone
compose stack for trying it without a monitoring setup of your own. ARTEX-CC's
documentation is at [artex-cc.com](https://artex-cc.com).

This is a community example integration. It is not affiliated with or endorsed
by Grafana Labs; Grafana, Loki, Alloy and Promtail are their projects, used here
through their public images.

ARTEX itself stays vendor neutral: it writes JSON lines files (and later OTLP
and a `/metrics` endpoint). Everything Grafana-specific lives here.

> **Status: draft.** ARTEX does not emit the audit stream yet. This repo is
> built against the draft `artex.audit/v1` contract in
> [`docs/contract.md`](docs/contract.md) and
> [`schema/artex-audit-v1.schema.json`](schema/artex-audit-v1.schema.json),
> and uses a replayer that writes realistic synthetic events in its place.
> Metric names for ARTEX's own metrics are placeholders.

![ARTEX egress audit dashboard](docs/images/egress.png)

## Quick start

Needs Docker with the compose plugin.

```sh
cp .env.example .env          # set GRAFANA_ADMIN_PASSWORD
docker compose --profile replay up -d
```

Open http://localhost:3000. The replayer writes six hours of history (the Loki
dashboards and, through a one-off `promtool` backfill, the operations
dashboard) and then keeps generating events in real time. Alertmanager is on
:9093, Prometheus on :9090, Loki on :3100, all bound to 127.0.0.1.

`docker compose --profile replay down -v` removes everything. The replayer's
files land in `./audit` and are owned by root; remove them with
`docker run --rm -v "$PWD/audit:/a" alpine sh -c 'rm -f /a/*'` if you cannot
delete them directly.

## With a real ARTEX

Point the stack at the directory ARTEX writes its audit files to and leave the
replayer out:

```sh
ARTEX_AUDIT_DIR=/path/to/artex/data/audit docker compose up -d
```

For ARTEX's own Docker compose, the audit directory is inside its `data` named
volume; mount that volume (it is `<project>_data`) read-only into Alloy instead
of a host path. To scrape ARTEX's metrics, change the `artex` job in
[`prometheus/prometheus.yml`](prometheus/prometheus.yml) to its metrics
listener.

## Into an existing stack

| Piece | File | What to do |
|---|---|---|
| Shipper (Alloy) | [`alloy/artex.alloy`](alloy/artex.alloy) | Add to your Alloy config; set `ARTEX_AUDIT_DIR`, `LOKI_PUSH_URL`, optionally `ARTEX_HOST_LABEL`. |
| Shipper (Promtail) | [`promtail/promtail.yml`](promtail/promtail.yml) | Copy the `artex` job into `scrape_configs`. Promtail is deprecated; `alloy convert --source-format=promtail` turns it into Alloy. |
| Shipper (OTLP) | [`alloy/artex-otlp.alloy`](alloy/artex-otlp.alloy) | For when ARTEX exports OTLP: receives it and forwards to Loki's native OTLP endpoint. Untested until ARTEX ships it. |
| Loki rules | [`loki/rules/fake/artex.yml`](loki/rules/fake/artex.yml) | Load into the Loki ruler, which needs `alertmanager_url` set. With `auth_enabled: false` the tenant directory is `fake/`. Recording rules need ruler `remote_write`. |
| Prometheus | [`prometheus/scrape-artex.yml`](prometheus/scrape-artex.yml), [`prometheus/rules/artex.yml`](prometheus/rules/artex.yml) | Add the scrape job and rule file. |
| Dashboards | [`grafana/dashboards/`](grafana/dashboards) | Import or provision. They pick a Loki and a Prometheus datasource through variables, so datasource names and uids do not matter. |

Only Alloy needs to reach Loki; nothing here needs credentials for an
unauthenticated Loki. For a hosted or multi-tenant Loki, uncomment the
`basic_auth` and `X-Scope-OrgID` lines in `alloy/artex.alloy` and set the
variables.

To try it against your own Loki without touching your stack, run just the
shipper and the replayer, with a host label you can find and ignore later:

```sh
LOKI_PUSH_URL=http://your-loki:3100/loki/api/v1/push ARTEX_HOST_LABEL=artex-example-test \
REPLAY_ARGS="--fixtures /example/fixtures/v1" GRAFANA_ADMIN_PASSWORD=unused \
docker compose --profile replay up -d --no-deps alloy replay
```

## Labels and structured metadata

Labels are the five small, closed sets below. Everything else is structured
metadata (cheap to filter, no index cost) or parsed from the JSON at query
time. Destination hosts are never labels.

| Label | Values |
|---|---|
| `job` | `artex` |
| `service_name` | `artex-cc` |
| `host` | one per ARTEX install |
| `stream` | `target`, `agent`, `anthropic` |
| `kind` | `http`, `tunnel`, `tool_call`, `hook`, `model_request`, `alert`, `heartbeat` (the record's `event_name` without `artex.`) |

Structured metadata: `log_record_uid`, `severity_text`, `security_rule_name`,
`artex_alert_severity`, `artex_schema_version`, `artex_engagement_id`, `artex_task_id`,
`artex_intent_id`, `artex_identity`, `session_id`, `agent_id`,
`parent_agent_id`. The names match what Loki derives from the same attributes
over OTLP, and the dashboards and rules select on `{service_name="artex-cc"}`
with pipeline filters (`| stream="agent" | kind="alert"`), so they work for both
ingestion paths. Records are flat JSON with dotted keys, so queries extract
fields with ``| json cls=`["artex.destination_class"]` ``.

Lines with an `artex.schema_version` major other than 1 are dropped by the
shipper and counted in `loki_process_dropped_lines_total{reason="artex_unsupported_schema"}`.

## Dashboards

**ARTEX egress audit** (`target` stream): requests by destination class and
status, top destinations and URL templates, outbound bytes, detections by rule
and severity, an alert feed, attribution by agent, identity and intent, and
unrecorded tunnels.

**ARTEX agent activity** (`agent` stream): MCP tool calls by tool, agent and
intent, failures and latency, hook decisions, and the detections raised from
tool calls and hooks.

![ARTEX agent activity dashboard](docs/images/agent.png)

**ARTEX model API** (`anthropic` stream): requests, errors, latency, time to
first token, tokens by type and agent, finish reasons.

![ARTEX model API dashboard](docs/images/anthropic.png)

**ARTEX operations**: ARTEX's own metrics: proxy, MCP tools, intents, runner,
store, model API and export pipeline.

![ARTEX operations dashboard](docs/images/operations.png)

The dashboards and the Prometheus rules are generated by
[`scripts/build-config`](scripts/build-config); metric names come from
[`scripts/metric_names.py`](scripts/metric_names.py). Edit those, then run
`make generate`.

## Detections and alerts

ARTEX computes detections itself and writes them as `kind="alert"` records in
the stream of the record that triggered them, with `security_rule_name` (the
detector code) and `artex_alert_severity` (`info` to `critical`). The Loki
rules route them to Alertmanager rather than re-deriving them in LogQL, so
detection logic lives in one place. See
[`docs/runbook.md`](docs/runbook.md) for what each alert means and what to do.

| Alert | Source | Fires on |
|---|---|---|
| ArtexOutOfScopeEgress, ArtexExfilDestination, ArtexSecretInRequest, ArtexAuditTamper | Loki | any `scope.out`, `dest.exfil`, `secret.leak` or `audit.tamper` alert in 10 minutes |
| ArtexHighSeverityDetection | Loki | any other alert at `high` or `critical` (for example `proxy.bypass`) |
| ArtexDetectionWarning | Loki | any other alert at `warning` (for example `body.large`, `cmd.net`) |
| ArtexNewDomainBurst | Loki | more than 25 first-seen domains in 15 minutes |
| ArtexAuditStreamSilent | Loki | a stream without a heartbeat for 10 minutes |
| ArtexDown, ArtexCriticalDetection, ArtexAuditDropping, ArtexAuditWriteErrors, ArtexExportFailing, ArtexExportBacklog, ArtexIntentLeasesExpiring, ArtexRunnerErrors | Prometheus | ARTEX metrics |

## Development

```sh
make lint      # generated files current, fixtures valid, Alloy/Promtail/Prometheus/Loki configs, dashboards
make up        # standalone stack with the fixtures only, shifted to now
make test      # ingest counts, labels, rules firing, alert routing, every dashboard panel returns data
make down
```

`scripts/gen-fixtures` regenerates [`fixtures/v1/`](fixtures/v1) from the
builders in [`scripts/artex_audit.py`](scripts/artex_audit.py), the single
place field names are spelled. `scripts/replay --help` lists the replayer's
modes, including `--rotate-bytes` for exercising rotation.

CI runs the lint job, the end-to-end test against the standalone stack, and a
rotation test that writes quickly with frequent rotation and checks every line
reaches Loki exactly once.

## Versions

Tested with Grafana 12.4, Loki 3.7, Alloy 1.21, Promtail 3.6, Prometheus 3.15
and Alertmanager 0.34 (the pinned images in [`compose.yaml`](compose.yaml)).
Structured metadata needs Loki 3.0 or later with the TSDB v13 schema.

## License

MIT, see [`LICENSE`](LICENSE).
