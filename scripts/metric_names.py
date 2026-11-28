"""Placeholder names for ARTEX's own metrics, in one place.

ARTEX does not export metrics yet. These follow OpenTelemetry metric naming;
PROM is the name Prometheus shows after the standard OTLP translation (dots
to underscores, unit suffix, _total on counters), which is also what a native
/metrics endpoint should expose. The replayer, the dashboard builder and the
Prometheus rules all read this table, so renaming a metric is a one-line edit
here followed by scripts/build-config.
"""

# key: (otel name, instrument, unit, prometheus name, label names, help)
METRICS = {
    "audit_events": ("artex.audit.events", "counter", "{event}", "artex_audit_events_total",
                     ("artex_stream", "event_name"), "Audit records written."),
    "audit_dropped": ("artex.audit.dropped", "counter", "{event}", "artex_audit_dropped_total",
                      ("artex_stream", "error_type"), "Audit records dropped before they were written."),
    "audit_write_errors": ("artex.audit.write_errors", "counter", "{error}", "artex_audit_write_errors_total",
                           ("artex_stream",), "Audit file write failures."),
    "egress_requests": ("artex.egress.requests", "counter", "{request}", "artex_egress_requests_total",
                        ("artex_destination_class", "artex_in_scope", "artex_policy_action"),
                        "HTTP requests recorded by the proxy."),
    "alerts": ("artex.alerts", "counter", "{alert}", "artex_alerts_total",
               ("security_rule_name", "artex_alert_severity"), "Detection alerts raised, in any stream."),
    "proxy_duration": ("artex.proxy.request.duration", "histogram", "s",
                       "artex_proxy_request_duration_seconds", ("artex_destination_class",),
                       "Proxy round trip per request."),
    "proxy_connections": ("artex.proxy.connections.active", "updowncounter", "{connection}",
                          "artex_proxy_connections_active", (), "Open client connections to the proxy."),
    "proxy_tunnels": ("artex.proxy.tunnels", "counter", "{tunnel}", "artex_proxy_tunnels_total",
                      ("artex_tunnel_reason",), "CONNECTs passed through unrecorded."),
    "proxy_bytes": ("artex.proxy.io", "counter", "By", "artex_proxy_io_bytes_total",
                    ("network_io_direction",), "Bytes through the proxy."),
    "mcp_calls": ("artex.mcp.tool.calls", "counter", "{call}", "artex_mcp_tool_calls_total",
                  ("gen_ai_tool_name", "error_type"), "MCP tool calls; error_type is empty on success."),
    "mcp_duration": ("artex.mcp.tool.duration", "histogram", "s", "artex_mcp_tool_duration_seconds",
                     ("gen_ai_tool_name",), "MCP tool call latency."),
    "mcp_sessions": ("artex.mcp.sessions.active", "updowncounter", "{session}", "artex_mcp_sessions_active",
                     (), "Connected MCP sessions."),
    "intents": ("artex.intent.count", "updowncounter", "{intent}", "artex_intent_count",
                ("artex_intent_state",), "Intents by state."),
    "intent_transitions": ("artex.intent.transitions", "counter", "{transition}",
                           "artex_intent_transitions_total", ("artex_intent_state",),
                           "Intent state changes, by the state entered."),
    "intent_lease_expired": ("artex.intent.lease.expired", "counter", "{lease}",
                             "artex_intent_lease_expired_total", (), "Intent claims that timed out."),
    "store_duration": ("db.client.operation.duration", "histogram", "s",
                       "db_client_operation_duration_seconds", ("db_operation_name",),
                       "PostgreSQL operation latency (OTel database semconv)."),
    "store_connections": ("db.client.connection.count", "updowncounter", "{connection}",
                          "db_client_connection_count", ("db_client_connection_state",),
                          "PostgreSQL pool connections (OTel database semconv)."),
    "runner_active": ("artex.runner.conversations.active", "updowncounter", "{conversation}",
                      "artex_runner_conversations_active", (), "Web UI runner conversations in progress."),
    "runner_exits": ("artex.runner.process.exits", "counter", "{exit}", "artex_runner_process_exits_total",
                     ("artex_exit_reason",), "Claude processes started by the runner that exited."),
    "genai_tokens": ("gen_ai.client.token.usage", "histogram", "{token}", "gen_ai_client_token_usage",
                     ("gen_ai_request_model", "gen_ai_token_type"), "Tokens per model request (OTel GenAI semconv)."),
    "genai_duration": ("gen_ai.client.operation.duration", "histogram", "s",
                       "gen_ai_client_operation_duration_seconds", ("gen_ai_request_model", "error_type"),
                       "Model request latency (OTel GenAI semconv)."),
    "export_records": ("artex.export.records", "counter", "{record}", "artex_export_records_total",
                       ("artex_exporter", "error_type"), "Records handed to external sinks; error_type is empty on success."),
    "export_queue": ("artex.export.queue.size", "updowncounter", "{record}", "artex_export_queue_size",
                     ("artex_exporter",), "Records waiting to be exported."),
    "build_info": ("artex.build.info", "gauge", "1", "artex_build_info",
                   ("service_version", "artex_schema_version"), "Constant 1, labeled with versions."),
}

BUCKETS = {
    "s": (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60),
    "{token}": (16, 64, 256, 1024, 4096, 16384, 65536, 262144),
}


def prom(key):
    return METRICS[key][3]
