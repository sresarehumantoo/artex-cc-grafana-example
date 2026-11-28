ALLOY_IMAGE := grafana/alloy:v1.21.3
LOKI_IMAGE := grafana/loki:3.7.1
PROM_IMAGE := prom/prometheus:v3.15.1
PROMTAIL_IMAGE := grafana/promtail:3.6.10
PYTHON ?= python3
DOCKER_RUN := docker run --rm

.PHONY: generate lint lint-generated lint-schema lint-alloy lint-promtail lint-prometheus lint-loki lint-dashboards lint-compose up test down

generate:
	$(PYTHON) scripts/gen-fixtures
	$(PYTHON) scripts/build-config

# Generated files must match their sources.
lint-generated: generate
	git diff --exit-code -- fixtures grafana/dashboards prometheus/rules

lint-schema:
	$(PYTHON) scripts/validate-fixtures

lint-alloy:
	for f in artex.alloy artex-otlp.alloy; do \
	  $(DOCKER_RUN) -v "$(CURDIR)/alloy:/c:ro" $(ALLOY_IMAGE) fmt "/c/$$f" | diff -u "alloy/$$f" - || exit 1; \
	  $(DOCKER_RUN) -v "$(CURDIR)/alloy:/c:ro" $(ALLOY_IMAGE) validate "/c/$$f" || exit 1; \
	done

# Dry run over the fixtures plus one line from a future major: every v1 line
# goes through and the unknown major is dropped.
lint-promtail:
	tmp=$$(mktemp -d) && cp fixtures/v1/*.jsonl "$$tmp/" && \
	echo '{"time":"2026-01-01T00:00:00.000000000Z","artex.schema_version":"2.0.0","artex.stream":"target"}' >> "$$tmp/target.jsonl" && \
	n=$$(timeout 30 $(DOCKER_RUN) -e ARTEX_AUDIT_DIR=/a -v "$$tmp:/a:ro" -v "$(CURDIR)/promtail:/c:ro" \
	  --tmpfs /var/lib/promtail $(PROMTAIL_IMAGE) -config.file=/c/promtail.yml -config.expand-env=true -dry-run 2>/dev/null \
	  | grep -c 'job="artex"'); \
	want=$$(cat fixtures/v1/*.jsonl | wc -l); \
	echo "promtail dry run: $$n lines, want $$want"; test "$$n" -eq "$$want"

lint-prometheus:
	$(DOCKER_RUN) --entrypoint promtool -v "$(CURDIR)/prometheus:/p:ro" $(PROM_IMAGE) check rules /p/rules/artex.yml
	$(DOCKER_RUN) --entrypoint promtool -v "$(CURDIR)/prometheus:/p:ro" $(PROM_IMAGE) check config --syntax-only /p/prometheus.yml

lint-loki:
	$(DOCKER_RUN) -v "$(CURDIR)/loki:/etc/loki:ro" $(LOKI_IMAGE) -config.file=/etc/loki/loki.yaml -verify-config

lint-dashboards:
	$(PYTHON) scripts/check-dashboards

lint-compose:
	GRAFANA_ADMIN_PASSWORD=x docker compose config -q

lint: lint-generated lint-schema lint-alloy lint-promtail lint-prometheus lint-loki lint-dashboards lint-compose

# Fixtures only, shifted to now, so `make test` can compare exact counts.
up:
	REPLAY_ARGS="--fixtures /example/fixtures/v1 --start-delay 40" docker compose --profile replay up -d

test:
	$(PYTHON) scripts/assert-stack --allow-empty "Error rate" --allow-empty "Errors by type"

down:
	docker compose --profile replay down -v
