# EntityLocker Developer Observability Guide

**Status:** Implemented for production server and sandbox
**Purpose:** Correlate requests, traces, logs, metrics and audit events during debugging

## Request Correlation

Send an optional request trace ID:

```http
x-request-id: developer-trace-123
```

Every response includes:

```http
x-trace-id: developer-trace-123
x-correlation-id: developer-trace-123
```

DGFT failures also return:

```json
{
  "error": {
    "code": "STATE_CONFLICT",
    "correlation_id": "developer-trace-123",
    "retryable": false
  }
}
```

If no `x-request-id` is supplied, the server generates a UUID.

## Structured Logs

Use these event names:

- `http_request_started`
- `http_request_completed`
- `http_request_error`
- `unhandled_request_error`
- `sandbox_request_started`
- `sandbox_request_completed`

Structured fields include:

- `traceId`
- `correlationId`
- `method`
- `route`
- `statusCode`
- `durationMs`
- `errorCode`
- `errorName`
- `remoteAddress`

## Prometheus Metrics

Production:

- `GET /metrics`, OIDC authenticated

Sandbox:

- `GET /metrics`, anonymous for local development

Metrics include:

- `entitylocker_http_requests_total`
- `entitylocker_http_request_status_total`
- `entitylocker_http_route_requests_total`
- `entitylocker_http_errors_total`
- `entitylocker_http_request_duration_ms_average`
- `entitylocker_http_request_duration_bucket`

Route labels use templates and normalize DGFT and UUID identifiers to prevent cardinality growth.

## Health

Liveness:

```http
GET /health/live
```

Readiness:

```http
GET /health/ready
```

The readiness response includes individual PostgreSQL and Redis check states:

```json
{
  "status": "ready",
  "checks": {
    "postgres": "ok",
    "redis": "ok"
  }
}
```

## OpenTelemetry

The application uses the Node OpenTelemetry SDK and OTLP HTTP export configured by:

```text
OTEL_EXPORTER_OTLP_ENDPOINT
```

A production deployment should export traces to one collector and retain trace IDs in application and database audit records.

## Debugging Workflow

1. Set or capture `x-request-id` at the caller.
2. Search structured logs for `traceId` or `correlationId`.
3. Inspect route, status and duration fields.
4. Inspect `/metrics` for route/status/error dimensions.
5. Correlate database audit, gateway audit and immutable audit records by `traceId`.
6. Export and inspect the matching OTLP trace.

## Validation Evidence

- Build passes.
- 33 unit tests pass.
- Unit test validates route normalization and bounded metric labels.
- Live sandbox response exposed `x-trace-id` and `x-correlation-id`.
- Live sandbox `/metrics` returned status, route and request metrics.
