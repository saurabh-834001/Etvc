export interface ObservedRequest {
  method: string;
  route: string;
  statusCode: number;
  durationMs: number;
  traceId: string;
  correlationId?: string;
  errorCode?: string;
}

export class PlatformObservabilityService {
  private requests = 0;
  private latencyTotalMs = 0;
  private readonly statusCounts = new Map<string, number>();
  private readonly routeCounts = new Map<string, number>();
  private readonly errorCounts = new Map<string, number>();
  private readonly latencyBuckets = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];
  private readonly latencyBucketCounts = new Map<string, number>();

  normalizeRoute(route: string): string {
    return route
      .replace(/\/WCON-[A-Za-z0-9_-]+/gi, '/WCON_{wallet_connection_id}')
      .replace(/\/ISS-[A-Za-z0-9_-]+/gi, '/ISS_{issuance_id}')
      .replace(/\/OFR-[A-Za-z0-9_-]+/gi, '/OFR_{offer_id}')
      .replace(/\/NTF-[A-Za-z0-9_-]+/gi, '/NTF_{notification_id}')
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/gi, '{uuid}')
      .replace(/\/[0-9]+(?=\/|$)/g, '/{id}')
      .replace(/\?.*$/, '');
  }

  observeRequest(input: ObservedRequest): void {
    this.requests += 1;
    this.latencyTotalMs += input.durationMs;
    const statusKey = `${input.method}|${input.statusCode}`;
    this.statusCounts.set(statusKey, (this.statusCounts.get(statusKey) ?? 0) + 1);
    const route = this.normalizeRoute(input.route);
    const routeKey = `${input.method}|${route}|${input.statusCode}`;
    this.routeCounts.set(routeKey, (this.routeCounts.get(routeKey) ?? 0) + 1);
    if (input.errorCode) {
      const errorKey = `${route}|${input.errorCode}`;
      this.errorCounts.set(errorKey, (this.errorCounts.get(errorKey) ?? 0) + 1);
    }
    for (const bucket of this.latencyBuckets) {
      if (input.durationMs <= bucket) {
        const key = `${input.method}|${route}|le_${bucket}`;
        this.latencyBucketCounts.set(key, (this.latencyBucketCounts.get(key) ?? 0) + 1);
      }
    }
  }

  prometheus(): string {
    const lines: string[] = [
      '# HELP entitylocker_http_requests_total Total HTTP requests.',
      '# TYPE entitylocker_http_requests_total counter',
      `entitylocker_http_requests_total ${this.requests}`,
      '# HELP entitylocker_http_request_status_total HTTP requests by method and status.',
      '# TYPE entitylocker_http_request_status_total counter',
    ];
    for (const [key, value] of this.statusCounts) {
      const [method, status] = key.split('|');
      lines.push(`entitylocker_http_request_status_total{method="${method}",status="${status}"} ${value}`);
    }
    lines.push('# HELP entitylocker_http_route_requests_total HTTP requests by route and status.', '# TYPE entitylocker_http_route_requests_total counter');
    for (const [key, value] of this.routeCounts) {
      const [method, route, status] = key.split('|');
      lines.push(`entitylocker_http_route_requests_total{method="${method}",route="${route}",status="${status}"} ${value}`);
    }
    lines.push('# HELP entitylocker_http_errors_total HTTP errors by route and code.', '# TYPE entitylocker_http_errors_total counter');
    for (const [key, value] of this.errorCounts) {
      const [route, errorCode] = key.split('|');
      lines.push(`entitylocker_http_errors_total{route="${route}",code="${errorCode}"} ${value}`);
    }
    lines.push('# HELP entitylocker_http_request_duration_ms_average Average request duration.', '# TYPE entitylocker_http_request_duration_ms_average gauge', `entitylocker_http_request_duration_ms_average ${(this.requests ? this.latencyTotalMs / this.requests : 0).toFixed(3)}`);
    lines.push('# HELP entitylocker_http_request_duration_bucket Request duration buckets.', '# TYPE entitylocker_http_request_duration_bucket counter');
    for (const [key, value] of this.latencyBucketCounts) {
      const [method, route, bucket] = key.split('|');
      lines.push(`entitylocker_http_request_duration_bucket{method="${method}",route="${route}",le="${bucket.slice(3)}"} ${value}`);
    }
    return lines.join('\n');
  }
}
