/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import type {
  AlertContext,
  AlertSummary,
  NetworkEvent,
  ProcessEvent,
  SecurityAlert,
} from "../../shared/types.js";
import type { AlertsClient } from "../client/alertsClient.js";
import { isMissingIndexError, type ByIdWriteResult } from "../shared/space-context.js";
import { toScalar } from "../../shared/field-utils.js";

/** Time window (ms) on either side of an alert used to gather host context. */
const CONTEXT_WINDOW_MS = 5 * 60 * 1000;

/**
 * Fields searched (wildcard, case-insensitive) when callers pass a free-text
 * `query`. Every term must match at least one of these fields.
 */
const ALERT_QUERY_FIELDS: readonly string[] = [
  "kibana.alert.rule.name",
  "kibana.alert.reason",
  "kibana.alert.rule.description",
  "host.name",
  "user.name",
  "process.name",
  "process.executable",
  "file.name",
  "file.path",
];

interface GetAlertsOptions {
  readonly days?: number;
  readonly severity?: string;
  readonly limit?: number;
  readonly status?: string;
  readonly query?: string;
}

interface TimeRange {
  readonly gte: string;
  readonly lte: string;
}

interface AlertsServiceOptions {
  readonly alertsClient: AlertsClient;
}

/**
 * Elasticsearch query clause shape (e.g. `{ range: ... }`, `{ term: ... }`,
 * `{ bool: ... }`). Each property's value is opaque so the type stays
 * permissive across the various clause shapes ES accepts.
 */
type QueryClause = Record<string, unknown>;

/**
 * Business logic for the alert-triage feature.
 *
 * Builds Elasticsearch queries, fans out parallel context lookups, and
 * shapes raw ES responses into the {@link AlertSummary} / {@link AlertContext}
 * domain types consumed by tools and views. Stateless — safe to construct
 * per request.
 */
export class AlertsService {
  constructor(private readonly options: AlertsServiceOptions) {}

  /**
   * Search alerts and return a summary with severity / rule / host
   * aggregations alongside the raw hits.
   *
   * Defaults: last 7 days, `open` workflow status, 50 hits, all severities.
   */
  async getAlerts(options: GetAlertsOptions = {}): Promise<AlertSummary> {
    const { days = 7, severity, limit = 50, status = "open", query } = options;

    const must: QueryClause[] = [
      { range: { "@timestamp": { gte: `now-${days}d`, lte: "now" } } },
    ];
    if (status) {
      must.push({ term: { "kibana.alert.workflow_status": status } });
    }
    if (severity) {
      must.push({ term: { "kibana.alert.severity": severity } });
    }
    const queryClause = buildQueryClause(query);
    if (queryClause) {
      must.push(queryClause);
    }

    const response = await this.options.alertsClient.searchAlerts({
      size: limit,
      sort: [{ "@timestamp": "asc" }],
      query: { bool: { must } },
      aggs: {
        by_severity: { terms: { field: "kibana.alert.severity", size: 10 } },
        by_rule: { terms: { field: "kibana.alert.rule.name", size: 20 } },
        by_host: { terms: { field: "host.name", size: 20 } },
      },
    });

    const aggs = response.aggregations;
    return {
      total: response.hits.total.value,
      bySeverity: Object.fromEntries(
        (aggs?.by_severity.buckets ?? []).map((b) => [b.key, b.doc_count])
      ),
      byRule: (aggs?.by_rule.buckets ?? []).map((b) => ({
        name: b.key,
        count: b.doc_count,
      })),
      byHost: (aggs?.by_host.buckets ?? []).map((b) => ({
        name: b.key,
        count: b.doc_count,
      })),
      alerts: response.hits.hits.map(normalizeAlertEntityFields),
    };
  }

  /**
   * Build investigation context for a single alert by fetching, in parallel:
   *   - endpoint process events on the same host within ±5 minutes
   *   - endpoint network events on the same host within ±5 minutes
   *   - other alerts in the same window correlated by `host.name` or `agent.id`
   *
   * `alert` is required (not re-fetched) because callers typically already
   * have the source document from a prior `getAlerts` call.
   */
  async getAlertContext(
    alertId: string,
    alert: SecurityAlert
  ): Promise<AlertContext> {
    const src = alert._source;
    const center = new Date(src["@timestamp"]).getTime();
    const timeRange: TimeRange = {
      gte: new Date(center - CONTEXT_WINDOW_MS).toISOString(),
      lte: new Date(center + CONTEXT_WINDOW_MS).toISOString(),
    };
    const hostName = src.host?.name;
    const agentId = src.agent?.id;

    const [processEvents, networkEvents, relatedAlerts] = await Promise.all([
      this.getProcessEvents(hostName, timeRange),
      this.getNetworkEvents(hostName, timeRange),
      this.getRelatedAlerts(alertId, hostName, agentId, timeRange),
    ]);

    return { processEvents, networkEvents, relatedAlerts };
  }

  /**
   * Mark a single alert as `acknowledged`. Delegates to the bulk path because
   * the single-document `_update` API on the alerts alias only reaches its
   * write index, while `_update_by_query` covers every backing index.
   */
  async acknowledgeAlert(alertId: string): Promise<ByIdWriteResult> {
    return this.acknowledgeAlerts([alertId]);
  }

  /**
   * Mark many alerts as `acknowledged` via `_update_by_query`.
   *
   * @returns number of documents actually updated, as reported by Elasticsearch
   */
  async acknowledgeAlerts(
    alertIds: readonly string[]
  ): Promise<ByIdWriteResult> {
    return this.setAlertWorkflowStatus(alertIds, "acknowledged");
  }

  /**
   * Set the workflow status (`open` | `acknowledged` | `closed`) on a set of
   * security alerts in bulk. Used by the acknowledge / unacknowledge tools so
   * the Alert Triage UI can offer an Undo affordance after acknowledging.
   *
   * Only the call's space is updated, so an id from another space changes
   * nothing: `notFound` then names the ids that aren't in this space.
   */
  async setAlertWorkflowStatus(
    alertIds: readonly string[],
    status: "open" | "acknowledged" | "closed"
  ): Promise<ByIdWriteResult> {
    if (alertIds.length === 0) return { updated: 0 };
    let updated: number;
    try {
      const result = await this.options.alertsClient.updateAlertsByQuery({
        query: { ids: { values: alertIds } },
        script: {
          source: 'ctx._source["kibana.alert.workflow_status"] = params.status',
          lang: "painless",
          params: { status },
        },
      });
      updated = result.updated;
    } catch (e) {
      // A space Kibana hasn't set up alerts in has none to update.
      if (!isMissingIndexError(e)) throw e;
      updated = 0;
    }
    const ids = [...new Set(alertIds)];
    if (updated >= ids.length) return { updated };
    const notFound = updated === 0 ? ids : await this.alertIdsNotFound(ids);
    return { updated, ...(notFound ? { notFound } : {}) };
  }

  /** The ids with no alert in the call's space; `undefined` when that can't be read. */
  private async alertIdsNotFound(ids: readonly string[]): Promise<string[] | undefined> {
    try {
      const result = await this.options.alertsClient.searchAlerts({
        size: Math.min(ids.length, 10_000),
        _source: false,
        query: { ids: { values: ids } },
      });
      const found = new Set(result.hits.hits.map((hit) => hit._id));
      return ids.filter((id) => !found.has(id));
    } catch {
      return undefined;
    }
  }

  private async getProcessEvents(
    hostName: string | undefined,
    timeRange: TimeRange
  ): Promise<ProcessEvent[]> {
    if (!hostName) return [];
    const response = await this.options.alertsClient.searchProcessEvents(
      buildHostEventQuery(hostName, timeRange)
    );
    return response.hits.hits.map((h) => h._source);
  }

  private async getNetworkEvents(
    hostName: string | undefined,
    timeRange: TimeRange
  ): Promise<NetworkEvent[]> {
    if (!hostName) return [];
    const response = await this.options.alertsClient.searchNetworkEvents(
      buildHostEventQuery(hostName, timeRange)
    );
    return response.hits.hits.map((h) => h._source);
  }

  private async getRelatedAlerts(
    alertId: string,
    hostName: string | undefined,
    agentId: string | undefined,
    timeRange: TimeRange
  ): Promise<SecurityAlert[]> {
    const should: QueryClause[] = [
      ...(hostName ? [{ term: { "host.name": hostName } }] : []),
      ...(agentId ? [{ term: { "agent.id": agentId } }] : []),
    ];
    if (should.length === 0) return [];

    const response = await this.options.alertsClient.searchAlerts({
      size: 20,
      sort: [{ "@timestamp": "asc" }],
      query: {
        bool: {
          must: [{ range: { "@timestamp": timeRange } }],
          should,
          minimum_should_match: 1,
          must_not: [{ term: { _id: alertId } }],
        },
      },
    });
    return [...response.hits.hits];
  }
}

/**
 * Some ECS fields (`host.name`, `user.name`, `process.name`, `source.ip`, ...)
 * come back as arrays instead of scalars for certain correlated/network-
 * derived alerts, even though {@link SecurityAlert}'s `_source` types them as
 * scalars — Elasticsearch does not enforce that shape at the document level.
 * Downstream code (sorting/grouping in the Alert Triage view) assumes a
 * scalar and throws (`TypeError: ... .localeCompare is not a function`) if it
 * gets an array, so normalize once here at the boundary rather than
 * defensively at every read site.
 *
 * The `Record<string, unknown>` reads below reflect reality: this is raw JSON
 * off the wire, not yet as trustworthy as the `SecurityAlert` type the rest of
 * the codebase assumes. `host.ip` is intentionally left untouched — it's
 * already typed and consumed as `string[]`.
 */
function normalizeAlertEntityFields(alert: SecurityAlert): SecurityAlert {
  const src = alert._source as Record<string, unknown>;
  const scalar = (value: unknown): string | undefined =>
    toScalar(value as string | string[] | undefined);

  const host = src.host as Record<string, unknown> | undefined;
  const user = src.user as Record<string, unknown> | undefined;
  const proc = src.process as Record<string, unknown> | undefined;
  const parent = proc?.parent as Record<string, unknown> | undefined;
  const file = src.file as Record<string, unknown> | undefined;
  const source = src.source as Record<string, unknown> | undefined;
  const destination = src.destination as Record<string, unknown> | undefined;

  return {
    ...alert,
    _source: {
      ...alert._source,
      host: host ? { ...host, name: scalar(host.name) } : host,
      user: user ? { ...user, name: scalar(user.name), domain: scalar(user.domain) } : user,
      process: proc
        ? {
            ...proc,
            name: scalar(proc.name),
            executable: scalar(proc.executable),
            parent: parent
              ? { ...parent, name: scalar(parent.name), executable: scalar(parent.executable) }
              : parent,
          }
        : proc,
      file: file ? { ...file, name: scalar(file.name), path: scalar(file.path) } : file,
      source: source ? { ...source, ip: scalar(source.ip) } : source,
      destination: destination ? { ...destination, ip: scalar(destination.ip) } : destination,
    } as SecurityAlert["_source"],
  };
}

function buildHostEventQuery(
  hostName: string,
  timeRange: TimeRange
): QueryClause {
  return {
    size: 100,
    sort: [{ "@timestamp": "asc" }],
    query: {
      bool: {
        must: [
          { range: { "@timestamp": timeRange } },
          { term: { "host.name": hostName } },
        ],
      },
    },
  };
}

/**
 * Translate a free-text query into a `bool` clause that ANDs each whitespace-
 * separated term, where each term must wildcard-match at least one of
 * {@link ALERT_QUERY_FIELDS}. Returns `null` for an empty / whitespace-only
 * query so callers can skip pushing anything onto the parent `must` list.
 */
function buildQueryClause(query: string | undefined): QueryClause | null {
  if (!query) return null;
  const terms = query.trim().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return null;

  const termClauses = terms.map((term) => ({
    bool: {
      should: ALERT_QUERY_FIELDS.map((field) => ({
        wildcard: {
          [field]: {
            value: `*${term.toLowerCase()}*`,
            case_insensitive: true,
          },
        },
      })),
      minimum_should_match: 1,
    },
  }));

  if (termClauses.length === 1) return termClauses[0];
  return { bool: { should: termClauses, minimum_should_match: 1 } };
}
