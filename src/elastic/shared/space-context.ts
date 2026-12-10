/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { DEFAULT_SPACE_ID } from "../../shared/spaces.js";
import { pathSegment } from "./path-segment.js";

/**
 * Kibana space for the tool call in progress. Tool handlers run inside
 * `runInSpace`, so clients and services can read the space without it being
 * threaded through every signature. Outside a tool call (startup, telemetry)
 * the default space applies.
 */
const storage = new AsyncLocalStorage<string>();

export function runInSpace<T>(spaceId: string, fn: () => T): T {
  return storage.run(spaceId, fn);
}

export function currentSpaceId(): string {
  return storage.getStore() ?? DEFAULT_SPACE_ID;
}

/** Prefix a Kibana path with `/s/<space>`; the default space has no prefix. */
export function kibanaSpacePath(path: string, spaceId: string = currentSpaceId()): string {
  return spaceId === DEFAULT_SPACE_ID ? path : `/s/${pathSegment(spaceId)}${path}`;
}

/** Params for reads on a space index Kibana may not have created yet. */
export const MISSING_INDEX_IS_EMPTY: { params: Record<string, string> } = {
  params: { ignore_unavailable: "true", allow_no_indices: "true" },
};

/**
 * A request Elasticsearch refused because the space index doesn't exist: for
 * a write, the space holds nothing to change.
 */
export function isMissingIndexError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /^Elasticsearch \[[^\]]*\] 404: /.test(message) && message.includes("index_not_found_exception");
}

const FAILURE_REASON_MAX = 200;

/**
 * Why an Elasticsearch request failed, short and plain enough for a tool
 * result: the status and Elasticsearch's own reason, never a whole response body.
 */
export function describeEsFailure(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  const match = /^Elasticsearch \[[^\]]*\] (\w+): ([\s\S]*)$/.exec(message);
  let what = "";
  let reason = message;
  if (match) {
    const [, status, detail] = match;
    what = status === "network" ? "Elasticsearch couldn't be reached" : `Elasticsearch answered ${status}`;
    try {
      const body: unknown = JSON.parse(detail);
      const error = typeof body === "string" ? body : (body as { error?: unknown } | null)?.error;
      const text = typeof error === "string" ? error : (error as { reason?: unknown } | undefined)?.reason;
      reason = typeof text === "string" ? text : "";
    } catch {
      reason = detail;
    }
  }
  reason = reason.replace(/\s+/g, " ").trim().replace(/[.\s]+$/, "");
  // A proxy answers with a page of HTML, which says nothing a person can use.
  if (/<[a-z!/][^>]*>/i.test(reason)) reason = "";
  if (reason.length > FAILURE_REASON_MAX) reason = `${reason.slice(0, FAILURE_REASON_MAX)}…`;
  if (!what) return reason || "unknown error";
  return reason ? `${what} (${reason})` : what;
}

/**
 * Outcome of a write addressed by document id in the call's space. An id that
 * lives in another space matches nothing here, which Elasticsearch reports as
 * a successful update of zero documents.
 */
export interface ByIdWriteResult {
  /** Documents changed, as reported by Elasticsearch. */
  readonly updated: number;
  /** Requested ids that match no document in the space. Set only when fewer documents changed than were asked for, and it is known which. */
  readonly notFound?: readonly string[];
  /**
   * Why the rest could not be updated, when part of the write failed for a
   * reason other than the ids not being there. `notFound` is then left unset:
   * an id that wasn't updated may well exist.
   */
  readonly failure?: string;
}

/** Security Solution indices, which Kibana suffixes with the space ID. */
export const spaceIndices = {
  alerts: (spaceId: string = currentSpaceId()): string =>
    `.alerts-security.alerts-${spaceId}`,
  attackDiscovery: (spaceId: string = currentSpaceId()): string =>
    `.alerts-security.attack.discovery.alerts-${spaceId}`,
  adhocAttackDiscovery: (spaceId: string = currentSpaceId()): string =>
    `.adhoc.alerts-security.attack.discovery.alerts-${spaceId}`,
  riskScoreLatest: (spaceId: string = currentSpaceId()): string =>
    `risk-score.risk-score-latest-${spaceId}`,
};
