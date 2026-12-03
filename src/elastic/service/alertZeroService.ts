/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import {
  ACTION_WORKFLOW_IDS,
  ALERT_ZERO_CATEGORIES,
  DISMISS_REASONS,
  agentBuilderLink,
  alertZeroLink,
  isAwaitingDecision,
  normalizeAssignees,
  priorityScore,
  toProposalCard,
  type AlertZeroAvailabilityState,
  type AlertZeroCategory,
  type AlertZeroCategoryFilter,
  type AlertZeroDecisionResult,
  type AlertZeroInvestigation,
  type AlertZeroLinks,
  type AlertZeroListResult,
  type AlertZeroProposalDetail,
  type AlertZeroServiceApi,
  type AlertZeroSpaceOption,
  type AlertZeroStatus,
  type Conversation,
  type ConversationAttachment,
  type DismissReason,
  type EnrichedAlert,
  type ProposalItem,
  type ProposalScope,
  type ProposalWithMetadata,
  type ResolvedUser,
} from "../../shared/alert-zero-types.js";
import { createStderrLogger, type Logger } from "../../shared/logger.js";
import {
  ALERT_ZERO_ENABLED_SETTING as ALERT_ZERO_SETTING,
  MAX_INVESTIGATION_IDS_PER_CALL,
  alertsIndexForSpace,
  type AlertZeroClient,
  type KibanaCapabilities,
  type KibanaSpace,
  type UserProfileSummary,
} from "../client/alertZeroClient.js";
import type { AlertSearchHit } from "../client/casesClient.js";
import { KibanaHttpError } from "../kibana-client/kibana-http-error.js";

const DEFAULT_SPACE = "default";
const PAGE_SIZE = 100;
const MAX_ROWS_PER_CATEGORY = 1000;
const MAX_CONVERSATION_PROPOSALS = 300;
/** Investigations whose impacted entities are looked up for one queue listing. */
const MAX_ENTITY_BACKFILL_CONVERSATIONS = 300;
/** Alerts loaded for one investigation, across every attachment. */
const MAX_ENRICHED_ALERTS = 200;
/** Alerts loaded for one attachment that references its alerts by workflow tag. */
const MAX_TAGGED_ALERTS_PER_ATTACHMENT = 100;
/** Distinct tag sets searched for one investigation. */
const MAX_TAG_SEARCHES = 10;

const ALERT_SOURCE_FIELDS = [
  "kibana.alert.rule.name",
  "kibana.alert.severity",
  "kibana.alert.risk_score",
  "host.name",
  "user.name",
  "@timestamp",
  "kibana.alert.reason",
  "kibana.alert.workflow_status",
] as const;

const PRIVILEGES_REMEDIATION =
  "Grant the API key's role these Kibana feature privileges: AlertZero (Read), " +
  "Proposed Actions (Read; All to approve or decline), Agent Builder (Read) and Agentic Investigations (Read).";

const KIBANA_URL_REMEDIATION =
  "Check the Kibana URL in the cluster configuration, including the base path " +
  "if Kibana is served under one (server.basePath).";

/** First wait before reading a decision back, then between reads. */
const DECISION_POLL_INTERVAL_MS = 750;
/**
 * How long a decision is read back for. Kibana's gate workflow records it a
 * few seconds after the decide route responds (3 to 7 s observed).
 */
const DECISION_POLL_TIMEOUT_MS = 20_000;
/** One read-back request, so a request that hangs can't use up the whole window. */
const DECISION_READ_TIMEOUT_MS = 5_000;
/** Reading the stored `actionInput` before an approval that was sent without one. */
const DECISION_PRE_READ_TIMEOUT_MS = 10_000;
/**
 * Longest an approve or dismiss call may take, start to finish. MCP hosts give
 * up on a tool call after 60 s by default, and would then report a timeout for
 * a decision that was sent. The decide request keeps the client's own timeout
 * (30 s); the read-back gets what is left, at most the window above.
 */
const DECISION_CALL_BUDGET_MS = 50_000;

const SECURITY_SOLUTION_VIEW_REMEDIATION =
  "Use a space with the Security solution view (Stack Management → Spaces), " +
  "or change this space's solution view to Security.";

/** Kibana feature id of Alert Zero, as listed in a space's `disabledFeatures`. */
const ALERT_ZERO_FEATURE_ID = "alertzero";

/** Kibana's names for the solution views Alert Zero is never offered in. */
const SOLUTION_VIEW_LABELS: ReadonlyMap<string, string> = new Map([
  ["es", "Elasticsearch"],
  ["oblt", "Observability"],
  ["vectordb", "Vector Database"],
]);

/**
 * Outcome of the space lookup: `found: false` only for a definite 404;
 * `undefined` when the lookup itself failed, so nothing is known.
 */
type SpaceLookup = { readonly found: true; readonly space: KibanaSpace } | { readonly found: false } | undefined;

/** A solution view no Kibana build offers Alert Zero in (anything but Security or Classic). */
function unsupportedSolution(lookup: SpaceLookup): string | undefined {
  const solution = lookup?.found ? lookup.space.solution : undefined;
  return solution && solution !== "security" && solution !== "classic" ? solution : undefined;
}

function unsupportedSolutionStatus(spaceId: string, fields: StatusFields, solution: string): StatusFields {
  const label = SOLUTION_VIEW_LABELS.get(solution) ?? solution;
  return {
    ...fields,
    state: "space_unsupported",
    reason: `Alert Zero isn't available in space "${spaceId}" because it uses the ${label} solution view.`,
    remediation: SECURITY_SOLUTION_VIEW_REMEDIATION,
  };
}

interface AlertZeroServiceOptions {
  readonly alertZeroClient: AlertZeroClient;
  readonly kibanaUrl: string;
  readonly logger?: Pick<Logger, "warn">;
  /** Wait between reads of a decision that isn't recorded yet. */
  readonly pollIntervalMs?: number;
  /** How long to keep reading before reporting the decision as not recorded yet. */
  readonly pollTimeoutMs?: number;
  readonly sleep?: (ms: number) => Promise<void>;
}

type StatusFields = Pick<AlertZeroStatus, "state" | "reason" | "remediation" | "httpStatus"> & {
  /** The proposal queue still lists although `state` isn't `enabled`. */
  readonly queueListable?: true;
};

/** Rejects with `message` once `ms` have passed, whatever became of the request itself. */
function withTimeout<T>(request: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expiry = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new KibanaHttpError(message)), ms);
  });
  return Promise.race([request, expiry]).finally(() => clearTimeout(timer));
}

function statusOf(err: unknown): number | undefined {
  return err instanceof KibanaHttpError ? err.status : undefined;
}

/** Prefer Kibana's `body.message` over the transport's `Kibana [cluster] <status>: <json>` text. */
function readableError(err: unknown): string {
  if (err instanceof KibanaHttpError && err.body && typeof err.body === "object") {
    const { message } = err.body as { message?: unknown };
    if (typeof message === "string" && message.trim()) return message;
  }
  return err instanceof Error ? err.message : String(err);
}

const ALERT_LOOKUP_DETAIL_MAX = 300;

/**
 * An Elasticsearch failure as the transport reports it:
 * `Elasticsearch [cluster] <status|network>: <response body or cause>`.
 */
function parseEsError(err: unknown): { status: string; type?: string; reason: string } | undefined {
  const match = /^Elasticsearch \[[^\]]*\] (\w+): ([\s\S]*)$/.exec(err instanceof Error ? err.message : String(err));
  if (!match) return undefined;
  const [, status, detail] = match;
  let body: unknown;
  try {
    body = JSON.parse(detail);
  } catch {
    body = detail;
  }
  if (typeof body === "string") return { status, reason: body };
  const error = (body as { error?: unknown } | null)?.error;
  if (typeof error === "string") return { status, reason: error };
  const { type, reason } = (error ?? {}) as { type?: unknown; reason?: unknown };
  return {
    status,
    ...(typeof type === "string" ? { type } : {}),
    // The transport sends `{}` when Elasticsearch gave it nothing to report.
    reason: typeof reason === "string" && reason ? reason : detail === "{}" ? "" : detail,
  };
}

/** Elasticsearch (or Kibana) refused the lookup for lack of privileges, as opposed to failing. */
function isAuthorizationError(err: unknown): boolean {
  if (statusOf(err) === 403) return true;
  const es = parseEsError(err);
  if (!es) return false;
  // A 401 `security_exception` is a rejected key, not a missing privilege.
  return es.status === "403" || (es.type === "security_exception" && es.status !== "401");
}

function tidyDetail(text: string): string {
  return text.replace(/\s+/g, " ").trim().replace(/[.\s]+$/, "");
}

function alertsIndexUnreadable(spaceId: string): string {
  return (
    `The API key can't read the alerts index for space "${spaceId}" (${alertsIndexForSpace(spaceId)}), ` +
    "so the alerts behind this investigation were not loaded. Grant it the read index privilege on that index."
  );
}

/** Why alerts could not be loaded, as one sentence for an analyst. */
function describeAlertsFailure(err: unknown, spaceId: string): string {
  if (isAuthorizationError(err)) return alertsIndexUnreadable(spaceId);
  const es = parseEsError(err);
  let detail: string;
  if (es) {
    // The cause can be empty (a refused connection reports none): no empty parentheses then.
    const reason = tidyDetail(es.reason);
    const what = es.status === "network" ? "Elasticsearch couldn't be reached" : `Elasticsearch answered ${es.status}`;
    detail = reason ? `${what} (${reason})` : what;
  } else {
    detail = tidyDetail(readableError(err)) || "unknown error";
  }
  const bounded = detail.length > ALERT_LOOKUP_DETAIL_MAX ? `${detail.slice(0, ALERT_LOOKUP_DETAIL_MAX)}…` : detail;
  return `The alerts behind this investigation could not be loaded: ${bounded}.`;
}

/** The transport keeps only `err.message`, which is empty for Node's dual-stack `ECONNREFUSED`. */
function networkDetail(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const detail = raw
    .replace(/^Kibana \[[^\]]*\] network: /, "")
    .replace(/^"(.*)"$/, "$1")
    .trim();
  return detail || "no response (connection refused, DNS failure or timeout)";
}

function capabilityFlag(caps: KibanaCapabilities | undefined, feature: string, flag: string): boolean {
  return caps?.[feature]?.[flag] === true;
}

function currentVersionData(attachment: ConversationAttachment): unknown {
  const versions = attachment.versions ?? [];
  const current = versions.find((v) => v.version === attachment.current_version);
  return (current ?? versions[versions.length - 1])?.data;
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/** Reads `a.b.c` from a `_source` stored flat (`"a.b.c"`), nested, or a mix of both. */
function readField(source: unknown, path: string): unknown {
  if (!source || typeof source !== "object") return undefined;
  const obj = source as Record<string, unknown>;
  if (path in obj) return obj[path];
  const parts = path.split(".");
  for (let i = parts.length - 1; i > 0; i--) {
    const head = parts.slice(0, i).join(".");
    if (head in obj) {
      const value = readField(obj[head], parts.slice(i).join("."));
      if (value !== undefined) return value;
    }
  }
  return undefined;
}

function firstString(value: unknown): string | undefined {
  const v = Array.isArray(value) ? value[0] : value;
  return typeof v === "string" ? v : undefined;
}

function firstNumber(value: unknown): number | undefined {
  const v = Array.isArray(value) ? value[0] : value;
  return typeof v === "number" ? v : undefined;
}

function toEnrichedAlert(id: string, hit: AlertSearchHit): EnrichedAlert {
  const src = hit._source ?? {};
  return {
    id,
    index: hit._index,
    ruleName: firstString(readField(src, "kibana.alert.rule.name")),
    severity: firstString(readField(src, "kibana.alert.severity")),
    riskScore: firstNumber(readField(src, "kibana.alert.risk_score")),
    host: firstString(readField(src, "host.name")),
    user: firstString(readField(src, "user.name")),
    timestamp: firstString(readField(src, "@timestamp")),
    reason: firstString(readField(src, "kibana.alert.reason")),
    workflowStatus: firstString(readField(src, "kibana.alert.workflow_status")),
  };
}

function toResolvedUser(profile: UserProfileSummary): ResolvedUser {
  const { username, full_name: fullName, email } = profile.user ?? {};
  return {
    uid: profile.uid,
    ...(username ? { username } : {}),
    ...(fullName ? { fullName } : {}),
    ...(email ? { email } : {}),
  };
}

function timeOf(iso: string | undefined): number {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isNaN(t) ? 0 : t;
}

/**
 * Oldest first. A failed-action clone copies `revision` and `createdAt` from
 * the attempt it re-offers, so ties are broken by following `supersededBy`.
 */
function orderChain(chain: ProposalWithMetadata[]): ProposalWithMetadata[] {
  const sorted = [...chain].sort(
    (a, b) => (a.revision ?? 0) - (b.revision ?? 0) || timeOf(a.createdAt) - timeOf(b.createdAt)
  );
  const ids = new Set(sorted.map((p) => p.id));
  const successorOf = new Map(sorted.filter((p) => p.supersededBy && ids.has(p.supersededBy)).map((p) => [p.id, p.supersededBy!]));
  const hasPredecessor = new Set(successorOf.values());
  const ordered: ProposalWithMetadata[] = [];
  const placed = new Set<string>();
  const byId = new Map(sorted.map((p) => [p.id, p]));
  for (const start of sorted) {
    if (placed.has(start.id) || hasPredecessor.has(start.id)) continue;
    for (let id: string | undefined = start.id; id && !placed.has(id); id = successorOf.get(id)) {
      placed.add(id);
      ordered.push(byId.get(id)!);
    }
  }
  for (const p of sorted) if (!placed.has(p.id)) ordered.push(p);
  return ordered;
}

function zeroCounts(): Record<AlertZeroCategory, number> {
  return { respond: 0, investigate: 0, configure: 0 };
}

/**
 * Business logic for Alert Zero proposals: availability diagnosis, the
 * pending-proposal queue across categories, proposal detail (revision chain,
 * siblings, targeted rule), the investigation behind a proposal, and
 * approve / dismiss with a read-back of the recorded decision.
 */
export class AlertZeroService implements AlertZeroServiceApi {
  readonly kibanaUrl: string;
  private readonly client: AlertZeroClient;
  private readonly logger: Pick<Logger, "warn">;
  private readonly pollIntervalMs: number;
  private readonly pollTimeoutMs: number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(options: AlertZeroServiceOptions) {
    this.client = options.alertZeroClient;
    this.kibanaUrl = options.kibanaUrl.replace(/\/+$/, "");
    this.logger = options.logger ?? createStderrLogger(["alert-zero"]);
    this.pollIntervalMs = Math.max(1, options.pollIntervalMs ?? DECISION_POLL_INTERVAL_MS);
    this.pollTimeoutMs = options.pollTimeoutMs ?? DECISION_POLL_TIMEOUT_MS;
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  async getStatus({ spaceId = DEFAULT_SPACE }: AlertZeroSpaceOption = {}): Promise<AlertZeroStatus> {
    const [capsResult, countResult] = await Promise.allSettled([
      this.client.getCapabilities(spaceId),
      this.client.getInvestigationsCount(spaceId),
    ]);
    const caps = capsResult.status === "fulfilled" ? capsResult.value : undefined;
    const capsHttpStatus = capsResult.status === "rejected" ? statusOf(capsResult.reason) : undefined;
    let fields = this.classify(spaceId, caps, capsHttpStatus, countResult);
    if (fields.httpStatus === 404 && fields.state === "missing_privileges") {
      fields = this.diagnoseHiddenFeature(spaceId, fields, await this.lookupSpace(spaceId));
    } else if (fields.state === "disabled_in_space") {
      const [space, settingOn] = await Promise.all([
        this.lookupSpace(spaceId),
        this.client.getAlertZeroSetting(spaceId).catch(() => undefined),
      ]);
      fields = this.diagnoseGate(spaceId, fields, space, settingOn, caps !== undefined);
    }
    const { queueListable, ...status } = fields;
    return {
      ...status,
      available: status.state === "enabled" || queueListable === true,
      spaceId,
      canRead:
        capabilityFlag(caps, "alertzero", "show") &&
        capabilityFlag(caps, "proposals", "showProposals") &&
        // Investigations are Agent Builder conversations. Unknown (older Kibana) reads as allowed.
        caps?.agentBuilder?.show !== false,
      canDecide: capabilityFlag(caps, "proposals", "decideProposals"),
      ...(countResult.status === "fulfilled" ? { investigationCount: countResult.value.total } : {}),
    };
  }

  /** Fail-soft: a lookup that errors (403, 5xx, network) reads as unknown, never as "not found". */
  private lookupSpace(spaceId: string): Promise<SpaceLookup> {
    return this.client.getSpace(spaceId).then(
      (space): SpaceLookup => (space ? { found: true, space } : { found: false }),
      () => undefined
    );
  }

  /**
   * A 404 while `alertzero.show` is false. The space is read to name the cause
   * when the space itself hides the feature (its solution view, or its feature
   * visibility); otherwise the role and the space remain equally possible.
   */
  private diagnoseHiddenFeature(spaceId: string, fields: StatusFields, space: SpaceLookup): StatusFields {
    const solution = unsupportedSolution(space);
    if (solution) return unsupportedSolutionStatus(spaceId, fields, solution);
    if (space?.found && stringList(space.space.disabledFeatures).includes(ALERT_ZERO_FEATURE_ID)) {
      return {
        ...fields,
        state: "space_unsupported",
        reason: `Alert Zero is hidden in space "${spaceId}" by the space's feature visibility.`,
        remediation:
          "Turn the AlertZero feature back on for this space (Stack Management → Spaces → feature visibility).",
      };
    }
    return fields;
  }

  /**
   * Kibana's gate answers 404 both when the space's Advanced Setting is off
   * and when its solution view is unsupported (and it answers capabilities
   * for unknown spaces), so the space and the setting are read to tell
   * "no such space", "unsupported here" and "turned off here" apart. A cause
   * is only asserted when what was read establishes it.
   */
  private diagnoseGate(
    spaceId: string,
    fields: StatusFields,
    space: SpaceLookup,
    settingOn: boolean | undefined,
    capabilitiesAnswered: boolean
  ): StatusFields {
    // The default space always exists. If it is "not found" and capabilities
    // didn't answer either, nothing here has shown a Kibana API at this URL.
    if (space?.found === false && spaceId === DEFAULT_SPACE && !capabilitiesAnswered) {
      return { ...fields, state: "unreachable", reason: this.noKibanaApiReason(), remediation: KIBANA_URL_REMEDIATION };
    }
    if (space?.found === false && spaceId !== DEFAULT_SPACE) {
      return {
        ...fields,
        state: "space_not_found",
        reason: `Space "${spaceId}" doesn't exist in this Kibana.`,
        remediation: "Check the space id (Stack Management → Spaces), or omit spaceId to use the default space.",
      };
    }
    const unsupported = unsupportedSolution(space);
    if (unsupported) return unsupportedSolutionStatus(spaceId, fields, unsupported);

    // What is left is Security, Classic or no solution view, or an unread space.
    const usesSecurityView = space?.found ? space.space.solution === "security" : undefined;
    if (settingOn === false) {
      return { ...fields, reason: `Alert Zero is turned off in space "${spaceId}".` };
    }
    if (settingOn === undefined) {
      // With a Security solution view the setting is the only cause the gate has left.
      if (usesSecurityView) return { ...fields, reason: `Alert Zero appears to be turned off in space "${spaceId}".` };
      return fields;
    }
    if (usesSecurityView) {
      return {
        ...fields,
        state: "unreachable",
        reason:
          `Kibana answered 404 for Alert Zero in space "${spaceId}" although the ${ALERT_ZERO_SETTING} ` +
          "setting is on and the space uses the Security solution view.",
        remediation: "Check the Kibana server log, and that Kibana finished starting.",
      };
    }
    // The setting is on, so the gate is refusing the space: some Kibana builds
    // accept only the Security solution view, others also Classic or none.
    return {
      ...fields,
      state: "space_unsupported",
      reason:
        usesSecurityView === false
          ? `Alert Zero is turned on in space "${spaceId}" but this Kibana only supports it ` +
            "in spaces that use the Security solution view."
          : `Alert Zero is turned on in space "${spaceId}" but Kibana still answers 404, most likely because ` +
            "this Kibana doesn't support the space's solution view (the space couldn't be read to confirm).",
      remediation: SECURITY_SOLUTION_VIEW_REMEDIATION,
    };
  }

  private noKibanaApiReason(): string {
    return `No Kibana API answered at ${this.kibanaUrl} (404).`;
  }

  /** `capsHttpStatus` is the HTTP status the capabilities call failed with, when it failed with one. */
  private classify(
    spaceId: string,
    caps: KibanaCapabilities | undefined,
    capsHttpStatus: number | undefined,
    countResult: PromiseSettledResult<{ total: number }>
  ): StatusFields {
    const err = countResult.status === "rejected" ? countResult.reason : undefined;
    const httpStatus = statusOf(err);
    const message = err === undefined ? "" : readableError(err);
    const state = (s: AlertZeroAvailabilityState, reason: string, remediation?: string): StatusFields => ({
      state: s,
      reason,
      ...(remediation ? { remediation } : {}),
      ...(httpStatus !== undefined ? { httpStatus } : {}),
    });

    if (err !== undefined && httpStatus === undefined) {
      return state("unreachable", `Couldn't reach Kibana at ${this.kibanaUrl}: ${networkDetail(err)}`);
    }
    // Before any capability check: Kibana answers nothing useful to a key it can't authenticate.
    if (httpStatus === 401) {
      return state(
        "unauthorized",
        `Kibana at ${this.kibanaUrl} rejected the API key: it is invalid, expired or was deleted.`,
        "Create a new API key (Stack Management → API keys) and update the server's cluster configuration, " +
          "then restart the MCP server. A key also stops working when the cluster's data is recreated."
      );
    }
    // Kibana answers `/api/core/capabilities` in every space, even one that
    // doesn't exist. A 404 from it as well as from Alert Zero means the URL
    // isn't the root of Kibana's API: typically a missing base path.
    if (httpStatus === 404 && capsHttpStatus === 404) {
      return state("unreachable", this.noKibanaApiReason(), KIBANA_URL_REMEDIATION);
    }
    if (caps && !("alertzero" in caps)) {
      return state(
        "plugin_disabled",
        "Alert Zero isn't installed or is switched off for this Kibana.",
        "Alert Zero is on by default in current Kibana, so check that xpack.alertzero.enabled, " +
          "xpack.proposals.enabled and xpack.agenticInvestigations.enabled are not set to false in kibana.yml " +
          "(older builds need them set to true), then restart Kibana. " +
          "Serverless projects need the Security Complete tier."
      );
    }
    if (countResult.status === "fulfilled") {
      if (caps && !capabilityFlag(caps, "proposals", "showProposals")) {
        return state(
          "missing_privileges",
          `The API key can use Alert Zero in space "${spaceId}" but can't read its proposals.`,
          PRIVILEGES_REMEDIATION
        );
      }
      // Investigations are Agent Builder conversations. Only a capability
      // Kibana reports as off is acted on: older Kibana doesn't report it.
      if (caps?.agentBuilder?.show === false) {
        return {
          ...state(
            "missing_privileges",
            // The capability is also off when the space hides the feature, while the API still answers.
            "The API key may not be able to read the investigations behind Alert Zero proposals: " +
              `Agent Builder isn't visible to it in space "${spaceId}" ` +
              "(its role lacks Agent Builder (Read), or the space hides the feature).",
            PRIVILEGES_REMEDIATION
          ),
          queueListable: true,
        };
      }
      return state("enabled", "Alert Zero is enabled.");
    }
    if (httpStatus === 404) {
      if (caps?.alertzero?.show === false) {
        // The capability is off and the gate answered 404, so two things are true
        // at once: this key is not shown Alert Zero in the space (no privilege
        // there, or the space hides the feature), and the gate itself is closed.
        // Which one the user has to fix first can't be told from here, so the
        // reason names both. Refined by `diagnoseHiddenFeature`.
        return state(
          "missing_privileges",
          `The API key can't see Alert Zero in space "${spaceId}": its role has no AlertZero privilege ` +
            "in this space, or the feature is hidden there.",
          `${PRIVILEGES_REMEDIATION} If the role already has them, check the space's solution view ` +
            "and feature visibility (Stack Management → Spaces)."
        );
      }
      // The gate's two causes, undecided. Refined by `diagnoseGate`.
      return state(
        "disabled_in_space",
        `Alert Zero isn't available in space "${spaceId}": the ${ALERT_ZERO_SETTING} setting is off, ` +
          "or this Kibana doesn't support the space's solution view.",
        `Enable the "${ALERT_ZERO_SETTING}" Advanced Setting ` +
          `(Stack Management → Advanced Settings) in space "${spaceId}". ` +
          "If the setting is already on, the space needs the Security solution view " +
          "(newer Kibana also accepts Classic)."
      );
    }
    if (httpStatus === 403) {
      if (/Security Complete/i.test(message)) {
        return state(
          "serverless_tier",
          "Alert Zero requires the Security Complete subscription.",
          "Upgrade this Serverless project to the Security Complete tier."
        );
      }
      if (/Enterprise license/i.test(message)) {
        return state(
          "license",
          "Alert Zero requires an active Enterprise license.",
          "Upgrade to an Enterprise license or start a trial (Stack Management → License Management)."
        );
      }
      return state(
        "missing_privileges",
        `The API key isn't allowed to use Alert Zero: ${message}`,
        PRIVILEGES_REMEDIATION
      );
    }
    // Only the gate's own 503; a proxy's, or Kibana's while it starts, says nothing about dependencies.
    if (httpStatus === 503 && /dependencies are unavailable/i.test(message)) {
      return state(
        "dependencies_unavailable",
        "Alert Zero is enabled but its dependencies are unavailable.",
        "A required plugin (agentBuilder, proposals, agenticInvestigations) or Kibana service accounts " +
          "(xpack.security.serviceAccounts.enabled) is disabled; re-enable it and restart Kibana."
      );
    }
    return state("unreachable", `Kibana returned an error checking Alert Zero at ${this.kibanaUrl}: ${message}`);
  }

  async listOpenProposals({
    spaceId = DEFAULT_SPACE,
    scope = "all",
    category = "all",
  }: AlertZeroSpaceOption & {
    readonly scope?: ProposalScope;
    readonly category?: AlertZeroCategoryFilter;
  } = {}): Promise<AlertZeroListResult> {
    const status = await this.getStatus({ spaceId });
    const base = { status, spaceId, kibanaUrl: this.kibanaUrl, scope, category };
    if (!status.available) {
      return {
        ...base,
        totalAwaitingDecision: 0,
        countsByCategory: zeroCounts(),
        proposals: [],
        truncated: false,
      };
    }

    const [pages, currentUser] = await Promise.all([
      Promise.all(ALERT_ZERO_CATEGORIES.map((c) => this.fetchCategory(c, spaceId))),
      this.fetchCurrentUser(spaceId),
    ]);

    // Kibana's category rows (and `total`) include proposals that are already
    // executing; only the ones still awaiting a decision are listed and counted.
    const countsByCategory = zeroCounts();
    const seen = new Set<string>();
    const awaitingRows: { item: ProposalItem; category: AlertZeroCategory }[] = [];
    let truncated = false;
    pages.forEach((page, i) => {
      const cat = ALERT_ZERO_CATEGORIES[i];
      const awaiting = page.rows.filter((r) => isAwaitingDecision(r) && !seen.has(r.id));
      for (const item of awaiting) {
        seen.add(item.id);
        awaitingRows.push({ item, category: cat });
      }
      truncated ||= page.truncated;
      // Past the row cap the unread rows can't be told apart, so they are all
      // assumed to await a decision: an upper bound, which `truncated` flags.
      countsByCategory[cat] = page.truncated
        ? Math.max(awaiting.length, page.total - (page.rows.length - awaiting.length))
        : awaiting.length;
    });

    const [entityIdsByConversation, users] = await Promise.all([
      this.fetchEntityIds(awaitingRows.map((r) => r.item), spaceId),
      this.resolveUsers(
        [...new Set(awaitingRows.flatMap((r) => normalizeAssignees(r.item.conversationAssignees)))],
        spaceId
      ),
    ]);
    const rows = awaitingRows.map(({ item, category: cat }) => {
      const entityIds = item.entityIds ?? entityIdsByConversation.get(item.conversationId);
      return {
        category: cat,
        item: {
          ...item,
          conversationAssignees: normalizeAssignees(item.conversationAssignees),
          ...(entityIds ? { entityIds } : {}),
        },
      };
    });

    const cards = rows
      .map(({ item, category: cat }) => ({
        cat,
        card: toProposalCard(item, {
          assignees: item.conversationAssignees.map((uid) => users.get(uid) ?? { uid }),
          currentUserUid: currentUser?.uid,
        }),
      }))
      .filter(({ cat, card }) => {
        if (category !== "all" && cat !== category) return false;
        if (scope === "mine") return card.assignedToMe;
        if (scope === "unassigned") return card.assignees.length === 0;
        return true;
      })
      .map(({ card }) => card)
      .sort((a, b) => b.priorityScore - a.priorityScore || timeOf(b.createdAt) - timeOf(a.createdAt));

    const notices = [
      // The queue lists, but something the user will run into is missing.
      ...(status.state !== "enabled" ? [status.reason] : []),
      ...(!currentUser && scope === "mine"
        ? [
            "Couldn't identify the current user (the API key owner may not have a Kibana user profile), " +
              "so no proposal can be matched as assigned to you.",
          ]
        : []),
    ];

    return {
      ...base,
      ...(currentUser ? { currentUser } : {}),
      ...(notices.length > 0 ? { notice: notices.join(" ") } : {}),
      totalAwaitingDecision: Object.values(countsByCategory).reduce((sum, n) => sum + n, 0),
      countsByCategory,
      proposals: cards,
      truncated,
    };
  }

  private async fetchCategory(
    category: AlertZeroCategory,
    spaceId: string
  ): Promise<{ rows: ProposalItem[]; total: number; truncated: boolean }> {
    const rows: ProposalItem[] = [];
    let from = 0;
    let total = 0;
    do {
      const page = await this.client.getProposalsByCategory(category, { size: PAGE_SIZE, from }, spaceId);
      total = page.total;
      rows.push(...page.proposals);
      if (page.proposals.length === 0) break;
      from += PAGE_SIZE;
    } while (from < total && rows.length < MAX_ROWS_PER_CATEGORY);
    const capped = rows.slice(0, MAX_ROWS_PER_CATEGORY);
    return { rows: capped, total, truncated: total > capped.length && rows.length >= MAX_ROWS_PER_CATEGORY };
  }

  /**
   * Conversation id → impacted entity ids, for rows Kibana returned without
   * `entityIds`. Best effort: the highest-priority investigations first, up to
   * {@link MAX_ENTITY_BACKFILL_CONVERSATIONS}; a failed lookup (e.g. a key
   * without Agentic Investigations read) leaves its conversations out.
   */
  private async fetchEntityIds(items: readonly ProposalItem[], spaceId: string): Promise<Map<string, string[]>> {
    const entityIds = new Map<string, string[]>();
    const conversationIds = [
      ...new Set(
        items
          .filter((item) => item.entityIds === undefined)
          .sort((a, b) => priorityScore(b.impact, b.confidence) - priorityScore(a.impact, a.confidence))
          .map((item) => item.conversationId)
      ),
    ].slice(0, MAX_ENTITY_BACKFILL_CONVERSATIONS);
    if (conversationIds.length === 0) return entityIds;

    const chunks: string[][] = [];
    for (let i = 0; i < conversationIds.length; i += MAX_INVESTIGATION_IDS_PER_CALL) {
      chunks.push(conversationIds.slice(i, i + MAX_INVESTIGATION_IDS_PER_CALL));
    }
    const settled = await Promise.allSettled(chunks.map((chunk) => this.client.listInvestigations(chunk, spaceId)));
    for (const result of settled) {
      if (result.status === "rejected" || !Array.isArray(result.value?.results)) continue;
      for (const investigation of result.value.results) {
        const entities = investigation?.impact?.entities;
        if (typeof investigation?.id !== "string" || !Array.isArray(entities)) continue;
        entityIds.set(
          investigation.id,
          entities.map((e) => e?.id).filter((id): id is string => typeof id === "string")
        );
      }
    }
    const failed = settled.find((r): r is PromiseRejectedResult => r.status === "rejected");
    if (failed) {
      this.logger.warn(
        `Alert Zero: couldn't load the impacted entities of ${conversationIds.length} investigation(s): ${readableError(failed.reason)}`
      );
    }
    return entityIds;
  }

  private async fetchCurrentUser(spaceId: string): Promise<ResolvedUser | undefined> {
    try {
      const profile = await this.client.getCurrentUserProfile(spaceId);
      return profile?.uid ? toResolvedUser(profile) : undefined;
    } catch (e) {
      this.logger.warn(`Alert Zero: couldn't load the current user profile: ${readableError(e)}`);
      return undefined;
    }
  }

  private async resolveUsers(uids: readonly string[], spaceId: string): Promise<Map<string, ResolvedUser>> {
    const users = new Map<string, ResolvedUser>();
    if (uids.length === 0) return users;
    try {
      const profiles = await this.client.bulkGetUserProfiles(uids, spaceId);
      for (const profile of profiles ?? []) {
        if (profile?.uid) users.set(profile.uid, toResolvedUser(profile));
      }
    } catch (e) {
      this.logger.warn(`Alert Zero: couldn't resolve ${uids.length} assignee profile(s): ${readableError(e)}`);
    }
    return users;
  }

  getProposal({
    proposalId,
    spaceId = DEFAULT_SPACE,
  }: AlertZeroSpaceOption & { readonly proposalId: string }): Promise<ProposalWithMetadata> {
    return this.client.getProposal(proposalId, spaceId);
  }

  async getProposalDetail({
    proposalId,
    spaceId = DEFAULT_SPACE,
  }: AlertZeroSpaceOption & { readonly proposalId: string }): Promise<AlertZeroProposalDetail> {
    const proposal = await this.client.getProposal(proposalId, spaceId);
    const [related, conversation, caps, ruleContext] = await Promise.all([
      this.fetchConversationProposals(proposal.conversationId, spaceId),
      this.client.getConversation(proposal.conversationId, spaceId).catch((e: unknown) => {
        this.logger.warn(`Alert Zero: couldn't load conversation ${proposal.conversationId}: ${readableError(e)}`);
        return undefined;
      }),
      this.client.getCapabilities(spaceId).catch(() => undefined),
      this.fetchRuleContext(proposal, spaceId),
    ]);

    const merged: AlertZeroProposalDetail["proposal"] = conversation
      ? { ...proposal, ...this.listOnlyFields(conversation) }
      : proposal;

    const byId = new Map<string, ProposalWithMetadata>(related.map((p) => [p.id, p]));
    byId.set(proposal.id, proposal);
    const root = proposal.rootProposalId ?? proposal.id;
    const inChain = (p: ProposalWithMetadata): boolean => p.rootProposalId === root || p.id === root;
    const all = [...byId.values()];
    const revisionChain = orderChain(all.filter(inChain));
    const siblings = all.filter((p) => !inChain(p));

    return {
      proposal: merged,
      revisionChain,
      siblings,
      ...(ruleContext ? { ruleContext } : {}),
      links: this.links(spaceId, proposal.conversationId, conversation?.agent_id),
      kibanaUrl: this.kibanaUrl,
      spaceId,
      canDecide: capabilityFlag(caps, "proposals", "decideProposals"),
    };
  }

  private listOnlyFields(conversation: Conversation): Partial<ProposalItem> {
    const impact = (conversation.attachments ?? []).find((a) => a.type === "investigation_impact");
    const entities = impact ? (currentVersionData(impact) as { entities?: unknown } | undefined)?.entities : undefined;
    const entityIds = Array.isArray(entities)
      ? entities.map((e) => (e as { id?: unknown })?.id).filter((id): id is string => typeof id === "string")
      : undefined;
    return {
      conversationTitle: conversation.title,
      conversationAgentId: conversation.agent_id,
      conversationAssignees: normalizeAssignees(conversation.metadata?.assignees),
      ...(entityIds ? { entityIds } : {}),
    };
  }

  private async fetchConversationProposals(
    conversationId: string,
    spaceId: string
  ): Promise<ProposalWithMetadata[]> {
    const rows: ProposalWithMetadata[] = [];
    try {
      let from = 0;
      let total = 0;
      do {
        const page = await this.client.listProposalsByConversation(conversationId, { size: PAGE_SIZE, from }, spaceId);
        total = page.total;
        rows.push(...page.proposals);
        if (page.proposals.length === 0) break;
        from += PAGE_SIZE;
      } while (from < total && rows.length < MAX_CONVERSATION_PROPOSALS);
    } catch (e) {
      this.logger.warn(`Alert Zero: couldn't list proposals for conversation ${conversationId}: ${readableError(e)}`);
    }
    return rows.slice(0, MAX_CONVERSATION_PROPOSALS);
  }

  private async fetchRuleContext(
    proposal: ProposalWithMetadata,
    spaceId: string
  ): Promise<AlertZeroProposalDetail["ruleContext"]> {
    const input = proposal.actionInput ?? {};
    let ruleRef: unknown;
    let bySignatureId = false;
    switch (proposal.actionWorkflowId) {
      case ACTION_WORKFLOW_IDS.editRule:
      case ACTION_WORKFLOW_IDS.enableRule:
        ruleRef = input.id;
        break;
      case ACTION_WORKFLOW_IDS.addRuleException:
        // `rule_id` here is the rule's saved-object id, not its signature id.
        ruleRef = input.rule_id;
        break;
      case ACTION_WORKFLOW_IDS.installPrebuiltRule:
        ruleRef = input.rule_id;
        bySignatureId = true;
        break;
      default:
        return undefined;
    }
    if (typeof ruleRef !== "string" || !ruleRef) {
      return { error: "The proposal's actionInput doesn't name a rule." };
    }
    try {
      const current = bySignatureId
        ? await this.client.getRuleByRuleId(ruleRef, spaceId)
        : await this.client.getRuleById(ruleRef, spaceId);
      return { current };
    } catch (e) {
      if (bySignatureId && statusOf(e) === 404) return { error: "Not installed yet" };
      return { error: readableError(e) };
    }
  }

  async getInvestigation({
    conversationId,
    spaceId = DEFAULT_SPACE,
  }: AlertZeroSpaceOption & { readonly conversationId: string }): Promise<AlertZeroInvestigation> {
    const [raw, allAttachments] = await Promise.all([
      this.client.getConversation(conversationId, spaceId),
      this.client
        .getConversationAttachments(conversationId, spaceId)
        .then((r) => (Array.isArray(r?.results) ? r.results : undefined))
        .catch((e: unknown) => {
          this.logger.warn(`Alert Zero: couldn't list attachments for conversation ${conversationId}: ${readableError(e)}`);
          return undefined;
        }),
    ]);
    const conversation: Conversation = {
      ...raw,
      rounds: raw.rounds ?? [],
      events: raw.events ?? [],
      attachments: allAttachments ?? raw.attachments ?? [],
    };

    const assigneeUids = normalizeAssignees(conversation.metadata?.assignees);
    const [users, enriched] = await Promise.all([
      this.resolveUsers(assigneeUids, spaceId),
      this.enrichAlerts(conversation.attachments, spaceId),
    ]);

    return {
      conversation,
      assignees: assigneeUids.map((uid) => users.get(uid) ?? { uid }),
      alerts: enriched.alerts,
      ...(Object.keys(enriched.attachmentAlertIds).length > 0
        ? { attachmentAlertIds: enriched.attachmentAlertIds, attachmentAlertTotals: enriched.attachmentAlertTotals }
        : {}),
      ...(enriched.truncated ? { alertsTruncated: true } : {}),
      ...(enriched.error ? { alertsError: enriched.error } : {}),
      links: this.links(spaceId, conversationId, conversation.agent_id),
    };
  }

  /**
   * Loads the alerts behind `security.alerts` and `security.attack_discovery`
   * attachments: the ones listed by id first, then the ones a `security.alerts`
   * attachment references by workflow tag, within one overall budget of
   * {@link MAX_ENRICHED_ALERTS}. Each lookup is fail-soft: a failed one loads
   * nothing and is reported in `error`, so "not loaded" isn't read as "none".
   *
   * A tag-referenced attachment whose search succeeded gets an entry in both
   * `attachmentAlertIds` (the alerts loaded, possibly none once the budget is
   * spent) and `attachmentAlertTotals` (every alert its tags match). One whose
   * search failed gets an entry in neither.
   *
   * The searches answer "no hits", not an error, for an index the API key may
   * not read. So when no lookup failed but a listed alert wasn't found or a
   * tag matched nothing, the key's privilege on the space's alerts index is
   * checked once: without it, that is reported in `error` and the tag
   * attachments that matched nothing lose their entries (as they do when a
   * lookup was refused outright).
   */
  private async enrichAlerts(
    attachments: readonly ConversationAttachment[],
    spaceId: string
  ): Promise<{
    alerts: Record<string, EnrichedAlert>;
    attachmentAlertIds: Record<string, string[]>;
    attachmentAlertTotals: Record<string, number>;
    truncated: boolean;
    /** One sentence on why a lookup failed; a missing privilege is preferred over other failures. */
    error?: string;
  }> {
    const listedIds = new Set<string>();
    // One search per distinct tag set, shared by every attachment that has it.
    const searches = new Map<string, { tags: string[]; attachmentIds: string[] }>();
    for (const a of attachments) {
      const data = currentVersionData(a) as Record<string, unknown> | undefined;
      if (a.type === "security.alerts") {
        for (const id of stringList(data?.alertIds)) listedIds.add(id);
        const tags = [...new Set(stringList(data?.tags).filter(Boolean))];
        if (tags.length === 0) continue;
        const key = JSON.stringify([...tags].sort());
        const search = searches.get(key) ?? { tags, attachmentIds: [] };
        search.attachmentIds.push(a.id);
        searches.set(key, search);
      } else if (a.type === "security.attack_discovery") {
        for (const id of stringList(data?.alert_ids)) listedIds.add(id);
      }
    }
    const ids = [...listedIds].slice(0, MAX_ENRICHED_ALERTS);
    // Attachments whose tag set falls past the search cap are left unresolved.
    const run = [...searches.values()].slice(0, MAX_TAG_SEARCHES);
    let truncated = listedIds.size > ids.length || searches.size > run.length;

    const failures: unknown[] = [];
    const byId = await this.fetchAlertsByIds(ids);
    const { alerts } = byId;
    if ("failure" in byId) failures.push(byId.failure);

    // The searches run together, so each may ask for all that is left of the
    // budget; what they return is then admitted in attachment order until it
    // is spent. With nothing left a search still runs (`size: 0`) for its total.
    const size = Math.max(
      0,
      Math.min(MAX_TAGGED_ALERTS_PER_ATTACHMENT, MAX_ENRICHED_ALERTS - Object.keys(alerts).length)
    );
    const settled = await Promise.allSettled(
      run.map(({ tags }) => this.client.searchAlertsByTags(tags, ALERT_SOURCE_FIELDS, size))
    );

    const attachmentAlertIds: Record<string, string[]> = {};
    const attachmentAlertTotals: Record<string, number> = {};
    let loaded = Object.keys(alerts).length;
    settled.forEach((result, i) => {
      const { tags, attachmentIds } = run[i];
      if (result.status === "rejected") {
        this.logger.warn(`Alert Zero: couldn't load the alerts tagged ${tags.join(", ")}: ${readableError(result.reason)}`);
        failures.push(result.reason);
        return;
      }
      const hits = Array.isArray(result.value?.hits) ? result.value.hits : [];
      const admitted: string[] = [];
      for (const hit of hits) {
        if (!alerts[hit._id]) {
          if (loaded >= MAX_ENRICHED_ALERTS) continue;
          alerts[hit._id] = toEnrichedAlert(hit._id, hit);
          loaded++;
        }
        admitted.push(hit._id);
      }
      const total = Math.max(typeof result.value?.total === "number" ? result.value.total : 0, hits.length);
      truncated ||= total > admitted.length;
      for (const attachmentId of attachmentIds) {
        attachmentAlertIds[attachmentId] = [...admitted];
        attachmentAlertTotals[attachmentId] = total;
      }
    });
    let error: string | undefined;
    let unreadable = false;
    if (failures.length > 0) {
      const refused = failures.find(isAuthorizationError);
      error = describeAlertsFailure(refused ?? failures[0], spaceId);
      unreadable = refused !== undefined;
    } else {
      const short = ids.some((id) => !alerts[id]) || Object.values(attachmentAlertTotals).some((total) => total === 0);
      unreadable = short && (await this.cannotReadAlertsIndex(spaceId));
      if (unreadable) error = alertsIndexUnreadable(spaceId);
    }
    if (unreadable) {
      // "No alerts carry this tag" isn't known: the search couldn't see the index.
      for (const [attachmentId, total] of Object.entries(attachmentAlertTotals)) {
        if (total > 0) continue;
        delete attachmentAlertIds[attachmentId];
        delete attachmentAlertTotals[attachmentId];
      }
    }
    return { alerts, attachmentAlertIds, attachmentAlertTotals, truncated, ...(error ? { error } : {}) };
  }

  /** True only on a definite answer; a check that fails or answers something else settles nothing. */
  private async cannotReadAlertsIndex(spaceId: string): Promise<boolean> {
    try {
      const canRead = await this.client.canReadAlertsIndex(spaceId);
      if (canRead === undefined) {
        this.logger.warn(
          `Alert Zero: Elasticsearch didn't say whether the API key can read ${alertsIndexForSpace(spaceId)}`
        );
      }
      return canRead === false;
    } catch (e) {
      this.logger.warn(
        `Alert Zero: couldn't check the API key's privileges on ${alertsIndexForSpace(spaceId)}: ${readableError(e)}`
      );
      return false;
    }
  }

  /**
   * Attachment alert ids are ES `_id`s (`<hash>:<rule execution uuid>` for
   * Defend-derived alerts). The pre-colon form is queried too so ids recorded
   * either way still resolve; hits are keyed back to the attachment's id.
   * A failed search loads nothing and is returned as `failure`.
   */
  private async fetchAlertsByIds(
    ids: readonly string[]
  ): Promise<{ alerts: Record<string, EnrichedAlert>; failure?: unknown }> {
    if (ids.length === 0) return { alerts: {} };

    const byQueryId = new Map<string, string[]>();
    const addAlias = (queryId: string, original: string): void => {
      const list = byQueryId.get(queryId) ?? [];
      if (!list.includes(original)) list.push(original);
      byQueryId.set(queryId, list);
    };
    for (const id of ids) {
      addAlias(id, id);
      const colon = id.indexOf(":");
      if (colon > 0) addAlias(id.slice(0, colon), id);
    }

    const alerts: Record<string, EnrichedAlert> = {};
    try {
      const hits = await this.client.searchAlertsByIds([...byQueryId.keys()], ALERT_SOURCE_FIELDS);
      for (const hit of hits) {
        const exact = ids.includes(hit._id);
        const targets = exact ? [hit._id] : (byQueryId.get(hit._id) ?? []);
        for (const id of targets) {
          if (alerts[id] && !exact) continue;
          alerts[id] = toEnrichedAlert(id, hit);
        }
      }
    } catch (e) {
      this.logger.warn(`Alert Zero: couldn't enrich ${ids.length} alert(s): ${readableError(e)}`);
      return { alerts: {}, failure: e };
    }
    return { alerts };
  }

  private links(spaceId: string, conversationId: string, agentId?: string): AlertZeroLinks {
    return {
      alertZero: alertZeroLink(this.kibanaUrl, spaceId, conversationId),
      agentBuilder: agentBuilderLink(this.kibanaUrl, spaceId, conversationId, agentId),
    };
  }

  async approveProposal({
    proposalId,
    actionInput,
    rationale,
    spaceId = DEFAULT_SPACE,
  }: AlertZeroSpaceOption & {
    readonly proposalId: string;
    readonly actionInput?: Record<string, unknown>;
    readonly rationale?: string;
  }): Promise<AlertZeroDecisionResult> {
    const startedAt = Date.now();
    let response: ProposalWithMetadata | undefined;
    try {
      // The server rejects an approval (409) unless `actionInput` deep-equals the stored one.
      const input =
        actionInput ??
        (
          await this.readProposal(
            proposalId,
            spaceId,
            DECISION_PRE_READ_TIMEOUT_MS,
            `Kibana didn't answer within ${DECISION_PRE_READ_TIMEOUT_MS / 1000} s when reading the proposal, ` +
              "so the approval was not sent."
          )
        ).actionInput;
      response = await this.client.approveProposal(
        proposalId,
        { ...(input !== undefined ? { actionInput: input } : {}), ...(rationale ? { rationale } : {}) },
        spaceId
      );
    } catch (e) {
      return this.decisionError(e);
    }
    return this.confirmDecision(proposalId, spaceId, response, startedAt);
  }

  async dismissProposal({
    proposalId,
    dismissReason,
    rationale,
    spaceId = DEFAULT_SPACE,
  }: AlertZeroSpaceOption & {
    readonly proposalId: string;
    readonly dismissReason: DismissReason;
    readonly rationale?: string;
  }): Promise<AlertZeroDecisionResult> {
    if (!(DISMISS_REASONS as readonly string[]).includes(dismissReason)) {
      return {
        ok: false,
        decisionRecorded: false,
        error: `Unknown dismiss reason "${String(dismissReason)}". Use one of: ${DISMISS_REASONS.join(", ")}.`,
      };
    }
    if (dismissReason === "other" && !rationale?.trim()) {
      return {
        ok: false,
        decisionRecorded: false,
        error: 'A rationale is required when the dismiss reason is "other".',
      };
    }
    const startedAt = Date.now();
    let response: ProposalWithMetadata | undefined;
    try {
      response = await this.client.dismissProposal(
        proposalId,
        { dismissReason, ...(rationale ? { rationale } : {}) },
        spaceId
      );
    } catch (e) {
      return this.decisionError(e);
    }
    return this.confirmDecision(proposalId, spaceId, response, startedAt);
  }

  /**
   * Reads a proposal on the decide path, where time is bounded: the request is
   * given `timeoutMs`, and isn't waited on any longer even if it ignores that.
   */
  private readProposal(
    proposalId: string,
    spaceId: string,
    timeoutMs: number,
    timeoutMessage: string
  ): Promise<ProposalWithMetadata> {
    return withTimeout(this.client.getProposal(proposalId, spaceId, { timeoutMs }), timeoutMs, timeoutMessage);
  }

  /** Kibana's refusal (e.g. a 409 for a proposal past its deadline or already being decided), with its message. */
  private decisionError(e: unknown): AlertZeroDecisionResult {
    if (!(e instanceof KibanaHttpError)) throw e;
    return {
      ok: false,
      decisionRecorded: false,
      error: readableError(e),
      ...(e.status !== undefined ? { httpStatus: e.status } : {}),
    };
  }

  /**
   * A gateless proposal (`gate: "none"`) is decided in the decide route's
   * response. A gated one responds before its gate workflow writes
   * `decision`, so it is read back: at once, then every `pollIntervalMs`
   * until the decision shows or `pollTimeoutMs` has passed. Only then is the
   * decision reported as not recorded yet.
   *
   * The window also ends {@link DECISION_CALL_BUDGET_MS} after the decide call
   * started (`startedAt`), and no read is waited on past the end of the window.
   */
  private async confirmDecision(
    proposalId: string,
    spaceId: string,
    response: ProposalWithMetadata | undefined,
    startedAt: number
  ): Promise<AlertZeroDecisionResult> {
    if (response?.decision) return { ok: true, decisionRecorded: true, proposal: response };
    const deadline = Math.min(Date.now() + this.pollTimeoutMs, startedAt + DECISION_CALL_BUDGET_MS);
    // Bounds the loop on its own, whatever the clock does.
    const maxReads = Math.floor(this.pollTimeoutMs / this.pollIntervalMs) + 1;
    let last: ProposalWithMetadata | undefined;
    for (let read = 0; read < maxReads; read++) {
      if (read > 0) {
        // Slow reads count against the window too: no wait that would end past it.
        if (Date.now() + this.pollIntervalMs > deadline) break;
        await this.sleep(this.pollIntervalMs);
      }
      const left = deadline - Date.now();
      if (left <= 0) break;
      const timeoutMs = Math.min(DECISION_READ_TIMEOUT_MS, left);
      try {
        last = await this.readProposal(
          proposalId,
          spaceId,
          timeoutMs,
          `Kibana didn't answer within ${timeoutMs} ms when reading the proposal back.`
        );
      } catch (e) {
        this.logger.warn(`Alert Zero: couldn't read back proposal ${proposalId}: ${readableError(e)}`);
        continue;
      }
      if (last.decision) return { ok: true, decisionRecorded: true, proposal: last };
    }
    return { ok: true, decisionRecorded: false, ...(last ? { proposal: last } : {}) };
  }
}
