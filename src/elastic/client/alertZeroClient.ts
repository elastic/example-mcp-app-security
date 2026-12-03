/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import {
  spacePrefix,
  type AlertZeroCategory,
  type Conversation,
  type ConversationAttachment,
  type DismissReason,
  type InvestigationMetadata,
  type ProposalItem,
  type ProposalWithMetadata,
} from "../../shared/alert-zero-types.js";
import type { EsClient } from "../es-client/index.js";
import type { KibanaClient } from "../kibana-client/index.js";
import { KibanaHttpError } from "../kibana-client/kibana-http-error.js";
import { pathSegment } from "../shared/path-segment.js";
import type { AlertSearchHit, SearchAlertsResponse } from "./casesClient.js";

const ALERTS_INDEX_PATTERN = ".alerts-security.alerts-*";
const ALERT_WORKFLOW_TAGS_FIELD = "kibana.alert.workflow_tags";
const ALERT_SEARCH_PARAMS = { ignore_unavailable: "true", allow_no_indices: "true" } as const;

/** The alerts index (an alias over its backing indices) of one Kibana space. */
export function alertsIndexForSpace(spaceId: string): string {
  return `.alerts-security.alerts-${spaceId}`;
}

/** Per-space Advanced Setting that gates the Alert Zero app and its internal API (off by default). */
export const ALERT_ZERO_ENABLED_SETTING = "securitySolution:enableAlertZero";

/**
 * Most ids one `listInvestigations` call may filter by, which is also the
 * route's largest page (`MAX_INVESTIGATION_ID_FILTER_VALUES` and
 * `MAX_INVESTIGATIONS_PAGE_SIZE` in Kibana), so one call returns every match.
 */
export const MAX_INVESTIGATION_IDS_PER_CALL = 100;

const INTERNAL_V1_HEADERS = { "elastic-api-version": "1" } as const;
const PUBLIC_HEADERS = { "elastic-api-version": "2023-10-31" } as const;

export interface InvestigationsCountResponse {
  readonly total: number;
}

/** `POST /api/core/capabilities` — feature id → capability flags. */
export type KibanaCapabilities = Readonly<
  Record<string, Readonly<Record<string, unknown>> | undefined>
>;

/** `GET /api/spaces/space/{id}`, narrowed to the fields the service reads. */
export interface KibanaSpace {
  readonly id: string;
  readonly name?: string;
  /** Solution view: `security`, `es`, `oblt`, `vectordb`, `classic`, or absent when none is set. */
  readonly solution?: string;
  /**
   * Feature ids hidden in the space. With a solution view other than Classic
   * Kibana lists the features that view hides here, in place of the space's
   * own feature visibility.
   */
  readonly disabledFeatures?: readonly string[];
}

/** `GET /api/kibana/settings` — only settings whose value was changed from the default. */
interface UserProvidedSettingsResponse {
  readonly settings?: Readonly<Record<string, { readonly userValue?: unknown } | undefined>>;
}

/** One row of `GET /internal/investigations/investigations`, narrowed to the fields the service reads. */
export interface InvestigationSummary {
  /** The conversation id. */
  readonly id: string;
  readonly metadata?: InvestigationMetadata;
  readonly impact?: { readonly entities?: readonly { readonly id: string }[] };
}

export interface ListInvestigationsResponse {
  readonly results: InvestigationSummary[];
}

/** `POST /_security/user/_has_privileges`, narrowed to what an index check answers. */
interface HasPrivilegesResponse {
  readonly has_all_requested?: unknown;
  readonly index?: Readonly<Record<string, Readonly<Record<string, unknown>> | undefined>>;
}

export interface RequestOptions {
  /** Give up on the request after this long instead of the client's default timeout. */
  readonly timeoutMs?: number;
}

interface SearchAlertsWithTotalResponse extends SearchAlertsResponse {
  readonly hits: SearchAlertsResponse["hits"] & {
    readonly total?: number | { readonly value: number };
  };
}

export interface ProposalsPage<T> {
  readonly proposals: T[];
  readonly total: number;
}

export interface PageParams {
  readonly size: number;
  readonly from: number;
}

export interface ConversationAttachmentsResponse {
  readonly results: ConversationAttachment[];
  readonly total_token_estimate?: number;
}

export interface UserProfileSummary {
  readonly uid: string;
  readonly user?: {
    readonly username?: string;
    readonly full_name?: string | null;
    readonly email?: string | null;
  };
}

export interface ApproveProposalBody {
  readonly actionInput?: Record<string, unknown>;
  readonly rationale?: string;
}

export interface DismissProposalBody {
  readonly dismissReason: DismissReason;
  readonly rationale?: string;
}

export type DetectionRule = Record<string, unknown>;

interface AlertZeroClientOptions {
  readonly esClient: EsClient;
  readonly kibanaClient: KibanaClient;
}

/**
 * Typed transport for Alert Zero, Proposals, Agentic Investigations, Agent
 * Builder conversations, spaces, Advanced Settings, user profiles and
 * detection rules, plus the Elasticsearch alert searches (by id and by
 * workflow tag) used to enrich alert attachments.
 *
 * Each Kibana method maps 1:1 to an endpoint and takes an optional `spaceId`
 * that prefixes the path with `/s/<space>` (the default space has no prefix).
 */
export class AlertZeroClient {
  constructor(private readonly options: AlertZeroClientOptions) {}

  /** GET `/internal/alertzero/investigations/count` — the availability probe. */
  async getInvestigationsCount(spaceId?: string): Promise<InvestigationsCountResponse> {
    const { data } = await this.options.kibanaClient.get<InvestigationsCountResponse>(
      `${spacePrefix(spaceId)}/internal/alertzero/investigations/count`,
      { headers: INTERNAL_V1_HEADERS }
    );
    return data;
  }

  /** POST `/api/core/capabilities` (unversioned). */
  async getCapabilities(spaceId?: string): Promise<KibanaCapabilities> {
    const { data } = await this.options.kibanaClient.post<KibanaCapabilities>(
      `${spacePrefix(spaceId)}/api/core/capabilities`,
      { applications: [] }
    );
    return data;
  }

  /**
   * GET `/api/spaces/space/{id}`; `undefined` on 404, other failures throw.
   * Response type: `Space` in x-pack/platform/plugins/shared/spaces/common/types/space/v1.ts
   */
  async getSpace(spaceId: string): Promise<KibanaSpace | undefined> {
    try {
      const { data } = await this.options.kibanaClient.get<KibanaSpace>(
        `/api/spaces/space/${pathSegment(spaceId)}`,
        { headers: PUBLIC_HEADERS }
      );
      return data;
    } catch (err) {
      if (err instanceof KibanaHttpError && err.status === 404) return undefined;
      throw err;
    }
  }

  /**
   * GET `/api/kibana/settings` (unversioned) — whether `securitySolution:enableAlertZero`
   * is on in the space. The route lists only settings changed from their default, and
   * this one defaults to off, so an absent key reads as `false`. `undefined` when the
   * response carries no settings at all; failures throw.
   * Route: src/core/packages/ui-settings/server-internal/src/routes/get.ts
   */
  async getAlertZeroSetting(spaceId?: string): Promise<boolean | undefined> {
    const { data } = await this.options.kibanaClient.get<UserProvidedSettingsResponse>(
      `${spacePrefix(spaceId)}/api/kibana/settings`
    );
    const settings = data?.settings;
    if (!settings || typeof settings !== "object") return undefined;
    return settings[ALERT_ZERO_ENABLED_SETTING]?.userValue === true;
  }

  /**
   * GET `/internal/alertzero/proposals/category/{category}` — pending and executing
   * rows (`total` counts both), `size` ≤ 100.
   * Query schema: x-pack/solutions/security/plugins/alertzero/server/routes/proposals/get_proposals_by_category.ts
   */
  async getProposalsByCategory(
    category: AlertZeroCategory,
    page: PageParams,
    spaceId?: string
  ): Promise<ProposalsPage<ProposalItem>> {
    const { data } = await this.options.kibanaClient.get<ProposalsPage<ProposalItem>>(
      `${spacePrefix(spaceId)}/internal/alertzero/proposals/category/${pathSegment(category)}`,
      { params: { size: page.size, from: page.from }, headers: INTERNAL_V1_HEADERS }
    );
    return data;
  }

  /** GET `/internal/proposals/{id}`. */
  async getProposal(
    proposalId: string,
    spaceId?: string,
    { timeoutMs }: RequestOptions = {}
  ): Promise<ProposalWithMetadata> {
    const { data } = await this.options.kibanaClient.get<ProposalWithMetadata>(
      `${spacePrefix(spaceId)}/internal/proposals/${pathSegment(proposalId)}`,
      { headers: INTERNAL_V1_HEADERS, ...(timeoutMs !== undefined ? { timeout: timeoutMs } : {}) }
    );
    return data;
  }

  /**
   * GET `/internal/proposals?conversationId=` — every status, superseded rows included.
   * Query schema: `listProposalsQuerySchema` in x-pack/platform/packages/shared/kbn-proposals-common/src/proposal.ts
   */
  async listProposalsByConversation(
    conversationId: string,
    page: PageParams,
    spaceId?: string
  ): Promise<ProposalsPage<ProposalWithMetadata>> {
    const { data } = await this.options.kibanaClient.get<ProposalsPage<ProposalWithMetadata>>(
      `${spacePrefix(spaceId)}/internal/proposals`,
      {
        params: { conversationId, size: page.size, from: page.from },
        headers: INTERNAL_V1_HEADERS,
      }
    );
    return data;
  }

  /**
   * GET `/internal/investigations/investigations?id=` — the investigations behind the
   * given conversation ids, with their impact. At most {@link MAX_INVESTIGATION_IDS_PER_CALL}
   * ids per call; ids the caller can't read are left out of `results`.
   * Query schema: `listInvestigationsQuerySchema` in x-pack/platform/plugins/shared/agentic_investigations/common/investigations/investigation.ts
   */
  async listInvestigations(
    conversationIds: readonly string[],
    spaceId?: string
  ): Promise<ListInvestigationsResponse> {
    // Without an `id` filter the route lists every investigation in the space.
    if (conversationIds.length === 0) return { results: [] };
    const { data } = await this.options.kibanaClient.get<ListInvestigationsResponse>(
      `${spacePrefix(spaceId)}/internal/investigations/investigations`,
      {
        params: { id: [...conversationIds], per_page: MAX_INVESTIGATION_IDS_PER_CALL },
        // Kibana reads repeated keys (`id=a&id=b`); axios would send `id[]=a&id[]=b`,
        // which the route's schema drops, returning unfiltered results.
        paramsSerializer: { indexes: null },
        headers: INTERNAL_V1_HEADERS,
      }
    );
    return data;
  }

  /** GET `/api/agent_builder/conversations/{id}`. */
  async getConversation(conversationId: string, spaceId?: string): Promise<Conversation> {
    const { data } = await this.options.kibanaClient.get<Conversation>(
      `${spacePrefix(spaceId)}/api/agent_builder/conversations/${pathSegment(conversationId)}`,
      { headers: PUBLIC_HEADERS }
    );
    return data;
  }

  /**
   * GET `/api/agent_builder/conversations/{id}/attachments?include_deleted=true`.
   * Query schema: x-pack/platform/plugins/shared/agent_builder/server/routes/attachments.ts
   */
  async getConversationAttachments(
    conversationId: string,
    spaceId?: string
  ): Promise<ConversationAttachmentsResponse> {
    const { data } = await this.options.kibanaClient.get<ConversationAttachmentsResponse>(
      `${spacePrefix(spaceId)}/api/agent_builder/conversations/${pathSegment(conversationId)}/attachments`,
      { params: { include_deleted: true }, headers: PUBLIC_HEADERS }
    );
    return data;
  }

  /** GET `/internal/security/user_profile` — for an API key, the key owner's profile. */
  async getCurrentUserProfile(spaceId?: string): Promise<UserProfileSummary> {
    const { data } = await this.options.kibanaClient.get<UserProfileSummary>(
      `${spacePrefix(spaceId)}/internal/security/user_profile`
    );
    return data;
  }

  /**
   * POST `/internal/security/user_profile/_bulk_get` — unknown uids are omitted from the result.
   * Body schema: x-pack/platform/plugins/shared/security/server/routes/user_profile/bulk_get.ts
   */
  async bulkGetUserProfiles(
    uids: readonly string[],
    spaceId?: string
  ): Promise<UserProfileSummary[]> {
    const { data } = await this.options.kibanaClient.post<UserProfileSummary[]>(
      `${spacePrefix(spaceId)}/internal/security/user_profile/_bulk_get`,
      { uids, dataPath: "avatar" }
    );
    return data;
  }

  /**
   * POST `/internal/proposals/{id}/approve` — a gated proposal responds before the
   * decision is written; a gateless one (`gate: "none"`) responds with `decision` set.
   * Body schema: `approveProposalRequestSchema` in x-pack/platform/packages/shared/kbn-proposals-common/src/proposal.ts
   */
  async approveProposal(
    proposalId: string,
    body: ApproveProposalBody,
    spaceId?: string
  ): Promise<ProposalWithMetadata> {
    const { data } = await this.options.kibanaClient.post<ProposalWithMetadata>(
      `${spacePrefix(spaceId)}/internal/proposals/${pathSegment(proposalId)}/approve`,
      body,
      { headers: INTERNAL_V1_HEADERS }
    );
    return data;
  }

  /**
   * POST `/internal/proposals/{id}/dismiss` — a gated proposal responds before the
   * decision is written; a gateless one (`gate: "none"`) responds with `decision` set.
   * Body schema: `dismissProposalRequestSchema` in x-pack/platform/packages/shared/kbn-proposals-common/src/proposal.ts
   */
  async dismissProposal(
    proposalId: string,
    body: DismissProposalBody,
    spaceId?: string
  ): Promise<ProposalWithMetadata> {
    const { data } = await this.options.kibanaClient.post<ProposalWithMetadata>(
      `${spacePrefix(spaceId)}/internal/proposals/${pathSegment(proposalId)}/dismiss`,
      body,
      { headers: INTERNAL_V1_HEADERS }
    );
    return data;
  }

  /**
   * GET `/api/detection_engine/rules?id=` — by saved-object id (must be a UUID).
   * Query schema: x-pack/solutions/security/plugins/security_solution/common/api/detection_engine/rule_management/crud/read_rule/read_rule_route.schema.yaml
   */
  async getRuleById(id: string, spaceId?: string): Promise<DetectionRule> {
    const { data } = await this.options.kibanaClient.get<DetectionRule>(
      `${spacePrefix(spaceId)}/api/detection_engine/rules`,
      { params: { id }, headers: PUBLIC_HEADERS }
    );
    return data;
  }

  /** GET `/api/detection_engine/rules?rule_id=` — by signature rule id (same schema as `getRuleById`). */
  async getRuleByRuleId(ruleId: string, spaceId?: string): Promise<DetectionRule> {
    const { data } = await this.options.kibanaClient.get<DetectionRule>(
      `${spacePrefix(spaceId)}/api/detection_engine/rules`,
      { params: { rule_id: ruleId }, headers: PUBLIC_HEADERS }
    );
    return data;
  }

  /**
   * POST `/.alerts-security.alerts-*` `_search` with an `ids` query. A search
   * rather than `_mget` so it spans every backing index after rollover.
   */
  async searchAlertsByIds(
    ids: readonly string[],
    sourceFields: readonly string[]
  ): Promise<AlertSearchHit[]> {
    const { data } = await this.options.esClient.post<SearchAlertsResponse>(
      `/${ALERTS_INDEX_PATTERN}/_search`,
      {
        size: Math.min(ids.length, 10_000),
        query: { ids: { values: ids } },
        _source: sourceFields,
      },
      { params: ALERT_SEARCH_PARAMS }
    );
    return data.hits.hits;
  }

  /**
   * POST `/.alerts-security.alerts-*` `_search` for alerts carrying any of `tags` in
   * `kibana.alert.workflow_tags`, newest first. `total` is every match, which can
   * exceed the `size` hits returned.
   * Mirrors x-pack/solutions/security/plugins/security_solution/server/agent_builder/tools/get_alerts_by_tags.ts
   */
  async searchAlertsByTags(
    tags: readonly string[],
    sourceFields: readonly string[],
    size: number
  ): Promise<{ hits: AlertSearchHit[]; total: number }> {
    const { data } = await this.options.esClient.post<SearchAlertsWithTotalResponse>(
      `/${ALERTS_INDEX_PATTERN}/_search`,
      {
        size,
        query: { terms: { [ALERT_WORKFLOW_TAGS_FIELD]: tags } },
        sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
        track_total_hits: true,
        _source: sourceFields,
      },
      { params: ALERT_SEARCH_PARAMS }
    );
    const hits = data.hits.hits;
    const { total } = data.hits;
    return { hits, total: typeof total === "number" ? total : (total?.value ?? hits.length) };
  }

  /**
   * POST `/_security/user/_has_privileges` — whether the API key may `read` the
   * space's alerts index. The wildcard alert searches can't tell: for an index
   * the key may not read they answer 200 with no hits, as if there were none.
   * `undefined` when the response doesn't say; failures throw.
   * Response: `{ has_all_requested, index: { "<name>": { read } } }`
   * (https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-security-has-privileges)
   */
  async canReadAlertsIndex(spaceId: string): Promise<boolean | undefined> {
    const name = alertsIndexForSpace(spaceId);
    const { data } = await this.options.esClient.post<HasPrivilegesResponse>("/_security/user/_has_privileges", {
      index: [{ names: [name], privileges: ["read"] }],
    });
    if (typeof data?.has_all_requested === "boolean") return data.has_all_requested;
    const read = data?.index?.[name]?.read;
    return typeof read === "boolean" ? read : undefined;
  }
}
