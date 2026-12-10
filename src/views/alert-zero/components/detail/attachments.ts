/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import type { AttachmentVersion, ConversationAttachment } from "../../../../shared/alert-zero-types";
import { asArray, asString, asStringArray, csvCell, humanize, isRecord, ownValue } from "./helpers";

export type EvidenceGroupId =
  | "proposals"
  | "attack"
  | "verdict"
  | "impact"
  | "alerts"
  | "timeline"
  | "iocs"
  | "hypotheses"
  | "rules"
  | "threat"
  | "queries"
  | "notes"
  | "other";

export const EVIDENCE_GROUPS: readonly { readonly id: EvidenceGroupId; readonly label: string }[] = [
  { id: "proposals", label: "Proposals" },
  { id: "attack", label: "Attack" },
  { id: "verdict", label: "Verdict" },
  { id: "impact", label: "Impact" },
  { id: "alerts", label: "Alerts" },
  { id: "timeline", label: "Timeline" },
  { id: "iocs", label: "IOCs" },
  { id: "hypotheses", label: "Hypotheses" },
  { id: "rules", label: "Rules" },
  { id: "threat", label: "Threat & signals" },
  { id: "queries", label: "Queries" },
  { id: "notes", label: "Notes" },
  { id: "other", label: "Other" },
];

export const PROPOSAL_ATTACHMENT_TYPE = "platform.proposal";

const TYPE_INFO: Record<string, { readonly label: string; readonly group: EvidenceGroupId }> = {
  [PROPOSAL_ATTACHMENT_TYPE]: { label: "Proposal", group: "proposals" },
  "security.attack_discovery": { label: "Attack Discovery", group: "attack" },
  "security.attack_discovery.verdict": { label: "Verdict", group: "verdict" },
  investigation_impact: { label: "Impact", group: "impact" },
  "security.alerts": { label: "Alerts", group: "alerts" },
  "security.alert": { label: "Alert", group: "alerts" },
  "security.investigation.timeline": { label: "Timeline", group: "timeline" },
  "security.investigation.iocs": { label: "IOCs", group: "iocs" },
  investigation_hypotheses: { label: "Hypotheses", group: "hypotheses" },
  "security.rule": { label: "Detection rule", group: "rules" },
  "security.threat": { label: "Threat", group: "threat" },
  "security.significant_security_event": { label: "Significant security event", group: "threat" },
  "security.hunt_coordinator_result": { label: "Hunt coordinator result", group: "threat" },
  esql: { label: "ES|QL query", group: "queries" },
  "discover.session": { label: "Discover session", group: "queries" },
  text: { label: "Note", group: "notes" },
  investigation_subject: { label: "Investigation subject", group: "other" },
  "security.entity": { label: "Entity", group: "other" },
  "security.entity_analytics_ai_brief": { label: "Entity analytics AI brief", group: "other" },
  screen_context: { label: "Screen context", group: "other" },
  graph: { label: "Graph", group: "other" },
  visualization: { label: "Visualization", group: "other" },
};

export function attachmentTypeLabel(type: string): string {
  return TYPE_INFO[type]?.label ?? humanize(type.replace(/^(security|platform)\./, ""));
}

export function attachmentGroup(type: string): EvidenceGroupId {
  return TYPE_INFO[type]?.group ?? "other";
}

export function getCurrentVersion(a: ConversationAttachment): AttachmentVersion | undefined {
  const versions = a.versions ?? [];
  return versions.find((v) => v.version === a.current_version) ?? versions[versions.length - 1];
}

export function isRemoved(a: ConversationAttachment): boolean {
  return a.active === false;
}

/** Proposal id a `platform.proposal` attachment points at (`data.proposalId`, else `origin`). */
export function proposalIdOfAttachment(a: ConversationAttachment): string | undefined {
  const data = getCurrentVersion(a)?.data;
  return (isRecord(data) ? asString(data.proposalId) : undefined) ?? a.origin;
}

export interface AlertsAttachmentRefs {
  /** Alert ids the attachment lists itself (`data.alertIds`). */
  readonly listedIds: readonly string[];
  /** Workflow tags the attachment references alerts by (`data.tags`). */
  readonly tags: readonly string[];
  /**
   * Alert ids the server resolved for this attachment (from its tags), minus
   * the listed ones. Undefined when the server resolved none for it.
   */
  readonly resolvedIds?: readonly string[];
}

/**
 * What a `security.alerts` attachment points at. It can list `alertIds`,
 * reference alerts by `tags` (which the server resolves into `resolved`), or
 * both.
 */
export function alertsAttachmentRefs(data: unknown, resolved: readonly string[] | undefined): AlertsAttachmentRefs {
  const d = isRecord(data) ? data : {};
  const listedIds = asStringArray(d.alertIds ?? d.alert_ids);
  const listed = new Set(listedIds);
  return {
    listedIds,
    tags: asStringArray(d.tags),
    resolvedIds: resolved === undefined ? undefined : asStringArray(resolved).filter((id) => !listed.has(id)),
  };
}

/** What the view can truthfully say about the alerts behind an attachment's tags. */
export type TaggedAlertsState =
  /** The server looked nothing up for this attachment, or loaded none and gave no total. */
  | { readonly kind: "not_loaded" }
  /** No alert carries the tags (`total` is 0). */
  | { readonly kind: "empty" }
  /** Alerts match but none were loaded (the server's alert budget was spent). */
  | { readonly kind: "none_loaded"; readonly total: number }
  /** `total` is set only when more alerts match than were loaded. */
  | { readonly kind: "loaded"; readonly loaded: number; readonly total?: number };

/**
 * Combine the alert ids the server resolved from an attachment's tags with the
 * total number of matches. An empty id list alone never means "no alerts":
 * only a total of 0 does.
 */
export function taggedAlertsState(
  resolved: readonly string[] | undefined,
  total: unknown,
  /** Alert lookups failed (`alertsError`), so a total of 0 is not evidence that nothing matches. */
  lookupsFailed = false,
): TaggedAlertsState {
  const loaded = resolved?.length ?? 0;
  const known = typeof total === "number" && Number.isFinite(total) && total >= 0 ? total : undefined;
  if (loaded > 0) return known !== undefined && known > loaded ? { kind: "loaded", loaded, total: known } : { kind: "loaded", loaded };
  if (known === undefined || (known === 0 && lookupsFailed)) return { kind: "not_loaded" };
  return known === 0 ? { kind: "empty" } : { kind: "none_loaded", total: known };
}

export interface VisualizationInfo {
  readonly title?: string;
  /** `lens`, `vega` or `custom_content`; absent on older attachments, which are Lens charts. */
  readonly renderer?: string;
  readonly chartType?: string;
  /** What the visualization was asked to show (Kibana's "display query"). */
  readonly request?: string;
  readonly esql?: string;
  readonly timeRange?: string;
  /** The chart config or HTML template. Never rendered; shown only as collapsed raw data. */
  readonly definition?: unknown;
  /** Top-level `data` keys covered by the fields above. */
  readonly knownKeys: readonly string[];
}

const VISUALIZATION_KEYS = ["renderer", "query", "esql", "chart_type", "time_range", "visualization", "template", "height", "title"];

/**
 * Read a `visualization` attachment. Kibana nests the chart config or the
 * custom-content template under `data.visualization` (`{ template, title?, height? }`);
 * a flat `data.template` / `data.title` / `data.height` is read the same way.
 */
export function visualizationInfo(data: Record<string, unknown>): VisualizationInfo {
  const nested = isRecord(data.visualization) ? data.visualization : undefined;
  const flat = Object.fromEntries(["template", "height", "title"].filter((k) => data[k] !== undefined).map((k) => [k, data[k]]));
  const range = isRecord(data.time_range) ? data.time_range : undefined;
  const from = range ? asString(range.from) : undefined;
  const to = range ? asString(range.to) : undefined;
  const title = (nested ? asString(nested.title) : undefined) ?? asString(data.title);
  const request = asString(data.query);
  return {
    title,
    renderer: asString(data.renderer),
    chartType: asString(data.chart_type),
    request: request !== title ? request : undefined,
    esql: asString(data.esql),
    timeRange: from && to ? `${from} to ${to}` : undefined,
    definition: nested ?? (Object.keys(flat).length > 0 ? flat : data.visualization),
    // A key in an unexpected shape stays out of this list, so it still shows under "Other fields".
    knownKeys: VISUALIZATION_KEYS.filter((k) => {
      if (k === "time_range") return range !== undefined && from !== undefined && to !== undefined;
      if (k === "visualization" || k === "template" || k === "height" || k === "title") return true;
      return data[k] === undefined || asString(data[k]) !== undefined;
    }),
  };
}

/** Labels Kibana shows for an Attack Discovery analysis verdict. */
const VERDICT_LABELS: Record<string, string> = {
  true_positive: "True positive",
  false_positive: "False positive",
  inconclusive: "Inconclusive",
  failed: "Analysis failed",
};

export function verdictLabel(verdict: string): string {
  return ownValue(VERDICT_LABELS, verdict) ?? humanize(verdict);
}

export interface IocItem {
  readonly value: string;
  readonly comment?: string;
}

export interface IocCategory {
  readonly key: string;
  readonly label: string;
  readonly items: readonly IocItem[];
}

const IOC_LABELS: Record<string, string> = {
  shas: "File hashes",
  ips: "IP addresses",
  domains: "Domains",
  urls: "URLs",
  file_paths: "File paths",
  malicious_commands: "Malicious commands",
  compromised_identities: "Compromised identities",
  affected_hosts: "Affected hosts",
};

const IOC_ORDER = Object.keys(IOC_LABELS);

function toIocItem(raw: unknown): IocItem | undefined {
  const scalar = asString(raw);
  if (scalar !== undefined) return { value: scalar };
  if (!isRecord(raw)) return undefined;
  const value = asString(raw.value) ?? JSON.stringify(raw);
  const comment = asString(raw.comment);
  return comment ? { value, comment } : { value };
}

/** Known IOC categories first, then any other array-valued key (future categories). */
export function iocCategories(data: unknown): IocCategory[] {
  if (!isRecord(data)) return [];
  const keys = [
    ...IOC_ORDER.filter((k) => k in data),
    ...Object.keys(data).filter((k) => !IOC_ORDER.includes(k) && Array.isArray(data[k])),
  ];
  return keys.map((key) => ({
    key,
    label: IOC_LABELS[key] ?? humanize(key),
    items: asArray(data[key])
      .map(toIocItem)
      .filter((i): i is IocItem => i !== undefined),
  }));
}

export function iocsToCsv(categories: readonly IocCategory[]): string {
  const rows = [["category", "value", "comment"]];
  for (const c of categories) {
    for (const item of c.items) rows.push([c.key, item.value, item.comment ?? ""]);
  }
  return `${rows.map((r) => r.map(csvCell).join(",")).join("\n")}\n`;
}

/** Attack Discovery `replacements`: anonymized token → original value (object or `[{uuid,value}]`). */
export function toReplacementMap(raw: unknown): Record<string, string> {
  if (isRecord(raw)) {
    return Object.fromEntries(
      Object.entries(raw).filter((e): e is [string, string] => typeof e[1] === "string"),
    );
  }
  const out: Record<string, string> = {};
  for (const item of asArray(raw)) {
    if (!isRecord(item)) continue;
    const key = asString(item.uuid) ?? asString(item.anonymized);
    const value = asString(item.value) ?? asString(item.original);
    if (key && value) out[key] = value;
  }
  return out;
}

export function applyReplacements(text: string, replacements: Record<string, string>): string {
  return Object.entries(replacements).reduce((acc, [token, value]) => acc.split(token).join(value), text);
}

/** Attack Discovery markdown: de-anonymize and turn `{{ field value }}` into inline code. */
export function formatDiscoveryMarkdown(text: string | undefined, replacements: Record<string, string>): string {
  if (!text) return "";
  return applyReplacements(text, replacements)
    .replace(/\{\{\s*[\w.@-]+\s+(.+?)\s*\}\}/g, (_m, value: string) => `\`${value.replace(/`/g, "'")}\``)
    .replace(/\{\{|\}\}/g, "");
}

export function formatDiscoveryTitle(text: string | undefined, replacements: Record<string, string>): string {
  if (!text) return "";
  return applyReplacements(text, replacements)
    .replace(/\{\{\s*[\w.@-]+\s+(.+?)\s*\}\}/g, "$1")
    .replace(/\{\{|\}\}/g, "")
    .trim();
}

export type MessageSegment =
  | { readonly kind: "markdown"; readonly text: string }
  | { readonly kind: "attachment"; readonly id: string };

/** Agent responses embed `<render_attachment id="…" />`; split them out so they render as cards. */
export function splitRenderAttachments(text: string | undefined): MessageSegment[] {
  if (!text) return [];
  const re = /<render_attachment\s+id=["']([^"']+)["'][^>]*?\/?>(?:\s*<\/render_attachment>)?/g;
  const out: MessageSegment[] = [];
  let last = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const before = text.slice(last, m.index);
    if (before.trim()) out.push({ kind: "markdown", text: before });
    out.push({ kind: "attachment", id: m[1] });
    last = m.index + m[0].length;
  }
  const rest = text.slice(last);
  if (rest.trim()) out.push({ kind: "markdown", text: rest });
  return out;
}
