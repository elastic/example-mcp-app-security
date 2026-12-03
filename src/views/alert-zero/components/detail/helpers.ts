/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import type {
  ProposalDecision,
  ProposalUser,
  ResolvedUser,
} from "../../../../shared/alert-zero-types";

export type BadgeTone = "danger" | "warning" | "primary" | "success" | "default" | "hollow";

export type ProposalPhase =
  | "needs_review"
  | "applying"
  | "applied"
  | "declined"
  | "failed"
  | "expired"
  | "superseded"
  | "approved_no_action"
  | "no_action"
  | "unknown";

interface PhaseMeta {
  readonly label: string;
  readonly tone: BadgeTone;
  readonly banner?: string;
  readonly hint?: string;
}

const PHASE_META: Record<Exclude<ProposalPhase, "unknown">, PhaseMeta> = {
  needs_review: { label: "Needs review", tone: "primary" },
  applying: {
    label: "Applying",
    tone: "primary",
    banner: "Applying",
    hint: "Approved — the action is running. Typically takes 3-5 minutes.",
  },
  applied: { label: "Applied", tone: "success", banner: "Applied successfully" },
  declined: { label: "Declined", tone: "default", banner: "Declined" },
  failed: { label: "Failed", tone: "danger", banner: "Action failed" },
  expired: {
    label: "Expired",
    tone: "warning",
    banner: "Expired",
    hint: "This proposal expired before a decision was made and can no longer be actioned.",
  },
  superseded: {
    label: "Superseded",
    tone: "default",
    banner: "Superseded",
    hint: "A newer revision of this proposal replaced it.",
  },
  approved_no_action: {
    label: "Approved — no action",
    tone: "default",
    banner: "Approved — no action to run",
  },
  no_action: { label: "No action", tone: "default", banner: "Closed — no action to run" },
};

interface PhaseInput {
  readonly status: string;
  readonly decision?: ProposalDecision;
}

/** Mirrors `kbn-proposals-ui` `approvedStatusFor`, extended with superseded and undecided states. */
export function getProposalPhase(p: PhaseInput): ProposalPhase {
  if (p.status === "expired") return "expired";
  if (p.status === "superseded") return "superseded";
  if (p.decision === "dismissed") return "declined";
  if (p.decision === "approved") {
    if (p.status === "failed") return "failed";
    if (p.status === "pending" || p.status === "executing") return "applying";
    if (p.status === "no_action") return "approved_no_action";
    return "applied";
  }
  switch (p.status) {
    case "pending":
      return "needs_review";
    case "executing":
      return "applying";
    case "succeeded":
      return "applied";
    case "failed":
      return "failed";
    case "no_action":
      return "no_action";
    default:
      return "unknown";
  }
}

export function getPhaseMeta(p: PhaseInput): PhaseMeta & { readonly phase: ProposalPhase } {
  const phase = getProposalPhase(p);
  if (phase === "unknown") return { phase, label: humanize(p.status || "unknown"), tone: "default" };
  return { phase, ...PHASE_META[phase] };
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Own-property lookup in a label map. Keys come from server data, so a plain
 * `map[key]` would resolve `constructor` or `toString` to `Object.prototype`.
 */
export function ownValue<T>(map: Readonly<Record<string, T>>, key: string | undefined): T | undefined {
  return key !== undefined && Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

export function asString(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

export function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function asStringArray(value: unknown): string[] {
  return asArray(value)
    .map((v) => asString(v))
    .filter((v): v is string => v !== undefined);
}

export function sentenceCase(value: string): string {
  return value.length > 0 ? `${value[0].toUpperCase()}${value.slice(1)}` : value;
}

/** `security.attack_discovery` → `Security attack discovery`, `kill_descendants` → `Kill descendants`. */
export function humanize(value: string): string {
  return sentenceCase(
    String(value)
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .replace(/[._-]+/g, " ")
      .trim()
      .toLowerCase(),
  );
}

export function safeJson(value: unknown, space = 2): string {
  try {
    const out = JSON.stringify(value, null, space);
    return out === undefined ? String(value) : out;
  } catch {
    return String(value);
  }
}

/** JSON with object keys sorted, for comparing values regardless of key order. */
export function stableJson(value: unknown): string {
  const seen = new WeakSet<object>();
  const norm = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(norm);
    if (isRecord(v)) {
      if (seen.has(v)) return "[circular]";
      seen.add(v);
      return Object.fromEntries(
        Object.keys(v)
          .sort()
          .map((k) => [k, norm(v[k])]),
      );
    }
    return v;
  };
  return safeJson(norm(value), 0);
}

export function parseTime(iso: string | undefined): number | undefined {
  if (!iso) return undefined;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? undefined : t;
}

export function formatDateTime(iso: string | undefined): string {
  if (!iso) return "—";
  const t = parseTime(iso);
  if (t === undefined) return iso;
  return new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatTime(iso: string | undefined): string {
  const t = parseTime(iso);
  if (t === undefined) return iso ?? "";
  return new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/**
 * Time left before a deadline, never overstated (floored): `<1m`, then minutes
 * below 1h, hours below 48h (`36h`, not `1d`), days from 48h.
 */
export function timeLeftLabel(ms: number): string {
  const mins = Math.floor(ms / 60_000);
  if (mins < 1) return "<1m";
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return `${hrs}h`;
  return `${Math.floor(hrs / 24)}d`;
}

/**
 * `Expires in 2h` / `Past deadline`. The one wording for a proposal's deadline:
 * the queue card (`expiryInfo`) and the detail header (`deadlineLabel`) both
 * call this, so they cannot disagree about the same moment.
 */
export function expiryLabel(expiresAtMs: number, now: number): string {
  return expiresAtMs <= now ? "Past deadline" : `Expires in ${timeLeftLabel(expiresAtMs - now)}`;
}

/** Header caption deadline: `Expires in 3h` / `Past deadline`, or undefined without a deadline. */
export function deadlineLabel(expiresAt: string | undefined, now = Date.now()): string | undefined {
  const t = parseTime(expiresAt);
  if (t === undefined) return expiresAt ? `Expires ${expiresAt}` : undefined;
  return expiryLabel(t, now);
}

export function formatDuration(ms: unknown): string | undefined {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return undefined;
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  return `${m}m ${Math.round(s - m * 60)}s`;
}

export function formatNumber(value: unknown): string | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value.toLocaleString() : undefined;
}

type AnyUser = Partial<ProposalUser> & Partial<ResolvedUser>;

export function userLabel(user: AnyUser | null | undefined): string {
  if (!user) return "Unknown";
  return user.fullName || user.username || user.email || user.uid || user.profileUid || "Unknown";
}

/** Service accounts (`kibana/…`, `realm:["_service_account"…`) and `alertzero_*` users are Workers. */
export function isWorkerActor(actor: { username?: unknown; id?: unknown } | undefined): boolean {
  if (!actor) return false;
  const username = asString(actor.username) ?? "";
  const id = asString(actor.id) ?? "";
  return (
    username.startsWith("alertzero_") ||
    /^kibana\//.test(username) ||
    id.includes("_service_account")
  );
}

export function initials(name: string): string {
  return (
    name
      .replace(/[^\p{L}\p{N}\s]/gu, " ")
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((w) => w[0]?.toUpperCase() ?? "")
      .join("") || "?"
  );
}

export function truncateText(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function severityTone(severity: string | undefined): BadgeTone {
  switch ((severity ?? "").toLowerCase()) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warning";
    case "low":
      return "success";
    default:
      return "default";
  }
}

/** CSS colour variable for a severity stripe. */
export function severityColor(severity: string | undefined): string {
  switch ((severity ?? "").toLowerCase()) {
    case "critical":
      return "var(--severity-critical)";
    case "high":
      return "var(--severity-high)";
    case "medium":
      return "var(--severity-medium)";
    case "low":
      return "var(--severity-low)";
    default:
      return "var(--border)";
  }
}

export interface ReadableError {
  /** What to show: the error's own message when one could be read, else the raw string. */
  readonly text: string;
  /** The string exactly as the server sent it. */
  readonly raw: string;
  /** True when `text` differs from `raw`, so the raw string is worth keeping at hand. */
  readonly rewritten: boolean;
}

const HTTP_STATUS_TOKEN = /\bHTTP\s+(\d{3})\b/i;
/** Enough to step over braces in a prefix; error strings are capped at a few KB. */
const MAX_JSON_START_ATTEMPTS = 8;

function httpStatus(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 100 && value <= 599 ? value : undefined;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

/** `message` of a Kibana error body, else `error.reason` / `error.message` of an Elasticsearch-style one. */
function errorBodyMessage(body: Record<string, unknown>): string | undefined {
  const message = nonEmptyString(body.message);
  if (message) return message;
  return isRecord(body.error) ? (nonEmptyString(body.error.reason) ?? nonEmptyString(body.error.message)) : undefined;
}

/** Split `text` into what precedes a trailing JSON object and that object, when it ends with one. */
function trailingJsonObject(text: string): { prefix: string; body: Record<string, unknown> } | undefined {
  if (!text.endsWith("}")) return undefined;
  let start = text.indexOf("{");
  for (let attempt = 0; start >= 0 && attempt < MAX_JSON_START_ATTEMPTS; attempt++) {
    try {
      const body: unknown = JSON.parse(text.slice(start));
      if (isRecord(body)) return { prefix: text.slice(0, start), body };
    } catch {
      // Not JSON from this brace; try the next one.
    }
    start = text.indexOf("{", start + 1);
  }
  return undefined;
}

/**
 * Readable form of an execution error. Action workflows report failures as
 * `HTTP 400: {"statusCode":400,"error":"Bad Request","message":"…"}`; this
 * shows `… (HTTP 400)` instead. Anything it cannot read (plain text, cut-off
 * or invalid JSON, a body without a message) comes back unchanged. Never throws.
 */
export function readableExecutionError(value: unknown): ReadableError {
  const raw = typeof value === "string" ? value : value === undefined || value === null ? "" : safeJson(value, 0);
  const unchanged: ReadableError = { text: raw, raw, rewritten: false };
  try {
    const found = trailingJsonObject(raw.trim());
    const message = found && errorBodyMessage(found.body);
    if (!found || !message) return unchanged;
    const status =
      httpStatus(Number(HTTP_STATUS_TOKEN.exec(found.prefix)?.[1])) ??
      httpStatus(found.body.statusCode) ??
      httpStatus(found.body.status);
    // Whatever the prefix says besides the status (e.g. which step failed) is kept in front.
    const lead = found.prefix.replace(HTTP_STATUS_TOKEN, "").replace(/^[\s:,;–—-]+|[\s:,;–—-]+$/g, "");
    const suffix = status !== undefined && !lead.includes(String(status)) ? ` (HTTP ${status})` : "";
    return { text: `${lead ? `${lead}: ` : ""}${message}${suffix}`, raw, rewritten: true };
  } catch {
    return unchanged;
  }
}

export function csvCell(value: string): string {
  return /[",\n\r]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}
