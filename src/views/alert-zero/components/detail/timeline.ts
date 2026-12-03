/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import type {
  Conversation,
  ConversationEvent,
  ConversationRound,
  RoundStep,
} from "../../../../shared/alert-zero-types";
import { asArray, asString, humanize, isRecord, ownValue, parseTime, stableJson } from "./helpers";

// ─── Step and event text ─────────────────────────────────────────────────

export interface FoundText {
  readonly text: string;
  /** Key the text was read from when it is a plain string there, so the caller can skip it in "other fields". */
  readonly key?: string;
}

/** First non-empty text under `keys`: a plain string, or an object carrying `message` / `text`. */
function findText(source: Record<string, unknown>, keys: readonly string[]): FoundText | undefined {
  for (const key of keys) {
    const value = source[key];
    if (typeof value === "string" && value.trim()) return { text: value, key };
    if (isRecord(value)) {
      const nested = [value.message, value.text].find((v): v is string => typeof v === "string" && v.trim() !== "");
      if (nested) return { text: nested };
    }
  }
  return undefined;
}

const REASONING_STEP_TYPES: ReadonlySet<string> = new Set(["reasoning", "model_reasoning"]);
const MESSAGE_STEP_TYPES: ReadonlySet<string> = new Set(["interim_answer", "delivered_message"]);

/** The model's thinking on a `reasoning` / `model_reasoning` step. */
export function reasoningStepText(step: RoundStep | Record<string, unknown>): FoundText | undefined {
  if (!REASONING_STEP_TYPES.has(asString(step.type) ?? "")) return undefined;
  return findText(step, ["reasoning", "text", "content", "message"]);
}

/** What the agent said on an `interim_answer` / `delivered_message` step. */
export function messageStepText(step: RoundStep | Record<string, unknown>): FoundText | undefined {
  if (!MESSAGE_STEP_TYPES.has(asString(step.type) ?? "")) return undefined;
  return findText(step, ["message", "text", "content", "answer"]);
}

/** Message carried by a message event (`user_message`, `agent_message`, …). */
export function eventMessageText(data: Record<string, unknown>): FoundText | undefined {
  return findText(data, ["message", "text", "content", "response"]);
}

const STEP_LABELS: Record<string, string> = {
  model_reasoning: "Model reasoning",
  interim_answer: "Interim answer",
  delivered_message: "Delivered message",
  injected_context: "Injected context",
  compaction: "Context compaction",
  ask_user_question: "Question for the user",
  pre_execution_workflow: "Pre-execution workflow",
  subagent_roster_updated: "Sub-agents updated",
  background_agent_complete: "Background agent finished",
};

/** Label for a step type; unknown types are humanized (`some_step` → `Some step`). */
export function stepLabel(type: string | undefined): string {
  return ownValue(STEP_LABELS, type) ?? humanize(type || "step");
}

const EVENT_LABELS: Record<string, string> = {
  agent_message: "Agent message",
  prompt_response: "Prompt response",
  thread_started: "Thread started",
  thread_created: "Thread created",
  conversation_created: "Conversation created",
  title_updated: "Title changed",
  metadata_updated: "Investigation details updated",
  participants_added: "Participants added",
  participants_removed: "Participants removed",
  visibility_updated: "Visibility changed",
  investigation_severity_changed: "Severity changed",
  investigation_run_failed: "Investigation run failed",
  investigation_run_timed_out: "Investigation run timed out",
};

/** Label for an event type; unknown types are humanized (`some_future_event` → `Some future event`). */
export function eventLabel(type: string | undefined): string {
  return ownValue(EVENT_LABELS, type) ?? humanize(type || "event");
}

export interface EventSummary {
  /** One plain-text line saying what happened, when the event's data is understood. */
  readonly text?: string;
  readonly tone: "default" | "warning" | "danger";
  /** `data` keys the line already covers. */
  readonly used: readonly string[];
}

const NO_SUMMARY: EventSummary = { tone: "default", used: [] };

/** `old → new` for an event recording a changed value; just `new` when there was no previous one. */
function changeSummary(data: Record<string, unknown>, fromKey: string, toKey: string, quote = false): EventSummary {
  const to = asString(data[toKey]);
  if (to === undefined) return NO_SUMMARY;
  const from = asString(data[fromKey]);
  const q = (v: string) => (quote ? `"${v}"` : v);
  return from === undefined
    ? { text: q(to), tone: "default", used: [toKey] }
    : { text: `${q(from)} → ${q(to)}`, tone: "default", used: [fromKey, toKey] };
}

/** One-line summary for the event types whose data shape is known; everything else stays generic. */
export function summarizeEvent(event: Pick<ConversationEvent, "type" | "data">): EventSummary {
  const data = isRecord(event.data) ? event.data : {};
  switch (event.type) {
    case "title_updated":
      return changeSummary(data, "previous_title", "title", true);
    case "investigation_severity_changed":
      return changeSummary(data, "previous_severity", "severity");
    case "visibility_updated":
      return changeSummary(data, "previous_access_mode", "access_mode");
    case "metadata_updated": {
      const all = asArray(data.changed_fields);
      const fields = all.filter((f): f is string => typeof f === "string");
      if (fields.length === 0 || fields.length !== all.length) return NO_SUMMARY;
      return { text: `Changed: ${fields.join(", ")}`, tone: "default", used: ["changed_fields"] };
    }
    case "investigation_run_failed":
    case "investigation_run_timed_out": {
      const reason = typeof data.reason === "string" && data.reason.trim() ? data.reason : undefined;
      return {
        text: reason,
        tone: event.type === "investigation_run_failed" ? "danger" : "warning",
        used: reason ? ["reason"] : [],
      };
    }
    default:
      return NO_SUMMARY;
  }
}

// ─── Timeline ────────────────────────────────────────────────────────────

export type TimelineItem =
  | {
      readonly kind: "event";
      readonly key: string;
      readonly at?: string;
      readonly event: ConversationEvent;
    }
  | {
      readonly kind: "round";
      readonly key: string;
      readonly at?: string;
      readonly index: number;
      readonly round: ConversationRound;
      /** Events that replay this round (`user_message`, `execution_*`); shown only as raw JSON. */
      readonly coveredEvents: readonly ConversationEvent[];
    };

const SLACK_MS = 2000;

export function stepSignature(step: RoundStep | Record<string, unknown>): string {
  const type = asString(step.type) ?? "";
  const toolCallId = asString(step.tool_call_id);
  if (type === "tool_call" && toolCallId) return `tc:${toolCallId}`;
  const reasoning = asString(step.reasoning);
  if (type === "reasoning" && reasoning !== undefined) return `r:${reasoning}`;
  return `${type}:${stableJson(step)}`;
}

interface RoundIndex {
  readonly start?: number;
  readonly end?: number;
  readonly traceId?: string;
  readonly usage?: string;
  readonly message?: string;
  readonly response?: string;
  readonly signatures: ReadonlySet<string>;
}

function indexRound(round: ConversationRound): RoundIndex {
  const start = parseTime(round.started_at);
  const duration = typeof round.time_to_last_token === "number" ? round.time_to_last_token : 0;
  return {
    start,
    end: start === undefined ? undefined : start + duration,
    traceId: round.trace_id,
    usage: round.model_usage ? stableJson(round.model_usage) : undefined,
    message: round.input?.message,
    response: round.response?.message || undefined,
    signatures: new Set((round.steps ?? []).map((s) => stepSignature(s))),
  };
}

function withinWindow(t: number | undefined, r: RoundIndex): boolean {
  if (t === undefined || r.start === undefined || r.end === undefined) return false;
  return t >= r.start - SLACK_MS && t <= r.end + SLACK_MS;
}

/**
 * Agent Builder stores chat turns twice: as `rounds` and as `user_message` +
 * `execution_*` events. Returns the round index an event replays, or -1 when
 * the event carries information no round has (so it must be shown).
 */
function coveringRound(event: ConversationEvent, rounds: readonly RoundIndex[]): number {
  const t = parseTime(event.created_at);
  const data = isRecord(event.data) ? event.data : {};
  for (let i = 0; i < rounds.length; i++) {
    const r = rounds[i];
    if (event.type === "user_message") {
      const message = asString(data.message);
      if (message !== undefined && message === r.message && t !== undefined && r.start !== undefined && Math.abs(t - r.start) <= SLACK_MS) {
        return i;
      }
      continue;
    }
    if (event.type === "execution_step") {
      if (isRecord(data.step) && r.signatures.has(stepSignature(data.step))) return i;
      continue;
    }
    if (event.type === "agent_message") {
      // Folded only when it repeats the round's own answer word for word; otherwise it is shown.
      const text = eventMessageText(data)?.text;
      if (text !== undefined && text === r.response && withinWindow(t, r)) return i;
      continue;
    }
    if (event.type.startsWith("execution_")) {
      const traceId = asString(data.trace_id);
      if (traceId && r.traceId && traceId === r.traceId) return i;
      if (r.usage && isRecord(data.model_usage) && stableJson(data.model_usage) === r.usage) return i;
      if (event.type === "execution_started" && withinWindow(t, r)) return i;
    }
  }
  return -1;
}

/** One chronological list of events and rounds, with round replays folded into their round. */
export function buildTimeline(conversation: Pick<Conversation, "events" | "rounds">): TimelineItem[] {
  const rounds = conversation.rounds ?? [];
  const events = conversation.events ?? [];
  const index = rounds.map(indexRound);
  const covered: ConversationEvent[][] = rounds.map(() => []);

  type Sortable = { item: TimelineItem; t?: number; order: number; rank: number };
  const rows: Sortable[] = [];

  events.forEach((event, i) => {
    const owner = coveringRound(event, index);
    if (owner >= 0) {
      covered[owner].push(event);
      return;
    }
    rows.push({
      item: { kind: "event", key: `e:${event.id ?? i}:${i}`, at: event.created_at, event },
      t: parseTime(event.created_at),
      order: i,
      rank: 0,
    });
  });

  rounds.forEach((round, i) => {
    rows.push({
      item: {
        kind: "round",
        key: `r:${round.id ?? i}:${i}`,
        at: round.started_at,
        index: i,
        round,
        coveredEvents: covered[i],
      },
      t: index[i].start,
      order: i,
      rank: 1,
    });
  });

  rows.sort((a, b) => {
    if (a.t === undefined && b.t === undefined) return a.rank - b.rank || a.order - b.order;
    if (a.t === undefined) return 1;
    if (b.t === undefined) return -1;
    return a.t - b.t || a.rank - b.rank || a.order - b.order;
  });
  return rows.map((r) => r.item);
}
