/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect } from "vitest";
import {
  alertsAttachmentRefs,
  attachmentGroup,
  attachmentTypeLabel,
  formatDiscoveryMarkdown,
  iocCategories,
  iocsToCsv,
  splitRenderAttachments,
  taggedAlertsState,
  toReplacementMap,
  verdictLabel,
  visualizationInfo,
} from "./attachments";
import { expiryInfo } from "../list/list-model";
import {
  deadlineLabel,
  expiryLabel,
  getPhaseMeta,
  isWorkerActor,
  readableExecutionError,
  timeLeftLabel,
} from "./helpers";
import {
  buildTimeline,
  eventLabel,
  eventMessageText,
  messageStepText,
  reasoningStepText,
  stepLabel,
  summarizeEvent,
} from "./timeline";
import {
  FORENSICS_TEMPLATE,
  HTTP_ERROR_RAW,
  HTTP_ERROR_READABLE,
  makeCurrentInvestigation,
  makeInvestigation,
} from "./testFixtures";

describe("getPhaseMeta", () => {
  it.each([
    [{ status: "pending" }, "Needs review", "primary"],
    [{ status: "pending", decision: "approved" as const }, "Applying", "primary"],
    [{ status: "executing", decision: "approved" as const }, "Applying", "primary"],
    [{ status: "succeeded", decision: "approved" as const }, "Applied", "success"],
    [{ status: "failed", decision: "approved" as const }, "Failed", "danger"],
    [{ status: "no_action", decision: "approved" as const }, "Approved — no action", "default"],
    [{ status: "no_action", decision: "dismissed" as const }, "Declined", "default"],
    [{ status: "expired" }, "Expired", "warning"],
    [{ status: "superseded" }, "Superseded", "default"],
    [{ status: "brand_new_status" }, "Brand new status", "default"],
  ])("%o → %s", (input, label, tone) => {
    const meta = getPhaseMeta(input);
    expect(meta.label).toBe(label);
    expect(meta.tone).toBe(tone);
  });
});

describe("deadlineLabel", () => {
  const now = Date.parse("2026-10-11T12:00:00Z");
  it("reports relative time and past deadlines", () => {
    expect(deadlineLabel("2026-10-11T15:00:00Z", now)).toBe("Expires in 3h");
    expect(deadlineLabel("2026-10-14T12:00:00Z", now)).toBe("Expires in 3d");
    expect(deadlineLabel("2026-10-11T11:00:00Z", now)).toBe("Past deadline");
    expect(deadlineLabel(undefined, now)).toBeUndefined();
  });
});

describe("time left on a deadline", () => {
  const now = Date.parse("2026-10-11T12:00:00Z");
  const SECOND = 1000;
  const MINUTE = 60 * SECOND;
  const HOUR = 60 * MINUTE;

  it.each([
    ["59s", 59 * SECOND, "Expires in <1m"],
    ["1m", MINUTE, "Expires in 1m"],
    ["59m59s", HOUR - SECOND, "Expires in 59m"],
    ["2h32m", 2 * HOUR + 32 * MINUTE, "Expires in 2h"],
    ["23h59m", 23 * HOUR + 59 * MINUTE, "Expires in 23h"],
    ["24h", 24 * HOUR, "Expires in 24h"],
    ["36h", 36 * HOUR, "Expires in 36h"],
    ["47h59m", 47 * HOUR + 59 * MINUTE, "Expires in 47h"],
    ["48h", 48 * HOUR, "Expires in 2d"],
    ["71h59m", 71 * HOUR + 59 * MINUTE, "Expires in 2d"],
    ["now", 0, "Past deadline"],
    ["1s ago", -SECOND, "Past deadline"],
  ])("gives the queue card and the detail header the same label with %s left", (_name, left, expected) => {
    const expiresAt = new Date(now + left).toISOString();
    expect(deadlineLabel(expiresAt, now)).toBe(expected);
    expect(expiryInfo(expiresAt, now)?.label).toBe(expected);
    expect(expiryLabel(now + left, now)).toBe(expected);
  });

  it("never overstates the time left", () => {
    expect(timeLeftLabel(0)).toBe("<1m");
    expect(timeLeftLabel(90 * MINUTE)).toBe("1h");
    expect(timeLeftLabel(3 * 24 * HOUR - 1)).toBe("2d");
  });
});

describe("readableExecutionError", () => {
  it("shows the message and status of a Kibana error body instead of raw JSON", () => {
    expect(readableExecutionError(HTTP_ERROR_RAW)).toEqual({ text: HTTP_ERROR_READABLE, raw: HTTP_ERROR_RAW, rewritten: true });
  });

  it("takes the status from the body when the string is only JSON, and omits it when there is none", () => {
    expect(readableExecutionError('{"statusCode":404,"error":"Not Found","message":"Rule not found"}').text).toBe(
      "Rule not found (HTTP 404)",
    );
    expect(readableExecutionError('  {"message":"Agent is offline"}  ').text).toBe("Agent is offline");
  });

  it("reads Elasticsearch-style nested errors", () => {
    const es =
      'HTTP 403: {"error":{"root_cause":[{"type":"security_exception","reason":"root"}],"type":"security_exception","reason":"action [indices:data/write/update] is unauthorized"},"status":403}';
    expect(readableExecutionError(es).text).toBe("action [indices:data/write/update] is unauthorized (HTTP 403)");
    expect(readableExecutionError('{"error":{"message":"Connector quota exceeded"},"status":429}').text).toBe(
      "Connector quota exceeded (HTTP 429)",
    );
  });

  it("keeps what the prefix says besides the status", () => {
    expect(readableExecutionError('Step {isolate} failed - HTTP 400: {"message":"No endpoint"}').text).toBe(
      "Step {isolate} failed: No endpoint (HTTP 400)",
    );
    expect(readableExecutionError('Request failed with status code 502: {"statusCode":502,"message":"Bad gateway"}').text).toBe(
      "Request failed with status code 502: Bad gateway",
    );
  });

  it.each([
    ["plain text", "Endpoint agent offline (agent-1a05df104769c426)"],
    ["truncated JSON", 'HTTP 400: {"statusCode":400,"error":"Bad Request","message":"The host does not ha'],
    ["invalid JSON", "HTTP 500: {not json}"],
    ["JSON without a message", 'HTTP 400: {"statusCode":400,"error":"Bad Request"}'],
    ["an empty message", 'HTTP 400: {"message":"  "}'],
    ["a non-string message", 'HTTP 400: {"message":{"text":"nested"}}'],
    ["a JSON array", 'HTTP 400: [{"message":"in an array"}]'],
    ["many stray braces", `${"{".repeat(40)} {"message":"too far in"}`],
    ["an empty string", ""],
  ])("leaves %s unchanged", (_name, raw) => {
    expect(readableExecutionError(raw)).toEqual({ text: raw, raw, rewritten: false });
  });

  it("never throws on values that are not strings", () => {
    expect(readableExecutionError(undefined)).toEqual({ text: "", raw: "", rewritten: false });
    expect(readableExecutionError(null).text).toBe("");
    expect(readableExecutionError({ message: "object" }).text).toBe("object");
    expect(readableExecutionError(42).text).toBe("42");
  });
});

describe("isWorkerActor", () => {
  it("treats service accounts and alertzero_ users as Workers", () => {
    expect(isWorkerActor({ username: "kibana/Test" })).toBe(true);
    expect(isWorkerActor({ username: "alertzero_triage" })).toBe(true);
    expect(isWorkerActor({ id: 'realm:["_service_account","x"]' })).toBe(true);
    expect(isWorkerActor({ username: "elastic", id: "u_123" })).toBe(false);
  });
});

describe("buildTimeline", () => {
  it("folds round replays into the round and keeps every other event, in order", () => {
    const { conversation } = makeInvestigation();
    const timeline = buildTimeline(conversation);
    const round = timeline.find((i) => i.kind === "round");
    expect(round && round.kind === "round" && round.coveredEvents.map((e) => e.id)).toEqual(["ev-8", "ev-9", "ev-10", "ev-11"]);
    expect(timeline.filter((i) => i.kind === "event").map((i) => (i.kind === "event" ? i.event.id : ""))).toEqual([
      "ev-1",
      "ev-2",
      "ev-3",
      "ev-4",
      "ev-5",
      "ev-6",
      "ev-7",
    ]);
    expect(timeline[timeline.length - 1].kind).toBe("round");
  });

  it("keeps an execution step the round does not contain", () => {
    const { conversation } = makeInvestigation();
    const stray = {
      id: "ev-stray",
      type: "execution_step",
      created_at: "2026-10-09T14:00:01.000Z",
      data: { step: { type: "tool_call", tool_call_id: "tc-unknown", tool_id: "x" } },
    };
    const timeline = buildTimeline({ ...conversation, events: [...conversation.events, stray] });
    expect(timeline.some((i) => i.kind === "event" && i.event.id === "ev-stray")).toBe(true);
  });

  it("shows every event when there are no rounds", () => {
    const { conversation } = makeInvestigation();
    expect(buildTimeline({ events: conversation.events, rounds: [] })).toHaveLength(conversation.events.length);
  });

  it("keeps every newer event type as its own timeline item", () => {
    const { conversation } = makeCurrentInvestigation();
    const timeline = buildTimeline(conversation);
    const shown = timeline.filter((i) => i.kind === "event").map((i) => (i.kind === "event" ? i.event.type : ""));
    for (const type of [
      "agent_message",
      "attachment_restored",
      "thread_started",
      "thread_created",
      "conversation_created",
      "title_updated",
      "metadata_updated",
      "participants_added",
      "participants_removed",
      "visibility_updated",
      "investigation_severity_changed",
      "investigation_run_failed",
      "investigation_run_timed_out",
    ]) {
      expect(shown, type).toContain(type);
    }
    expect(timeline).toHaveLength(21);
  });

  it("folds an agent_message only when it repeats the round's own answer", () => {
    const { conversation } = makeInvestigation();
    const answer = conversation.rounds[0].response?.message;
    const agentMessage = (id: string, message: string | undefined, created_at: string) => ({
      id,
      type: "agent_message",
      created_at,
      data: { message },
    });
    const timeline = buildTimeline({
      ...conversation,
      events: [
        ...conversation.events,
        agentMessage("ev-replay", answer, "2026-10-09T14:00:09.000Z"),
        agentMessage("ev-other-text", "A different message", "2026-10-09T14:00:09.000Z"),
        agentMessage("ev-other-time", answer, "2026-10-09T18:00:00.000Z"),
      ],
    });
    const round = timeline.find((i) => i.kind === "round");
    expect(round && round.kind === "round" && round.coveredEvents.map((e) => e.id)).toContain("ev-replay");
    const shown = timeline.filter((i) => i.kind === "event").map((i) => (i.kind === "event" ? i.event.id : ""));
    expect(shown).not.toContain("ev-replay");
    expect(shown).toContain("ev-other-text");
    expect(shown).toContain("ev-other-time");
  });
});

describe("step and event labels", () => {
  it("reads the text of reasoning and message steps from the keys it knows", () => {
    expect(reasoningStepText({ type: "reasoning", reasoning: "thinking" })).toEqual({ text: "thinking", key: "reasoning" });
    expect(reasoningStepText({ type: "model_reasoning", text: "model thinking" })).toEqual({ text: "model thinking", key: "text" });
    expect(reasoningStepText({ type: "model_reasoning", parts: ["x"] })).toBeUndefined();
    expect(reasoningStepText({ type: "tool_call", reasoning: "not a reasoning step" })).toBeUndefined();
    expect(messageStepText({ type: "interim_answer", message: "so far" })).toEqual({ text: "so far", key: "message" });
    expect(messageStepText({ type: "delivered_message", message: { message: "nested" } })).toEqual({ text: "nested" });
    expect(messageStepText({ type: "delivered_message", message: "  " })).toBeUndefined();
    expect(messageStepText({ type: "reasoning", message: "not a message step" })).toBeUndefined();
    expect(eventMessageText({ text: "from text" })).toEqual({ text: "from text", key: "text" });
    expect(eventMessageText({ payload: 1 })).toBeUndefined();
  });

  it("labels known step and event types and humanizes unknown ones", () => {
    expect(stepLabel("model_reasoning")).toBe("Model reasoning");
    expect(stepLabel("interim_answer")).toBe("Interim answer");
    expect(stepLabel("delivered_message")).toBe("Delivered message");
    expect(stepLabel("injected_context")).toBe("Injected context");
    expect(stepLabel("brand_new_step")).toBe("Brand new step");
    expect(stepLabel(undefined)).toBe("Step");
    for (const [type, label] of [
      ["agent_message", "Agent message"],
      ["thread_started", "Thread started"],
      ["thread_created", "Thread created"],
      ["conversation_created", "Conversation created"],
      ["title_updated", "Title changed"],
      ["metadata_updated", "Investigation details updated"],
      ["participants_added", "Participants added"],
      ["participants_removed", "Participants removed"],
      ["visibility_updated", "Visibility changed"],
      ["investigation_severity_changed", "Severity changed"],
      ["investigation_run_failed", "Investigation run failed"],
      ["investigation_run_timed_out", "Investigation run timed out"],
      ["some_future_event", "Some future event"],
    ]) {
      expect(eventLabel(type), type).toBe(label);
    }
    expect(eventLabel(undefined)).toBe("Event");
    expect(eventLabel("constructor")).toBe("Constructor");
  });

  it("summarises the events whose data it understands and leaves the rest untouched", () => {
    expect(summarizeEvent({ type: "title_updated", data: { previous_title: "Old", title: "New" } })).toEqual({
      text: '"Old" → "New"',
      tone: "default",
      used: ["previous_title", "title"],
    });
    expect(summarizeEvent({ type: "investigation_severity_changed", data: { severity: "high" } })).toEqual({
      text: "high",
      tone: "default",
      used: ["severity"],
    });
    expect(summarizeEvent({ type: "visibility_updated", data: { previous_access_mode: "private" } })).toEqual({
      tone: "default",
      used: [],
    });
    expect(summarizeEvent({ type: "metadata_updated", data: { changed_fields: ["status"] } }).text).toBe("Changed: status");
    expect(summarizeEvent({ type: "metadata_updated", data: { changed_fields: ["status", { odd: 1 }] } }).used).toEqual([]);
    expect(summarizeEvent({ type: "investigation_run_failed", data: { reason: "Quota" } })).toEqual({
      text: "Quota",
      tone: "danger",
      used: ["reason"],
    });
    expect(summarizeEvent({ type: "investigation_run_timed_out", data: {} })).toEqual({ text: undefined, tone: "warning", used: [] });
    expect(summarizeEvent({ type: "some_future_event", data: { foo: "bar" } })).toEqual({ tone: "default", used: [] });
    expect(summarizeEvent({ type: "title_updated" })).toEqual({ tone: "default", used: [] });
  });
});

describe("attachment helpers", () => {
  it("de-anonymizes Attack Discovery markdown and highlights field values", () => {
    const replacements = toReplacementMap({ "uuid-1": "WIN-ANALYST01" });
    expect(formatDiscoveryMarkdown("on {{ host.name uuid-1 }} now", replacements)).toBe("on `WIN-ANALYST01` now");
    expect(toReplacementMap([{ uuid: "a", value: "b" }])).toEqual({ a: "b" });
  });

  it("builds an escaped IOC CSV with category,value,comment", () => {
    const csv = iocsToCsv(iocCategories({ ips: [{ value: "1.2.3.4", comment: 'C2, "primary"' }], extra_list: ["x"] }));
    expect(csv).toBe('category,value,comment\nips,1.2.3.4,"C2, ""primary"""\nextra_list,x,\n');
  });

  it("reads a security.alerts attachment's listed ids, tags and the ids the server resolved", () => {
    expect(alertsAttachmentRefs({ alertIds: ["a", "b"] }, undefined)).toEqual({ listedIds: ["a", "b"], tags: [], resolvedIds: undefined });
    expect(alertsAttachmentRefs({ tags: ["az:t"] }, ["x", "y"])).toEqual({ listedIds: [], tags: ["az:t"], resolvedIds: ["x", "y"] });
    expect(alertsAttachmentRefs({ tags: ["az:t"] }, [])).toEqual({ listedIds: [], tags: ["az:t"], resolvedIds: [] });
    expect(alertsAttachmentRefs({ alertIds: ["a"], tags: ["az:t"] }, ["a", "x"])).toEqual({
      listedIds: ["a"],
      tags: ["az:t"],
      resolvedIds: ["x"],
    });
    expect(alertsAttachmentRefs({ alert_ids: ["legacy"] }, undefined).listedIds).toEqual(["legacy"]);
    expect(alertsAttachmentRefs("not an object", undefined)).toEqual({ listedIds: [], tags: [], resolvedIds: undefined });
  });

  it("never reads an empty id list as no alerts unless the total says so", () => {
    expect(taggedAlertsState(["a", "b"], 5)).toEqual({ kind: "loaded", loaded: 2, total: 5 });
    expect(taggedAlertsState(["a", "b"], 2)).toEqual({ kind: "loaded", loaded: 2 });
    expect(taggedAlertsState(["a", "b"], undefined)).toEqual({ kind: "loaded", loaded: 2 });
    expect(taggedAlertsState(["a"], 0)).toEqual({ kind: "loaded", loaded: 1 });
    expect(taggedAlertsState([], 7)).toEqual({ kind: "none_loaded", total: 7 });
    expect(taggedAlertsState(undefined, 3)).toEqual({ kind: "none_loaded", total: 3 });
    expect(taggedAlertsState([], 0)).toEqual({ kind: "empty" });
    expect(taggedAlertsState(undefined, 0)).toEqual({ kind: "empty" });
    expect(taggedAlertsState([], undefined)).toEqual({ kind: "not_loaded" });
    expect(taggedAlertsState(undefined, undefined)).toEqual({ kind: "not_loaded" });
    // When alert lookups failed, a total of 0 proves nothing.
    expect(taggedAlertsState([], 0, true)).toEqual({ kind: "not_loaded" });
    expect(taggedAlertsState([], 7, true)).toEqual({ kind: "none_loaded", total: 7 });
    expect(taggedAlertsState(["a"], 0, true)).toEqual({ kind: "loaded", loaded: 1 });
    for (const bad of [-1, Number.NaN, "7", null]) {
      expect(taggedAlertsState([], bad), String(bad)).toEqual({ kind: "not_loaded" });
    }
  });

  it("labels and groups the attachment types it knows, and humanizes the rest into Other", () => {
    for (const [type, label, group] of [
      ["security.attack_discovery.verdict", "Verdict", "verdict"],
      ["security.hunt_coordinator_result", "Hunt coordinator result", "threat"],
      ["security.entity_analytics_ai_brief", "Entity analytics AI brief", "other"],
      ["discover.session", "Discover session", "queries"],
      ["investigation_subject", "Investigation subject", "other"],
      ["investigation_hypotheses", "Hypotheses", "hypotheses"],
      ["platform.proposal", "Proposal", "proposals"],
      ["visualization", "Visualization", "other"],
      ["security.brand_new_thing", "Brand new thing", "other"],
    ]) {
      expect(attachmentTypeLabel(type), type).toBe(label);
      expect(attachmentGroup(type), type).toBe(group);
    }
  });

  it("reads a visualization attachment in Kibana's nested shape and in a flat one", () => {
    const nested = visualizationInfo({
      renderer: "custom_content",
      query: "Forensics summary",
      visualization: { template: FORENSICS_TEMPLATE, height: 1124, title: "Forensics summary" },
    });
    expect(nested).toMatchObject({ title: "Forensics summary", renderer: "custom_content", request: undefined });
    expect(nested.definition).toEqual({ template: FORENSICS_TEMPLATE, height: 1124, title: "Forensics summary" });

    const flat = visualizationInfo({ renderer: "custom_content", template: "<p>x</p>", height: 640, title: "Flat" });
    expect(flat.title).toBe("Flat");
    expect(flat.definition).toEqual({ template: "<p>x</p>", height: 640, title: "Flat" });

    const chart = visualizationInfo({
      query: "Alerts by host",
      esql: "FROM alerts",
      chart_type: "bar",
      time_range: { from: "now-24h", to: "now" },
      visualization: { layers: [] },
      extra: 1,
    });
    expect(chart).toMatchObject({ request: "Alerts by host", esql: "FROM alerts", chartType: "bar", timeRange: "now-24h to now" });
    expect(chart.knownKeys).not.toContain("extra");
    // Shapes it cannot read stay out of the known keys, so they are still shown generically.
    const odd = visualizationInfo({ query: { nested: true }, time_range: "last day" });
    expect(odd.knownKeys).not.toContain("query");
    expect(odd.knownKeys).not.toContain("time_range");
    expect(odd.definition).toBeUndefined();
  });

  it("uses Kibana's wording for Attack Discovery verdicts", () => {
    expect(verdictLabel("true_positive")).toBe("True positive");
    expect(verdictLabel("false_positive")).toBe("False positive");
    expect(verdictLabel("inconclusive")).toBe("Inconclusive");
    expect(verdictLabel("failed")).toBe("Analysis failed");
    expect(verdictLabel("needs_review")).toBe("Needs review");
  });

  it("splits render_attachment placeholders out of agent responses", () => {
    expect(splitRenderAttachments('Before\n<render_attachment id="a-1" />\nAfter')).toEqual([
      { kind: "markdown", text: "Before\n" },
      { kind: "attachment", id: "a-1" },
      { kind: "markdown", text: "\nAfter" },
    ]);
  });
});
