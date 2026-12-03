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
} from "./attachments";
import { deadlineLabel, getPhaseMeta, isWorkerActor } from "./helpers";
import {
  buildTimeline,
  eventLabel,
  eventMessageText,
  messageStepText,
  reasoningStepText,
  stepLabel,
  summarizeEvent,
} from "./timeline";
import { makeCurrentInvestigation, makeInvestigation } from "./testFixtures";

describe("getPhaseMeta", () => {
  it.each([
    [{ status: "pending" }, "Needs review", "primary"],
    [{ status: "pending", decision: "approved" as const }, "Applying", "primary"],
    [{ status: "executing", decision: "approved" as const }, "Applying", "primary"],
    [{ status: "succeeded", decision: "approved" as const }, "Applied", "success"],
    [{ status: "failed", decision: "approved" as const }, "Failed", "danger"],
    [{ status: "no_action", decision: "approved" as const }, "Approved – no action", "default"],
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
      ["security.brand_new_thing", "Brand new thing", "other"],
    ]) {
      expect(attachmentTypeLabel(type), type).toBe(label);
      expect(attachmentGroup(type), type).toBe(group);
    }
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
