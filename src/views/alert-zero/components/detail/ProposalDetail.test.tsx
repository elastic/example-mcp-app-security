/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import React from "react";
import { afterEach, describe, it, expect, vi } from "vitest";
import { cleanup, render, fireEvent, waitFor, within, screen } from "@testing-library/react";
import {
  ACTION_WORKFLOW_IDS,
  PROPOSAL_FIELD_KEYS,
  toProposalCard,
  type AlertZeroInvestigation,
  type AlertZeroProposalDetail,
} from "../../../../shared/alert-zero-types";
import type { AlertZeroApi } from "../../api";
import { ALERT_ZERO_APP_TOOLS } from "../../api";
import type { ProposalDetailProps } from "../../types";
import { ProposalCard } from "../list/ProposalCard";
import { ActionInputView } from "./ActionInputView";
import { VISUALIZATION_NOTE } from "./attachmentRenderers";
import { ALERTS_NOT_LOADED_TITLE } from "./EvidenceTab";
import { ALERT_DETAILS_NOT_LOADED } from "./primitives";
import { coverageSections, type ProposalFieldKey } from "./fieldCoverage";
import { formatDateTime } from "./helpers";
import { ProposalDetail } from "./ProposalDetail";
import {
  FULL_PROPOSAL,
  HTTP_ERROR_RAW,
  HTTP_ERROR_READABLE,
  SIBLING,
  TRIAGE_TAG,
  makeCurrentInvestigation,
  makeDetail,
  makeInvestigation,
} from "./testFixtures";

function makeApi(
  opts: {
    investigationError?: string;
    detail?: () => AlertZeroProposalDetail;
    investigation?: () => AlertZeroInvestigation;
  } = {},
) {
  const callTool = vi.fn(async (name: string) => {
    if (name === ALERT_ZERO_APP_TOOLS.detail) return (opts.detail ?? makeDetail)();
    if (name === ALERT_ZERO_APP_TOOLS.investigation) {
      if (opts.investigationError) throw new Error(opts.investigationError);
      return (opts.investigation ?? makeInvestigation)();
    }
    throw new Error(`unexpected tool ${name}`);
  });
  const api = {
    callTool,
    openLink: vi.fn(),
    sendMessage: vi.fn(),
    downloadFile: vi.fn(),
  };
  return api as typeof api & AlertZeroApi;
}

function renderDetail(api: AlertZeroApi, props: Partial<ProposalDetailProps> = {}) {
  return render(
    <ProposalDetail
      card={toProposalCard(FULL_PROPOSAL)}
      spaceId="soc-space"
      kibanaUrl="http://kibana.test"
      api={api}
      {...props}
    />,
  );
}

async function waitForLoaded(container: HTMLElement) {
  await waitFor(() => expect(container.querySelector('[data-section="Why"]')).toBeTruthy());
  await waitFor(() => expect(screen.getByRole("tab", { name: /Evidence/ }).textContent).toMatch(/\d/));
}

function openTab(name: RegExp) {
  fireEvent.click(screen.getByRole("tab", { name }));
}

/** Distinctive rendered text per field; per-section overrides where the display differs. */
const EXPECTED: Record<ProposalFieldKey, string | Record<string, string>> = {
  id: "prop-current-0002",
  spaceId: "soc-space",
  conversationId: "conv-1234",
  title: "Isolate host WIN-ANALYST01",
  comment: "Emotet and Qbot are running under jsmith",
  actionWorkflowId: "system-alertzero-action-isolate-host",
  actionInput: "agent-5cdcd6f1d75392d9",
  actionExecutionId: "action-exec-8888",
  status: { Header: "Failed", Provenance: "failed" },
  decision: "Approved",
  supersededBy: "prop-next-0003",
  rootProposalId: "prop-root-0001",
  supersedes: "prop-root-0001",
  revision: "Revision 2 of 3",
  impact: "High impact",
  confidence: "Medium confidence",
  category: "Respond",
  skipDiscardReason: "Not needed",
  origin: "alertzero",
  expiresAt: formatDateTime(FULL_PROPOSAL.expiresAt),
  decidedBy: "Dana Analyst",
  decidedAt: formatDateTime(FULL_PROPOSAL.decidedAt),
  decisionMode: "Auto-approved",
  dismissReason: "False positive",
  rationale: "approved after reviewing the Fleet status",
  executionError: "Endpoint agent offline",
  previousExecutionError: "Timeout contacting Fleet server",
  gate: "Workflow gate",
  workflowExecutionId: "wf-exec-7777",
  gateReleasedAt: formatDateTime(FULL_PROPOSAL.gateReleasedAt),
  resolveExecutionId: "resolve-exec-9999",
  liftedGateReleasedAt: formatDateTime(FULL_PROPOSAL.liftedGateReleasedAt),
  createdAt: formatDateTime(FULL_PROPOSAL.createdAt),
  createdBy: "Worker Service",
  action: "Isolates Elastic Defend endpoints from the network.",
  conversationTitle: "Phishing to Emotet/Qbot Infection Chain",
  conversationAgentId: "elastic-ai-agent",
  conversationStatus: "Closed",
  conversationAssignees: "Riley Responder",
  entityIds: "host:host-win-analyst01",
};

describe("ProposalDetail — field coverage", () => {
  it("renders every proposal field inside each section FIELD_COVERAGE names", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(Object.keys(EXPECTED).sort()).toEqual([...PROPOSAL_FIELD_KEYS].sort());

    const missing: string[] = [];
    for (const key of PROPOSAL_FIELD_KEYS) {
      for (const section of coverageSections(key)) {
        const expected = EXPECTED[key];
        const text = typeof expected === "string" ? expected : expected[section];
        const el = container.querySelector(`[data-section="${section}"]`);
        if (!text || !el?.textContent?.includes(text)) missing.push(`${key} → ${section} (${text})`);
      }
    }
    expect(missing).toEqual([]);
  });

  it("calls detail and investigation in parallel with the card's ids", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(api.callTool).toHaveBeenCalledWith(ALERT_ZERO_APP_TOOLS.detail, { proposalId: "prop-current-0002", spaceId: "soc-space" });
    expect(api.callTool).toHaveBeenCalledWith(ALERT_ZERO_APP_TOOLS.investigation, { conversationId: "conv-1234", spaceId: "soc-space" });
  });

  it("renders the header from the card before the detail call returns", () => {
    const api = makeApi();
    api.callTool.mockImplementation(() => new Promise(() => {}));
    const { container } = renderDetail(api);
    const header = container.querySelector('[data-section="Header"]');
    expect(header?.textContent).toContain("Isolate host WIN-ANALYST01");
    expect(header?.textContent).toContain("Phishing to Emotet/Qbot Infection Chain");
    expect(screen.getByText("Loading proposal…")).toBeInTheDocument();
  });

  it("shows the action card details and the exact input JSON", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    const what = container.querySelector('[data-section="What happens if you approve"]') as HTMLElement;
    expect(what.textContent).toContain("Network-isolate 2 endpoints");
    expect(what.textContent).toContain("agent-1a05df104769c426");
    expect(what.textContent).toContain("Contain WIN-ANALYST01 while remediation proceeds");
    expect(what.textContent).toContain("Affected hosts");
    expect(what.textContent).toContain("Approval depends on autonomy");
    fireEvent.click(within(what).getByRole("button", { name: /Exact input that will run/ }));
    expect(what.querySelector("pre")?.textContent).toContain('"endpoint_ids"');
  });

  it("navigates to siblings and revisions with a full card", async () => {
    const api = makeApi();
    const onSelectProposal = vi.fn();
    const { container } = renderDetail(api, { onSelectProposal });
    await waitForLoaded(container);
    fireEvent.click(screen.getByRole("button", { name: /Kill process regsvr32\.exe/ }));
    expect(onSelectProposal).toHaveBeenCalledTimes(1);
    const card = onSelectProposal.mock.calls[0][0];
    expect(card.id).toBe(SIBLING.id);
    expect(card.investigationTitle).toBe("Phishing to Emotet/Qbot Infection Chain");
    expect(card.assignees).toEqual([expect.objectContaining({ uid: "u_riley", fullName: "Riley Responder" })]);
  });
});

describe("ProposalDetail — agent activity", () => {
  it("merges events and rounds into one timeline without duplicating round replays", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(screen.getByRole("tab", { name: /Agent activity/ }).textContent).toContain("8");
    openTab(/Agent activity/);

    const body = container.querySelector(".azd-body") as HTMLElement;
    for (const text of [
      "Excel phishing led to Emotet and Qbot on WIN-ANALYST01.",
      "Attack Discovery review covering 11 detection alerts.",
      "Handed off to Forensics Watch",
      "meta-extra-value",
      "wf-run-aaaa",
      "Riley Responder",
      'Review started for "Phishing to Emotet/Qbot Infection Chain".',
      "Proposed an action",
      "Agent run failed: Inference stream exceeded the maximum allowed duration",
      "Prompt answer text",
      "bar-future",
      "platform.core.execute_esql",
      "SRV-FILE",
      "ENOENT: no such file",
      "Here is the decision waiting on you.",
      "Approve it soon.",
      "80,476 in",
    ]) {
      expect(body.textContent, text).toContain(text);
    }
    expect(within(body).getAllByText("Worker").length).toBeGreaterThan(0);
    expect(within(body).getAllByText("What should I do next?")).toHaveLength(1);
    expect(body.querySelectorAll(".azd-prow.is-current").length).toBeGreaterThanOrEqual(1);

    fireEvent.click(within(body).getByRole("button", { name: /Thinking/ }));
    expect(body.textContent).toContain("Let me pull the alerts first.");
    fireEvent.click(within(body).getByRole("button", { name: /Other result/ }));
    expect(body.textContent).toContain("other-result-payload");
    fireEvent.click(within(body).getByRole("button", { name: /Execution events/ }));
    expect(body.textContent).toContain("trace-round-1");
  });

  it("jumps from an attachment chip to the highlighted Evidence card", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    openTab(/Agent activity/);
    const chip = screen.getAllByRole("button", { name: /Added\s*Attack Discovery/ })[0];
    fireEvent.click(chip);
    expect(screen.getByRole("tab", { name: /Evidence/ })).toHaveAttribute("aria-selected", "true");
    await waitFor(() =>
      expect(container.querySelector('[data-attachment-id="attack-discovery"]')).toHaveClass("is-highlighted"),
    );
  });
});

describe("ProposalDetail — evidence", () => {
  it("renders every attachment type with its distinctive content", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(screen.getByRole("tab", { name: /Evidence/ }).textContent).toContain("15");
    openTab(/Evidence/);
    const body = container.querySelector(".azd-body") as HTMLElement;

    for (const group of ["Proposals", "Attack", "Verdict", "Impact", "Alerts", "Timeline", "IOCs", "Hypotheses", "Rules", "Threat & signals", "Queries", "Notes", "Other"]) {
      expect(body.querySelector(`[data-group] h3`) && within(body).getAllByText(group).length, group).toBeTruthy();
    }
    const ad = body.querySelector('[data-attachment-id="attack-discovery"]') as HTMLElement;
    expect(ad.textContent).toContain("Infection on WIN-ANALYST01 as jsmith.");
    expect(ad.textContent).not.toContain("f2011eed");
    expect(ad.textContent).toContain("Initial Access");
    expect(ad.textContent).toContain("v1 of 1");
    expect(ad.textContent).toContain("Read-only");

    for (const text of [
      "Emotet Malware Detected",
      "alert-3",
      "jsmith@WIN-ANALYST01",
      "Hidden",
      "True positive",
      "This discovery holds up as a true positive.",
      "EXCEL.EXE spawns regsvr32.exe",
      "77.75.230.128",
      "C2 server, fetched 19825.dat",
      "Phishing macro dropper",
      "80% confidence",
      "EXCEL.EXE was the parent process",
      "Emotet Rule Name",
      "Qbot campaign report",
      'FROM logs-* | WHERE host.name == "WIN-ANALYST01"',
      "Analyst note: double-check backups",
      "mystery-value",
      "Second draft note",
      "Kill process regsvr32.exe",
    ]) {
      expect(body.textContent, text).toContain(text);
    }
    expect(body.textContent).not.toContain("Removed note content");
  });

  it("toggles removed attachments, switches versions, and downloads IOCs as CSV", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    openTab(/Evidence/);
    const body = container.querySelector(".azd-body") as HTMLElement;

    fireEvent.click(within(body).getByRole("switch", { name: /Show removed/ }));
    expect(body.textContent).toContain("Removed note content");
    expect(within(body).getAllByText("Removed").length).toBeGreaterThan(0);

    fireEvent.click(within(body).getByRole("button", { name: "v1" }));
    expect(body.textContent).toContain("First draft note");

    fireEvent.click(within(body).getByRole("button", { name: /Download CSV/ }));
    expect(api.downloadFile).toHaveBeenCalledWith(
      expect.objectContaining({
        mimeType: "text/csv",
        text: expect.stringContaining("ips,77.75.230.128,\"C2 server, fetched 19825.dat\""),
      }),
    );
    expect(api.downloadFile.mock.calls[0][0].text.startsWith("category,value,comment\n")).toBe(true);
  });
});

describe("ProposalDetail — all fields", () => {
  it("labels each field with its section and surfaces unknown server fields", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    openTab(/All fields/);
    const body = container.querySelector(".azd-body") as HTMLElement;
    expect(body.textContent).toContain("→ Why");
    expect(body.textContent).toContain("→ What happens if you approve");
    const other = within(body).getByText("Other fields").closest("section") as HTMLElement;
    expect(other.textContent).toContain("futureField");
    expect(other.textContent).toContain("from-the-future");
    for (const text of ["template_id", "investigation", "read_only", "access_control", "custom_meta", "canDecide"]) {
      expect(body.textContent, text).toContain(text);
    }
  });

  it("flags unknown fields from the Proposal tab", async () => {
    const api = makeApi();
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(container.querySelector('[data-section="Provenance"]')?.textContent).toContain("futureField");
  });
});

describe("ProposalDetail — failures and footer", () => {
  it("keeps the Proposal tab working when the investigation fails", async () => {
    const api = makeApi({ investigationError: "Conversation not found" });
    const { container } = renderDetail(api);
    await waitFor(() => expect(container.querySelector('[data-section="Why"]')).toBeTruthy());
    expect(container.querySelector('[data-section="Why"]')?.textContent).toContain("Emotet and Qbot");
    openTab(/Agent activity/);
    await waitFor(() => expect(screen.getByText("Couldn't load the investigation")).toBeInTheDocument());
    expect(screen.getByText("Conversation not found")).toBeInTheDocument();
  });

  it("renders the footer slot and link buttons", async () => {
    const api = makeApi();
    const renderFooterActions = vi.fn(() => <button type="button">Approve</button>);
    const { container } = renderDetail(api, { renderFooterActions });
    await waitForLoaded(container);
    expect(screen.getByRole("button", { name: "Approve" })).toBeInTheDocument();
    const [loaded, reload] = renderFooterActions.mock.calls.at(-1) as unknown as [
      { detail: { proposal: { id: string } }; investigation?: unknown },
      () => void,
    ];
    expect(loaded.detail.proposal.id).toBe("prop-current-0002");
    expect(loaded.investigation).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Open in Alert Zero/ }));
    expect(api.openLink).toHaveBeenCalledWith(makeDetail().links.alertZero);
    fireEvent.click(screen.getByRole("button", { name: /Open chat in Agent Builder/ }));
    expect(api.openLink).toHaveBeenCalledWith(makeDetail().links.agentBuilder);
    fireEvent.click(screen.getByRole("button", { name: /Ask Claude about this/ }));
    expect(api.sendMessage).toHaveBeenCalledWith(
      'Explain Alert Zero proposal prop-current-0002 ("Isolate host WIN-ANALYST01") using get-alert-zero-proposal, and tell me whether I should approve it.',
    );

    const calls = api.callTool.mock.calls.length;
    reload();
    await waitFor(() => expect(api.callTool.mock.calls.length).toBe(calls + 2));
  });
});

type DetailProposal = AlertZeroProposalDetail["proposal"];

function detailWith(overrides: Partial<DetailProposal>): () => AlertZeroProposalDetail {
  return () => {
    const detail = makeDetail();
    return { ...detail, proposal: { ...detail.proposal, ...overrides } };
  };
}

/** `FULL_PROPOSAL` as it looks while it still waits for a human. */
const AWAITING: Partial<DetailProposal> = {
  status: "pending",
  decision: undefined,
  decidedBy: undefined,
  decidedAt: undefined,
  decisionMode: undefined,
  dismissReason: undefined,
  rationale: undefined,
  executionError: undefined,
  supersededBy: undefined,
};

function section(container: HTMLElement, name: string): HTMLElement {
  return container.querySelector(`[data-section="${name}"]`) as HTMLElement;
}

describe("ProposalDetail — decision mode, gate and investigation status", () => {
  it("says a human decided when the decision mode is manual", async () => {
    const { container } = renderDetail(makeApi({ detail: detailWith({ decisionMode: "manual" }) }));
    await waitForLoaded(container);
    const outcome = section(container, "Outcome");
    expect(outcome.textContent).toContain("Approved");
    expect(outcome.textContent).toContain("Approved· Decided by a person");
    expect(outcome.textContent).not.toContain("Auto-approved");
  });

  it("flags a closed investigation in the header and explains it while the proposal is still open", async () => {
    const { container } = renderDetail(makeApi({ detail: detailWith(AWAITING) }));
    await waitForLoaded(container);
    expect(within(section(container, "Header")).getByText("Closed")).toHaveClass("az-badge--warning");
    expect(section(container, "Investigation").textContent).toContain(
      "This investigation was closed while the proposal is still awaiting a decision.",
    );
  });

  it("does not explain a closed investigation on a proposal that was already decided", async () => {
    const { container } = renderDetail(makeApi());
    await waitForLoaded(container);
    expect(within(section(container, "Header")).getByText("Closed")).toHaveClass("az-badge--default");
    expect(section(container, "Investigation").textContent).toContain("Closed");
    expect(section(container, "Investigation").textContent).not.toContain("still awaiting a decision");
  });

  it("shows an open investigation as open, without a header badge", async () => {
    const open = { conversationStatus: "open" } as const;
    const { container } = renderDetail(makeApi({ detail: detailWith(open) }), {
      card: toProposalCard({ ...FULL_PROPOSAL, ...open }),
    });
    await waitForLoaded(container);
    expect(within(section(container, "Header")).queryByText("Closed")).toBeNull();
    expect(within(section(container, "Investigation")).getByText("Open")).toBeInTheDocument();
  });

  const CAN_STILL_DECIDE = "that decision has not been recorded, so the proposal can still be decided";
  const BEING_RECORDED = "the approval is being recorded";
  const CAN_DECIDE_AGAIN = "that approval did not go through, so the proposal can be decided again";

  async function provenanceOf(overrides: Partial<DetailProposal>): Promise<string> {
    const { container } = renderDetail(makeApi({ detail: detailWith(overrides) }));
    await waitForLoaded(container);
    return section(container, "Provenance").textContent ?? "";
  }

  it("says a gateless proposal that was approved is being recorded", async () => {
    const provenance = await provenanceOf({ ...AWAITING, gate: "none", skipDiscardReason: false });
    expect(provenance).toContain("No gate");
    expect(provenance).toContain(`Decision submitted${formatDateTime(FULL_PROPOSAL.gateReleasedAt)}`);
    expect(provenance).toContain(BEING_RECORDED);
    expect(provenance).not.toContain(CAN_STILL_DECIDE);
    // Approved again after an earlier lift: that lift is history, not a prompt to decide.
    expect(provenance).toContain("Earlier approval lifted");
    expect(provenance).not.toContain(CAN_DECIDE_AGAIN);
    expect(provenance).toContain("Asked when declining");
  });

  it("only notes an unrecorded submission on a gated proposal, never that it is in progress", async () => {
    for (const gate of ["workflow", undefined] as const) {
      const provenance = await provenanceOf({ ...AWAITING, gate, liftedGateReleasedAt: undefined });
      expect(provenance, String(gate)).toContain(`Decision submitted${formatDateTime(FULL_PROPOSAL.gateReleasedAt)}`);
      expect(provenance, String(gate)).toContain(CAN_STILL_DECIDE);
      expect(provenance, String(gate)).not.toContain(BEING_RECORDED);
      expect(provenance, String(gate)).not.toMatch(/in progress/i);
      cleanup();
    }
  });

  it("says a lifted approval can be decided again only while the proposal is undecided", async () => {
    const undecided = await provenanceOf({ ...AWAITING, gate: "none", gateReleasedAt: undefined });
    expect(undecided).toContain(`Earlier approval lifted${formatDateTime(FULL_PROPOSAL.liftedGateReleasedAt)}`);
    expect(undecided).toContain(CAN_DECIDE_AGAIN);
    cleanup();

    // FULL_PROPOSAL is decided (approved, failed): the rows stay as plain history.
    const decided = await provenanceOf({});
    expect(decided).toContain(`Earlier approval lifted${formatDateTime(FULL_PROPOSAL.liftedGateReleasedAt)}`);
    expect(decided).toContain(`Decision submitted${formatDateTime(FULL_PROPOSAL.gateReleasedAt)}`);
    for (const note of [CAN_DECIDE_AGAIN, CAN_STILL_DECIDE, BEING_RECORDED]) {
      expect(decided, note).not.toContain(note);
    }
    cleanup();

    const expired = await provenanceOf({ ...AWAITING, status: "expired", gateReleasedAt: undefined });
    expect(expired).toContain("Earlier approval lifted");
    expect(expired).not.toContain(CAN_DECIDE_AGAIN);
  });

  it("hides the new fields when the server does not send them", async () => {
    const { container } = renderDetail(
      makeApi({
        detail: detailWith({
          actionExecutionId: undefined,
          skipDiscardReason: undefined,
          decisionMode: undefined,
          gate: undefined,
          gateReleasedAt: undefined,
          resolveExecutionId: undefined,
          liftedGateReleasedAt: undefined,
          conversationStatus: undefined,
        }),
      }),
      { card: toProposalCard({ ...FULL_PROPOSAL, conversationStatus: undefined }) },
    );
    await waitForLoaded(container);
    const provenance = section(container, "Provenance").textContent ?? "";
    for (const label of ["Gate", "Decision submitted", "Earlier approval lifted", "Resolve execution", "Action execution", "Decline reason"]) {
      expect(provenance, label).not.toContain(label);
    }
    expect(section(container, "Outcome").textContent).not.toContain("Auto-approved");
    expect(within(section(container, "Header")).queryByText("Closed")).toBeNull();
  });

  it("names what the action acts on", async () => {
    const action = { ...FULL_PROPOSAL.action!, subject: ["host", "process"] };
    const { container } = renderDetail(makeApi({ detail: detailWith({ action }) }));
    await waitForLoaded(container);
    expect(section(container, "What happens if you approve").textContent).toContain("Acts on host, process");
  });

  it("reads a single assignee stored as a bare string", async () => {
    const { container } = renderDetail(
      makeApi({ detail: detailWith({ conversationAssignees: undefined }), investigation: makeCurrentInvestigation }),
    );
    await waitForLoaded(container);
    await waitFor(() => expect(section(container, "Investigation").textContent).toContain("Riley Responder"));
  });
});

describe("ActionInputView — action inputs", () => {
  function renderInput(actionWorkflowId: string, actionInput: Record<string, unknown>, ruleContext?: AlertZeroProposalDetail["ruleContext"]) {
    return render(<ActionInputView actionWorkflowId={actionWorkflowId} actionInput={actionInput} ruleContext={ruleContext} />)
      .container;
  }

  it("renders a memory dump as a process action", () => {
    const container = renderInput(ACTION_WORKFLOW_IDS.memoryDump, {
      endpoint_ids: ["agent-dump-1", "agent-dump-2"],
      parameters: { type: "process", pid: 4242, future_param: "future-param-value" },
      comment: "Capture the injected regsvr32",
      future_input: "future-input-value",
    });
    const text = container.textContent ?? "";
    expect(text).toContain("Dump the memory of process pid 4242 for offline analysis on 2 endpoints.");
    for (const expected of ["agent-dump-1", "agent-dump-2", "Dump type", "Process", "Capture the injected regsvr32"]) {
      expect(text, expected).toContain(expected);
    }
    expect(text).toContain("future_param");
    expect(text).toContain("future-param-value");
    expect(text).toContain("future_input");
    expect(text).toContain("future-input-value");
  });

  it("identifies a memory dump target by entity id", () => {
    const text =
      renderInput(ACTION_WORKFLOW_IDS.memoryDump, {
        endpoint_ids: ["agent-dump-1"],
        parameters: { type: "process", entity_id: "entity-abc-123" },
      }).textContent ?? "";
    expect(text).toContain("Dump the memory of process by entity id for offline analysis on 1 endpoint.");
    expect(text).toContain("entity-abc-123");
  });

  it("keeps showing kill_descendants on older kill-process proposals", () => {
    const text =
      renderInput(ACTION_WORKFLOW_IDS.killProcess, {
        endpoint_ids: ["agent-1"],
        parameters: { pid: 2052, kill_descendants: true, type: "not-a-dump" },
      }).textContent ?? "";
    expect(text).toContain("Kill process pid 2052 on 1 endpoint, including all descendant processes.");
    expect(text).toContain("Kill descendants");
    expect(text).not.toContain("Dump type");
    expect(text).toContain("not-a-dump");
  });

  it("renders closing an Attack Discovery investigation", () => {
    const container = renderInput(ACTION_WORKFLOW_IDS.closeAttackDiscoveryInvestigation, {
      investigation_id: "conv-close-1",
      attack_discovery_id: "ad-close-1",
      close_reason: "false_positive",
      attack_reason: "benign_positive",
      summary: "The **macro** was a signed finance template.",
      future_input: "future-input-value",
    });
    const text = container.textContent ?? "";
    expect(text).toContain("as false positive.");
    for (const expected of [
      "Investigation",
      "conv-close-1",
      "Attack Discovery",
      "ad-close-1",
      "Close reason",
      "False positive",
      "Attack reason",
      "Benign positive",
      "Summary",
      "was a signed finance template.",
      "future_input",
      "future-input-value",
    ]) {
      expect(text, expected).toContain(expected);
    }
    expect(container.querySelector("strong")?.textContent).toBe("false positive");
    expect(text).not.toContain("investigation_id");
  });

  it("falls back to generic rows for close inputs in a shape it does not know", () => {
    const text =
      renderInput(ACTION_WORKFLOW_IDS.closeAttackDiscoveryInvestigation, {
        investigation_id: "conv-close-1",
        close_reason: { code: "odd-close-reason" },
        attack_reason: "brand_new_reason",
      }).textContent ?? "";
    expect(text).toContain("Brand new reason");
    expect(text).toContain("close_reason");
    expect(text).toContain("odd-close-reason");
  });

  it("treats expected_revision and investigation_id as known enable-rule inputs", () => {
    const input = { id: "rule-so-1", expected_revision: 7, investigation_id: "conv-1234", future_input: "future-input-value" };
    const container = renderInput(ACTION_WORKFLOW_IDS.enableRule, input, {
      current: { name: "Emotet Rule Name", enabled: false, revision: 9 },
    });
    const text = container.textContent ?? "";
    expect(text).toContain("(currently disabled)");
    expect(text).toContain("Emotet Rule Name");
    expect(text).toContain("Expected rule revision 7");
    expect(text).toContain("current 9");
    expect(text).toContain("the rule changed since this was proposed");
    expect(text).toContain("conv-1234");
    expect(text).not.toContain("expected_revision");
    expect(text).not.toContain("investigation_id");
    expect(text).toContain("future_input");
  });

  it("renders an action it does not know generically", () => {
    const text = renderInput("system-alertzero-action-from-the-future", { some_key: "some-future-value" }).textContent ?? "";
    expect(text).toContain("some_key");
    expect(text).toContain("some-future-value");
  });
});

describe("ProposalDetail — evidence from current Kibana", () => {
  async function openEvidence() {
    const api = makeApi({ investigation: makeCurrentInvestigation });
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(screen.getByRole("tab", { name: /Evidence/ }).textContent).toContain("29");
    openTab(/Evidence/);
    const body = container.querySelector(".azd-body") as HTMLElement;
    const card = (id: string) => body.querySelector(`[data-attachment-id="${id}"]`) as HTMLElement;
    return { body, card };
  }

  const NO_ALERTS = "No alerts carry this tag yet.";
  const NOT_LOADED = "The alerts carrying this tag were not loaded.";

  it("lists the alerts loaded for an attachment's tags and shows how many more match", async () => {
    const { card } = await openEvidence();
    const tagged = card("tagged-alerts");
    expect(tagged.textContent).toContain("Alerts tagged");
    expect(tagged.textContent).toContain(TRIAGE_TAG);
    expect(tagged.textContent).toContain("Tagged Qbot Beacon");
    expect(tagged.textContent).toContain("SRV-TAGGED");
    expect(tagged.textContent).toContain("Tagged Credential Dump");
    expect(tagged.querySelectorAll(".azd-alert")).toHaveLength(2);
    expect(tagged.querySelector(".azd-count")?.textContent).toBe("2 of 5");
    expect(tagged.textContent).toContain("More alerts matched than were loaded");
    for (const wrong of [NO_ALERTS, NOT_LOADED, "none were loaded"]) expect(tagged.textContent, wrong).not.toContain(wrong);
  });

  it("says alerts match but none were loaded when the server's alert budget was spent", async () => {
    const { card } = await openEvidence();
    const spent = card("tagged-budget-spent");
    expect(spent.textContent).toContain("az:budget-spent");
    expect(spent.textContent).toContain("7 alerts match; none were loaded.");
    expect(spent.textContent).not.toContain(NO_ALERTS);
    expect(spent.querySelectorAll(".azd-alert")).toHaveLength(0);
    expect(spent.querySelector(".azd-count")).toBeNull();

    // A total with no id list at all reads the same way.
    const totalOnly = card("tagged-total-only");
    expect(totalOnly.textContent).toContain("1 alert matches; none were loaded.");
    expect(totalOnly.textContent).not.toContain(NO_ALERTS);
  });

  it("shows the empty state only when the total is zero", async () => {
    const { card } = await openEvidence();
    const empty = card("tagged-empty");
    expect(empty.textContent).toContain("Alerts tagged");
    expect(empty.textContent).toContain("az:triage_investigation:conv-empty");
    expect(empty.textContent).toContain(NO_ALERTS);
    expect(empty.textContent).not.toContain(NOT_LOADED);
    expect(empty.querySelectorAll(".azd-alert")).toHaveLength(0);
    expect(empty.querySelector(".azd-count")).toBeNull();
  });

  it("stays neutral about a tagged attachment the server looked nothing up for", async () => {
    const { card } = await openEvidence();
    const unresolved = card("tagged-unresolved");
    expect(unresolved.textContent).toContain("az:not-resolved");
    expect(unresolved.textContent).toContain(NOT_LOADED);
    expect(unresolved.textContent).not.toContain(NO_ALERTS);
    expect(unresolved.textContent).not.toContain("none were loaded");
    expect(unresolved.querySelector(".azd-count")).toBeNull();
  });

  it("does not claim an empty tag when ids came back empty without a total", async () => {
    const api = makeApi({
      investigation: () => ({ ...makeCurrentInvestigation(), attachmentAlertTotals: undefined }),
    });
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    openTab(/Evidence/);
    const card = (id: string) => container.querySelector(`[data-attachment-id="${id}"]`) as HTMLElement;
    expect(card("tagged-empty").textContent).toContain(NOT_LOADED);
    expect(card("tagged-empty").textContent).not.toContain(NO_ALERTS);
    expect(card("tagged-alerts").querySelector(".azd-count")?.textContent).toBe("2");
  });

  it("shows listed alerts first and tagged ones after when an attachment has both", async () => {
    const { card } = await openEvidence();
    const mixed = card("mixed-alerts");
    expect(mixed.textContent).toContain("Suspicious Regsvr32 Execution");
    expect(mixed.textContent).toContain("Also alerts tagged");
    expect(mixed.textContent).toContain("az:also-tagged");
    expect(mixed.textContent).toContain("Tagged Qbot Beacon");
    expect(mixed.querySelectorAll(".azd-alert")).toHaveLength(2);
    expect(mixed.querySelector(".azd-count")?.textContent).toBe("2");
    expect(mixed.textContent).toContain("mixed-label");

    const listed = card("correlated-alerts-0");
    expect(listed.textContent).toContain("Emotet Malware Detected");
    expect(listed.textContent).not.toContain("Alerts tagged");
    expect(listed.textContent).not.toContain("More alerts matched");
  });

  it("labels the newer attachment types and still renders their data", async () => {
    const { body, card } = await openEvidence();
    for (const [id, label, content] of [
      ["hunt-result", "Hunt coordinator result", "hunt-finding-text"],
      ["ai-brief", "Entity analytics AI brief", "ai-brief-text"],
      ["discover-1", "Discover session", "discover-session-title"],
      ["subject-1", "Investigation subject", "subject-alert-id"],
      ["future-1", "Custom future type", "mystery-value"],
    ]) {
      expect(card(id).querySelector(".azd-att-type")?.textContent, id).toBe(label);
      expect(card(id).textContent, id).toContain(content);
    }
    expect(card("hunt-result").textContent).toContain("Hidden");
    expect(card("hunt-result").closest("[data-group]")).toHaveAttribute("data-group", "threat");
    expect(card("discover-1").closest("[data-group]")).toHaveAttribute("data-group", "queries");
    expect(card("att-proposal-current").closest("[data-group]")).toHaveAttribute("data-group", "proposals");
    expect(card("hypotheses-1").closest("[data-group]")).toHaveAttribute("data-group", "hypotheses");
    expect(body.textContent).toContain("Kill process regsvr32.exe");
  });

  it("renders Attack Discovery verdicts readably", async () => {
    const { card } = await openEvidence();
    const failed = card("verdict-failed");
    expect(failed.closest("[data-group]")).toHaveAttribute("data-group", "verdict");
    expect(within(failed).getByText("Analysis failed")).toHaveClass("az-badge--default");
    expect(failed.textContent).toContain("The analysis could not complete.");
    expect(failed.textContent).toContain("attempt");

    const truePositive = card("analysis-verdict");
    expect(within(truePositive).getByText("True positive")).toHaveClass("az-badge--danger");
    expect(truePositive.textContent).toContain("Rationale");
    expect(truePositive.textContent).toContain("supports the chain");
  });
});

describe("ProposalDetail — visualization attachments", () => {
  async function openEvidence() {
    const { container } = renderDetail(makeApi({ investigation: makeCurrentInvestigation }));
    await waitForLoaded(container);
    openTab(/Evidence/);
    const card = (id: string) => container.querySelector(`[data-attachment-id="${id}"]`) as HTMLElement;
    return { container, card };
  }

  it("labels a visualization and says where to see it instead of dumping its template", async () => {
    const { container, card } = await openEvidence();
    const summary = card("forensics-summary");
    expect(summary.querySelector(".azd-att-type")?.textContent).toBe("Visualization");
    expect(summary.textContent).toContain("Forensics summary");
    expect(summary.textContent).toContain("Summary card for the endpoint analysis");
    expect(summary.textContent).toContain(VISUALIZATION_NOTE);
    expect(summary.textContent).toContain("Custom layout");
    // Nothing of the template is in the DOM by default: not as text, not as markup, not in an attribute.
    for (const marker of ["forensic-template-marker", "forensic-template-body", "flat-template-marker", "<style>", "1124"]) {
      expect(container.innerHTML, marker).not.toContain(marker);
    }
    expect(container.querySelector("iframe, style, .card")).toBeNull();

    const flat = card("flat-visualization");
    expect(flat.textContent).toContain("Flat layout title");
    expect(flat.textContent).toContain(VISUALIZATION_NOTE);
    for (const key of ["renderer", "template", "height"]) expect(flat.textContent, key).not.toContain(key);
  });

  it("keeps the template available as text behind the collapsed definition", async () => {
    const { card } = await openEvidence();
    const summary = card("forensics-summary");
    fireEvent.click(within(summary).getByRole("button", { name: /Visualization definition \(raw\)/ }));
    expect(summary.textContent).toContain("forensic-template-marker");
    expect(summary.textContent).toContain("1124");
    // Shown as text only: the template's elements never become DOM nodes.
    expect(summary.querySelector("style, .card, [onclick]")).toBeNull();
  });

  it("shows what a chart visualization asks for, and any key it does not know", async () => {
    const { card } = await openEvidence();
    const chart = card("lens-chart");
    for (const text of [
      "Alerts by host",
      "Bar",
      "now-24h to now",
      "FROM alerts | STATS count = COUNT(*) BY host.name",
      VISUALIZATION_NOTE,
      "future_viz_key",
      "future-viz-value",
    ]) {
      expect(chart.textContent, text).toContain(text);
    }
    expect(chart.textContent).not.toContain("lens-layer-marker");
  });
});

describe("ProposalDetail — alerts that could not be loaded", () => {
  const ALERTS_ERROR = "The API key cannot read the alerts index of space soc-space (403).";

  /** What the server sends when its alert lookups failed: no summaries, empty id lists, zero totals. */
  function failedLookups(): AlertZeroInvestigation {
    const base = makeCurrentInvestigation();
    return {
      ...base,
      alerts: {},
      attachmentAlertIds: { "tagged-alerts": [], "tagged-empty": [] },
      attachmentAlertTotals: { "tagged-alerts": 0, "tagged-empty": 0 },
      alertsTruncated: false,
      alertsError: ALERTS_ERROR,
    };
  }

  async function openEvidence(investigation: () => AlertZeroInvestigation) {
    const { container } = renderDetail(makeApi({ investigation }));
    await waitForLoaded(container);
    openTab(/Evidence/);
    const body = container.querySelector(".azd-body") as HTMLElement;
    const card = (id: string) => body.querySelector(`[data-attachment-id="${id}"]`) as HTMLElement;
    return { body, card };
  }

  it("warns once on top of the alerts evidence and never reads missing alerts as none", async () => {
    const { body, card } = await openEvidence(failedLookups);
    expect(within(body).getAllByText(ALERTS_ERROR)).toHaveLength(1);
    const callout = within(body).getByText(ALERTS_NOT_LOADED_TITLE).closest(".azd-callout") as HTMLElement;
    expect(callout).toHaveClass("azd-callout--warning");
    const alertsGroup = body.querySelector('[data-group="alerts"]') as HTMLElement;
    expect(alertsGroup.contains(callout)).toBe(true);
    expect(callout.compareDocumentPosition(card("correlated-alerts-0")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    expect(body.textContent).not.toMatch(/No alerts/i);
    expect(body.textContent).not.toContain("none were loaded");
    for (const id of ["tagged-alerts", "tagged-empty", "tagged-unresolved"]) {
      expect(card(id).textContent, id).toContain("The alerts carrying this tag were not loaded.");
      expect(card(id).querySelector(".azd-count"), id).toBeNull();
    }

    // Listed ids are still shown, each marked as not loaded rather than as an unknown alert.
    const listed = card("correlated-alerts-0");
    for (const id of ["alert-1", "alert-2", "alert-3"]) expect(listed.textContent, id).toContain(id);
    expect(within(listed).getAllByText(ALERT_DETAILS_NOT_LOADED)).toHaveLength(3);
    expect(listed.textContent).not.toContain("Emotet Malware Detected");

    const discovery = card("attack-discovery");
    fireEvent.click(within(discovery).getByRole("button", { name: /Correlated alerts/ }));
    expect(within(discovery).getByRole("button", { name: /Correlated alerts/ }).textContent).toContain("2");
    expect(within(discovery).getAllByText(ALERT_DETAILS_NOT_LOADED)).toHaveLength(2);
  });

  it("marks only the alerts that are missing when some did load", async () => {
    const { card } = await openEvidence(() => ({ ...makeCurrentInvestigation(), alertsError: ALERTS_ERROR }));
    const listed = card("correlated-alerts-0");
    expect(listed.textContent).toContain("Emotet Malware Detected");
    expect(within(listed).getAllByText(ALERT_DETAILS_NOT_LOADED)).toHaveLength(1);
    expect(card("tagged-alerts").querySelector(".azd-count")?.textContent).toBe("2 of 5");
    expect(card("tagged-budget-spent").textContent).toContain("7 alerts match; none were loaded.");
    expect(card("tagged-empty").textContent).not.toContain("No alerts carry this tag yet.");
  });

  it("puts the warning on top of the tab when no alerts group is shown", async () => {
    const onlyDiscovery = (): AlertZeroInvestigation => {
      const base = failedLookups();
      return {
        ...base,
        conversation: {
          ...base.conversation,
          attachments: base.conversation.attachments.filter((a) => a.type === "security.attack_discovery"),
        },
      };
    };
    const { body } = await openEvidence(onlyDiscovery);
    expect(body.querySelector('[data-group="alerts"]')).toBeNull();
    expect(within(body).getAllByText(ALERTS_ERROR)).toHaveLength(1);
    const callout = within(body).getByText(ALERTS_NOT_LOADED_TITLE).closest(".azd-callout") as HTMLElement;
    expect(callout.compareDocumentPosition(body.querySelector("[data-group]") as HTMLElement) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("changes nothing when every lookup succeeded", async () => {
    const { body, card } = await openEvidence(makeCurrentInvestigation);
    expect(within(body).queryByText(ALERTS_NOT_LOADED_TITLE)).toBeNull();
    expect(within(body).queryByText(ALERT_DETAILS_NOT_LOADED)).toBeNull();
    expect(card("tagged-empty").textContent).toContain("No alerts carry this tag yet.");
    // An id without a summary is still just the id, as before.
    expect(card("correlated-alerts-0").textContent).toContain("alert-3");
  });
});

describe("ProposalDetail — readable execution errors", () => {
  it("shows the error's message instead of raw JSON, keeping the raw string in the tooltip and on All fields", async () => {
    const { container } = renderDetail(
      makeApi({ detail: detailWith({ executionError: HTTP_ERROR_RAW, previousExecutionError: HTTP_ERROR_RAW }) }),
    );
    await waitForLoaded(container);
    for (const name of ["Previous attempt", "Outcome"]) {
      const error = section(container, name).querySelector(".azd-error-text") as HTMLElement;
      expect(error.textContent, name).toBe(HTTP_ERROR_READABLE);
      expect(error, name).toHaveAttribute("title", HTTP_ERROR_RAW);
      expect(section(container, name).textContent, name).not.toContain("statusCode");
    }

    openTab(/All fields/);
    const body = container.querySelector(".azd-body") as HTMLElement;
    expect(body.textContent).toContain(HTTP_ERROR_RAW);
  });

  it("leaves a plain-text error as it is, without a tooltip", async () => {
    const { container } = renderDetail(makeApi());
    await waitForLoaded(container);
    const error = section(container, "Previous attempt").querySelector(".azd-error-text") as HTMLElement;
    expect(error.textContent).toBe("Timeout contacting Fleet server");
    expect(error).not.toHaveAttribute("title");
  });
});

describe("deadline wording — queue card and detail header", () => {
  const NOW = Date.parse("2026-12-03T12:00:00.000Z");
  const SECOND = 1000;
  const MINUTE = 60 * SECOND;
  const HOUR = 60 * MINUTE;

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([
    ["2h32m", 2 * HOUR + 32 * MINUTE, "Expires in 2h"],
    ["23h59m", 23 * HOUR + 59 * MINUTE, "Expires in 23h"],
    ["24h", 24 * HOUR, "Expires in 24h"],
    ["47h59m", 47 * HOUR + 59 * MINUTE, "Expires in 47h"],
    ["48h", 48 * HOUR, "Expires in 2d"],
    ["59s", 59 * SECOND, "Expires in <1m"],
  ])("renders the same label in both for a proposal with %s left", (_name, left, expected) => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
    const card = toProposalCard({
      ...FULL_PROPOSAL,
      ...AWAITING,
      expiresAt: new Date(NOW + left).toISOString(),
    });
    const label = (el: Element | null) => /Expires in (?:<1m|\d+[mhd])|Past deadline/.exec(el?.textContent ?? "")?.[0];

    const queue = render(<ProposalCard card={card} selected={false} onSelect={() => {}} />);
    const onCard = label(queue.container.querySelector(".az-card-meta-main"));
    queue.unmount();

    const api = makeApi();
    api.callTool.mockImplementation(() => new Promise(() => {}));
    const { container } = renderDetail(api, { card });
    const inHeader = label(section(container, "Header").querySelector(".azd-caption"));

    expect(onCard).toBe(expected);
    expect(inHeader).toBe(expected);
  });
});

describe("ProposalDetail — agent activity from current Kibana", () => {
  async function openActivity() {
    const api = makeApi({ investigation: makeCurrentInvestigation });
    const { container } = renderDetail(api);
    await waitForLoaded(container);
    expect(screen.getByRole("tab", { name: /Agent activity/ }).textContent).toContain("21");
    openTab(/Agent activity/);
    return container.querySelector(".azd-body") as HTMLElement;
  }

  it("renders the newer step types readably and unknown ones generically", async () => {
    const body = await openActivity();
    for (const text of [
      "Interim answer",
      "Interim: the C2 beacon is confirmed.",
      "Delivered message",
      "Delivered: paging the on-call responder.",
      "slack-soc",
      "Injected context",
      "relevant-skills",
      "<relevant_skills>proposal-management</relevant_skills>",
      "skill_count",
      "Checking which hosts beaconed to the C2 address",
      "platform.core.search",
      "Brand new step",
      "future-step-payload",
      "Model reasoning",
      "unreadable-shape-thought",
    ]) {
      expect(body.textContent, text).toContain(text);
    }

    const thinking = within(body).getAllByRole("button", { name: /Thinking/ });
    expect(thinking).toHaveLength(2);
    for (const toggle of thinking) fireEvent.click(toggle);
    expect(body.textContent).toContain("Let me pull the alerts first.");
    expect(body.textContent).toContain("Model reasoning: the dropper chain matches Emotet.");
    expect(body.textContent).toContain("sig-abc");

    const intentCall = within(body).getByText("Checking which hosts beaconed to the C2 address").closest(".azd-tool") as HTMLElement;
    fireEvent.click(within(intentCall).getByRole("button", { name: /Call details/ }));
    expect(intentCall.textContent).toContain("invocation");
    expect(intentCall.textContent).toContain("dynamic");
  });

  it("labels the newer event types and summarises the ones it understands", async () => {
    const body = await openActivity();
    for (const text of [
      "Agent posted: containment is ready for review.",
      "Thread started",
      "thread-started-1",
      "Thread created",
      "thread-created-1",
      "Conversation created",
      "Title changed",
      '"New investigation" → "Phishing to Emotet/Qbot Infection Chain"',
      "Investigation details updated",
      "Changed: status, close_reason",
      "template_version",
      "Participants added",
      "Participants removed",
      "Visibility changed",
      "private → public",
      "Severity changed",
      "high → critical",
      "Investigation run failed",
      "Connector quota exceeded",
      "exec-failed-1",
      "Re-run the triage",
      "Investigation run timed out",
      "No response after 30 minutes",
      "bar-future",
    ]) {
      expect(body.textContent, text).toContain(text);
    }
    expect(within(body).getByRole("button", { name: /Restored\s*Note/ })).toBeInTheDocument();
    expect(within(body).getByText("Investigation run failed").closest(".azd-sys")).toHaveClass("azd-sys--danger");
    expect(within(body).getByText("Investigation run timed out").closest(".azd-sys")).toHaveClass("azd-sys--warning");

    const agentMessage = within(body).getByText("Agent posted: containment is ready for review.").closest(".azd-msg") as HTMLElement;
    expect(agentMessage).toHaveClass("azd-msg--bot");
    expect(agentMessage.textContent).toContain("Agent");
    expect(agentMessage.textContent).toContain("channel");
  });

  it("shows a closed investigation with a single assignee and a single workflow run", async () => {
    const body = await openActivity();
    const card = within(body).getByRole("region", { name: "Investigation" });
    expect(within(card).getByText("Closed")).toBeInTheDocument();
    expect(card.textContent).toContain("Riley Responder");
    expect(card.textContent).toContain("wf-run-single");
    expect(card.textContent).toContain("resolved");
  });
});
