/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, fireEvent, waitFor, act, screen, within } from "@testing-library/react";
import { App } from "./App.js";
import { createMcpAppBootstrap } from "../../shared/mcp-app-bootstrap.js";
import {
  toProposalCard,
  type AlertZeroDecisionResult,
  type AlertZeroListResult,
  type AlertZeroProposalDetail,
} from "../../shared/alert-zero-types.js";
import { FULL_PROPOSAL, makeDetail, makeInvestigation } from "./components/detail/testFixtures.js";

type ToolParams = { name: string; arguments?: Record<string, unknown> };
type DetailProposal = AlertZeroProposalDetail["proposal"];

// The real `App` (providers included) over a fake transport, as in
// src/views/alert-triage/App.spaces.test.tsx.
const fake = vi.hoisted(() => {
  type Params = { name: string; arguments?: Record<string, unknown> };
  class FakeApp {
    /** What the transport would receive, after the provider's space wrapper. */
    sent = vi.fn(async (params: Params) => fake.respond(params));
    updateModelContext = vi.fn(async () => ({}));
    connect = vi.fn(async () => {});
    close = vi.fn();
    ontoolresult?: (params: unknown) => void;
    ontoolinput?: (params: { arguments?: Record<string, unknown> }) => void;
    onhostcontextchanged?: (params: unknown) => void;
    callServerTool(params: Params, _options?: unknown) {
      return this.sent(params);
    }
    constructor() {
      fake.instances.push(this);
    }
  }
  return {
    FakeApp,
    instances: [] as InstanceType<typeof FakeApp>[],
    respond: (_params: Params): unknown => ({ content: [] }),
  };
});

vi.mock("@modelcontextprotocol/ext-apps", () => ({ App: fake.FakeApp }));

const LIST = "list-alert-zero-proposals";
const DETAIL = "get-alert-zero-proposal-detail";
const INVESTIGATION = "get-alert-zero-investigation";
const APPROVE = "approve-alert-zero-proposal";
const DISMISS = "dismiss-alert-zero-proposal";
const ALERT_ZERO_TOOLS = [LIST, DETAIL, INVESTIGATION, APPROVE, DISMISS];

const KIBANA_URL = "http://kibana.test";

const SPACES = {
  configured: "default",
  spaces: [
    { id: "default", name: "Default" },
    { id: "soc", name: "SOC" },
  ],
};

function pendingProposal(id: string, title: string, spaceId: string): DetailProposal {
  return {
    ...FULL_PROPOSAL,
    id,
    title,
    spaceId,
    status: "pending",
    decision: undefined,
    decidedBy: undefined,
    decidedAt: undefined,
    decisionMode: undefined,
    dismissReason: undefined,
    rationale: undefined,
    executionError: undefined,
    supersededBy: undefined,
    gateReleasedAt: undefined,
    liftedGateReleasedAt: undefined,
    actionExecutionId: undefined,
    resolveExecutionId: undefined,
  };
}

/** Proposals per Kibana space, as the fake server holds them. */
let proposals: Record<string, DetailProposal[]>;

function listResult(space: string): AlertZeroListResult {
  const awaiting = proposals[space].filter((p) => !p.decision);
  return {
    status: { state: "enabled", available: true, spaceId: space, reason: "Alert Zero is enabled", canRead: true, canDecide: true },
    spaceId: space,
    kibanaUrl: KIBANA_URL,
    scope: "all",
    category: "all",
    totalAwaitingDecision: awaiting.length,
    countsByCategory: { respond: awaiting.length, investigate: 0, configure: 0 },
    proposals: awaiting.map((p) => toProposalCard(p)),
    truncated: false,
  };
}

const ok = (data: unknown) => ({ content: [{ type: "text", text: JSON.stringify(data) }] });
const failed = (text: string) => ({ isError: true, content: [{ type: "text", text }] });

/** A call without `space` runs in the configured space, as on the server. */
function spaceOf(params: ToolParams): string {
  return String(params.arguments?.space ?? SPACES.configured);
}

function decide(params: ToolParams, decision: "approved" | "dismissed"): unknown {
  const space = spaceOf(params);
  const index = proposals[space].findIndex((p) => p.id === params.arguments?.proposalId);
  if (index < 0) return failed(`Proposal not found in space ${space}`);
  const decided: DetailProposal = {
    ...proposals[space][index],
    decision,
    status: decision === "approved" ? "succeeded" : "pending",
  };
  proposals[space][index] = decided;
  const result: AlertZeroDecisionResult = { ok: true, decisionRecorded: true, proposal: decided };
  return ok(result);
}

function respond(params: ToolParams): unknown {
  const space = spaceOf(params);
  switch (params.name) {
    case "list-spaces":
      return ok(SPACES);
    case LIST:
      return ok(listResult(space));
    case DETAIL: {
      const proposal = proposals[space].find((p) => p.id === params.arguments?.proposalId);
      if (!proposal) return failed(`Proposal not found in space ${space}`);
      const detail: AlertZeroProposalDetail = { ...makeDetail(), proposal, revisionChain: [], siblings: [], spaceId: space };
      return ok(detail);
    }
    case INVESTIGATION:
      return ok(makeInvestigation());
    case APPROVE:
      return decide(params, "approved");
    case DISMISS:
      return decide(params, "dismissed");
    default:
      return { content: [] };
  }
}

function app() {
  return fake.instances[fake.instances.length - 1];
}

function sentCalls(name: string): Record<string, unknown>[] {
  return app()
    .sent.mock.calls.map((call) => call[0] as ToolParams)
    .filter((params) => params.name === name)
    .map((params) => params.arguments ?? {});
}

function alertZeroCalls(): ToolParams[] {
  return app()
    .sent.mock.calls.map((call) => call[0] as ToolParams)
    .filter((params) => ALERT_ZERO_TOOLS.includes(params.name));
}

/** Titles of the proposals in the queue, in order. */
function queue(): (string | null | undefined)[] {
  return [...document.querySelectorAll(".az-card .az-card-title")].map((el) => el.firstChild?.textContent);
}

function toastTexts(): (string | null | undefined)[] {
  return [...document.querySelectorAll(".toast")].map((t) => t.querySelector(".toast-message")?.textContent);
}

function pushBootstrap(payload: AlertZeroListResult) {
  act(() => {
    app().ontoolresult?.(ok(createMcpAppBootstrap("alert-zero", payload)));
  });
}

/** Renders the view the way a host does for a model call in the configured space. */
async function renderInDefault() {
  render(<App />);
  await waitFor(() => expect(fake.instances).toHaveLength(1));
  await waitFor(() => expect(screen.getByRole("button", { name: "Kibana space: Default" })).toBeTruthy());
  pushBootstrap(listResult("default"));
  expect(queue()).toEqual(["Default proposal"]);
}

async function switchTo(name: string) {
  fireEvent.click(screen.getByRole("button", { name: /^Kibana space:/ }));
  await act(async () => {
    fireEvent.click(screen.getByRole("option", { name }));
  });
}

async function backToDefault() {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: /Back to Default/ }));
  });
}

/** Opens a proposal from the queue and waits for its decision buttons. */
async function openProposal(title: string) {
  fireEvent.click(screen.getByRole("button", { name: new RegExp(title) }));
  await waitFor(() => expect(document.querySelector(".azd-footer-actions button")).toBeTruthy());
}

async function approve(title: string) {
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  const dialog = screen.getByRole("dialog", { name: `Approve "${title}"?` });
  await act(async () => {
    fireEvent.click(within(dialog).getByRole("button", { name: "Approve and run" }));
  });
}

async function decline(title: string) {
  fireEvent.click(screen.getByRole("button", { name: "Decline" }));
  const dialog = screen.getByRole("dialog", { name: `Decline "${title}"?` });
  await act(async () => {
    fireEvent.click(within(dialog).getByRole("button", { name: "Decline" }));
  });
}

beforeEach(() => {
  fake.instances.length = 0;
  proposals = {
    default: [pendingProposal("d1", "Default proposal", "default")],
    soc: [pendingProposal("s1", "SOC proposal A", "soc"), pendingProposal("s2", "SOC proposal B", "soc")],
  };
  fake.respond = respond;
});

describe("Alert Zero — a view the model rendered in another Kibana space", () => {
  it("loads the queue and decides in that space", async () => {
    render(<App bootstrapGraceMs={0} />);
    await waitFor(() => expect(fake.instances).toHaveLength(1));
    act(() => {
      app().ontoolinput?.({ arguments: { scope: "all", space: "soc" } });
    });

    await waitFor(() => expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]));
    expect(screen.getByRole("button", { name: "Kibana space: SOC" })).toBeTruthy();
    expect(sentCalls(LIST).at(-1)).toEqual({ scope: "all", category: "all", space: "soc" });

    await openProposal("SOC proposal A");
    expect(sentCalls(DETAIL)).toEqual([{ proposalId: "s1", space: "soc" }]);
    expect(sentCalls(INVESTIGATION)).toEqual([{ conversationId: "conv-1234", space: "soc" }]);

    const listsBefore = sentCalls(LIST).length;
    await approve("SOC proposal A");

    expect(sentCalls(APPROVE)).toEqual([{ proposalId: "s1", actionInput: FULL_PROPOSAL.actionInput, space: "soc" }]);
    await waitFor(() => expect(queue()).toEqual(["SOC proposal B"]));
    // The read-back of the decided proposal and the queue reload stay in `soc` too.
    expect(sentCalls(DETAIL)).toEqual([
      { proposalId: "s1", space: "soc" },
      { proposalId: "s1", space: "soc" },
    ]);
    expect(sentCalls(LIST).slice(listsBefore)).toEqual([{ scope: "all", category: "all", space: "soc" }]);
    expect(proposals.soc[0].decision).toBe("approved");
    expect(proposals.default[0].decision).toBeUndefined();
    for (const call of alertZeroCalls()) expect(call.arguments).not.toHaveProperty("spaceId");
  });

  it("decides in the space of the displayed queue while list-spaces is still pending", async () => {
    // Nothing tells the provider which space this is: no `list-spaces` answer and
    // no tool input. Only the displayed result says the queue is from `soc`.
    fake.respond = (params) => (params.name === "list-spaces" ? new Promise(() => {}) : respond(params));
    render(<App />);
    await waitFor(() => expect(fake.instances).toHaveLength(1));
    await waitFor(() => expect(app().sent).toHaveBeenCalledWith({ name: "list-spaces", arguments: {} }));
    pushBootstrap(listResult("soc"));
    expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]);
    expect(sentCalls(LIST)).toEqual([]);

    await openProposal("SOC proposal B");
    await decline("SOC proposal B");

    expect(sentCalls(DISMISS)).toEqual([{ proposalId: "s2", dismissReason: "no_reason", space: "soc" }]);
    await waitFor(() => expect(queue()).toEqual(["SOC proposal A"]));
    expect(sentCalls(DETAIL)).toEqual([
      { proposalId: "s2", space: "soc" },
      { proposalId: "s2", space: "soc" },
    ]);
    expect(sentCalls(LIST)).toEqual([{ scope: "all", category: "all", space: "soc" }]);
    expect(proposals.soc[1].decision).toBe("dismissed");
    for (const call of alertZeroCalls()) expect(call.arguments).not.toHaveProperty("spaceId");
  });
});

describe("Alert Zero — switching the Kibana space in the header", () => {
  it("drops the old queue, the open proposal and its dialog, and loads the new space's queue", async () => {
    let finishSocList: () => void = () => {};
    fake.respond = (params) =>
      params.name === LIST && params.arguments?.space === "soc"
        ? new Promise((resolve) => {
            finishSocList = () => resolve(respond(params));
          })
        : respond(params);

    await renderInDefault();
    expect(sentCalls(LIST)).toEqual([]);
    await openProposal("Default proposal");
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    expect(screen.getByRole("dialog", { name: 'Approve "Default proposal"?' })).toBeTruthy();

    await switchTo("SOC");

    // Nothing from the previous space is left to read or act on while `soc` loads.
    expect(queue()).toEqual([]);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.querySelector(".azd-root")).toBeNull();
    expect(screen.queryByText("1 action needs you")).toBeNull();
    expect(screen.getByText("Loading Alert Zero proposals…")).toBeTruthy();
    // The view asks for the new space's queue itself, without waiting for a bootstrap.
    await waitFor(() => expect(sentCalls(LIST)).toEqual([{ scope: "all", category: "all", space: "soc" }]));

    await act(async () => {
      finishSocList();
    });
    expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]);
    expect(screen.getByText("2 actions need you")).toBeTruthy();
    expect(screen.queryByText(/^Space:/)).toBeNull();
    expect(sentCalls(APPROVE)).toEqual([]);
  });

  it("reloads the configured space without a space argument when switching back", async () => {
    await renderInDefault();
    await switchTo("SOC");
    await waitFor(() => expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]));

    await backToDefault();
    await waitFor(() => expect(queue()).toEqual(["Default proposal"]));

    expect(sentCalls(LIST)).toEqual([
      { scope: "all", category: "all", space: "soc" },
      { scope: "all", category: "all" },
    ]);
    expect(sentCalls(LIST)[1]).not.toHaveProperty("space");
  });

  it("ignores a bootstrap for the previous space that arrives after the switch", async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Kibana space: Default" })).toBeTruthy());
    pushBootstrap(listResult("default"));
    await switchTo("SOC");
    await waitFor(() => expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]));

    pushBootstrap(listResult("default"));

    expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]);
  });
});

describe("Alert Zero — decisions after a Kibana space switch", () => {
  it("approves and declines in the space the displayed proposals came from, never with spaceId", async () => {
    await renderInDefault();
    await switchTo("SOC");
    await waitFor(() => expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]));

    await openProposal("SOC proposal A");
    await approve("SOC proposal A");
    await waitFor(() => expect(queue()).toEqual(["SOC proposal B"]));

    await openProposal("SOC proposal B");
    await decline("SOC proposal B");
    await waitFor(() => expect(queue()).toEqual([]));

    expect(sentCalls(APPROVE)).toEqual([{ proposalId: "s1", actionInput: FULL_PROPOSAL.actionInput, space: "soc" }]);
    expect(sentCalls(DISMISS)).toEqual([{ proposalId: "s2", dismissReason: "no_reason", space: "soc" }]);
    expect(proposals.soc.map((p) => p.decision)).toEqual(["approved", "dismissed"]);
    expect(proposals.default[0].decision).toBeUndefined();
    // Every call about the displayed queue names its space; none uses the old argument.
    const calls = alertZeroCalls();
    expect(calls.length).toBeGreaterThan(0);
    for (const call of calls) {
      expect(call.arguments).toHaveProperty("space", "soc");
      expect(call.arguments).not.toHaveProperty("spaceId");
    }
  });

  it("names the configured space on a decision made there", async () => {
    await renderInDefault();
    await openProposal("Default proposal");
    await approve("Default proposal");

    expect(sentCalls(APPROVE)).toEqual([{ proposalId: "d1", actionInput: FULL_PROPOSAL.actionInput, space: "default" }]);
    await waitFor(() => expect(queue()).toEqual([]));
    for (const call of alertZeroCalls()) {
      expect(call.arguments).toHaveProperty("space", "default");
      expect(call.arguments).not.toHaveProperty("spaceId");
    }
  });

  it("drops the decision toast on a space switch", async () => {
    await renderInDefault();
    await switchTo("SOC");
    await waitFor(() => expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]));
    await openProposal("SOC proposal B");
    await decline("SOC proposal B");
    expect(toastTexts()).toEqual(["Declined"]);

    await backToDefault();
    await waitFor(() => expect(queue()).toEqual(["Default proposal"]));

    expect(toastTexts()).toEqual([]);
  });

  it("keeps a decision that finishes after the switch out of the new space", async () => {
    let finishApprove: () => void = () => {};
    fake.respond = (params) =>
      params.name === APPROVE
        ? new Promise((resolve) => {
            finishApprove = () => resolve(respond(params));
          })
        : respond(params);

    await renderInDefault();
    await switchTo("SOC");
    await waitFor(() => expect(queue()).toEqual(["SOC proposal A", "SOC proposal B"]));
    await openProposal("SOC proposal A");
    await approve("SOC proposal A");
    expect(sentCalls(APPROVE)).toEqual([{ proposalId: "s1", actionInput: FULL_PROPOSAL.actionInput, space: "soc" }]);

    await backToDefault();
    await waitFor(() => expect(queue()).toEqual(["Default proposal"]));
    const callsBefore = alertZeroCalls().length;
    await act(async () => {
      finishApprove();
    });

    // The approval went to `soc`; the view now showing `default` neither reports it nor reloads `soc`.
    expect(proposals.soc[0].decision).toBe("approved");
    expect(proposals.default[0].decision).toBeUndefined();
    expect(toastTexts()).toEqual([]);
    expect(alertZeroCalls()).toHaveLength(callsBefore);
    expect(queue()).toEqual(["Default proposal"]);
  });
});
