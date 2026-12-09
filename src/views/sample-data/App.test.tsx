/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi } from "vitest";
import { render, fireEvent, screen, waitFor } from "@testing-library/react";
import type { App as McpApp } from "@modelcontextprotocol/ext-apps";
import { McpAppContext, type McpAppContextValue } from "../../shared/hooks/McpAppContext.js";
import { McpSpaceContext, type McpSpaceContextValue } from "../../shared/hooks/McpSpaceContext.js";
import { AppContent } from "./App.js";

/** The refusal `generate-scenario` returns for a space without a Security alerts index. */
const NO_ALERTS_INDEX =
  'Security alerts aren\'t set up in Kibana space "mcp-az-validation" yet. Open Security > Alerts in that space once (or enable a detection rule), then generate sample data again.';

const NO_EXISTING_DATA = { totalDocs: 0, totalAlerts: 0, existingRules: 0, byScenario: {} };

function ok(payload: unknown) {
  return { content: [{ type: "text", text: JSON.stringify(payload) }] };
}

/** What the MCP server returns when a tool handler throws. */
function errorResult(message: string) {
  return { isError: true, content: [{ type: "text", text: message }] };
}

type ToolHandler = (args: Record<string, unknown>) => unknown;

/** A server where every tool succeeds, unless overridden per tool. */
function makeServer(overrides: Record<string, ToolHandler> = {}) {
  const handlers: Record<string, ToolHandler> = {
    "check-existing-sample-data": () => ok(NO_EXISTING_DATA),
    "create-rules-for-scenario": () => ok({ created: 2 }),
    "generate-scenario": ({ scenario, count }) => ok({ indexed: count, scenario, indices: [] }),
    "cleanup-sample-data": () => ok({ deleted: 7 }),
    ...overrides,
  };
  return vi.fn().mockImplementation(async ({ name, arguments: args }) => handlers[name](args ?? {}));
}

/** Mirrors the real `App`'s wrapping, swapping the provider/transport for stubbed contexts. */
function renderView(callServerTool: ReturnType<typeof vi.fn>, space?: Partial<McpSpaceContextValue>) {
  const app = { callServerTool } as unknown as McpApp;
  const ctx: McpAppContextValue = {
    app,
    getApp: () => app,
    connected: true,
    bootstrapState: { status: "idle" },
    subscribeToToolResult: () => () => {},
  };
  const view = (
    <McpAppContext.Provider value={ctx}>
      <AppContent />
    </McpAppContext.Provider>
  );
  if (!space) return render(view);
  const spaceValue: McpSpaceContextValue = {
    configured: "default",
    active: "default",
    spaces: [
      { id: "default", name: "Default" },
      { id: "mcp-az-validation", name: "MCP AZ validation" },
    ],
    setActiveSpace: vi.fn().mockResolvedValue(undefined),
    ...space,
  };
  return render(<McpSpaceContext.Provider value={spaceValue}>{view}</McpSpaceContext.Provider>);
}

function callsTo(callServerTool: ReturnType<typeof vi.fn>, name: string) {
  return callServerTool.mock.calls.filter((call) => call[0]?.name === name);
}

function generateButton() {
  return screen.getByRole("button", { name: /^Generate/ });
}

/** Selects one scenario and presses Generate. */
function generateRansomware() {
  fireEvent.click(screen.getByText("Ransomware Kill Chain"));
  fireEvent.click(generateButton());
}

describe("Sample Data AppContent: Kibana space line", () => {
  it("names the space it writes to when that isn't the configured space", () => {
    renderView(makeServer(), { active: "mcp-az-validation" });

    expect(screen.getByText(/^Kibana space:/)).toHaveTextContent(/^Kibana space: MCP AZ validation$/);
    // Shown before Generate is pressed, and it is not a switcher.
    expect(generateButton()).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Kibana space/ })).toBeNull();
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("falls back to the space id when the space isn't in the list", () => {
    renderView(makeServer(), { active: "soc" });

    expect(screen.getByText(/^Kibana space:/)).toHaveTextContent(/^Kibana space: soc$/);
  });

  it("shows the rendered space when the space list failed and the configured space is unknown", () => {
    renderView(makeServer(), { configured: "", active: "mcp-az-validation", spaces: [] });

    expect(screen.getByText(/^Kibana space:/)).toHaveTextContent(/^Kibana space: mcp-az-validation$/);
  });

  it("shows nothing in the configured space", () => {
    renderView(makeServer(), { active: "default" });

    expect(screen.getByText("Sample Data Generator")).toBeInTheDocument();
    expect(screen.queryByText(/Kibana space/)).toBeNull();
  });

  it("shows nothing when no space is known", () => {
    renderView(makeServer(), { configured: "", active: "", spaces: [] });
    expect(screen.queryByText(/Kibana space/)).toBeNull();
  });

  it("shows nothing without a space provider", () => {
    renderView(makeServer());
    expect(screen.queryByText(/Kibana space/)).toBeNull();
  });

  it("keeps the line next to an error from that space", async () => {
    renderView(makeServer({ "generate-scenario": () => errorResult(NO_ALERTS_INDEX) }), {
      active: "mcp-az-validation",
    });

    generateRansomware();

    expect(await screen.findByText(NO_ALERTS_INDEX)).toBeInTheDocument();
    expect(screen.getByText(/^Kibana space:/)).toHaveTextContent("Kibana space: MCP AZ validation");
  });
});

describe("Sample Data AppContent: tool errors", () => {
  it("shows the message of an error result from generate, then lets the user retry", async () => {
    let refuse = true;
    const callServerTool = makeServer({
      "generate-scenario": ({ scenario, count }) =>
        refuse ? errorResult(NO_ALERTS_INDEX) : ok({ indexed: count, scenario, indices: [] }),
    });
    renderView(callServerTool);

    generateRansomware();

    // Regression: the result's plain text used to be JSON.parse'd inside a
    // state updater, which threw during render and unmounted the whole view.
    expect(await screen.findByText(NO_ALERTS_INDEX)).toBeInTheDocument();
    expect(screen.getByText("Generation Failed")).toBeInTheDocument();
    expect(screen.getByText("Sample Data Generator")).toBeInTheDocument();

    // Still usable: back to the scenarios with the selection kept.
    fireEvent.click(screen.getByRole("button", { name: "Try Again" }));
    expect(screen.queryByText(NO_ALERTS_INDEX)).toBeNull();
    expect(screen.getByText("Windows Credential Theft")).toBeInTheDocument();
    expect(generateButton()).toBeEnabled();
    expect(generateButton()).toHaveTextContent("Generate 1 scenario");

    refuse = false;
    fireEvent.click(generateButton());

    expect(await screen.findByText("50 documents across 1 scenarios")).toBeInTheDocument();
    expect(callsTo(callServerTool, "generate-scenario")).toHaveLength(2);
  });

  it("shows the message of a rejected generate call", async () => {
    renderView(
      makeServer({
        "generate-scenario": () => {
          throw new Error("MCP error -32001: Request timed out");
        },
      }),
    );

    generateRansomware();

    expect(await screen.findByText("MCP error -32001: Request timed out")).toBeInTheDocument();
    expect(screen.getByText("Generation Failed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try Again" })).toBeInTheDocument();
  });

  it("keeps the scenarios that were generated before the failing one", async () => {
    renderView(
      makeServer({
        "generate-scenario": ({ scenario, count }) =>
          scenario === "ransomware-kill-chain"
            ? ok({ indexed: count, scenario, indices: [] })
            : errorResult(NO_ALERTS_INDEX),
      }),
    );

    fireEvent.click(screen.getByText("Ransomware Kill Chain"));
    fireEvent.click(screen.getByText("Windows Credential Theft"));
    fireEvent.click(generateButton());

    expect(await screen.findByText(NO_ALERTS_INDEX)).toBeInTheDocument();
    expect(screen.getByText("Partial results: 50 documents indexed from 1 scenario(s)")).toBeInTheDocument();
  });

  it.each([
    ["an error result", () => errorResult("Kibana 403: Unable to create rules in space mcp-az-validation")],
    [
      "a rejected call",
      () => {
        throw new Error("Kibana 403: Unable to create rules in space mcp-az-validation");
      },
    ],
  ])("shows the message of %s from create rules and still generates the events", async (_label, createRules) => {
    const callServerTool = makeServer({ "create-rules-for-scenario": createRules });
    renderView(callServerTool);

    generateRansomware();

    expect(await screen.findByText("50 documents across 1 scenarios")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Detection rules could not be created: Kibana 403: Unable to create rules in space mcp-az-validation",
      ),
    ).toBeInTheDocument();
    expect(callsTo(callServerTool, "generate-scenario")).toHaveLength(1);
  });

  it.each([
    ["an error result", () => errorResult("Elasticsearch [primary] 403: cannot delete from this space")],
    [
      "a rejected call",
      () => {
        throw new Error("Elasticsearch [primary] 403: cannot delete from this space");
      },
    ],
  ])("shows the message of %s from cleanup", async (_label, cleanup) => {
    renderView(
      makeServer({
        "check-existing-sample-data": () => ok({ ...NO_EXISTING_DATA, totalDocs: 12, totalAlerts: 3 }),
        "cleanup-sample-data": cleanup,
      }),
    );

    fireEvent.click(await screen.findByRole("button", { name: "Cleanup" }));

    expect(
      await screen.findByText("Elasticsearch [primary] 403: cannot delete from this space"),
    ).toBeInTheDocument();
    expect(screen.getByText("Cleanup Failed")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Try Again" }));
    expect(generateButton()).toBeInTheDocument();
  });

  it.each([
    ["an error result", () => errorResult('Kibana space "nope" was not found or is not accessible.')],
    [
      "a rejected call",
      () => {
        throw new Error('Kibana space "nope" was not found or is not accessible.');
      },
    ],
  ])("shows the message of %s from the existing-data check and keeps its controls", async (_label, check) => {
    renderView(makeServer({ "check-existing-sample-data": check }));

    expect(
      await screen.findByText(
        'Couldn\'t check for existing sample data: Kibana space "nope" was not found or is not accessible.',
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Ransomware Kill Chain")).toBeInTheDocument();
    expect(generateButton()).toBeInTheDocument();
  });

  it("stays rendered when every tool returns an error result", async () => {
    const callServerTool = vi.fn().mockResolvedValue(errorResult(NO_ALERTS_INDEX));
    renderView(callServerTool);

    generateRansomware();

    await waitFor(() => expect(callsTo(callServerTool, "generate-scenario")).toHaveLength(1));
    expect(await screen.findByText("Generation Failed")).toBeInTheDocument();
    expect(screen.getByText(NO_ALERTS_INDEX)).toBeInTheDocument();
    expect(screen.getByText("Sample Data Generator")).toBeInTheDocument();
  });
});
