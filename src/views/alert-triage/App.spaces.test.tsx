/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi, beforeAll, beforeEach } from "vitest";
import { render, fireEvent, waitFor, act, screen } from "@testing-library/react";
import { App } from "./App.js";
import type { AlertSummary, SecurityAlert } from "../../shared/types.js";

type ToolParams = { name: string; arguments?: Record<string, unknown> };

// The real `App` (providers included) over a fake transport, as in
// src/shared/hooks/McpAppProvider.test.tsx.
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

const SPACES = {
  configured: "default",
  spaces: [
    { id: "default", name: "Default" },
    { id: "soc", name: "SOC" },
  ],
};

function alert(id: string, rule: string): SecurityAlert {
  return {
    _id: id,
    _index: ".alerts-security.alerts-soc",
    _source: {
      "@timestamp": "2024-01-01T00:00:00Z",
      "kibana.alert.rule.name": rule,
      "kibana.alert.rule.uuid": "r",
      "kibana.alert.severity": "high",
      "kibana.alert.risk_score": 73,
      "kibana.alert.workflow_status": "open",
      "kibana.alert.reason": "x",
      host: { name: "host-a" },
    },
  };
}

function summary(alerts: SecurityAlert[]): AlertSummary {
  return {
    total: alerts.length,
    bySeverity: { high: alerts.length },
    byRule: [],
    byHost: [{ name: "host-a", count: alerts.length }],
    alerts,
  };
}

const ok = (data: unknown) => ({ content: [{ type: "text", text: JSON.stringify(data) }] });

/** Alerts per Kibana space; a call without `space` runs in the configured one. */
const ALERTS: Record<string, SecurityAlert[]> = {
  default: [alert("d1", "Default Rule")],
  soc: [alert("s1", "SOC Rule A"), alert("s2", "SOC Rule B")],
};

function sentCalls(name: string): ToolParams[] {
  return fake.instances[fake.instances.length - 1].sent.mock.calls
    .map((call) => call[0] as ToolParams)
    .filter((params) => params.name === name);
}

function listed(): (string | null)[] {
  return [...document.querySelectorAll(".alert-card .alert-card-title")].map((el) => el.textContent);
}

function toastTexts(): (string | null | undefined)[] {
  return [...document.querySelectorAll(".toast")].map((t) => t.querySelector(".toast-message")?.textContent);
}

async function expandAlerts(expected: string[]) {
  // Alerts are grouped by host and the group starts collapsed.
  await waitFor(() => expect(document.querySelector("button.group-card")).toBeTruthy());
  fireEvent.click(document.querySelector("button.group-card") as HTMLElement);
  await waitFor(() => expect(listed()).toEqual(expected));
}

async function switchTo(name: string) {
  fireEvent.click(screen.getByRole("button", { name: /^Kibana space:/ }));
  await act(async () => {
    fireEvent.click(screen.getByRole("option", { name }));
  });
}

/** Opens the view, switches it to the SOC space and starts acknowledging its first alert. */
async function acknowledgeInSoc() {
  render(<App />);
  await waitFor(() => expect(screen.getByRole("button", { name: "Kibana space: Default" })).toBeTruthy());
  await switchTo("SOC");
  await expandAlerts(["SOC Rule A", "SOC Rule B"]);

  fireEvent.click(document.querySelector(".alert-card") as HTMLElement);
  fireEvent.click(await screen.findByRole("button", { name: /Take Action/ }));
  await act(async () => {
    fireEvent.click(screen.getByRole("menuitem", { name: "Acknowledge alert" }));
  });
  expect(sentCalls("acknowledge-alert")).toEqual([
    { name: "acknowledge-alert", arguments: { alertId: "s1", space: "soc" } },
  ]);
}

beforeAll(() => {
  // jsdom has no layout: the view scrolls the selected alert into view.
  Element.prototype.scrollIntoView = vi.fn();
});

beforeEach(() => {
  fake.instances.length = 0;
  fake.respond = (params) => {
    if (params.name === "list-spaces") return ok(SPACES);
    if (params.name === "poll-alerts") {
      return ok(summary(ALERTS[String(params.arguments?.space ?? SPACES.configured)]));
    }
    if (params.name === "acknowledge-alert" || params.name === "unacknowledge-alert") return ok({ success: true });
    return { content: [] };
  };
});

describe("Alert Triage — Undo after acknowledging in another Kibana space", () => {
  it("undoes in the space the alert was acknowledged in", async () => {
    await acknowledgeInSoc();
    expect(listed()).toEqual(["SOC Rule B"]);
    expect(toastTexts()).toEqual(["Alert acknowledged"]);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    });

    expect(sentCalls("unacknowledge-alert")).toEqual([
      { name: "unacknowledge-alert", arguments: { alertId: "s1", space: "soc" } },
    ]);
    expect(listed()).toEqual(["SOC Rule A", "SOC Rule B"]);
    expect(toastTexts()).toContain("Alert restored");
  });

  it("drops the Undo toast on a space switch, so the undo can't run in the new space", async () => {
    await acknowledgeInSoc();
    expect(screen.getByRole("button", { name: "Undo" })).toBeTruthy();

    // Back to the configured space while the toast is still showing.
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Back to Default/ }));
    });
    await expandAlerts(["Default Rule"]);

    expect(screen.queryByRole("button", { name: "Undo" })).toBeNull();
    expect(toastTexts()).toEqual([]);
    expect(sentCalls("unacknowledge-alert")).toEqual([]);
  });

  it("shows no Undo in the new space for an acknowledge that finishes after the switch", async () => {
    let finishAcknowledge: () => void = () => {};
    const respond = fake.respond;
    fake.respond = (params) =>
      params.name === "acknowledge-alert"
        ? new Promise((resolve) => {
            finishAcknowledge = () => resolve(ok({ success: true }));
          })
        : respond(params);

    await acknowledgeInSoc();
    expect(toastTexts()).toEqual([]);
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Back to Default/ }));
    });
    await expandAlerts(["Default Rule"]);
    await act(async () => {
      finishAcknowledge();
    });

    expect(toastTexts()).toEqual([]);
    expect(screen.queryByRole("button", { name: "Undo" })).toBeNull();
    expect(listed()).toEqual(["Default Rule"]);
  });
});
