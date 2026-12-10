/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi, beforeAll } from "vitest";
import { render, fireEvent, waitFor, act } from "@testing-library/react";
import type { App as McpApp } from "@modelcontextprotocol/ext-apps";
import { McpAppContext, type McpAppContextValue } from "../../shared/hooks/McpAppContext.js";
import { ToastProvider } from "../../shared/components/index.js";
import { AppContent } from "./App.js";
import type { AlertSummary, SecurityAlert } from "../../shared/types.js";

/** Mirrors the real `App`'s wrapping (`ToastProvider` + `McpAppProvider`),
 * swapping the real provider/transport for a stubbed context. */
function renderAppContent(ctx: McpAppContextValue) {
  return render(
    <ToastProvider>
      <McpAppContext.Provider value={ctx}>
        <AppContent />
      </McpAppContext.Provider>
    </ToastProvider>
  );
}

interface FakeApp {
  callServerTool: ReturnType<typeof vi.fn>;
}

function makeContext(app: FakeApp): McpAppContextValue {
  return {
    app: app as unknown as McpApp,
    getApp: () => app as unknown as McpApp,
    connected: true,
    bootstrapState: { status: "idle" },
    subscribeToToolResult: () => () => {},
  };
}

function makeAlert(id: string, host: string): SecurityAlert {
  return {
    _id: id,
    _index: ".alerts-security.alerts-default",
    _source: {
      "@timestamp": "2024-01-01T00:00:00Z",
      "kibana.alert.rule.name": "R",
      "kibana.alert.rule.uuid": "r",
      "kibana.alert.severity": "high",
      "kibana.alert.risk_score": 73,
      "kibana.alert.workflow_status": "open",
      "kibana.alert.reason": "x",
      host: { name: host },
    },
  };
}

function unfilteredSummary(): AlertSummary {
  return {
    total: 2,
    bySeverity: { high: 2 },
    byRule: [{ name: "R", count: 2 }],
    byHost: [
      { name: "host-a", count: 1 },
      { name: "host-b", count: 1 },
    ],
    alerts: [makeAlert("a1", "host-a"), makeAlert("a2", "host-b")],
  };
}

function filteredSummary(host: string): AlertSummary {
  return {
    total: 1,
    bySeverity: { high: 1 },
    byRule: [{ name: "R", count: 1 }],
    byHost: [{ name: host, count: 1 }],
    alerts: [makeAlert("f1", host)],
  };
}

function toolResult(summary: AlertSummary) {
  return { content: [{ type: "text", text: JSON.stringify(summary) }] };
}

function pollAlertsCalls(callServerTool: ReturnType<typeof vi.fn>) {
  return callServerTool.mock.calls.filter((call) => call[0]?.name === "poll-alerts");
}

describe("Alert Triage AppContent — filter clearing", () => {
  it("clears the filter and reloads the unfiltered list when the input is emptied directly, not via Enter/Escape/the chip", async () => {
    const callServerTool = vi.fn().mockImplementation(async ({ name, arguments: args }) => {
      if (name !== "poll-alerts") return toolResult(unfilteredSummary());
      return toolResult(args?.query ? filteredSummary("host-x") : unfilteredSummary());
    });
    const ctx = makeContext({ callServerTool });

    const { getByLabelText, queryByLabelText } = renderAppContent(ctx);

    // Initial unfiltered load on mount.
    await waitFor(() => expect(pollAlertsCalls(callServerTool).length).toBeGreaterThan(0));

    const input = getByLabelText("Filter") as HTMLInputElement;

    // Apply a filter the normal way: type + Enter.
    fireEvent.change(input, { target: { value: "host-x" } });
    fireEvent.keyDown(input, { key: "Enter" });

    await waitFor(() => expect(queryByLabelText("Clear filter")).toBeTruthy());
    const afterFilter = pollAlertsCalls(callServerTool);
    expect(afterFilter[afterFilter.length - 1][0].arguments.query).toBe("host-x");

    // Regression: clear by deleting the input's text directly — no Enter,
    // no Escape, no click on the chip's "x". Before the fix, this only
    // updated local text state and never re-queried, leaving the widget
    // filtered on "host-x" even though the box (and, per the bug report,
    // the chip) looked empty.
    fireEvent.change(input, { target: { value: "" } });

    await waitFor(() => {
      const afterClear = pollAlertsCalls(callServerTool);
      expect(afterClear[afterClear.length - 1][0].arguments.query).toBeUndefined();
    });

    // The chip is driven by the same underlying filter state, so it should
    // be gone too — proving the filter was actually cleared, not just the
    // text box.
    await waitFor(() => expect(queryByLabelText("Clear filter")).toBeNull());
  });

  it("does not re-fire a reload when the input is already empty and no filter is active", async () => {
    const callServerTool = vi.fn().mockResolvedValue(toolResult(unfilteredSummary()));
    const ctx = makeContext({ callServerTool });

    const { getByLabelText } = renderAppContent(ctx);

    await waitFor(() => expect(pollAlertsCalls(callServerTool).length).toBeGreaterThan(0));
    const countAfterMount = pollAlertsCalls(callServerTool).length;

    const input = getByLabelText("Filter") as HTMLInputElement;
    // Typing and then deleting back to empty without ever having an active
    // filter should not trigger an extra reload.
    fireEvent.change(input, { target: { value: "h" } });
    fireEvent.change(input, { target: { value: "" } });

    expect(pollAlertsCalls(callServerTool).length).toBe(countAfterMount);
  });
});

describe("Alert Triage AppContent — stale response guard", () => {
  it("does not let an older, slower response overwrite a newer one that resolved first", async () => {
    const deferred: Array<() => void> = [];
    let pollCallIndex = 0;

    const callServerTool = vi.fn().mockImplementation(async ({ name, arguments: args }) => {
      if (name !== "poll-alerts") return toolResult(unfilteredSummary());
      const idx = pollCallIndex++;
      if (idx === 0) {
        // Initial mount load — resolve immediately.
        return toolResult(unfilteredSummary());
      }
      return new Promise((resolve) => {
        deferred[idx] = () =>
          resolve(toolResult(args?.query ? filteredSummary("host-old") : unfilteredSummary()));
      });
    });
    const ctx = makeContext({ callServerTool });

    const { getByLabelText, queryByText, getAllByText } = renderAppContent(ctx);

    await waitFor(() => expect(pollCallIndex).toBe(1));

    const input = getByLabelText("Filter") as HTMLInputElement;

    // Request #1 (older): apply a filter — its response will be resolved LAST.
    fireEvent.change(input, { target: { value: "host-old" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() => expect(pollCallIndex).toBe(2));

    // Request #2 (newer): clear it via the chip — its response will be
    // resolved FIRST, simulating the older request's network round-trip
    // taking longer than the newer one's.
    fireEvent.click(getByLabelText("Clear filter"));
    await waitFor(() => expect(pollCallIndex).toBe(3));

    // Resolve out of order: newer (#2, unfiltered) first, older (#1, filtered) second.
    await act(async () => deferred[2]());
    await act(async () => deferred[1]());

    // The stale filtered response must have been discarded — the list
    // should reflect the newer, unfiltered result, not "host-old".
    expect(queryByText("host-old")).toBeNull();
    expect(getAllByText("host-a").length).toBeGreaterThan(0);
  });
});

describe("Alert Triage AppContent — acknowledging an alert", () => {
  const NOT_FOUND =
    'No alert with id "a1" was found in Kibana space "default", so nothing was acknowledged. If the alert is in another space, pass that space.';
  const NOT_REOPENED =
    'No alert with id "a1" was found in Kibana space "default", so nothing was reopened. If the alert is in another space, pass that space.';

  // jsdom has no layout: the view scrolls the selected alert into view.
  beforeAll(() => {
    Element.prototype.scrollIntoView = vi.fn();
  });

  function namedAlert(id: string, rule: string): SecurityAlert {
    const alert = makeAlert(id, "host-a");
    return { ...alert, _source: { ...alert._source, "kibana.alert.rule.name": rule } };
  }

  const errorResult = (text: string) => ({ isError: true, content: [{ type: "text", text }] });
  const ok = (data: unknown) => ({ content: [{ type: "text", text: JSON.stringify(data) }] });

  type Outcome = () => unknown;

  /** Renders two alerts and answers the acknowledge tools with the given outcomes. */
  function renderQueue(outcomes: { acknowledge: Outcome; unacknowledge?: Outcome }) {
    const summary: AlertSummary = {
      ...unfilteredSummary(),
      alerts: [namedAlert("a1", "Rule A"), namedAlert("a2", "Rule B")],
    };
    const callServerTool = vi.fn().mockImplementation(async ({ name }) => {
      if (name === "poll-alerts") return toolResult(summary);
      if (name === "acknowledge-alert") return outcomes.acknowledge();
      if (name === "unacknowledge-alert") return (outcomes.unacknowledge ?? (() => ok({ success: true })))();
      return { content: [] };
    });
    const utils = renderAppContent(makeContext({ callServerTool }));
    const listed = () =>
      [...utils.container.querySelectorAll(".alert-card .alert-card-title")].map((el) => el.textContent);
    const toasts = () => [...document.querySelectorAll(".toast")] as HTMLElement[];
    const calls = (name: string) => callServerTool.mock.calls.filter((call) => call[0]?.name === name);
    return { ...utils, listed, toasts, calls };
  }

  async function acknowledgeFirst(view: ReturnType<typeof renderQueue>) {
    // Alerts are grouped by host and the group starts collapsed.
    await waitFor(() => expect(view.container.querySelector("button.group-card")).toBeTruthy());
    fireEvent.click(view.container.querySelector("button.group-card") as HTMLElement);
    expect(view.listed()).toEqual(["Rule A", "Rule B"]);
    fireEvent.click(view.container.querySelector(".alert-card") as HTMLElement);
    fireEvent.click(await view.findByRole("button", { name: /Take Action/ }));
    await act(async () => {
      fireEvent.click(view.getByRole("menuitem", { name: "Acknowledge alert" }));
    });
    expect(view.calls("acknowledge-alert")).toHaveLength(1);
    expect(view.calls("acknowledge-alert")[0][0].arguments).toEqual({ alertId: "a1" });
  }

  it("removes the alert and offers Undo when the server acknowledged it", async () => {
    const view = renderQueue({ acknowledge: () => ok({ success: true, alertId: "a1" }) });
    await acknowledgeFirst(view);

    expect(view.listed()).toEqual(["Rule B"]);
    expect(view.toasts()).toHaveLength(1);
    expect(view.toasts()[0]).toHaveClass("toast-tone-success");
    expect(view.toasts()[0].querySelector(".toast-message")?.textContent).toBe("Alert acknowledged");

    await act(async () => {
      fireEvent.click(view.getByRole("button", { name: "Undo" }));
    });
    expect(view.calls("unacknowledge-alert")[0][0].arguments).toEqual({ alertId: "a1" });
    expect(view.listed()).toEqual(["Rule A", "Rule B"]);
    expect(view.getByText("Alert restored")).toBeTruthy();
  });

  it("keeps the alert and shows the server's message when the result is an error", async () => {
    const view = renderQueue({ acknowledge: () => errorResult(NOT_FOUND) });
    await acknowledgeFirst(view);

    expect(view.listed()).toEqual(["Rule A", "Rule B"]);
    expect(view.toasts()).toHaveLength(1);
    expect(view.toasts()[0]).toHaveClass("toast-tone-danger");
    expect(view.toasts()[0].querySelector(".toast-message")?.textContent).toBe(NOT_FOUND);
    expect(view.queryByText("Alert acknowledged")).toBeNull();
    expect(view.queryByRole("button", { name: "Undo" })).toBeNull();
    // The alert stays open in the detail pane.
    expect(view.getByRole("button", { name: /Take Action/ })).toBeTruthy();
  });

  it("keeps the alert and says why when the call is rejected", async () => {
    const view = renderQueue({
      acknowledge: () => {
        throw new Error("Request timed out");
      },
    });
    await acknowledgeFirst(view);

    expect(view.listed()).toEqual(["Rule A", "Rule B"]);
    expect(view.toasts()).toHaveLength(1);
    expect(view.toasts()[0]).toHaveClass("toast-tone-danger");
    expect(view.toasts()[0].querySelector(".toast-message")?.textContent).toBe(
      "Couldn't acknowledge alert: Request timed out",
    );
    expect(view.queryByText("Alert acknowledged")).toBeNull();
  });

  it("falls back to the plain failure text when a rejection carries no message", async () => {
    const view = renderQueue({
      acknowledge: () => {
        throw new Error("");
      },
    });
    await acknowledgeFirst(view);
    expect(view.toasts()[0].querySelector(".toast-message")?.textContent).toBe("Couldn't acknowledge alert.");
    expect(view.listed()).toEqual(["Rule A", "Rule B"]);
  });

  it("does not restore the alert when Undo comes back as an error result", async () => {
    const view = renderQueue({
      acknowledge: () => ok({ success: true, alertId: "a1" }),
      unacknowledge: () => errorResult(NOT_REOPENED),
    });
    await acknowledgeFirst(view);
    await act(async () => {
      fireEvent.click(view.getByRole("button", { name: "Undo" }));
    });

    expect(view.listed()).toEqual(["Rule B"]);
    expect(view.queryByText("Alert restored")).toBeNull();
    const danger = view.toasts().filter((t) => t.classList.contains("toast-tone-danger"));
    expect(danger.map((t) => t.querySelector(".toast-message")?.textContent)).toEqual([NOT_REOPENED]);
  });

  it("does not restore the alert when Undo is rejected", async () => {
    const view = renderQueue({
      acknowledge: () => ok({ success: true, alertId: "a1" }),
      unacknowledge: () => {
        throw new Error("Not connected");
      },
    });
    await acknowledgeFirst(view);
    await act(async () => {
      fireEvent.click(view.getByRole("button", { name: "Undo" }));
    });

    expect(view.listed()).toEqual(["Rule B"]);
    expect(view.queryByText("Alert restored")).toBeNull();
    expect(view.getByText("Couldn't undo: Not connected")).toBeTruthy();
  });
});
