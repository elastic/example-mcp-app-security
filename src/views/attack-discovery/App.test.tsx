/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi } from "vitest";
import { render, fireEvent, waitFor, act } from "@testing-library/react";
import type { App as McpApp } from "@modelcontextprotocol/ext-apps";
import { McpAppContext, type McpAppContextValue } from "../../shared/hooks/McpAppContext.js";
import { ToastProvider } from "../../shared/components/index.js";
import type { AttackDiscoveryFinding } from "../../shared/types.js";
import { AppContent } from "./App.js";

function discovery(id: string, title: string): AttackDiscoveryFinding {
  return {
    id,
    timestamp: "2024-01-01T00:00:00Z",
    title,
    summaryMarkdown: `Summary of ${title}`,
    mitreTactics: [],
    alertIds: ["x1"],
    alertCount: 1,
    alertsContextCount: 1,
    riskScore: 70,
  };
}

const DISCOVERIES = [discovery("d1", "Discovery One"), discovery("d2", "Discovery Two"), discovery("d3", "Discovery Three")];

const NONE_FOUND =
  'None of the 2 attack discoveries (ids "d1", "d2") were found in Kibana space "default", so nothing was acknowledged. If the attack discoveries are in another space, pass that space.';
const ONE_NOT_FOUND =
  'No attack discovery with id "d1" was found in Kibana space "default", so nothing was acknowledged. If the attack discovery is in another space, pass that space.';
const PARTIAL =
  'Acknowledged 1 of 2 attack discoveries in Kibana space "default". Not found there: "d2". If the missing attack discovery is in another space, pass that space.';
const PARTIAL_UNKNOWN =
  'Acknowledged 1 of 2 attack discoveries in Kibana space "default". 1 was not found there. If the missing attack discovery is in another space, pass that space.';

const ok = (data: unknown) => ({ content: [{ type: "text", text: JSON.stringify(data) }] });
const errorResult = (text: string) => ({ isError: true, content: [{ type: "text", text }] });

/** Renders three discoveries and answers `acknowledge-discoveries` with `acknowledge`. */
function renderDiscoveries(acknowledge: () => unknown, laterLists: AttackDiscoveryFinding[][] = []) {
  const lists = [DISCOVERIES, ...laterLists];
  let polls = 0;
  const callServerTool = vi.fn().mockImplementation(async ({ name }) => {
    if (name === "poll-discoveries") {
      const list = lists[Math.min(polls, lists.length - 1)];
      polls += 1;
      return ok({ discoveries: list });
    }
    if (name === "acknowledge-discoveries") return acknowledge();
    return { content: [] };
  });
  const app = { callServerTool };
  const ctx: McpAppContextValue = {
    app: app as unknown as McpApp,
    getApp: () => app as unknown as McpApp,
    connected: true,
    bootstrapState: { status: "idle" },
    subscribeToToolResult: () => () => {},
  };
  const utils = render(
    <ToastProvider>
      <McpAppContext.Provider value={ctx}>
        <AppContent />
      </McpAppContext.Provider>
    </ToastProvider>,
  );
  const listed = () =>
    [...utils.container.querySelectorAll(".discovery-card .discovery-card-title")].map((el) => el.textContent);
  const card = (title: string) =>
    [...utils.container.querySelectorAll(".discovery-card")].find(
      (el) => el.querySelector(".discovery-card-title")?.textContent === title,
    ) as HTMLElement;
  const toasts = () =>
    ([...document.querySelectorAll(".toast")] as HTMLElement[]).map((t) => ({
      danger: t.classList.contains("toast-tone-danger"),
      text: t.querySelector(".toast-message")?.textContent,
    }));
  const calls = (name: string) => callServerTool.mock.calls.filter((call) => call[0]?.name === name);
  return { ...utils, listed, card, toasts, calls };
}

type View = ReturnType<typeof renderDiscoveries>;

async function acknowledgeChecked(view: View, titles: string[]) {
  await waitFor(() => expect(view.listed()).toHaveLength(3));
  for (const title of titles) {
    fireEvent.click(view.card(title).querySelector(".discovery-card-check") as HTMLElement);
  }
  await act(async () => {
    fireEvent.click(view.getByRole("button", { name: "Acknowledge" }));
  });
  expect(view.calls("acknowledge-discoveries")).toHaveLength(1);
}

async function acknowledgeFromDetail(view: View, title: string) {
  await waitFor(() => expect(view.listed()).toHaveLength(3));
  fireEvent.click(view.card(title));
  fireEvent.click(await view.findByRole("button", { name: /Take Action/ }));
  await act(async () => {
    fireEvent.click(view.getByRole("menuitem", { name: "Acknowledge discovery" }));
  });
  expect(view.calls("acknowledge-discoveries")).toHaveLength(1);
}

describe("Attack Discovery AppContent — acknowledging the selected discoveries", () => {
  it("removes every selected discovery when all were acknowledged", async () => {
    const view = renderDiscoveries(() => ok({ updated: 2 }));
    await acknowledgeChecked(view, ["Discovery One", "Discovery Two"]);

    expect(view.calls("acknowledge-discoveries")[0][0].arguments).toEqual({ discoveryIds: ["d1", "d2"] });
    expect(view.listed()).toEqual(["Discovery Three"]);
    expect(view.queryByText(/selected/)).toBeNull();
    expect(view.toasts()).toEqual([]);
  });

  it("keeps them listed and shows the server's message when the result is an error", async () => {
    const view = renderDiscoveries(() => errorResult(NONE_FOUND));
    await acknowledgeChecked(view, ["Discovery One", "Discovery Two"]);

    expect(view.listed()).toEqual(["Discovery One", "Discovery Two", "Discovery Three"]);
    expect(view.getByText("2 selected")).toBeTruthy();
    expect(view.toasts()).toEqual([{ danger: true, text: NONE_FOUND }]);
    expect(view.queryByText(/Acknowledged \d/)).toBeNull();
  });

  it("keeps them listed and says why when the call is rejected", async () => {
    const view = renderDiscoveries(() => {
      throw new Error("Request timed out");
    });
    await acknowledgeChecked(view, ["Discovery One", "Discovery Two"]);

    expect(view.listed()).toEqual(["Discovery One", "Discovery Two", "Discovery Three"]);
    expect(view.getByText("2 selected")).toBeTruthy();
    expect(view.toasts()).toEqual([
      { danger: true, text: "Couldn't acknowledge the selected discoveries: Request timed out" },
    ]);
  });

  it("removes only the discoveries that were acknowledged on a partial result, and shows the count with the message", async () => {
    const view = renderDiscoveries(() => ok({ updated: 1, notFound: ["d2"], message: PARTIAL }));
    await acknowledgeChecked(view, ["Discovery One", "Discovery Two"]);

    expect(view.listed()).toEqual(["Discovery Two", "Discovery Three"]);
    // The one that was not found stays selected.
    expect(view.getByText("1 selected")).toBeTruthy();
    expect(view.card("Discovery Two").querySelector(".discovery-card-check")).toHaveClass("checked");
    expect(view.container.querySelector(".action-bar")?.textContent).toContain("Acknowledged 1 discovery(ies)");
    expect(view.toasts()).toEqual([{ danger: true, text: PARTIAL }]);
  });

  it("reloads the list when a partial result doesn't say which ones were missing", async () => {
    const view = renderDiscoveries(() => ok({ updated: 1, message: PARTIAL_UNKNOWN }), [
      [DISCOVERIES[1], DISCOVERIES[2]],
    ]);
    await acknowledgeChecked(view, ["Discovery One", "Discovery Two"]);

    expect(view.toasts()).toEqual([{ danger: true, text: PARTIAL_UNKNOWN }]);
    await waitFor(() => expect(view.calls("poll-discoveries")).toHaveLength(2));
    await waitFor(() => expect(view.listed()).toEqual(["Discovery Two", "Discovery Three"]));
  });
});

describe("Attack Discovery AppContent — acknowledging the open discovery", () => {
  it("removes it and closes the detail when it was acknowledged", async () => {
    const view = renderDiscoveries(() => ok({ updated: 1 }));
    await acknowledgeFromDetail(view, "Discovery One");

    expect(view.calls("acknowledge-discoveries")[0][0].arguments).toEqual({ discoveryIds: ["d1"] });
    expect(view.listed()).toEqual(["Discovery Two", "Discovery Three"]);
    expect(view.queryByRole("button", { name: /Take Action/ })).toBeNull();
    expect(view.toasts()).toEqual([]);
  });

  it("keeps it listed and open, and shows the server's message, when the result is an error", async () => {
    const view = renderDiscoveries(() => errorResult(ONE_NOT_FOUND));
    await acknowledgeFromDetail(view, "Discovery One");

    expect(view.listed()).toEqual(["Discovery One", "Discovery Two", "Discovery Three"]);
    expect(view.getByRole("button", { name: /Take Action/ })).toBeTruthy();
    expect(view.toasts()).toEqual([{ danger: true, text: ONE_NOT_FOUND }]);
  });

  it("keeps it listed and says why when the call is rejected", async () => {
    const view = renderDiscoveries(() => {
      throw new Error("Not connected");
    });
    await acknowledgeFromDetail(view, "Discovery One");

    expect(view.listed()).toEqual(["Discovery One", "Discovery Two", "Discovery Three"]);
    expect(view.getByRole("button", { name: /Take Action/ })).toBeTruthy();
    expect(view.toasts()).toEqual([{ danger: true, text: "Couldn't acknowledge the discovery: Not connected" }]);
  });
});
