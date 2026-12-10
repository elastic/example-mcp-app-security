/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, fireEvent, waitFor, act, screen } from "@testing-library/react";
import { App } from "./App.js";
import type { AttackDiscoveryFinding } from "../../shared/types.js";

// The real `App` (providers included) over a fake transport, as in
// src/shared/hooks/McpAppProvider.test.tsx.
const fake = vi.hoisted(() => {
  type Params = { name: string; arguments?: Record<string, unknown> };
  class FakeApp {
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
  }
  return { FakeApp, respond: (_params: Params): unknown => ({ content: [] }) };
});

vi.mock("@modelcontextprotocol/ext-apps", () => ({ App: fake.FakeApp }));

const SPACES = {
  configured: "default",
  spaces: [
    { id: "default", name: "Default" },
    { id: "soc", name: "SOC" },
  ],
};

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

const ok = (data: unknown) => ({ content: [{ type: "text", text: JSON.stringify(data) }] });

/** Discoveries per Kibana space; a call without `space` runs in the configured one. */
const DISCOVERIES: Record<string, AttackDiscoveryFinding[]> = {
  default: [discovery("d1", "Default Discovery")],
  soc: [discovery("s1", "SOC Discovery")],
};

function listed(): (string | null)[] {
  return [...document.querySelectorAll(".discovery-card .discovery-card-title")].map((el) => el.textContent);
}

function toastTexts(): (string | null | undefined)[] {
  return [...document.querySelectorAll(".toast")].map((t) => t.querySelector(".toast-message")?.textContent);
}

beforeEach(() => {
  fake.respond = (params) => {
    if (params.name === "list-spaces") return ok(SPACES);
    if (params.name === "poll-discoveries") {
      return ok({ discoveries: DISCOVERIES[String(params.arguments?.space ?? SPACES.configured)] });
    }
    if (params.name === "approve-discoveries") return ok({ created: 1 });
    return { content: [] };
  };
});

describe("Attack Discovery — action toasts and Kibana space switches", () => {
  async function createCaseInSoc() {
    render(<App />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Kibana space: Default" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Kibana space: Default" }));
    await act(async () => {
      fireEvent.click(screen.getByRole("option", { name: "SOC" }));
    });
    await waitFor(() => expect(listed()).toEqual(["SOC Discovery"]));

    fireEvent.click(document.querySelector(".discovery-card-check") as HTMLElement);
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create Cases" }));
    });
    expect(toastTexts()).toEqual(["Case created from Attack Discovery."]);
    expect(screen.getByRole("button", { name: "Open in chat" })).toBeTruthy();
  }

  it("keeps an action toast while the view stays in the space", async () => {
    await createCaseInSoc();
    expect(listed()).toEqual(["SOC Discovery"]);
  });

  it("drops a pending action toast on a space switch", async () => {
    await createCaseInSoc();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Back to Default/ }));
    });
    await waitFor(() => expect(listed()).toEqual(["Default Discovery"]));

    expect(toastTexts()).toEqual([]);
    expect(screen.queryByRole("button", { name: "Open in chat" })).toBeNull();
  });
});
