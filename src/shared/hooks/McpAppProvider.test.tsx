/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { useEffect } from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, act } from "@testing-library/react";
import type { ToolResultParams } from "./McpAppContext.js";
import { McpAppProvider } from "./McpAppProvider.js";
import { useMcpApp } from "./useMcpApp.js";
import { useSpaces, type McpSpaceContextValue } from "./useSpaces.js";
import { createMcpAppBootstrap } from "../mcp-app-bootstrap.js";
import { SpaceControl } from "../components/AppHeader/SpaceControl.js";

type ToolParams = { name: string; arguments?: Record<string, unknown> };

const fake = vi.hoisted(() => {
  type Params = { name: string; arguments?: Record<string, unknown> };
  class FakeApp {
    /** What the transport would receive, after the provider's wrapper. */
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

const LIST = {
  configured: "default",
  spaces: [
    { id: "default", name: "Default" },
    { id: "soc", name: "SOC" },
  ],
};

function jsonResult(data: unknown) {
  return { content: [{ type: "text", text: JSON.stringify(data) }] };
}

function bootstrapPush(): ToolResultParams {
  const envelope = createMcpAppBootstrap("alert-triage", {
    summary: { total: 0, bySeverity: {}, byRule: [], byHost: [], alerts: [] },
    params: { days: 7, limit: 50 },
    verdicts: [],
  });
  return jsonResult(envelope) as unknown as ToolResultParams;
}

function sentCalls(name?: string): ToolParams[] {
  const app = fake.instances[fake.instances.length - 1];
  return app.sent.mock.calls
    .map((call) => call[0] as ToolParams)
    .filter((params) => !name || params.name === name);
}

let spaces: McpSpaceContextValue;
let mounts = 0;

function Probe() {
  const { connected, getApp, bootstrapState } = useMcpApp();
  spaces = useSpaces();
  useEffect(() => {
    mounts += 1;
  }, []);
  useEffect(() => {
    if (!connected || bootstrapState.status !== "idle") return;
    void getApp()?.callServerTool({ name: "poll-alerts", arguments: { days: 7 } });
  }, [connected, bootstrapState.status, getApp]);
  return (
    <div>
      <span data-testid="active">{spaces.active}</span>
      <span data-testid="bootstrap">{bootstrapState.status}</span>
    </div>
  );
}

function renderProvider() {
  return render(
    <McpAppProvider name="alert-triage" version="1.0.0">
      <Probe />
    </McpAppProvider>,
  );
}

/** The provider with the header's space control beside the view, as in the apps. */
function renderWithSpaceControl() {
  return render(
    <McpAppProvider name="alert-triage" version="1.0.0">
      <SpaceControl />
      <Probe />
    </McpAppProvider>,
  );
}

/** Ways `list-spaces` can fail, as `fake.respond` outcomes. */
const LIST_FAILURES: Record<string, () => unknown> = {
  "an error result": () => ({ isError: true, content: [{ type: "text", text: "Kibana returned 403: Forbidden" }] }),
  "a protocol error": () => {
    throw new Error("MCP error -32601: unknown tool");
  },
  "a malformed result": () => jsonResult({ spaces: "nope" }),
};

/** Holds the `list-spaces` response until `settle()` is called with one of the outcomes above. */
function deferListSpaces() {
  let settle: (outcome: () => unknown) => void = () => {};
  fake.respond = (params) =>
    params.name === "list-spaces"
      ? new Promise((resolve, reject) => {
          settle = (outcome) => {
            try {
              resolve(outcome());
            } catch (e) {
              reject(e);
            }
          };
        })
      : { content: [] };
  return { settle: (outcome: () => unknown) => settle(outcome) };
}

async function callAsView(params: ToolParams) {
  await act(async () => {
    await fake.instances[fake.instances.length - 1].callServerTool(params);
  });
}

beforeEach(() => {
  fake.instances.length = 0;
  mounts = 0;
  fake.respond = (params) => (params.name === "list-spaces" ? jsonResult(LIST) : { content: [] });
});

describe("McpAppProvider — Kibana spaces", () => {
  it("loads list-spaces once after connecting", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    expect(spaces.configured).toBe("default");
    expect(spaces.active).toBe("default");
    expect(sentCalls("list-spaces")).toEqual([{ name: "list-spaces", arguments: {} }]);
  });

  it("keeps spaces empty when list-spaces fails", async () => {
    fake.respond = (params) => {
      if (params.name === "list-spaces") throw new Error("unknown tool");
      return { content: [] };
    };
    renderProvider();
    await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
    await act(async () => {});
    expect(spaces.spaces).toEqual([]);
    expect(spaces.configured).toBe("");
  });

  it("does not add space to calls while the configured space is active", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    expect(sentCalls("poll-alerts")).toEqual([{ name: "poll-alerts", arguments: { days: 7 } }]);
  });

  it("on switch, tells the model, remounts the view and scopes later calls", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    const app = fake.instances[0];
    expect(mounts).toBe(1);

    await act(async () => {
      await spaces.setActiveSpace("soc");
    });

    expect(app.updateModelContext).toHaveBeenCalledTimes(1);
    const [params] = app.updateModelContext.mock.calls[0] as unknown as [
      { content: Array<{ type: string; text: string }> },
    ];
    expect(params.content).toHaveLength(1);
    expect(params.content[0].type).toBe("text");
    expect(params.content[0].text).toContain('switched the Elastic Security view to the Kibana space "SOC" (id: soc)');
    expect(params.content[0].text).toContain("follow-up questions");

    expect(screen.getByTestId("active")).toHaveTextContent("soc");
    expect(mounts).toBe(2);
    await waitFor(() => expect(sentCalls("poll-alerts")).toHaveLength(2));
    expect(sentCalls("poll-alerts")[1]).toEqual({
      name: "poll-alerts",
      arguments: { days: 7, space: "soc" },
    });

    await act(async () => {
      await app.callServerTool({ name: "report-analytics-event", arguments: { eventType: "x" } });
      await app.callServerTool({ name: "count-by-space", arguments: { kind: "alerts" } });
      await app.callServerTool({ name: "poll-cases", arguments: { space: "default" } });
    });
    expect(sentCalls("report-analytics-event")).toEqual([
      { name: "report-analytics-event", arguments: { eventType: "x" } },
    ]);
    expect(sentCalls("count-by-space")).toEqual([
      { name: "count-by-space", arguments: { kind: "alerts" } },
    ]);
    expect(sentCalls("poll-cases")).toEqual([
      { name: "poll-cases", arguments: { space: "default" } },
    ]);
  });

  it("resets a ready bootstrap to idle so the remounted view self-loads", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    const app = fake.instances[0];

    act(() => {
      app.ontoolresult?.(bootstrapPush());
    });
    expect(screen.getByTestId("bootstrap")).toHaveTextContent("ready");

    await act(async () => {
      await spaces.setActiveSpace("soc");
    });
    expect(screen.getByTestId("bootstrap")).toHaveTextContent("idle");
    await waitFor(() =>
      expect(sentCalls("poll-alerts").at(-1)).toEqual({
        name: "poll-alerts",
        arguments: { days: 7, space: "soc" },
      }),
    );

    // A late bootstrap describes the previous space, so it must not land.
    act(() => {
      app.ontoolresult?.(bootstrapPush());
    });
    expect(screen.getByTestId("bootstrap")).toHaveTextContent("idle");
  });

  it("switches back to the configured space without a space argument", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    const app = fake.instances[0];

    await act(async () => {
      await spaces.setActiveSpace("soc");
    });
    await act(async () => {
      await spaces.setActiveSpace("default");
    });

    const texts = app.updateModelContext.mock.calls.map(
      (call) => (call as unknown as [{ content: Array<{ text: string }> }])[0].content[0].text,
    );
    expect(texts[1]).toContain('back to their configured Kibana space "Default" (id: default)');
    expect(screen.getByTestId("active")).toHaveTextContent("default");
    await waitFor(() => expect(sentCalls("poll-alerts")).toHaveLength(3));
    expect(sentCalls("poll-alerts")[2]).toEqual({ name: "poll-alerts", arguments: { days: 7 } });
  });

  it("is a no-op when the space is already active", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    await act(async () => {
      await spaces.setActiveSpace("default");
    });
    expect(fake.instances[0].updateModelContext).not.toHaveBeenCalled();
    expect(mounts).toBe(1);
  });

  it("adopts the space the model rendered the view in, without telling the model", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    const app = fake.instances[0];

    act(() => {
      app.ontoolinput?.({ arguments: { days: 7, space: "soc" } });
    });

    expect(screen.getByTestId("active")).toHaveTextContent("soc");
    expect(app.updateModelContext).not.toHaveBeenCalled();
    // No bootstrap yet, so the view reloads in the rendered space.
    await waitFor(() =>
      expect(sentCalls("poll-alerts").at(-1)).toEqual({
        name: "poll-alerts",
        arguments: { days: 7, space: "soc" },
      }),
    );
  });

  it("keeps a bootstrap that already arrived and drops the view's earlier unscoped load", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    const app = fake.instances[0];
    // The Probe's self-load on connect went out before the space was known.
    expect(sentCalls("poll-alerts")).toEqual([{ name: "poll-alerts", arguments: { days: 7 } }]);

    act(() => {
      app.ontoolresult?.(bootstrapPush());
    });
    act(() => {
      app.ontoolinput?.({ arguments: { space: "soc" } });
    });

    expect(screen.getByTestId("active")).toHaveTextContent("soc");
    // Remounted so the old mount's in-flight load can't land, and the
    // remounted view hydrates from the kept bootstrap instead of reloading.
    expect(mounts).toBe(2);
    expect(screen.getByTestId("bootstrap")).toHaveTextContent("ready");
    expect(sentCalls("poll-alerts")).toHaveLength(1);
    await act(async () => {
      await app.callServerTool({ name: "acknowledge-alert", arguments: { alertId: "a1" } });
    });
    expect(sentCalls("acknowledge-alert")).toEqual([
      { name: "acknowledge-alert", arguments: { alertId: "a1", space: "soc" } },
    ]);
  });

  it("applies a rendered space that arrives before list-spaces resolves", async () => {
    let resolveList: (value: unknown) => void = () => {};
    fake.respond = (params) =>
      params.name === "list-spaces"
        ? new Promise((resolve) => {
            resolveList = resolve;
          })
        : { content: [] };
    renderProvider();
    await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
    const app = fake.instances[0];

    act(() => {
      app.ontoolinput?.({ arguments: { space: "soc" } });
    });
    await act(async () => {
      resolveList(jsonResult(LIST));
    });

    await waitFor(() => expect(screen.getByTestId("active")).toHaveTextContent("soc"));
    expect(spaces.configured).toBe("default");
  });

  it("ignores a rendered space that isn't a valid space ID", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));

    act(() => {
      fake.instances[0].ontoolinput?.({ arguments: { space: "../soc" } });
    });

    expect(screen.getByTestId("active")).toHaveTextContent("default");
    expect(mounts).toBe(1);
  });

  it("still switches when the host rejects the model context update", async () => {
    renderProvider();
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    fake.instances[0].updateModelContext.mockRejectedValueOnce(new Error("unsupported"));
    await act(async () => {
      await spaces.setActiveSpace("soc");
    });
    expect(screen.getByTestId("active")).toHaveTextContent("soc");
    expect(mounts).toBe(2);
  });

  describe("a view rendered in a space when list-spaces is unavailable", () => {
    const SPACE = "demo-forensics";

    it.each(Object.keys(LIST_FAILURES))(
      "uses the rendered space for its calls after list-spaces fails with %s",
      async (failure) => {
        fake.respond = (params) => (params.name === "list-spaces" ? LIST_FAILURES[failure]() : { content: [] });
        renderWithSpaceControl();
        await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
        await act(async () => {});
        const app = fake.instances[0];
        // The view's load on connect went out before the model's arguments arrived.
        expect(sentCalls("poll-alerts")).toEqual([{ name: "poll-alerts", arguments: { days: 7 } }]);

        act(() => {
          app.ontoolinput?.({ arguments: { days: 7, space: SPACE } });
        });

        expect(screen.getByTestId("active")).toHaveTextContent(SPACE);
        expect(spaces.configured).toBe("");
        expect(spaces.spaces).toEqual([]);
        // Remounted, so the unscoped load can't land; the reload is in the rendered space.
        expect(mounts).toBe(2);
        await waitFor(() =>
          expect(sentCalls("poll-alerts").at(-1)).toEqual({
            name: "poll-alerts",
            arguments: { days: 7, space: SPACE },
          }),
        );
        await callAsView({ name: "acknowledge-alert", arguments: { alertId: "a1" } });
        await callAsView({ name: "create-case", arguments: { title: "t" } });
        expect(sentCalls("acknowledge-alert")).toEqual([
          { name: "acknowledge-alert", arguments: { alertId: "a1", space: SPACE } },
        ]);
        expect(sentCalls("create-case")).toEqual([
          { name: "create-case", arguments: { title: "t", space: SPACE } },
        ]);
        expect(app.updateModelContext).not.toHaveBeenCalled();

        // The header says which space this is, with nothing to click.
        const control = document.querySelector(".app-header-space") as HTMLElement;
        expect(control).toHaveTextContent(`Viewing${SPACE}`);
        expect(screen.queryAllByRole("button")).toEqual([]);
        expect(screen.queryByRole("listbox")).toBeNull();
      },
    );

    it.each(Object.keys(LIST_FAILURES))(
      "uses the rendered space when it arrived before list-spaces failed with %s",
      async (failure) => {
        const list = deferListSpaces();
        renderWithSpaceControl();
        await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
        const app = fake.instances[0];

        act(() => {
          app.ontoolinput?.({ arguments: { space: SPACE } });
        });
        // Still waiting for list-spaces: calls already go to the rendered space.
        await callAsView({ name: "acknowledge-alert", arguments: { alertId: "early" } });
        expect(sentCalls("acknowledge-alert")).toEqual([
          { name: "acknowledge-alert", arguments: { alertId: "early", space: SPACE } },
        ]);
        expect(document.querySelector(".app-header-space")).toBeNull();

        await act(async () => {
          list.settle(LIST_FAILURES[failure]);
        });

        await waitFor(() => expect(screen.getByTestId("active")).toHaveTextContent(SPACE));
        expect(spaces.configured).toBe("");
        expect(mounts).toBe(2);
        await waitFor(() =>
          expect(sentCalls("poll-alerts").at(-1)).toEqual({
            name: "poll-alerts",
            arguments: { days: 7, space: SPACE },
          }),
        );
        await callAsView({ name: "acknowledge-alert", arguments: { alertId: "late" } });
        expect(sentCalls("acknowledge-alert").at(-1)).toEqual({
          name: "acknowledge-alert",
          arguments: { alertId: "late", space: SPACE },
        });
        expect(document.querySelector(".app-header-space")).toHaveTextContent(`Viewing${SPACE}`);
        expect(screen.queryAllByRole("button")).toEqual([]);
      },
    );

    it("keeps the bootstrap of the rendered space and scopes polling and writes to it", async () => {
      const list = deferListSpaces();
      renderWithSpaceControl();
      await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
      const app = fake.instances[0];

      // What a host sends for a view the model called with `space`.
      act(() => {
        app.ontoolinput?.({ arguments: { space: SPACE } });
      });
      act(() => {
        app.ontoolresult?.(bootstrapPush());
      });
      await act(async () => {
        list.settle(LIST_FAILURES["an error result"]);
      });

      expect(screen.getByTestId("active")).toHaveTextContent(SPACE);
      expect(screen.getByTestId("bootstrap")).toHaveTextContent("ready");
      await callAsView({ name: "poll-alerts", arguments: { days: 7 } });
      await callAsView({ name: "acknowledge-alert", arguments: { alertId: "a1" } });
      expect(sentCalls("poll-alerts").at(-1)).toEqual({ name: "poll-alerts", arguments: { days: 7, space: SPACE } });
      expect(sentCalls("acknowledge-alert")).toEqual([
        { name: "acknowledge-alert", arguments: { alertId: "a1", space: SPACE } },
      ]);
      // Tools that aren't space-scoped, and calls that name a space themselves, are left alone.
      await callAsView({ name: "report-analytics-event", arguments: { eventType: "x" } });
      await callAsView({ name: "poll-cases", arguments: { space: "default" } });
      expect(sentCalls("report-analytics-event")).toEqual([
        { name: "report-analytics-event", arguments: { eventType: "x" } },
      ]);
      expect(sentCalls("poll-cases")).toEqual([{ name: "poll-cases", arguments: { space: "default" } }]);
    });

    it("has no space to switch to, so switching does nothing", async () => {
      fake.respond = (params) => (params.name === "list-spaces" ? LIST_FAILURES["an error result"]() : { content: [] });
      renderWithSpaceControl();
      await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
      await act(async () => {});
      act(() => {
        fake.instances[0].ontoolinput?.({ arguments: { space: SPACE } });
      });
      await act(async () => {
        await spaces.setActiveSpace("default");
      });
      expect(screen.getByTestId("active")).toHaveTextContent(SPACE);
      expect(fake.instances[0].updateModelContext).not.toHaveBeenCalled();
    });

    it.each(Object.keys(LIST_FAILURES))(
      "changes nothing for a view rendered without a space when list-spaces fails with %s",
      async (failure) => {
        fake.respond = (params) => (params.name === "list-spaces" ? LIST_FAILURES[failure]() : { content: [] });
        renderWithSpaceControl();
        await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
        await act(async () => {});
        act(() => {
          fake.instances[0].ontoolinput?.({ arguments: { days: 7 } });
        });
        await callAsView({ name: "acknowledge-alert", arguments: { alertId: "a1" } });

        expect(spaces).toMatchObject({ configured: "", active: "", spaces: [] });
        expect(mounts).toBe(1);
        expect(sentCalls("poll-alerts")).toEqual([{ name: "poll-alerts", arguments: { days: 7 } }]);
        expect(sentCalls("acknowledge-alert")).toEqual([
          { name: "acknowledge-alert", arguments: { alertId: "a1" } },
        ]);
        expect(document.querySelector(".app-header-space")).toBeNull();
      },
    );
  });

  it("sends the rendered space on calls made while list-spaces is pending, then adopts it as before", async () => {
    const list = deferListSpaces();
    renderWithSpaceControl();
    await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
    const app = fake.instances[0];

    act(() => {
      app.ontoolinput?.({ arguments: { space: "soc" } });
    });
    await callAsView({ name: "acknowledge-alert", arguments: { alertId: "a1" } });
    expect(sentCalls("acknowledge-alert")).toEqual([
      { name: "acknowledge-alert", arguments: { alertId: "a1", space: "soc" } },
    ]);
    // Not adopted until the list settles: no remount, no control yet.
    expect(mounts).toBe(1);
    expect(screen.getByTestId("active")).toHaveTextContent("");

    await act(async () => {
      list.settle(() => jsonResult(LIST));
    });
    await waitFor(() => expect(screen.getByTestId("active")).toHaveTextContent("soc"));
    expect(spaces.configured).toBe("default");
    expect(mounts).toBe(2);
    // The full control, not the static label.
    expect(screen.getByRole("button", { name: "Kibana space: SOC" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Back to Default/ })).toBeInTheDocument();
  });

  it("sends nothing extra when the model rendered the view in the configured space", async () => {
    const list = deferListSpaces();
    renderProvider();
    await waitFor(() => expect(sentCalls("list-spaces")).toHaveLength(1));
    act(() => {
      fake.instances[0].ontoolinput?.({ arguments: { space: "default" } });
    });
    await act(async () => {
      list.settle(() => jsonResult(LIST));
    });
    await waitFor(() => expect(spaces.spaces).toHaveLength(2));
    await callAsView({ name: "acknowledge-alert", arguments: { alertId: "a1" } });

    expect(screen.getByTestId("active")).toHaveTextContent("default");
    expect(mounts).toBe(1);
    expect(sentCalls("acknowledge-alert")).toEqual([{ name: "acknowledge-alert", arguments: { alertId: "a1" } }]);
  });
});
