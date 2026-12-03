/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import React from "react";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { ToastProvider } from "../../shared/components/index.js";
import { toProposalCard, type AlertZeroProposalCard } from "../../shared/alert-zero-types.js";
import { ALERT_ZERO_APP_TOOLS, type AlertZeroApi } from "./api.js";
import { CLOCK_TICK_MS, ClockProvider, useClock } from "./clock.js";
import { DecisionBar } from "./components/decide/DecisionBar.js";
import { PAST_DEADLINE_REASON } from "./components/decide/decision.js";
import { ProposalDetail } from "./components/detail/ProposalDetail.js";
import { FULL_PROPOSAL, makeCurrentInvestigation, makeDetail } from "./components/detail/testFixtures.js";
import { AlertZeroKpis } from "./components/list/AlertZeroKpis.js";
import { ProposalList } from "./components/list/ProposalList.js";

const NOW = Date.parse("2026-12-03T12:00:00.000Z");
const SECOND = 1000;
const MINUTE = 60 * SECOND;
/** Longer than any test runs, for tests where the clock must not tick by itself. */
const NEVER = 24 * 60 * MINUTE;

const PENDING = {
  ...FULL_PROPOSAL,
  status: "pending",
  decision: undefined,
  decidedBy: undefined,
  decidedAt: undefined,
  decisionMode: undefined,
  gateReleasedAt: undefined,
  liftedGateReleasedAt: undefined,
} as const;

function cardExpiringIn(ms: number): AlertZeroProposalCard {
  return toProposalCard({ ...PENDING, expiresAt: new Date(NOW + ms).toISOString() });
}

function makeApi() {
  const api = {
    // The detail never loads: the header renders from the card alone.
    callTool: vi.fn(() => new Promise<never>(() => {})),
    openLink: vi.fn(),
    sendMessage: vi.fn(),
    downloadFile: vi.fn(),
  };
  return api as typeof api & AlertZeroApi;
}

const DEADLINE_TEXT = /Expires in (?:<1m|\d+[mhd])|Past deadline/;

function cardLabel(container: HTMLElement): string | undefined {
  return DEADLINE_TEXT.exec(container.querySelector(".az-card-meta-main")?.textContent ?? "")?.[0];
}

function headerLabel(container: HTMLElement): string | undefined {
  return DEADLINE_TEXT.exec(container.querySelector('[data-section="Header"] .azd-caption')?.textContent ?? "")?.[0];
}

function kpi(container: HTMLElement, label: string): string | undefined {
  const tile = [...container.querySelectorAll(".kpi-tile")].find((t) => t.querySelector(".kpi-tile-label")?.textContent === label);
  return tile?.querySelector(".kpi-tile-value")?.textContent ?? undefined;
}

/** The queue (stat tiles + cards) and the detail pane of one proposal, under one clock. */
function renderView(card: AlertZeroProposalCard, intervalMs?: number) {
  return render(
    <ClockProvider intervalMs={intervalMs}>
      <AlertZeroKpis totalAwaitingDecision={1} cards={[card]} partial={false} />
      <ProposalList cards={[card]} groupBy="category" selectedId={card.id} onSelect={() => {}} />
      <ProposalDetail card={card} spaceId="soc-space" kibanaUrl="http://kibana.test" api={makeApi()} />
    </ClockProvider>,
  );
}

function advance(ms: number) {
  act(() => {
    vi.advanceTimersByTime(ms);
  });
}

function setVisibility(state: DocumentVisibilityState) {
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
});

afterEach(() => {
  vi.useRealTimers();
  // Drop the override so the next test sees jsdom's own (visible) state.
  delete (document as { visibilityState?: unknown }).visibilityState;
});

describe("the view's shared clock", () => {
  it("moves the queue card and the detail header to the same new label as time passes, with no interaction", () => {
    const { container } = renderView(cardExpiringIn(26 * MINUTE + 10 * SECOND));
    expect(cardLabel(container)).toBe("Expires in 26m");
    expect(headerLabel(container)).toBe("Expires in 26m");

    advance(CLOCK_TICK_MS);
    expect(cardLabel(container)).toBe("Expires in 25m");
    expect(headerLabel(container)).toBe("Expires in 25m");

    advance(10 * MINUTE);
    expect(cardLabel(container)).toBe("Expires in 15m");
    expect(headerLabel(container)).toBe("Expires in 15m");
  });

  it("keeps both labels equal when only the header re-renders between two ticks", () => {
    // The reported case: ~70 s idle, then a detail tab switch re-rendered the header alone.
    const { container } = renderView(cardExpiringIn(26 * MINUTE + 10 * SECOND), NEVER);
    advance(70 * SECOND);
    fireEvent.click(screen.getByRole("tab", { name: /Evidence/ }));
    fireEvent.click(screen.getByRole("tab", { name: /Proposal/ }));
    expect(headerLabel(container)).toBe(cardLabel(container));
    expect(headerLabel(container)).toBe("Expires in 26m");
  });

  it("turns the card, the header and the stat tiles to past deadline together", () => {
    const { container } = renderView(cardExpiringIn(40 * SECOND));
    expect(cardLabel(container)).toBe("Expires in <1m");
    expect(headerLabel(container)).toBe("Expires in <1m");
    expect(kpi(container, "Expiring < 24h")).toBe("1");
    expect(kpi(container, "Past deadline")).toBeUndefined();

    advance(CLOCK_TICK_MS);
    expect(cardLabel(container)).toBe("Expires in <1m");
    expect(kpi(container, "Expiring < 24h")).toBe("1");

    advance(CLOCK_TICK_MS);
    expect(cardLabel(container)).toBe("Past deadline");
    expect(headerLabel(container)).toBe("Past deadline");
    expect(kpi(container, "Expiring < 24h")).toBe("0");
    expect(kpi(container, "Past deadline")).toBe("1");
  });

  it("catches up at once when the document becomes visible again, and does not tick while hidden", () => {
    const { container } = renderView(cardExpiringIn(26 * MINUTE + 10 * SECOND));
    setVisibility("hidden");
    advance(5 * MINUTE);
    expect(cardLabel(container)).toBe("Expires in 26m");
    expect(headerLabel(container)).toBe("Expires in 26m");

    setVisibility("visible");
    expect(cardLabel(container)).toBe("Expires in 21m");
    expect(headerLabel(container)).toBe("Expires in 21m");
  });

  it("ticks no faster than its interval", () => {
    const seen: number[] = [];
    function Probe() {
      seen.push(useClock().now);
      return null;
    }
    render(
      <ClockProvider>
        <Probe />
      </ClockProvider>,
    );
    expect(vi.getTimerCount()).toBe(1);
    advance(CLOCK_TICK_MS - 1);
    expect(new Set(seen)).toEqual(new Set([NOW]));
    advance(1);
    for (let i = 0; i < 3; i++) advance(CLOCK_TICK_MS);
    expect([...new Set(seen)]).toEqual([0, 1, 2, 3, 4].map((n) => NOW + n * CLOCK_TICK_MS));
    expect(vi.getTimerCount()).toBe(1);
  });

  it("clears its interval and its visibility listener on unmount", () => {
    const clear = vi.spyOn(globalThis, "clearInterval");
    const removeListener = vi.spyOn(document, "removeEventListener");
    const renders = vi.fn();
    function Probe() {
      renders(useClock().now);
      return null;
    }
    const { unmount } = render(
      <ClockProvider>
        <Probe />
      </ClockProvider>,
    );
    expect(vi.getTimerCount()).toBe(1);

    unmount();
    expect(clear).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
    expect(removeListener).toHaveBeenCalledWith("visibilitychange", expect.any(Function));

    const before = renders.mock.calls.length;
    advance(CLOCK_TICK_MS * 4);
    document.dispatchEvent(new Event("visibilitychange"));
    expect(renders).toHaveBeenCalledTimes(before);
    clear.mockRestore();
    removeListener.mockRestore();
  });

  it("reads the system clock at render when a component is used without a provider", () => {
    const card = cardExpiringIn(2 * MINUTE + 10 * SECOND);
    const { container, rerender } = render(<ProposalList cards={[card]} groupBy="category" onSelect={() => {}} />);
    expect(cardLabel(container)).toBe("Expires in 2m");
    vi.setSystemTime(NOW + MINUTE);
    rerender(<ProposalList cards={[card]} groupBy="investigation" onSelect={() => {}} />);
    expect(cardLabel(container)).toBe("Expires in 1m");
  });
});

describe("the decision bar on the shared clock", () => {
  function renderWithBar(card: AlertZeroProposalCard) {
    const detail = { ...makeDetail(), proposal: { ...PENDING, expiresAt: card.expiresAt } };
    return render(
      <ToastProvider>
        <ClockProvider intervalMs={NEVER}>
          <ProposalList cards={[card]} groupBy="category" onSelect={() => {}} />
          <DecisionBar loaded={{ detail }} reload={() => {}} api={makeApi()} spaceId="soc-space" onDecided={() => {}} />
        </ClockProvider>
      </ToastProvider>,
    );
  }

  it("disables Approve and Decline at the deadline and turns the card to past deadline in the same moment", () => {
    const { container } = renderWithBar(cardExpiringIn(10 * SECOND));
    expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled();
    expect(cardLabel(container)).toBe("Expires in <1m");

    advance(9 * SECOND);
    expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled();

    advance(2 * SECOND);
    expect(screen.getByText(PAST_DEADLINE_REASON)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Decline" })).toBeDisabled();
    expect(cardLabel(container)).toBe("Past deadline");
  });

  it("brings a clock that last ticked before the deadline up to date when the bar mounts", () => {
    const card = cardExpiringIn(10 * SECOND);
    const detail = { ...makeDetail(), proposal: { ...PENDING, expiresAt: card.expiresAt } };
    const view = (withBar: boolean) => (
      <ToastProvider>
        <ClockProvider intervalMs={NEVER}>
          <ProposalList cards={[card]} groupBy="category" onSelect={() => {}} />
          {withBar && (
            <DecisionBar loaded={{ detail }} reload={() => {}} api={makeApi()} spaceId="soc-space" onDecided={() => {}} />
          )}
        </ClockProvider>
      </ToastProvider>
    );
    const { container, rerender } = render(view(false));
    advance(MINUTE);
    expect(cardLabel(container)).toBe("Expires in <1m");

    rerender(view(true));
    expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
    expect(cardLabel(container)).toBe("Past deadline");
  });
});

describe("a clock tick leaves the open detail alone", () => {
  const EXPIRES_IN = 26 * MINUTE + 10 * SECOND;

  /** An API whose detail and investigation calls resolve, so the pane is fully loaded. */
  function loadedApi(card: AlertZeroProposalCard) {
    const detail = { ...makeDetail(), proposal: { ...PENDING, expiresAt: card.expiresAt } };
    const api = makeApi();
    api.callTool.mockImplementation(((name: string) =>
      Promise.resolve(name === ALERT_ZERO_APP_TOOLS.detail ? detail : makeCurrentInvestigation())) as never);
    return api;
  }

  /**
   * The detail pane as the app mounts it: under the clock, with the decision
   * bar in its footer slot, and a parent that re-renders on every tick too.
   */
  function Pane({ card, api }: { readonly card: AlertZeroProposalCard; readonly api: AlertZeroApi }) {
    useClock();
    return (
      <ProposalDetail
        card={card}
        spaceId="soc-space"
        kibanaUrl="http://kibana.test"
        api={api}
        renderFooterActions={(loaded, reload) => (
          <DecisionBar loaded={loaded} reload={reload} api={api} spaceId="soc-space" onDecided={() => {}} />
        )}
      />
    );
  }

  async function renderLoaded() {
    const card = cardExpiringIn(EXPIRES_IN);
    const utils = render(
      <ToastProvider>
        <ClockProvider>
          <Pane card={card} api={loadedApi(card)} />
        </ClockProvider>
      </ToastProvider>,
    );
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(utils.container.querySelector('[data-section="Why"]')).toBeTruthy();
    return utils;
  }

  function openTab(name: RegExp) {
    fireEvent.click(screen.getByRole("tab", { name }));
  }

  /** Two ticks, checking the detail really re-rendered: its header deadline moved on. */
  function tickTwice(container: HTMLElement) {
    expect(headerLabel(container)).toBe("Expires in 26m");
    advance(CLOCK_TICK_MS);
    expect(headerLabel(container)).toBe("Expires in 25m");
    advance(CLOCK_TICK_MS);
    expect(headerLabel(container)).toBe("Expires in 25m");
  }

  it("keeps the nodes inside a rendered markdown block, and a text selection in it, across ticks", async () => {
    const { container } = await renderLoaded();
    const block = container.querySelector('[data-section="Why"] .markdown-body') as HTMLElement;
    const node = block.firstElementChild as HTMLElement;
    const text = node.textContent;
    expect(text).toContain("Emotet and Qbot are running under jsmith");
    const selection = window.getSelection() as Selection;
    selection.selectAllChildren(node);
    expect(selection.toString()).toBe(text);

    tickTwice(container);

    expect(block.firstElementChild).toBe(node);
    expect(node.isConnected).toBe(true);
    expect(node.textContent).toBe(text);
    expect(container.querySelector('[data-section="Why"] .markdown-body')).toBe(block);
    // Replacing the block's children would have collapsed the selection.
    expect(selection.toString()).toBe(text);
    selection.removeAllRanges();
  });

  it.each([
    ["Proposal", /Proposal/],
    ["Agent activity", /Agent activity/],
    ["Evidence", /Evidence/],
    ["All fields", /All fields/],
  ])("replaces no element on the %s tab", async (_name, tab) => {
    const { container } = await renderLoaded();
    openTab(tab);
    const root = container.querySelector(".azd-root") as HTMLElement;
    const before = [...root.querySelectorAll("*")];
    const markdown = [...root.querySelectorAll(".markdown-body > *")];
    expect(before.length).toBeGreaterThan(50);

    tickTwice(container);

    expect(before.filter((el) => !el.isConnected)).toEqual([]);
    expect([...root.querySelectorAll("*")]).toEqual(before);
    expect([...root.querySelectorAll(".markdown-body > *")]).toEqual(markdown);
  });

  it("keeps expanded sections, the chosen tab, a selected version and the scroll position", async () => {
    const { container } = await renderLoaded();
    const what = container.querySelector('[data-section="What happens if you approve"]') as HTMLElement;
    fireEvent.click(within(what).getByRole("button", { name: /Exact input that will run/ }));
    const body = container.querySelector(".azd-body") as HTMLElement;
    body.scrollTop = 240;
    tickTwice(container);
    expect(within(what).getByRole("button", { name: /Exact input that will run/ })).toHaveAttribute("aria-expanded", "true");
    expect(what.querySelector("pre")?.textContent).toContain('"endpoint_ids"');
    expect(container.querySelector(".azd-body")).toBe(body);
    expect(body.scrollTop).toBe(240);

    openTab(/Evidence/);
    fireEvent.click(within(body).getByRole("switch", { name: /Show removed/ }));
    fireEvent.click(within(body).getByRole("button", { name: "v1" }));
    const summary = container.querySelector('[data-attachment-id="forensics-summary"]') as HTMLElement;
    fireEvent.click(within(summary).getByRole("button", { name: /Visualization definition/ }));
    advance(CLOCK_TICK_MS * 2);
    expect(screen.getByRole("tab", { name: /Evidence/ })).toHaveAttribute("aria-selected", "true");
    expect(body.textContent).toContain("Removed note content");
    expect(body.textContent).toContain("First draft note");
    expect(within(summary).getByRole("button", { name: /Visualization definition/ })).toHaveAttribute("aria-expanded", "true");
  });

  it("keeps an open decision dialog, what was typed in it and the focus", async () => {
    const { container } = await renderLoaded();
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    const dialog = screen.getByRole("dialog");
    const rationale = within(dialog).getByRole("textbox", { name: /Rationale/ }) as HTMLTextAreaElement;
    fireEvent.change(rationale, { target: { value: "Confirmed with the IR lead" } });
    fireEvent.click(within(dialog).getByRole("button", { name: /Exact action input/ }));
    rationale.focus();

    tickTwice(container);

    expect(screen.getByRole("dialog")).toBe(dialog);
    expect(within(dialog).getByRole("textbox", { name: /Rationale/ })).toBe(rationale);
    expect(rationale.value).toBe("Confirmed with the IR lead");
    expect(rationale).toHaveFocus();
    expect(within(dialog).getByRole("button", { name: /Exact action input/ })).toHaveAttribute("aria-expanded", "true");
  });
});
