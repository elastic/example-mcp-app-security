/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import React, { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useState } from "react";

/**
 * How often the view's clock advances. Deadlines are worded to the minute, so
 * twice a minute keeps every label at most half a minute behind.
 */
export const CLOCK_TICK_MS = 30_000;

export interface Clock {
  /** The one "now" every deadline-derived label, count and tone in the view is computed from. */
  readonly now: number;
  /** Bring `now` up to date for the whole view at once (e.g. at the instant a deadline passes). */
  readonly sync: () => void;
}

const ClockContext = createContext<Clock | null>(null);

/**
 * One clock for the whole view. Components read `now` from it instead of
 * calling `Date.now()` while rendering, so the queue cards, the stat tiles,
 * the detail header and the decision bar always agree about the time left,
 * whichever of them re-rendered last.
 *
 * `now` advances on an interval while the document is visible, and at once
 * when it becomes visible again (timers are throttled or paused while hidden).
 */
export function ClockProvider({
  children,
  intervalMs = CLOCK_TICK_MS,
}: {
  readonly children: React.ReactNode;
  readonly intervalMs?: number;
}) {
  const [now, setNow] = useState(() => Date.now());
  const sync = useCallback(() => setNow(Date.now()), []);

  useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState !== "hidden") sync();
    }, intervalMs);
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") sync();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [intervalMs, sync]);

  const clock = useMemo<Clock>(() => ({ now, sync }), [now, sync]);
  return <ClockContext.Provider value={clock}>{children}</ClockContext.Provider>;
}

/**
 * The view's clock. A component rendered on its own, outside a
 * `ClockProvider`, has nothing to agree with: it reads the system clock when
 * it renders, and `sync` re-renders it.
 */
export function useClock(): Clock {
  const shared = useContext(ClockContext);
  const [, rerender] = useReducer((n: number) => n + 1, 0);
  return shared ?? { now: Date.now(), sync: rerender };
}
