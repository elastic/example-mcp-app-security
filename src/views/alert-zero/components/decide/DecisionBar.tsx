/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import React, { useCallback, useEffect, useId, useRef, useState } from "react";
import classNames from "classnames";
import { useToast } from "../../../../shared/components";
import { SPACE_ARG } from "../../../../shared/spaces";
import type {
  AlertZeroDecisionResult,
  AlertZeroProposalDetail,
  DismissReason,
  ProposalWithMetadata,
} from "../../../../shared/alert-zero-types";
import { ALERT_ZERO_APP_TOOLS, type AlertZeroApi } from "../../api";
import { useClock } from "../../clock";
import type { LoadedProposalDetail } from "../../types";
import { parseTime } from "../detail/helpers";
import { ApproveDialog, type DialogError } from "./ApproveDialog";
import { DeclineDialog } from "./DeclineDialog";
import { Spinner } from "./DecisionDialog";
import {
  APPLY_POLL_INTERVAL_MS,
  APPLY_POLL_MAX_ATTEMPTS,
  APPROVAL_LIFTED_MESSAGE,
  approveArgs,
  approveButtonTone,
  approveLabel,
  decisionAvailability,
  dismissArgs,
  interpretDecisionResult,
  isApplying,
  isLiftedAndDecidable,
  isSettled,
  proposalImpact,
  settledToast,
  stillWaitingMessage,
  watchingLabel,
  type DecisionKind,
} from "./decision";
import "./decide.css";

export interface DecisionBarProps {
  readonly loaded: LoadedProposalDetail;
  readonly reload: () => void;
  readonly api: AlertZeroApi;
  /** Kibana space the displayed proposal came from; every call the bar makes goes to it. */
  readonly spaceId: string;
  /** Refresh the proposal list (and the open detail) after a decision settles. */
  readonly onDecided: () => void;
}

interface Watch {
  readonly mode: "applying" | "recording";
}

type WatchEnd =
  | { readonly type: "settled"; readonly proposal: ProposalWithMetadata }
  | { readonly type: "timeout"; readonly proposal: ProposalWithMetadata }
  /** Kibana lifted the approval being watched: the proposal is undecided and decidable again. */
  | { readonly type: "lifted"; readonly proposal: ProposalWithMetadata };

interface OpenDialog {
  readonly kind: DecisionKind;
  readonly proposal: ProposalWithMetadata;
}

const MAX_TIMER_MS = 2 ** 31 - 1;

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * The view's clock, brought up to date at the instant the deadline passes, so
 * the buttons disable themselves then and every other deadline label in the
 * view turns to "Past deadline" in the same render.
 */
function useClockSyncedAtDeadline(expiresAt: string | undefined): number {
  const { now, sync } = useClock();
  const shown = useRef(now);
  shown.current = now;
  useEffect(() => {
    const t = parseTime(expiresAt);
    if (t === undefined) return;
    const delay = t - Date.now();
    if (delay <= 0) {
      // Already past, but the clock last ticked before the deadline.
      if (shown.current < t) sync();
      return;
    }
    if (delay >= MAX_TIMER_MS) return;
    const timer = setTimeout(sync, delay + 50);
    return () => clearTimeout(timer);
  }, [expiresAt, sync]);
  return now;
}

export function DecisionBar({ loaded, reload, api, spaceId, onDecided }: DecisionBarProps) {
  const toast = useToast();
  const p = loaded.detail.proposal;
  const now = useClockSyncedAtDeadline(p.expiresAt);

  const [dialog, setDialog] = useState<OpenDialog | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<DialogError | undefined>();
  const [decided, setDecided] = useState(false);
  const [watch, setWatchState] = useState<Watch | null>(null);
  const [ended, setEnded] = useState<"settled" | "stopped" | null>(null);
  const [polled, setPolled] = useState<ProposalWithMetadata | undefined>();
  const noteId = useId();

  const watchRef = useRef<Watch | null>(null);
  const mounted = useRef(true);
  const live = useRef({ reload, onDecided, toast });
  live.current = { reload, onDecided, toast };

  const setWatch = useCallback((next: Watch | null) => {
    watchRef.current = next;
    setWatchState(next);
    setPolled(undefined);
  }, []);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const applying = isApplying(p);
  const watching = watch !== null;
  const proposalId = p.id;
  const proposalRef = useRef(p);
  proposalRef.current = p;

  useEffect(() => {
    if (applying && ended === null && !watchRef.current) setWatch({ mode: "applying" });
  }, [applying, ended, setWatch]);

  // The `liftedGateReleasedAt` this bar last acted on (the one it mounted with, to begin with),
  // so each lifted approval reopens the bar exactly once, whether a poll or a reload reports it.
  const liftedAt = p.liftedGateReleasedAt;
  const liftedDecidable = isLiftedAndDecidable(p);
  const handledLifted = useRef(liftedAt);

  /** Offer Approve / Decline again after Kibana lifted an approval that did not go through. */
  const reopen = useCallback(
    (lifted: string | undefined) => {
      handledLifted.current = lifted;
      setWatch(null);
      setEnded(null);
      setDecided(false);
      live.current.toast.show({ message: APPROVAL_LIFTED_MESSAGE, tone: "info" });
    },
    [setWatch],
  );

  // The reloaded proposal shows a newly lifted approval (e.g. after the watch stopped or timed out).
  useEffect(() => {
    if (liftedDecidable && liftedAt !== handledLifted.current) reopen(liftedAt);
  }, [liftedAt, liftedDecidable, reopen]);

  const finish = useCallback(
    (end: WatchEnd) => {
      const { toast: t, reload: r, onDecided: done } = live.current;
      if (end.type === "lifted") {
        reopen(end.proposal.liftedGateReleasedAt);
        r();
        done();
        return;
      }
      setWatch(null);
      if (end.type === "settled") {
        setEnded("settled");
        t.show(settledToast(end.proposal));
      } else {
        setEnded("stopped");
        t.show({ message: stillWaitingMessage(end.proposal), tone: "info" });
      }
      r();
      done();
    },
    [setWatch, reopen],
  );

  useEffect(() => {
    if (!watching) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let attempts = 0;
    let last: ProposalWithMetadata | undefined;
    const tick = async () => {
      attempts += 1;
      try {
        const next = await api.callTool<AlertZeroProposalDetail>(ALERT_ZERO_APP_TOOLS.detail, {
          proposalId,
          [SPACE_ARG]: spaceId,
        });
        if (cancelled) return;
        last = next.proposal;
        setPolled(next.proposal);
      } catch {
        if (cancelled) return;
      }
      if (last && isSettled(last)) {
        finish({ type: "settled", proposal: last });
        return;
      }
      if (last && isLiftedAndDecidable(last) && last.liftedGateReleasedAt !== handledLifted.current) {
        finish({ type: "lifted", proposal: last });
        return;
      }
      if (attempts >= APPLY_POLL_MAX_ATTEMPTS) {
        finish({ type: "timeout", proposal: last ?? proposalRef.current });
        return;
      }
      timer = setTimeout(() => void tick(), APPLY_POLL_INTERVAL_MS);
    };
    timer = setTimeout(() => void tick(), APPLY_POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [watching, api, proposalId, spaceId, finish]);

  const stopWatching = () => {
    setWatch(null);
    setEnded("stopped");
    reload();
  };

  const openDialog = (kind: DecisionKind) => {
    setError(undefined);
    setDialog({ kind, proposal: p });
  };

  const closeDialog = () => {
    if (!submitting) setDialog(null);
  };

  const submit = async (kind: DecisionKind, snapshot: ProposalWithMetadata, args: Record<string, unknown>) => {
    setSubmitting(true);
    setError(undefined);
    let result: AlertZeroDecisionResult;
    try {
      result = await api.callTool<AlertZeroDecisionResult>(
        kind === "approve" ? ALERT_ZERO_APP_TOOLS.approve : ALERT_ZERO_APP_TOOLS.dismiss,
        args,
      );
    } catch (e) {
      if (mounted.current) {
        setSubmitting(false);
        setError({ message: errorMessage(e) });
      }
      return;
    }
    const outcome = interpretDecisionResult(kind, result, snapshot);
    const { toast: t, reload: r, onDecided: done } = live.current;
    if (!mounted.current) {
      if (outcome.type !== "error") done();
      return;
    }
    setSubmitting(false);
    switch (outcome.type) {
      case "error":
        setError({ message: outcome.message, detail: outcome.detail });
        return;
      case "conflict":
        t.show({ message: outcome.message, tone: "info" });
        setDialog(null);
        r();
        done();
        return;
      case "submitted":
        t.show({ message: outcome.message, tone: "info" });
        setDialog(null);
        setDecided(true);
        setEnded(null);
        setWatch({ mode: "recording" });
        r();
        done();
        return;
      case "recorded":
        t.show({ message: outcome.message, tone: outcome.tone });
        setDialog(null);
        setDecided(true);
        r();
        done();
        if (outcome.watch) {
          setEnded(null);
          setWatch({ mode: "applying" });
        }
        return;
    }
  };

  let content: React.ReactNode = null;
  if (watch || (applying && ended === null)) {
    content = (
      <div className="azdec-status" role="status">
        <Spinner />
        <span className="azdec-status-text">{watchingLabel(polled ?? p, watch?.mode ?? "applying")}</span>
        <button type="button" className="azd-btn azd-btn--sm azd-btn--ghost" onClick={stopWatching}>
          Stop watching
        </button>
      </div>
    );
  } else if (applying) {
    content =
      ended === "stopped" ? (
        <div className="azdec-status azdec-status--idle" role="status">
          <span className="azdec-status-text">Still applying. Watch again or reload the proposal for the result.</span>
          <button type="button" className="azd-btn azd-btn--sm azd-btn--ghost" onClick={() => setEnded(null)}>
            Watch again
          </button>
        </div>
      ) : null;
  } else if (!decided) {
    const availability = decisionAvailability(loaded.detail, now);
    if (availability.kind === "decide") {
      const reason = availability.disabledReason;
      const disabled = Boolean(reason);
      const describedBy = disabled ? noteId : undefined;
      content = (
        <div className="azdec-bar">
          {reason && (
            <p id={noteId} className="azdec-note" role={availability.inFlight ? "status" : "note"}>
              {reason}
            </p>
          )}
          <div className="azdec-buttons" title={reason}>
            <button
              type="button"
              className="azd-btn azdec-btn"
              disabled={disabled}
              aria-describedby={describedBy}
              aria-haspopup="dialog"
              onClick={() => openDialog("dismiss")}
            >
              Decline
            </button>
            <button
              type="button"
              className={classNames("azd-btn azdec-btn", `azdec-btn--${approveButtonTone(proposalImpact(p))}`)}
              disabled={disabled}
              aria-describedby={describedBy}
              aria-haspopup="dialog"
              onClick={() => openDialog("approve")}
            >
              {approveLabel(p)}
            </button>
          </div>
        </div>
      );
    }
  }

  return (
    <>
      {content}
      {dialog?.kind === "approve" && (
        <ApproveDialog
          proposal={dialog.proposal}
          submitting={submitting}
          error={error}
          onCancel={closeDialog}
          onConfirm={(rationale) =>
            void submit("approve", dialog.proposal, approveArgs(dialog.proposal, rationale, spaceId))
          }
        />
      )}
      {dialog?.kind === "dismiss" && (
        <DeclineDialog
          proposal={dialog.proposal}
          submitting={submitting}
          error={error}
          onCancel={closeDialog}
          onConfirm={(reason: DismissReason, rationale) =>
            void submit("dismiss", dialog.proposal, dismissArgs(dialog.proposal.id, reason, rationale, spaceId))
          }
        />
      )}
    </>
  );
}
