/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import React, { useState } from "react";
import {
  DISMISS_REASONS,
  DISMISS_REASON_LABELS,
  type DismissReason,
  type ProposalWithMetadata,
} from "../../../../shared/alert-zero-types";
import { Collapsible } from "../detail/primitives";
import { DecisionDialog, InlineError, RationaleField, Spinner } from "./DecisionDialog";
import type { DialogError } from "./ApproveDialog";
import { DEFAULT_DISMISS_REASON, RATIONALE_MAX, isDeclineReasonOptional, validateDecline } from "./decision";

export interface DeclineDialogProps {
  readonly proposal: ProposalWithMetadata;
  readonly submitting: boolean;
  readonly error?: DialogError;
  readonly onCancel: () => void;
  readonly onConfirm: (reason: DismissReason, rationale: string) => void;
}

export const REASON_NOT_NEEDED_NOTE = "You can decline this proposal without giving a reason.";

export function DeclineDialog({ proposal, submitting, error, onCancel, onConfirm }: DeclineDialogProps) {
  const [reason, setReason] = useState<DismissReason>(DEFAULT_DISMISS_REASON);
  const [rationale, setRationale] = useState("");
  const validation = validateDecline(reason, rationale);
  const required = reason === "other";
  const reasonOptional = isDeclineReasonOptional(proposal);

  const reasons = (
    <fieldset className="azdec-fieldset" disabled={submitting}>
      <legend className="azdec-legend">
        Reason
        {reasonOptional && <span className="azdec-label-hint"> (optional)</span>}
      </legend>
      {DISMISS_REASONS.map((r) => (
        <label key={r} className="azdec-radio">
          <input
            type="radio"
            name="azdec-dismiss-reason"
            value={r}
            checked={reason === r}
            data-autofocus={(!reasonOptional && reason === r) || undefined}
            onChange={() => setReason(r)}
          />
          <span>{DISMISS_REASON_LABELS[r]}</span>
        </label>
      ))}
    </fieldset>
  );

  return (
    <DecisionDialog
      title={`Decline "${proposal.title}"?`}
      onClose={onCancel}
      busy={submitting}
      className="azdec-dialog--decline"
      footer={
        <>
          <button type="button" className="azd-btn" onClick={onCancel} disabled={submitting}>
            Cancel
          </button>
          <button
            type="button"
            className="azd-btn azdec-btn azdec-btn--decline"
            onClick={() => onConfirm(reason, rationale)}
            disabled={submitting || Boolean(validation)}
          >
            {submitting && <Spinner />}
            Decline
          </button>
        </>
      }
    >
      {reasonOptional ? (
        <>
          <p className="azdec-note azdec-note--block">{REASON_NOT_NEEDED_NOTE}</p>
          <Collapsible title="Add a reason (optional)">{reasons}</Collapsible>
        </>
      ) : (
        reasons
      )}

      <RationaleField
        label="Rationale"
        hint={required ? "(required)" : "(optional)"}
        placeholder={required ? "Describe why (required for Other)" : "Add detail (optional)"}
        value={rationale}
        onChange={setRationale}
        required={required}
        error={validation}
        disabled={submitting}
        autoFocus={reasonOptional}
        max={RATIONALE_MAX}
      />

      {error && <InlineError message={error.message} detail={error.detail} />}
    </DecisionDialog>
  );
}
