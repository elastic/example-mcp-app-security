/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import {
  currentSpaceId,
  type ByIdWriteResult,
} from "../elastic/shared/space-context.js";

/** Enough to act on, short enough to read in a view's toast. Partial results carry the full list in `notFound`. */
const MAX_LISTED_IDS = 5;

/** How a tool names what it changes, e.g. `alert` / `alerts` / `acknowledged`. */
export interface ByIdWriteWording {
  readonly one: string;
  readonly many: string;
  /** Past participle of what the tool does to them. */
  readonly done: string;
}

/**
 * Added to the result of a write that changed only some of the ids it was
 * given. `notFound` is set only when it is known which ids aren't in the space.
 */
export interface PartialByIdWrite {
  readonly notFound?: readonly string[];
  readonly message: string;
}

function listIds(ids: readonly string[]): string {
  const shown = ids.slice(0, MAX_LISTED_IDS).map((id) => JSON.stringify(id)).join(", ");
  return ids.length > MAX_LISTED_IDS ? `${shown} and ${ids.length - MAX_LISTED_IDS} more` : shown;
}

/**
 * Checks a write addressed by id against the ids it was given. A tool call
 * runs in one Kibana space, so an id that lives in another space matches
 * nothing, and Elasticsearch calls that a successful update of zero documents.
 *
 * Throws (the caller gets an error result) when nothing was changed. Returns
 * what to add to the result when only some ids were changed, and `undefined`
 * when all of them were. Whether all were is read from the count alone: an
 * empty `notFound` doesn't make a short count a success.
 */
export function checkByIdWrite(
  ids: readonly string[],
  result: ByIdWriteResult,
  { one, many, done }: ByIdWriteWording,
): PartialByIdWrite | undefined {
  const requested = [...new Set(ids)];
  const missing = requested.length - result.updated;
  if (missing <= 0) return undefined;

  const space = currentSpaceId();
  if (result.updated === 0) {
    if (result.failure) {
      throw new Error(`Nothing was ${done} in Kibana space "${space}": ${result.failure}.`);
    }
    throw new Error(
      requested.length === 1
        ? `No ${one} with id ${JSON.stringify(requested[0])} was found in Kibana space "${space}", ` +
            `so nothing was ${done}. If the ${one} is in another space, pass that space.`
        : `None of the ${requested.length} ${many} (ids ${listIds(requested)}) were found in Kibana space "${space}", ` +
            `so nothing was ${done}. If the ${many} are in another space, pass that space.`,
    );
  }
  const summary =
    `${done.charAt(0).toUpperCase()}${done.slice(1)} ${result.updated} of ${requested.length} ${many} ` +
    `in Kibana space "${space}".`;
  // The rest failed to update: nothing says they are missing, here or elsewhere.
  if (result.failure) {
    return { message: `${summary} The rest could not be updated: ${result.failure}.` };
  }
  const { notFound } = result;
  // Every id is in the space, yet fewer were changed than asked for.
  if (notFound?.length === 0) {
    return {
      message: `${summary} ${missing} ${missing === 1 ? "was" : "were"} found there but not updated; try again.`,
    };
  }
  const which = notFound
    ? `Not found there: ${listIds(notFound)}.`
    : `${missing} ${missing === 1 ? "was" : "were"} not found there.`;
  const missingOnes = (notFound?.length ?? missing) === 1 ? `${one} is` : `${many} are`;
  return {
    ...(notFound ? { notFound } : {}),
    message: `${summary} ${which} If the missing ${missingOnes} in another space, pass that space.`,
  };
}
