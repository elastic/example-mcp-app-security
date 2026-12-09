/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect } from "vitest";
import { checkByIdWrite } from "./by-id-write.js";
import { runInSpace } from "../elastic/shared/space-context.js";

const ALERTS = { one: "alert", many: "alerts", done: "acknowledged" };

describe("checkByIdWrite", () => {
  it.each([
    ["one id, updated", ["a"], { updated: 1 }],
    ["every id updated", ["a", "b"], { updated: 2 }],
    ["a repeated id counted once", ["a", "a"], { updated: 1 }],
    ["no ids given", [], { updated: 0 }],
    ["more documents updated than ids given", ["a"], { updated: 2 }],
    ["a count that fell short although every id exists", ["a", "b"], { updated: 1, notFound: [] }],
  ])("has nothing to add for %s", (_case, ids, result) => {
    expect(checkByIdWrite(ids, result, ALERTS)).toBeUndefined();
  });

  it("throws, naming the id and the default space, when the one id changed nothing", () => {
    expect(() => checkByIdWrite(["abc"], { updated: 0 }, ALERTS)).toThrow(
      'No alert with id "abc" was found in Kibana space "default", so nothing was acknowledged. ' +
        "If the alert is in another space, pass that space."
    );
  });

  it("names the space the call runs in", () => {
    expect(() => runInSpace("soc", () => checkByIdWrite(["abc"], { updated: 0, notFound: ["abc"] }, ALERTS))).toThrow(
      'No alert with id "abc" was found in Kibana space "soc", so nothing was acknowledged.'
    );
  });

  it("throws, listing the ids, when none of several changed anything", () => {
    expect(() => checkByIdWrite(["a", "b", "a"], { updated: 0 }, ALERTS)).toThrow(
      'None of the 2 alerts (ids "a", "b") were found in Kibana space "default", so nothing was acknowledged. ' +
        "If the alerts are in another space, pass that space."
    );
  });

  it("lists at most 5 ids", () => {
    const ids = Array.from({ length: 25 }, (_, i) => `id-${i}`);

    expect(() => checkByIdWrite(ids, { updated: 0 }, ALERTS)).toThrow(/"id-4" and 20 more\) were found/);
  });

  it("reports how many were changed and which were not, without throwing", () => {
    expect(runInSpace("soc", () => checkByIdWrite(["a", "b", "c"], { updated: 2, notFound: ["c"] }, ALERTS))).toEqual({
      notFound: ["c"],
      message:
        'Acknowledged 2 of 3 alerts in Kibana space "soc". Not found there: "c". ' +
        "If the missing alert is in another space, pass that space.",
    });
    expect(checkByIdWrite(["a", "b", "c"], { updated: 1, notFound: ["b", "c"] }, ALERTS)?.message).toBe(
      'Acknowledged 1 of 3 alerts in Kibana space "default". Not found there: "b", "c". ' +
        "If the missing alerts are in another space, pass that space."
    );
  });

  it("gives the count alone when it isn't known which ids were missing", () => {
    expect(checkByIdWrite(["a", "b", "c"], { updated: 2 }, ALERTS)).toEqual({
      message:
        'Acknowledged 2 of 3 alerts in Kibana space "default". 1 was not found there. ' +
        "If the missing alert is in another space, pass that space.",
    });
  });
});
