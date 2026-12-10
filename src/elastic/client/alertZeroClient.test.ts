/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect } from "vitest";
import axios from "axios";
import { AlertZeroClient } from "./alertZeroClient.js";
import { KibanaHttpError } from "../kibana-client/kibana-http-error.js";
import { runInSpace } from "../shared/space-context.js";
import type { AlertZeroCategory } from "../../shared/alert-zero-types.js";
import {
  createMockEsClient,
  createMockKibanaClient,
  dataEnvelope,
} from "../../test/helpers/mockHttpClient.js";

const V1_HEADERS = { "elastic-api-version": "1" };
const PUBLIC_HEADERS = { "elastic-api-version": "2023-10-31" };

function setup() {
  const esClient = createMockEsClient();
  const kibanaClient = createMockKibanaClient();
  const client = new AlertZeroClient({ esClient, kibanaClient });
  return { esClient, kibanaClient, client };
}

describe("AlertZeroClient", () => {
  it("getInvestigationsCount GETs the availability probe", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ total: 0 }));

    const out = await client.getInvestigationsCount();

    expect(kibanaClient.get).toHaveBeenCalledWith("/internal/alertzero/investigations/count", {
      headers: V1_HEADERS,
    });
    expect(out).toEqual({ total: 0 });
  });

  // The Kibana client adds `/s/<space>` to every path, so a prefix here would double it.
  it("passes Kibana space-less paths whatever the current space is", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValue(dataEnvelope({}));
    kibanaClient.post.mockResolvedValue(dataEnvelope({}));
    const page = { size: 10, from: 0 };

    await runInSpace("soc", async () => {
      await client.getInvestigationsCount();
      await client.getCapabilities();
      await client.getSpace("soc");
      await client.getAlertZeroSetting();
      await client.getProposalsByCategory("respond", page);
      await client.getProposal("p1");
      await client.listProposalsByConversation("c1", page);
      await client.listInvestigations(["c1"]);
      await client.getConversation("c1");
      await client.getConversationAttachments("c1");
      await client.getCurrentUserProfile();
      await client.bulkGetUserProfiles(["u1"]);
      await client.approveProposal("p1", {});
      await client.dismissProposal("p1", { dismissReason: "duplicate" });
      await client.getRuleById("so-1");
      await client.getRuleByRuleId("sig-1");
    });

    expect(kibanaClient.get.mock.calls.map(([url]) => url)).toEqual([
      "/internal/alertzero/investigations/count",
      "/api/spaces/space/soc",
      "/api/kibana/settings",
      "/internal/alertzero/proposals/category/respond",
      "/internal/proposals/p1",
      "/internal/proposals",
      "/internal/investigations/investigations",
      "/api/agent_builder/conversations/c1",
      "/api/agent_builder/conversations/c1/attachments",
      "/internal/security/user_profile",
      "/api/detection_engine/rules",
      "/api/detection_engine/rules",
    ]);
    expect(kibanaClient.post.mock.calls.map(([url]) => url)).toEqual([
      "/api/core/capabilities",
      "/internal/security/user_profile/_bulk_get",
      "/internal/proposals/p1/approve",
      "/internal/proposals/p1/dismiss",
    ]);
  });

  it("getCapabilities POSTs an empty applications list without a version header", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.post.mockResolvedValueOnce(dataEnvelope({ alertzero: { show: true } }));

    const caps = await client.getCapabilities();

    expect(kibanaClient.post).toHaveBeenCalledWith("/api/core/capabilities", { applications: [] });
    expect(caps).toEqual({ alertzero: { show: true } });
  });

  it("getSpace GETs the spaces API, is undefined on 404 and rethrows other errors", async () => {
    const { kibanaClient, client } = setup();
    const space = { id: "my space", name: "My space", solution: "oblt", disabledFeatures: ["alertzero", "siemV5"] };
    kibanaClient.get
      .mockResolvedValueOnce(dataEnvelope(space))
      .mockRejectedValueOnce(new KibanaHttpError("Kibana [test] 404: {}", 404))
      .mockRejectedValueOnce(new KibanaHttpError("Kibana [test] 500: {}", 500));

    await expect(client.getSpace("my space")).resolves.toEqual(space);
    expect(kibanaClient.get).toHaveBeenCalledWith("/api/spaces/space/my%20space", { headers: PUBLIC_HEADERS });
    await expect(client.getSpace("nope")).resolves.toBeUndefined();
    await expect(client.getSpace("boom")).rejects.toThrow("500");
  });

  describe("getAlertZeroSetting", () => {
    it("GETs the space's user-provided settings without a version header", async () => {
      const { kibanaClient, client } = setup();
      kibanaClient.get.mockResolvedValue(
        dataEnvelope({ settings: { "securitySolution:enableAlertZero": { userValue: true } } })
      );

      await expect(client.getAlertZeroSetting()).resolves.toBe(true);

      expect(kibanaClient.get).toHaveBeenCalledExactlyOnceWith("/api/kibana/settings");
    });

    it.each([
      ["the key is absent (the setting defaults to off)", { settings: { "theme:darkMode": { userValue: true } } }],
      ["the value is false", { settings: { "securitySolution:enableAlertZero": { userValue: false } } }],
      ["the value is not a boolean", { settings: { "securitySolution:enableAlertZero": { userValue: "true" } } }],
      ["the key has no user value", { settings: { "securitySolution:enableAlertZero": { isOverridden: true } } }],
    ])("is false when %s", async (_case, body) => {
      const { kibanaClient, client } = setup();
      kibanaClient.get.mockResolvedValueOnce(dataEnvelope(body));

      await expect(client.getAlertZeroSetting()).resolves.toBe(false);
    });

    it("is undefined when the response carries no settings, and rethrows errors", async () => {
      const { kibanaClient, client } = setup();
      kibanaClient.get
        .mockResolvedValueOnce(dataEnvelope({}))
        .mockResolvedValueOnce(dataEnvelope(undefined))
        .mockRejectedValueOnce(new KibanaHttpError("Kibana [test] 403: {}", 403));

      await expect(client.getAlertZeroSetting()).resolves.toBeUndefined();
      await expect(client.getAlertZeroSetting()).resolves.toBeUndefined();
      await expect(client.getAlertZeroSetting()).rejects.toThrow("403");
    });
  });

  describe("listInvestigations", () => {
    it("GETs the investigations route filtered by id, one full page, with repeated-key serialization", async () => {
      const { kibanaClient, client } = setup();
      const body = {
        results: [{ id: "c1", metadata: { status: "open" }, impact: { entities: [{ id: "host:win-01" }] } }],
        pagination: { total: 1, page: 1, per_page: 100 },
      };
      kibanaClient.get.mockResolvedValueOnce(dataEnvelope(body));

      const out = await client.listInvestigations(["c1", "c2"]);

      expect(kibanaClient.get).toHaveBeenCalledWith("/internal/investigations/investigations", {
        params: { id: ["c1", "c2"], per_page: 100 },
        paramsSerializer: { indexes: null },
        headers: V1_HEADERS,
      });
      expect(out).toEqual(body);
    });

    it("sends the ids as repeated `id=` keys, which is the form Kibana's query schema reads", async () => {
      const { kibanaClient, client } = setup();
      kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ results: [] }));

      await client.listInvestigations(["c 1", "c2"]);

      const [url, config] = kibanaClient.get.mock.calls[0];
      const uri = axios.create({ baseURL: "http://kibana:5601" }).getUri({ url, ...config });
      expect(uri).toBe("http://kibana:5601/internal/investigations/investigations?id=c+1&id=c2&per_page=100");
    });

    it("doesn't call Kibana with no ids, because the route would then list every investigation", async () => {
      const { kibanaClient, client } = setup();

      await expect(client.listInvestigations([])).resolves.toEqual({ results: [] });
      expect(kibanaClient.get).not.toHaveBeenCalled();
    });
  });

  describe("path segments", () => {
    it("URI-encodes ids placed in the path", async () => {
      const { kibanaClient, client } = setup();
      kibanaClient.get.mockResolvedValue(dataEnvelope({}));
      kibanaClient.post.mockResolvedValue(dataEnvelope({}));

      await client.getProposal("a/b");
      await client.getConversation("c d");
      await client.getConversationAttachments("c/../d");
      await client.approveProposal("a/b", {});
      await client.dismissProposal("a?b", { dismissReason: "duplicate" });

      expect(kibanaClient.get.mock.calls.map(([url]) => url)).toEqual([
        "/internal/proposals/a%2Fb",
        "/api/agent_builder/conversations/c%20d",
        "/api/agent_builder/conversations/c%2F..%2Fd/attachments",
      ]);
      expect(kibanaClient.post.mock.calls.map(([url]) => url)).toEqual([
        "/internal/proposals/a%2Fb/approve",
        "/internal/proposals/a%3Fb/dismiss",
      ]);
    });

    it.each(["..", ".", ""])("rejects %j as a proposal, conversation, category or space id without calling Kibana", async (bad) => {
      const { kibanaClient, client } = setup();
      const page = { size: 10, from: 0 };

      await expect(client.getProposal(bad)).rejects.toThrow("Invalid path segment");
      await expect(client.approveProposal(bad, {})).rejects.toThrow("Invalid path segment");
      await expect(client.dismissProposal(bad, { dismissReason: "duplicate" })).rejects.toThrow("Invalid path segment");
      await expect(client.getConversation(bad)).rejects.toThrow("Invalid path segment");
      await expect(client.getConversationAttachments(bad)).rejects.toThrow("Invalid path segment");
      await expect(client.getProposalsByCategory(bad as AlertZeroCategory, page)).rejects.toThrow("Invalid path segment");
      await expect(client.getSpace(bad)).rejects.toThrow("Invalid path segment");

      expect(kibanaClient.get).not.toHaveBeenCalled();
      expect(kibanaClient.post).not.toHaveBeenCalled();
    });
  });

  it("getProposalsByCategory GETs the category route with size/from", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ proposals: [], total: 0 }));

    await client.getProposalsByCategory("respond", { size: 100, from: 200 });

    expect(kibanaClient.get).toHaveBeenCalledWith("/internal/alertzero/proposals/category/respond", {
      params: { size: 100, from: 200 },
      headers: V1_HEADERS,
    });
  });

  it("getProposal GETs /internal/proposals/{id}", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ id: "p1" }));

    const out = await client.getProposal("p1");

    expect(kibanaClient.get).toHaveBeenCalledWith("/internal/proposals/p1", { headers: V1_HEADERS });
    expect(out).toEqual({ id: "p1" });
  });

  it("getProposal gives the request its own timeout only when asked to", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValue(dataEnvelope({ id: "p1" }));

    await client.getProposal("p1", { timeoutMs: 4_250 });
    await client.getProposal("p1", {});

    expect(kibanaClient.get).toHaveBeenNthCalledWith(1, "/internal/proposals/p1", {
      headers: V1_HEADERS,
      timeout: 4_250,
    });
    expect(kibanaClient.get).toHaveBeenNthCalledWith(2, "/internal/proposals/p1", { headers: V1_HEADERS });
  });

  it("listProposalsByConversation filters by conversationId without excludeSuperseded", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ proposals: [], total: 0 }));

    await client.listProposalsByConversation("c1", { size: 100, from: 0 });

    expect(kibanaClient.get).toHaveBeenCalledWith("/internal/proposals", {
      params: { conversationId: "c1", size: 100, from: 0 },
      headers: V1_HEADERS,
    });
  });

  it("getConversation GETs the Agent Builder public route", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ id: "c1" }));

    await client.getConversation("c1");

    expect(kibanaClient.get).toHaveBeenCalledWith("/api/agent_builder/conversations/c1", {
      headers: PUBLIC_HEADERS,
    });
  });

  it("getConversationAttachments asks for deleted attachments too", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ results: [{ id: "a1" }] }));

    const out = await client.getConversationAttachments("c1");

    expect(kibanaClient.get).toHaveBeenCalledWith("/api/agent_builder/conversations/c1/attachments", {
      params: { include_deleted: true },
      headers: PUBLIC_HEADERS,
    });
    expect(out).toEqual({ results: [{ id: "a1" }] });
  });

  it("getCurrentUserProfile GETs the security user profile WITHOUT a version header", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValueOnce(dataEnvelope({ uid: "u1", user: { username: "elastic" } }));

    const out = await client.getCurrentUserProfile();

    expect(kibanaClient.get).toHaveBeenCalledWith("/internal/security/user_profile");
    expect(out.uid).toBe("u1");
  });

  it("bulkGetUserProfiles POSTs uids with the avatar data path", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.post.mockResolvedValueOnce(dataEnvelope([{ uid: "u1" }]));

    await client.bulkGetUserProfiles(["u1", "u2"]);

    expect(kibanaClient.post).toHaveBeenCalledWith("/internal/security/user_profile/_bulk_get", {
      uids: ["u1", "u2"],
      dataPath: "avatar",
    });
  });

  it("approveProposal POSTs the body to /approve", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.post.mockResolvedValueOnce(dataEnvelope({ id: "p1" }));

    await client.approveProposal("p1", { actionInput: { a: 1 }, rationale: "ok" });

    expect(kibanaClient.post).toHaveBeenCalledWith(
      "/internal/proposals/p1/approve",
      { actionInput: { a: 1 }, rationale: "ok" },
      { headers: V1_HEADERS }
    );
  });

  it("dismissProposal POSTs the body to /dismiss", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.post.mockResolvedValueOnce(dataEnvelope({ id: "p1" }));

    await client.dismissProposal("p1", { dismissReason: "false_positive" });

    expect(kibanaClient.post).toHaveBeenCalledWith(
      "/internal/proposals/p1/dismiss",
      { dismissReason: "false_positive" },
      { headers: V1_HEADERS }
    );
  });

  it("getRuleById and getRuleByRuleId use the id / rule_id query params", async () => {
    const { kibanaClient, client } = setup();
    kibanaClient.get.mockResolvedValue(dataEnvelope({ id: "r" }));

    await client.getRuleById("so-1");
    await client.getRuleByRuleId("sig-1");

    expect(kibanaClient.get).toHaveBeenNthCalledWith(1, "/api/detection_engine/rules", {
      params: { id: "so-1" },
      headers: PUBLIC_HEADERS,
    });
    expect(kibanaClient.get).toHaveBeenNthCalledWith(2, "/api/detection_engine/rules", {
      params: { rule_id: "sig-1" },
      headers: PUBLIC_HEADERS,
    });
  });

  it("searchAlertsByIds POSTs an ids query with _source filtering to the current space's alerts index", async () => {
    const { esClient, client } = setup();
    esClient.post.mockResolvedValueOnce(
      dataEnvelope({ hits: { hits: [{ _id: "a", _index: "i", _source: {} }] } })
    );

    const hits = await runInSpace("soc", () => client.searchAlertsByIds(["a", "b"], ["host.name"]));

    expect(esClient.post).toHaveBeenCalledWith(
      "/.alerts-security.alerts-soc/_search",
      { size: 2, query: { ids: { values: ["a", "b"] } }, _source: ["host.name"] },
      { params: { ignore_unavailable: "true", allow_no_indices: "true" } }
    );
    expect(hits).toEqual([{ _id: "a", _index: "i", _source: {} }]);
  });

  describe("the alert searches' index", () => {
    const NO_HITS = dataEnvelope({ hits: { hits: [] } });

    it("is the default space's outside a tool call", async () => {
      const { esClient, client } = setup();
      esClient.post.mockResolvedValue(NO_HITS);

      await client.searchAlertsByIds(["a"], []);
      await client.searchAlertsByTags(["t"], [], 1);

      expect(esClient.post.mock.calls.map(([url]) => url)).toEqual([
        "/.alerts-security.alerts-default/_search",
        "/.alerts-security.alerts-default/_search",
      ]);
    });

    it("follows the space of each call, and is never the wildcard that mixes every space's alerts", async () => {
      const { esClient, client } = setup();
      esClient.post.mockResolvedValue(NO_HITS);

      await runInSpace("soc", () => client.searchAlertsByIds(["a"], []));
      await runInSpace("ops", () => client.searchAlertsByTags(["t"], [], 1));
      await runInSpace("hr-apac", () => client.searchAlertsByIds(["a"], []));

      const urls = esClient.post.mock.calls.map(([url]) => url as string);
      expect(urls).toEqual([
        "/.alerts-security.alerts-soc/_search",
        "/.alerts-security.alerts-ops/_search",
        "/.alerts-security.alerts-hr-apac/_search",
      ]);
      for (const url of urls) expect(url).not.toContain("*");
    });

    // With these a space whose alerts index Kibana hasn't created yet answers "no hits", not a 404.
    it("is searched with missing indices ignored", async () => {
      const { esClient, client } = setup();
      esClient.post.mockResolvedValue(NO_HITS);

      await client.searchAlertsByIds(["a"], []);
      await client.searchAlertsByTags(["t"], [], 1);

      for (const [, , config] of esClient.post.mock.calls) {
        expect(config).toEqual({ params: { ignore_unavailable: "true", allow_no_indices: "true" } });
      }
    });
  });

  describe("searchAlertsByTags", () => {
    it("POSTs a workflow-tags terms query, newest first, with the total tracked", async () => {
      const { esClient, client } = setup();
      const hit = { _id: "a", _index: "i", _source: { "host.name": "WIN-01" } };
      esClient.post.mockResolvedValueOnce(dataEnvelope({ hits: { total: { value: 37, relation: "eq" }, hits: [hit] } }));

      const out = await runInSpace("soc", () =>
        client.searchAlertsByTags(["az:triage_investigation:c1", "other"], ["host.name"], 25)
      );

      expect(esClient.post).toHaveBeenCalledWith(
        "/.alerts-security.alerts-soc/_search",
        {
          size: 25,
          query: { terms: { "kibana.alert.workflow_tags": ["az:triage_investigation:c1", "other"] } },
          sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
          track_total_hits: true,
          _source: ["host.name"],
        },
        { params: { ignore_unavailable: "true", allow_no_indices: "true" } }
      );
      expect(out).toEqual({ hits: [hit], total: 37 });
    });

    it("reads a numeric total and falls back to the hit count when there is none", async () => {
      const { esClient, client } = setup();
      const hits = [{ _id: "a", _index: "i" }, { _id: "b", _index: "i" }];
      esClient.post
        .mockResolvedValueOnce(dataEnvelope({ hits: { total: 5, hits } }))
        .mockResolvedValueOnce(dataEnvelope({ hits: { hits } }));

      await expect(client.searchAlertsByTags(["t"], [], 2)).resolves.toEqual({ hits, total: 5 });
      await expect(client.searchAlertsByTags(["t"], [], 2)).resolves.toEqual({ hits, total: 2 });
    });
  });

  describe("canReadAlertsIndex", () => {
    const INDEX = ".alerts-security.alerts-hr-apac";

    it("asks Elasticsearch whether the key has read on the current space's alerts index", async () => {
      const { esClient, kibanaClient, client } = setup();
      esClient.post.mockResolvedValueOnce(
        dataEnvelope({
          username: "elastic",
          has_all_requested: true,
          cluster: {},
          index: { [INDEX]: { read: true } },
          application: {},
        })
      );

      await expect(runInSpace("hr-apac", () => client.canReadAlertsIndex())).resolves.toBe(true);

      expect(esClient.post).toHaveBeenCalledWith("/_security/user/_has_privileges", {
        index: [{ names: [INDEX], privileges: ["read"] }],
      });
      expect(kibanaClient.post).not.toHaveBeenCalled();
    });

    it("names the default space's index outside a tool call", async () => {
      const { esClient, client } = setup();
      esClient.post.mockResolvedValueOnce(dataEnvelope({ has_all_requested: true }));

      await client.canReadAlertsIndex();

      expect(esClient.post.mock.calls[0][1]).toEqual({
        index: [{ names: [".alerts-security.alerts-default"], privileges: ["read"] }],
      });
    });

    it.each([
      ["has_all_requested is false", { has_all_requested: false, index: { [INDEX]: { read: false } } }, false],
      ["only the per-index answer is given", { index: { [INDEX]: { read: false } } }, false],
      ["only the per-index answer is given and it is true", { index: { [INDEX]: { read: true } } }, true],
      ["the response is empty", {}, undefined],
      ["there is no body", undefined, undefined],
      ["the answers aren't booleans", { has_all_requested: "false", index: { [INDEX]: { read: "no" } } }, undefined],
      ["another index is answered for", { index: { ".alerts-security.alerts-default": { read: true } } }, undefined],
    ])("is %3$s when %1$s", async (_case, body, expected) => {
      const { esClient, client } = setup();
      esClient.post.mockResolvedValueOnce(dataEnvelope(body));

      await expect(runInSpace("hr-apac", () => client.canReadAlertsIndex())).resolves.toBe(expected);
    });

    it("rethrows a failed check", async () => {
      const { esClient, client } = setup();
      esClient.post.mockRejectedValueOnce(new Error("Elasticsearch [test] 500: {}"));

      await expect(runInSpace("hr-apac", () => client.canReadAlertsIndex())).rejects.toThrow("500");
    });
  });
});
