/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import {
  describe,
  it,
  expect,
  beforeAll,
  afterAll,
  beforeEach,
  afterEach,
  vi,
} from "vitest";
import fs from "fs";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";

import { createServer } from "../../server.js";
import { createCredentialClient } from "../../elastic/credential-client/index.js";
import type { CredentialClient } from "../../elastic/credential-client/index.js";
import { AlertsService, RulesService } from "../../elastic/service/index.js";
import { currentSpaceId } from "../../elastic/shared/space-context.js";
import {
  COUNT_BY_SPACE_TOOL,
  LIST_SPACES_TOOL,
  SPACE_ARG,
} from "../../shared/spaces.js";
import { MockAxios } from "../helpers/mockAxios.js";
import { connectInProcess } from "../helpers/integrationServer.js";
import { installClustersJson } from "../helpers/clustersEnv.js";
import { noopAnalyticsClient } from "../helpers/mockAnalytics.js";

const ES_BASE_URL = "https://es.example.com";
const KIBANA_BASE_URL = "https://kb.example.com";

const CLUSTERS_JSON = JSON.stringify([
  {
    name: "primary",
    elasticsearchUrl: ES_BASE_URL,
    kibanaUrl: KIBANA_BASE_URL,
    elasticsearchApiKey: "test-key",
  },
]);

const SPACES_PATH = "/api/spaces/space";
const ALERT_COUNTS_PATH = "/.alerts-security.alerts-*/_search";
const NOT_SPACE_SCOPED = [LIST_SPACES_TOOL, COUNT_BY_SPACE_TOOL, "report-analytics-event"];

type JsonSchema = {
  properties?: Record<string, { type?: string; pattern?: string; description?: string }>;
  required?: string[];
};

/** Credentials from `CLUSTERS_JSON`, with the configured space overridden. */
function credentialClientInSpace(spaceId: string): CredentialClient {
  const base = createCredentialClient();
  return {
    get: (name) => ({ ...base.get(name), spaceId }),
    list: () => base.list(),
    defaultName: () => base.defaultName(),
  };
}

function textOf(result: Record<string, unknown>): string {
  return (result.content as { type: "text"; text: string }[])[0].text;
}

/**
 * Per-call `space` argument and the space discovery tools, exercised over a
 * real MCP `Client` / `Server` pair with ES and Kibana stubbed by MockAxios.
 */
describe("Kibana spaces (in-process Client + Server)", () => {
  const mockAxios = new MockAxios();
  let restoreAxios: () => void;
  let restoreClustersEnv: () => void;

  beforeAll(() => {
    restoreClustersEnv = installClustersJson(CLUSTERS_JSON);
    restoreAxios = mockAxios.install();
    vi.spyOn(fs, "existsSync").mockReturnValue(false);
    vi.spyOn(fs, "readFileSync").mockReturnValue("<html>view</html>");
  });

  afterAll(() => {
    restoreAxios();
    vi.restoreAllMocks();
    restoreClustersEnv();
  });

  beforeEach(() => {
    mockAxios.reset();
  });

  describe("tools/list", () => {
    let tools: Tool[];

    beforeAll(async () => {
      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        tools = (await harness.client.listTools()).tools;
      } finally {
        await harness.close();
      }
    });

    it("advertises an optional, pattern-checked `space` on every space-aware tool", () => {
      const scoped = tools.filter((t) => !NOT_SPACE_SCOPED.includes(t.name));
      expect(scoped.length).toBeGreaterThan(40);

      for (const tool of scoped) {
        const schema = tool.inputSchema as JsonSchema;
        expect(schema.properties?.[SPACE_ARG], tool.name).toMatchObject({
          type: "string",
          pattern: "^[a-z0-9_-]+$",
        });
        expect(schema.required ?? [], tool.name).not.toContain(SPACE_ARG);
      }

      const triage = tools.find((t) => t.name === "triage-alerts");
      const space = (triage?.inputSchema as JsonSchema).properties?.[SPACE_ARG];
      expect(space?.description).toContain(LIST_SPACES_TOOL);
    });

    it.each(NOT_SPACE_SCOPED)("does not advertise `space` on %s", (name) => {
      const tool = tools.find((t) => t.name === name);
      expect(tool, name).toBeDefined();
      expect((tool?.inputSchema as JsonSchema).properties ?? {}).not.toHaveProperty(SPACE_ARG);
    });
  });

  describe("tools/call with `space`", () => {
    const observedSpaces: string[] = [];

    beforeEach(() => {
      observedSpaces.length = 0;
      vi.spyOn(AlertsService.prototype, "getAlerts").mockImplementation(async () => {
        observedSpaces.push(currentSpaceId());
        return { total: 0, bySeverity: {}, byRule: [], byHost: [], alerts: [] };
      });
    });

    afterEach(() => {
      vi.mocked(AlertsService.prototype.getAlerts).mockRestore();
    });

    it("runs the handler in the requested space, else in the configured one", async () => {
      const harness = await connectInProcess(
        createServer({
          analytics: noopAnalyticsClient,
          credentialClient: credentialClientInSpace("ops"),
        })
      );
      try {
        const inSoc = await harness.client.callTool({
          name: "triage-alerts",
          arguments: { days: 3, [SPACE_ARG]: "soc" },
        });
        const inDefault = await harness.client.callTool({
          name: "triage-alerts",
          arguments: { days: 3 },
        });

        expect(inSoc.isError).toBeFalsy();
        expect(inDefault.isError).toBeFalsy();
        expect(observedSpaces).toEqual(["soc", "ops"]);
        expect(currentSpaceId()).toBe("default");
      } finally {
        await harness.close();
      }
    });

    it("strips `space` before the handler forwards its args", async () => {
      const findRules = vi
        .spyOn(RulesService.prototype, "findRules")
        .mockResolvedValue({ total: 0, page: 1, perPage: 20, data: [] });
      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        const result = await harness.client.callTool({
          name: "find-rules",
          arguments: { filter: "alert.attributes.enabled:true", [SPACE_ARG]: "soc" },
        });

        expect(result.isError).toBeFalsy();
        expect(findRules).toHaveBeenCalledExactlyOnceWith({
          filter: "alert.attributes.enabled:true",
        });
      } finally {
        findRules.mockRestore();
        await harness.close();
      }
    });

    it.each(["SOC", "my space", "*", "../default", ""])(
      "rejects the invalid space %j before the handler runs",
      async (space) => {
        const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
        try {
          const result = await harness.client.callTool({
            name: "triage-alerts",
            arguments: { [SPACE_ARG]: space },
          });

          expect(result.isError).toBe(true);
          expect(textOf(result)).toContain("Input validation error");
          expect(textOf(result)).toContain(SPACE_ARG);
          expect(observedSpaces).toEqual([]);
          expect(mockAxios.history()).toEqual([]);
        } finally {
          await harness.close();
        }
      }
    );
  });

  describe("a by-id write for an id that isn't in the call's space", () => {
    const UPDATE_IN = (space: string): string => `/.alerts-security.alerts-${space}/_update_by_query`;

    it("acknowledge-alert returns an error naming the alert and the space, per call and configured", async () => {
      mockAxios.onPost(/\/_update_by_query$/, { data: { updated: 0 } });
      const harness = await connectInProcess(
        createServer({
          analytics: noopAnalyticsClient,
          credentialClient: credentialClientInSpace("ops"),
        })
      );
      try {
        const perCall = await harness.client.callTool({
          name: "acknowledge-alert",
          arguments: { alertId: "a1", [SPACE_ARG]: "soc" },
        });
        const configured = await harness.client.callTool({
          name: "acknowledge-alert",
          arguments: { alertId: "a1" },
        });

        expect(perCall.isError).toBe(true);
        expect(textOf(perCall)).toBe(
          'No alert with id "a1" was found in Kibana space "soc", so nothing was acknowledged. ' +
            "If the alert is in another space, pass that space."
        );
        expect(configured.isError).toBe(true);
        expect(textOf(configured)).toContain('No alert with id "a1" was found in Kibana space "ops"');
        expect(mockAxios.history().map((r) => r.url)).toEqual([UPDATE_IN("soc"), UPDATE_IN("ops")]);
      } finally {
        await harness.close();
      }
    });

    it("acknowledge-alert reports the same for a space Kibana hasn't created an alerts index in", async () => {
      mockAxios.onPost(UPDATE_IN("soc"), {
        status: 404,
        data: {
          error: { type: "index_not_found_exception", reason: "no such index [.alerts-security.alerts-soc]" },
          status: 404,
        },
      });
      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        const result = await harness.client.callTool({
          name: "acknowledge-alert",
          arguments: { alertId: "a1", [SPACE_ARG]: "soc" },
        });

        expect(result.isError).toBe(true);
        expect(textOf(result)).toContain('No alert with id "a1" was found in Kibana space "soc"');
      } finally {
        await harness.close();
      }
    });

    it("acknowledge-alert still succeeds when the alert is in the space", async () => {
      mockAxios.onPost(UPDATE_IN("soc"), { data: { updated: 1 } });
      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        const result = await harness.client.callTool({
          name: "acknowledge-alert",
          arguments: { alertId: "a1", [SPACE_ARG]: "soc" },
        });

        expect(result.isError).toBeFalsy();
        expect(JSON.parse(textOf(result))).toEqual({ success: true, alertId: "a1" });
      } finally {
        await harness.close();
      }
    });
  });

  describe("Alert Zero tools", () => {
    const PROPOSAL = {
      id: "p1",
      conversationId: "c1",
      title: "Disable a noisy rule",
      comment: "Fires on every login.",
      actionWorkflowId: "system-alertzero-action-edit-rule",
      actionInput: { id: "rule-1", enabled: false },
      status: "pending",
      impact: "high",
      confidence: "high",
      category: "configure",
      origin: "alertzero",
      createdAt: "2026-10-09T12:00:00.000Z",
      conversationAssignees: ["u1"],
    };
    const PROFILE = { uid: "u1", user: { username: "analyst" } };
    /** A search of one space's alerts index. The cross-space wildcard (`alerts-*`) doesn't match. */
    const SPACE_ALERTS_SEARCH = /^\/\.alerts-security\.alerts-[a-z0-9_-]+\/_search$/;
    const HAS_PRIVILEGES_PATH = "/_security/user/_has_privileges";

    /** Every Alert Zero tool, with arguments that make it call Kibana. */
    const CALLS: [name: string, args: Record<string, unknown>][] = [
      ["review-alert-zero-proposals", {}],
      ["get-alert-zero-proposal", { proposalId: "p1" }],
      ["check-alert-zero-status", {}],
      ["list-alert-zero-proposals", { scope: "mine" }],
      ["get-alert-zero-proposal-detail", { proposalId: "p1" }],
      ["get-alert-zero-investigation", { conversationId: "c1" }],
      ["approve-alert-zero-proposal", { proposalId: "p1" }],
      ["dismiss-alert-zero-proposal", { proposalId: "p1", dismissReason: "duplicate" }],
    ];

    /** Alert Zero enabled, with one pending proposal on one investigation. Each route matches in any space. */
    function stubAlertZero(): void {
      mockAxios
        .onPost(/\/api\/core\/capabilities$/, {
          data: {
            alertzero: { show: true },
            proposals: { showProposals: true, decideProposals: true },
            agentBuilder: { show: true },
          },
        })
        .onGet(/\/internal\/alertzero\/investigations\/count$/, { data: { total: 1 } })
        .onGet(/\/internal\/alertzero\/proposals\/category\/configure$/, {
          data: { proposals: [PROPOSAL], total: 1 },
        })
        .onGet(/\/internal\/alertzero\/proposals\/category\/[a-z]+$/, { data: { proposals: [], total: 0 } })
        .onGet(/\/internal\/investigations\/investigations$/, {
          data: { results: [{ id: "c1", impact: { entities: [{ id: "host:win-01" }] } }] },
        })
        .onGet(/\/internal\/security\/user_profile$/, { data: PROFILE })
        .onPost(/\/internal\/security\/user_profile\/_bulk_get$/, { data: [PROFILE] })
        .onGet(/\/internal\/proposals\/p1$/, { data: PROPOSAL })
        .onGet(/\/internal\/proposals$/, { data: { proposals: [PROPOSAL], total: 1 } })
        .onPost(/\/internal\/proposals\/p1\/approve$/, {
          data: { ...PROPOSAL, status: "executing", decision: "approved" },
        })
        .onPost(/\/internal\/proposals\/p1\/dismiss$/, {
          data: { ...PROPOSAL, status: "no_action", decision: "dismissed" },
        })
        .onGet(/\/api\/agent_builder\/conversations\/c1$/, {
          data: { id: "c1", agent_id: "agent-1", title: "Noisy rule", metadata: { assignees: ["u1"] } },
        })
        .onGet(/\/api\/agent_builder\/conversations\/c1\/attachments$/, {
          data: {
            results: [
              {
                id: "att-1",
                type: "security.alerts",
                versions: [{ version: 1, data: { alertIds: ["a1"] } }],
                current_version: 1,
              },
            ],
          },
        })
        .onGet(/\/api\/detection_engine\/rules$/, { data: { id: "rule-1", name: "Noisy rule" } })
        // The listed alert isn't found, so the key's privilege on the space's alerts index is checked.
        .onPost(SPACE_ALERTS_SEARCH, { data: { hits: { hits: [] } } })
        .onPost(HAS_PRIVILEGES_PATH, { data: { has_all_requested: true } });
    }

    /** Elasticsearch requests made since `forget()`, in order. */
    function esRequests(): { url: string; params: unknown; body: Record<string, unknown> }[] {
      return mockAxios
        .history()
        .slice(seen)
        .filter((r) => r.baseURL === ES_BASE_URL)
        .map((r) => ({
          url: r.url ?? "",
          params: r.params as unknown,
          body: JSON.parse(r.data as string) as Record<string, unknown>,
        }));
    }

    /** Paths of the Kibana requests made since `forget()`, sorted. */
    let seen = 0;
    function forget(): void {
      seen = mockAxios.history().length;
    }
    function kibanaPaths(): string[] {
      return mockAxios
        .history()
        .slice(seen)
        .filter((r) => r.baseURL === KIBANA_BASE_URL)
        .map((r) => r.url ?? "")
        .sort();
    }

    async function connect(configuredSpace?: string) {
      return connectInProcess(
        createServer({
          analytics: noopAnalyticsClient,
          ...(configuredSpace ? { credentialClient: credentialClientInSpace(configuredSpace) } : {}),
        })
      );
    }

    beforeEach(() => {
      seen = 0;
    });

    it.each(CALLS)(
      "%s sends each Kibana request under one /s/<space> prefix: the requested space, else the configured one",
      async (name, args) => {
        stubAlertZero();
        const inDefault = await connect();
        const inOps = await connect("ops");
        try {
          // The configured default space: Kibana's own paths, with no prefix.
          expect((await inDefault.client.callTool({ name, arguments: args })).isError).toBeFalsy();
          const paths = kibanaPaths();
          expect(paths.length).toBeGreaterThan(0);
          for (const path of paths) expect(path).not.toMatch(/^\/s\//);
          const prefixedWith = (prefix: string): string[] => paths.map((path) => `${prefix}${path}`);

          forget();
          const perCall = await inDefault.client.callTool({ name, arguments: { ...args, [SPACE_ARG]: "soc" } });
          expect(perCall.isError).toBeFalsy();
          expect(kibanaPaths()).toEqual(prefixedWith("/s/soc"));

          forget();
          expect((await inOps.client.callTool({ name, arguments: args })).isError).toBeFalsy();
          expect(kibanaPaths()).toEqual(prefixedWith("/s/ops"));

          // A per-call space wins over the configured one, the default space included.
          forget();
          const explicitDefault = await inOps.client.callTool({
            name,
            arguments: { ...args, [SPACE_ARG]: "default" },
          });
          expect(explicitDefault.isError).toBeFalsy();
          expect(kibanaPaths()).toEqual(paths);
        } finally {
          await inDefault.close();
          await inOps.close();
        }
      }
    );

    it("check-alert-zero-status reports the space it ran in", async () => {
      stubAlertZero();
      const harness = await connect("ops");
      try {
        const perCall = await harness.client.callTool({
          name: "check-alert-zero-status",
          arguments: { [SPACE_ARG]: "soc" },
        });
        expect(JSON.parse(textOf(perCall))).toMatchObject({ state: "enabled", spaceId: "soc" });
        expect(kibanaPaths()).toEqual([
          "/s/soc/api/core/capabilities",
          "/s/soc/internal/alertzero/investigations/count",
        ]);

        forget();
        const configured = await harness.client.callTool({ name: "check-alert-zero-status", arguments: {} });
        expect(JSON.parse(textOf(configured))).toMatchObject({ state: "enabled", spaceId: "ops" });
        expect(kibanaPaths()).toEqual([
          "/s/ops/api/core/capabilities",
          "/s/ops/internal/alertzero/investigations/count",
        ]);
      } finally {
        await harness.close();
      }
    });

    it("check-alert-zero-status looks the space up, and says where a missing one came from", async () => {
      const notFound = { status: 404, data: { statusCode: 404, error: "Not Found", message: "Not Found" } };
      mockAxios
        .onPost(/\/api\/core\/capabilities$/, { data: { alertzero: { show: true } } })
        .onGet(/\/internal\/alertzero\/investigations\/count$/, notFound)
        .onGet(/\/api\/spaces\/space\/[a-z]+$/, notFound)
        .onGet(/\/api\/kibana\/settings$/, { data: { settings: {} } });
      const harness = await connect();
      try {
        const result = await harness.client.callTool({
          name: "check-alert-zero-status",
          arguments: { [SPACE_ARG]: "soc" },
        });

        expect(JSON.parse(textOf(result))).toMatchObject({
          state: "space_not_found",
          spaceId: "soc",
          reason: 'Space "soc" doesn\'t exist in this Kibana.',
          remediation:
            "Check the space id (Stack Management → Spaces), or omit space to use the server's configured space. " +
            "If that is the space that doesn't exist, correct spaceId in the server's cluster configuration.",
        });
        expect(kibanaPaths()).toEqual([
          "/s/soc/api/core/capabilities",
          "/s/soc/api/kibana/settings",
          "/s/soc/api/spaces/space/soc",
          "/s/soc/internal/alertzero/investigations/count",
        ]);
      } finally {
        await harness.close();
      }
    });

    it("get-alert-zero-investigation links to, and searches and checks the alerts index of, the space it ran in", async () => {
      stubAlertZero();
      const harness = await connect("ops");
      const run = async (args: Record<string, unknown>) => {
        forget();
        const result = await harness.client.callTool({
          name: "get-alert-zero-investigation",
          arguments: { conversationId: "c1", ...args },
        });
        const es = esRequests();
        const privileges = es.find((r) => r.url === HAS_PRIVILEGES_PATH);
        const investigation = JSON.parse(textOf(result)) as { links: Record<string, string>; alertsError?: string };
        return {
          links: investigation.links,
          // The key can read the index, so the alert that wasn't found is simply not there.
          alertsError: investigation.alertsError,
          searched: es.filter((r) => r.url !== HAS_PRIVILEGES_PATH).map((r) => r.url),
          checked: (privileges?.body as { index: { names: string[] }[] }).index[0].names,
        };
      };
      try {
        expect(await run({ [SPACE_ARG]: "soc" })).toEqual({
          links: {
            alertZero: `${KIBANA_BASE_URL}/s/soc/app/alertzero?selectedConversationId=c1`,
            agentBuilder: `${KIBANA_BASE_URL}/s/soc/app/agent_builder/agents/agent-1/conversations/c1`,
          },
          alertsError: undefined,
          searched: ["/.alerts-security.alerts-soc/_search"],
          checked: [".alerts-security.alerts-soc"],
        });
        expect(await run({})).toEqual({
          links: {
            alertZero: `${KIBANA_BASE_URL}/s/ops/app/alertzero?selectedConversationId=c1`,
            agentBuilder: `${KIBANA_BASE_URL}/s/ops/app/agent_builder/agents/agent-1/conversations/c1`,
          },
          alertsError: undefined,
          searched: ["/.alerts-security.alerts-ops/_search"],
          checked: [".alerts-security.alerts-ops"],
        });
      } finally {
        await harness.close();
      }
    });

    describe("get-alert-zero-investigation with an API key that can't read the space's alerts index", () => {
      const TAG = "az:triage_investigation:c1";
      const NO_READ_PRIVILEGE =
        'The API key can\'t read the alerts index for space "soc" (.alerts-security.alerts-soc), ' +
        "so the alerts behind this investigation were not loaded. Grant it the read index privilege on that index.";
      // What Elasticsearch answers to a search it refuses for lack of index privileges.
      const UNAUTHORIZED_REASON =
        "action [indices:data/read/search] is unauthorized for API key id [k1] of user [elastic], " +
        "this action is granted by the index privileges [read,all]";
      const REFUSED = {
        status: 403,
        data: {
          error: {
            root_cause: [{ type: "security_exception", reason: UNAUTHORIZED_REASON }],
            type: "security_exception",
            reason: UNAUTHORIZED_REASON,
          },
          status: 403,
        },
      };
      // What it answers instead when the search ignores unavailable indices: nothing found.
      const NO_HITS = { data: { hits: { total: { value: 0, relation: "eq" }, hits: [] } } };

      const SEARCHES: [search: string, data: Record<string, unknown>, query: string][] = [
        ["by id", { alertIds: ["a1", "a2"] }, "ids"],
        ["by workflow tag", { tags: [TAG] }, "terms"],
      ];

      // The service logs each failed lookup to stderr; keep that out of the test output.
      beforeEach(() => {
        vi.spyOn(process.stderr, "write").mockImplementation(() => true);
      });

      afterEach(() => {
        vi.mocked(process.stderr.write).mockRestore();
      });

      /** The investigation's one `security.alerts` attachment, and how Elasticsearch answers for its alerts. */
      function stub(attachmentData: Record<string, unknown>, search: object, canRead?: boolean): void {
        mockAxios
          .onGet(/\/api\/agent_builder\/conversations\/c1\/attachments$/, {
            data: {
              results: [
                { id: "att-1", type: "security.alerts", versions: [{ version: 1, data: attachmentData }], current_version: 1 },
              ],
            },
          })
          .onPost(SPACE_ALERTS_SEARCH, search);
        if (canRead !== undefined) {
          mockAxios.onPost(HAS_PRIVILEGES_PATH, {
            data: { has_all_requested: canRead, index: { ".alerts-security.alerts-soc": { read: canRead } } },
          });
        }
        // Everything else; the routes above were registered first, so they win.
        stubAlertZero();
      }

      async function investigate(): Promise<Record<string, unknown>> {
        const harness = await connect();
        try {
          const result = await harness.client.callTool({
            name: "get-alert-zero-investigation",
            arguments: { conversationId: "c1", [SPACE_ARG]: "soc" },
          });
          expect(result.isError).toBeFalsy();
          return JSON.parse(textOf(result)) as Record<string, unknown>;
        } finally {
          await harness.close();
        }
      }

      /** Not loaded, as opposed to none: no alerts, and no empty list or zero total for the attachment. */
      function expectNotLoaded(investigation: Record<string, unknown>): void {
        expect(investigation.alertsError).toBe(NO_READ_PRIVILEGE);
        expect(investigation.alerts).toEqual({});
        expect(investigation).not.toHaveProperty("attachmentAlertIds");
        expect(investigation).not.toHaveProperty("attachmentAlertTotals");
      }

      it.each(SEARCHES)(
        "says so when Elasticsearch refuses the search %s with a 403",
        async (_search, attachmentData, query) => {
          stub(attachmentData, REFUSED);

          expectNotLoaded(await investigate());

          // The refusal says it all: one search of the space's index, and no privilege check.
          const es = esRequests();
          expect(es.map((r) => r.url)).toEqual(["/.alerts-security.alerts-soc/_search"]);
          expect(es[0].body.query).toHaveProperty(query);
        }
      );

      it.each(SEARCHES)(
        "says the same when the search %s answers no hits and the key turns out to lack read",
        async (_search, attachmentData, query) => {
          stub(attachmentData, NO_HITS, false);

          expectNotLoaded(await investigate());

          const es = esRequests();
          expect(es.map((r) => r.url)).toEqual(["/.alerts-security.alerts-soc/_search", HAS_PRIVILEGES_PATH]);
          expect(es[0].body.query).toHaveProperty(query);
          expect(es[0].params).toEqual({ ignore_unavailable: "true", allow_no_indices: "true" });
          expect(es[1].body).toEqual({ index: [{ names: [".alerts-security.alerts-soc"], privileges: ["read"] }] });
        }
      );

      it.each(SEARCHES)(
        "reports no error when the search %s answers no hits and the key can read the index",
        async (_search, attachmentData) => {
          stub(attachmentData, NO_HITS, true);

          const investigation = await investigate();

          expect(investigation).not.toHaveProperty("alertsError");
          expect(investigation.alerts).toEqual({});
          expect(esRequests().map((r) => r.url)).toEqual(["/.alerts-security.alerts-soc/_search", HAS_PRIVILEGES_PATH]);
        }
      );
    });

    it("no Alert Zero tool takes `spaceId` any more: it isn't advertised, and a call that sends it runs in the configured space", async () => {
      stubAlertZero();
      const harness = await connect("ops");
      try {
        const { tools } = await harness.client.listTools();
        for (const [name] of CALLS) {
          const tool = tools.find((t) => t.name === name);
          expect(tool, name).toBeDefined();
          const properties = (tool?.inputSchema as JsonSchema).properties ?? {};
          expect(properties, name).toHaveProperty(SPACE_ARG);
          expect(properties, name).not.toHaveProperty("spaceId");
        }

        const result = await harness.client.callTool({
          name: "check-alert-zero-status",
          arguments: { spaceId: "soc" },
        });

        expect(JSON.parse(textOf(result))).toMatchObject({ spaceId: "ops" });
        expect(kibanaPaths()).toEqual([
          "/s/ops/api/core/capabilities",
          "/s/ops/internal/alertzero/investigations/count",
        ]);
      } finally {
        await harness.close();
      }
    });
  });

  describe("space discovery tools", () => {
    it("list-spaces returns the accessible spaces and the configured space", async () => {
      mockAxios.onGet(SPACES_PATH, {
        data: [
          {
            id: "default",
            name: "Default",
            color: "#00bfb3",
            initials: "D",
            disabledFeatures: [],
            _reserved: true,
          },
          { id: "soc", name: "SOC", color: "#e7664c", initials: "SO", disabledFeatures: [] },
        ],
      });

      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        const result = await harness.client.callTool({ name: LIST_SPACES_TOOL, arguments: {} });

        expect(result.isError).toBeFalsy();
        expect(JSON.parse(textOf(result))).toEqual({
          configured: "default",
          spaces: [
            { id: "default", name: "Default", color: "#00bfb3", initials: "D" },
            { id: "soc", name: "SOC", color: "#e7664c", initials: "SO" },
          ],
        });

        const [request] = mockAxios.history();
        expect(request.method?.toLowerCase()).toBe("get");
        expect(request.url).toBe(SPACES_PATH);
        expect(request.baseURL).toBe(KIBANA_BASE_URL);
        expect(request.headers?.["elastic-api-version"]).toBe("2023-10-31");
      } finally {
        await harness.close();
      }
    });

    it("count-by-space counts open alerts per space with one cross-space query", async () => {
      mockAxios.onPost(ALERT_COUNTS_PATH, {
        data: {
          hits: { total: { value: 0 }, hits: [] },
          aggregations: {
            by_space: {
              buckets: [
                { key: "default", doc_count: 5 },
                { key: "soc", doc_count: 2 },
              ],
            },
          },
        },
      });

      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        const result = await harness.client.callTool({
          name: COUNT_BY_SPACE_TOOL,
          arguments: { kind: "alerts" },
        });

        expect(result.isError).toBeFalsy();
        expect(JSON.parse(textOf(result))).toEqual({
          kind: "alerts",
          days: 7,
          counts: { default: 5, soc: 2 },
        });

        const calls = mockAxios.history();
        expect(calls).toHaveLength(1);
        expect(calls[0].url).toBe(ALERT_COUNTS_PATH);
        expect(calls[0].baseURL).toBe(ES_BASE_URL);
        expect(calls[0].params).toEqual({
          ignore_unavailable: "true",
          allow_no_indices: "true",
        });
        const body = JSON.parse(calls[0].data as string) as {
          aggs: { by_space: { terms: { field: string } } };
        };
        expect(body.aggs.by_space.terms.field).toBe("kibana.space_ids");
      } finally {
        await harness.close();
      }
    });

    it("count-by-space rejects an unknown kind", async () => {
      const harness = await connectInProcess(createServer({ analytics: noopAnalyticsClient }));
      try {
        const result = await harness.client.callTool({
          name: COUNT_BY_SPACE_TOOL,
          arguments: { kind: "cases" },
        });

        expect(result.isError).toBe(true);
        expect(textOf(result)).toContain("Input validation error");
        expect(mockAxios.history()).toEqual([]);
      } finally {
        await harness.close();
      }
    });
  });
});
