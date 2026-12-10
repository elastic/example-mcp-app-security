/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { afterEach, beforeEach, describe, it, expect, vi, type MockedObject } from "vitest";
import { AlertZeroService } from "./alertZeroService.js";
import { KibanaHttpError } from "../kibana-client/index.js";
import { runInSpace } from "../shared/space-context.js";
import { createMockAlertZeroClient } from "../../test/helpers/mockServiceClients.js";
import type { AlertZeroClient } from "../client/alertZeroClient.js";
import {
  ACTION_WORKFLOW_IDS,
  type AlertZeroCategory,
  type Conversation,
  type ConversationAttachment,
  type ProposalItem,
  type ProposalWithMetadata,
} from "../../shared/alert-zero-types.js";

const KIBANA_URL = "http://localhost:5601/sec";
const CAPS = {
  alertzero: { show: true, write: true },
  proposals: { showProposals: true, decideProposals: true },
  agentBuilder: { show: true },
};

function httpError(status: number | undefined, message?: string): KibanaHttpError {
  const body = message === undefined ? undefined : { statusCode: status, message };
  return new KibanaHttpError(`Kibana [test] ${status ?? "network"}: ${JSON.stringify(body ?? "ECONNREFUSED")}`, status, body);
}

function item(overrides: Partial<ProposalItem> = {}): ProposalItem {
  return {
    id: "p1",
    spaceId: "default",
    conversationId: "c1",
    title: "Isolate host",
    comment: "Contain **WIN-01**",
    actionWorkflowId: ACTION_WORKFLOW_IDS.isolateHost,
    actionInput: { endpoint_ids: ["e1"] },
    status: "pending",
    impact: "high",
    confidence: "high",
    category: "respond",
    origin: "alertzero",
    createdAt: "2026-10-09T12:00:00.000Z",
    conversationAssignees: [],
    ...overrides,
  };
}

function attachment(type: string, data: unknown, overrides: Partial<ConversationAttachment> = {}): ConversationAttachment {
  return { id: `${type}-1`, type, versions: [{ version: 1, data }], current_version: 1, active: true, ...overrides };
}

function conversation(overrides: Partial<Conversation> = {}): Conversation {
  return {
    id: "c1",
    agent_id: "elastic-ai-agent",
    title: "Phishing chain",
    metadata: { status: "open", assignees: ["u1"] },
    rounds: [],
    events: [],
    attachments: [],
    ...overrides,
  };
}

function mockClient(): MockedObject<AlertZeroClient> {
  return vi.mocked(createMockAlertZeroClient());
}

function setup() {
  const client = mockClient();
  const alertZeroClient: AlertZeroClient = client;
  // A Security space with the setting off, and no investigation impact.
  client.getSpace.mockResolvedValue({ id: "default", name: "Default", solution: "security" });
  client.getAlertZeroSetting.mockResolvedValue(false);
  client.listInvestigations.mockResolvedValue({ results: [] });
  // A key that may read the space's alerts.
  client.canReadAlertsIndex.mockResolvedValue(true);

  const logger = { warn: vi.fn() };
  const sleep = vi.fn().mockResolvedValue(undefined);
  const service = new AlertZeroService({
    alertZeroClient,
    kibanaUrl: `${KIBANA_URL}/`,
    logger,
    sleep,
    // Three reads (at 0, 1 and 2 s) with a `sleep` that returns at once.
    pollIntervalMs: 1_000,
    pollTimeoutMs: 2_000,
  });
  return { client, logger, sleep, service };
}

/** The service as the server builds it: production read-back timing and the real `sleep`. */
function setupWithProductionTiming() {
  const client = mockClient();
  const service = new AlertZeroService({ alertZeroClient: client, kibanaUrl: KIBANA_URL, logger: { warn: vi.fn() } });
  return { client, service };
}

/** A 404 as Kibana's base-path check sends it: a bare "Not Found" body. */
function bareNotFound(): KibanaHttpError {
  return new KibanaHttpError("Kibana [test] 404: Not Found", 404, "Not Found");
}

const PRIVILEGES_REMEDIATION =
  "Grant the API key's role these Kibana feature privileges: AlertZero (Read), " +
  "Proposed Actions (Read; All to approve or decline), Agent Builder (Read) and Agentic Investigations (Read).";
const KIBANA_URL_REMEDIATION =
  "Check the Kibana URL in the cluster configuration, including the base path " +
  "if Kibana is served under one (server.basePath).";
const NO_KIBANA_API_REASON = `No Kibana API answered at ${KIBANA_URL} (404).`;
const SOLUTION_VIEW_REMEDIATION =
  "Use a space with the Security solution view (Stack Management → Spaces), " +
  "or change this space's solution view to Security.";

type MockedClient = MockedObject<AlertZeroClient>;

function enable(client: MockedClient, total = 4): void {
  client.getCapabilities.mockResolvedValue(CAPS);
  client.getInvestigationsCount.mockResolvedValue({ total });
}

function serveCategories(
  client: MockedClient,
  rows: Partial<Record<AlertZeroCategory, ProposalItem[]>>,
  totals: Partial<Record<AlertZeroCategory, number>> = {}
): void {
  client.getProposalsByCategory.mockImplementation(async (category, { size, from }) => {
    const all = rows[category] ?? [];
    return { proposals: all.slice(from, from + size), total: totals[category] ?? all.length };
  });
}

describe("AlertZeroService", () => {
  it("trims the trailing slash from kibanaUrl", () => {
    expect(setup().service.kibanaUrl).toBe(KIBANA_URL);
  });

  describe("getStatus", () => {
    it("is enabled when the count probe succeeds", async () => {
      const { client, service } = setup();
      enable(client, 10);

      const status = await service.getStatus();

      expect(client.getCapabilities).toHaveBeenCalledWith();
      expect(client.getInvestigationsCount).toHaveBeenCalledWith();
      expect(status).toEqual({
        state: "enabled",
        available: true,
        spaceId: "default",
        reason: "Alert Zero is enabled.",
        canRead: true,
        canDecide: true,
        investigationCount: 10,
      });
      expect(client.getSpace).not.toHaveBeenCalled();
      expect(client.getAlertZeroSetting).not.toHaveBeenCalled();
    });

    it("reports canRead/canDecide false when capabilities can't be read", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockRejectedValue(httpError(500, "boom"));
      client.getInvestigationsCount.mockResolvedValue({ total: 0 });

      const status = await service.getStatus();

      expect(status.state).toBe("enabled");
      expect(status.canRead).toBe(false);
      expect(status.canDecide).toBe(false);
    });

    it("reports canDecide false without proposals.decideProposals", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue({ ...CAPS, proposals: { showProposals: true, decideProposals: false } });
      client.getInvestigationsCount.mockResolvedValue({ total: 0 });

      const status = await service.getStatus();

      expect(status.canRead).toBe(true);
      expect(status.canDecide).toBe(false);
    });

    it("is unreachable on a network failure, even if capabilities say the plugin is off", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue({ navLinks: {} });
      client.getInvestigationsCount.mockRejectedValue(httpError(undefined));

      const status = await service.getStatus();

      expect(status.state).toBe("unreachable");
      expect(status.available).toBe(false);
      expect(status.reason).toBe(`Couldn't reach Kibana at ${KIBANA_URL}: ECONNREFUSED`);
      expect(status.httpStatus).toBeUndefined();
    });

    it("explains an empty network error instead of echoing the transport prefix", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockRejectedValue(new KibanaHttpError('Kibana [test] network: ""'));
      client.getInvestigationsCount.mockRejectedValue(new KibanaHttpError('Kibana [test] network: ""'));

      const status = await service.getStatus();

      expect(status.reason).toBe(
        `Couldn't reach Kibana at ${KIBANA_URL}: no response (connection refused, DNS failure or timeout)`
      );
    });

    it("treats a non-HTTP error as unreachable", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(new TypeError("socket hang up"));

      const status = await service.getStatus();

      expect(status.state).toBe("unreachable");
      expect(status.reason).toBe(`Couldn't reach Kibana at ${KIBANA_URL}: socket hang up`);
    });

    it("is plugin_disabled when capabilities have no alertzero feature", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue({ navLinks: {}, proposals: { showProposals: true } });
      client.getInvestigationsCount.mockRejectedValue(httpError(404, "Not Found"));

      const status = await service.getStatus();

      expect(status).toMatchObject({
        state: "plugin_disabled",
        available: false,
        reason: "Alert Zero isn't installed or is switched off for this Kibana.",
        httpStatus: 404,
        canRead: false,
      });
      expect(status.remediation).toBe(
        "Alert Zero is on by default in current Kibana, so check that xpack.alertzero.enabled, " +
          "xpack.proposals.enabled and xpack.agenticInvestigations.enabled are not set to false in kibana.yml " +
          "(older builds need them set to true), then restart Kibana. " +
          "Serverless projects need the Security Complete tier."
      );
      expect(client.getSpace).not.toHaveBeenCalled();
    });

    describe("a 404 from the gate", () => {
      const DISABLED_REMEDIATION = (spaceId: string): string =>
        `Enable the "securitySolution:enableAlertZero" Advanced Setting (Stack Management → Advanced Settings) in space "${spaceId}". ` +
        "If the setting is already on, the space needs the Security solution view (newer Kibana also accepts Classic).";
      const AMBIGUOUS_REASON = (spaceId: string): string =>
        `Alert Zero isn't available in space "${spaceId}": the securitySolution:enableAlertZero setting is off, ` +
        "or this Kibana doesn't support the space's solution view.";

      function gate404(caps: Record<string, Record<string, unknown>> = CAPS) {
        const ctx = setup();
        ctx.client.getCapabilities.mockResolvedValue(caps);
        ctx.client.getInvestigationsCount.mockRejectedValue(httpError(404, "Not Found"));
        return ctx;
      }

      it("is disabled_in_space when the setting is off in a Security space", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue({ id: "finance-emea", solution: "security" });
        client.getAlertZeroSetting.mockResolvedValue(false);

        const status = await runInSpace("finance-emea", () => service.getStatus());

        expect(client.getInvestigationsCount).toHaveBeenCalledWith();
        expect(client.getSpace).toHaveBeenCalledWith("finance-emea");
        expect(client.getAlertZeroSetting).toHaveBeenCalledWith();
        expect(status).toMatchObject({
          state: "disabled_in_space",
          available: false,
          spaceId: "finance-emea",
          reason: 'Alert Zero is turned off in space "finance-emea".',
          remediation: DISABLED_REMEDIATION("finance-emea"),
          httpStatus: 404,
        });
      });

      it("reads the space and the setting for the default space too", async () => {
        const { client, service } = gate404();

        const status = await service.getStatus();

        expect(client.getSpace).toHaveBeenCalledWith("default");
        expect(client.getAlertZeroSetting).toHaveBeenCalledWith();
        expect(status.state).toBe("disabled_in_space");
        expect(status.remediation).toBe(DISABLED_REMEDIATION("default"));
      });

      it.each([
        ["es", "Elasticsearch"],
        ["oblt", "Observability"],
        ["vectordb", "Vector Database"],
        ["some-future-view", "some-future-view"],
      ])(
        "is space_unsupported when the space uses the %s solution view, naming it %j, whatever the setting says",
        async (solution, label) => {
          for (const setting of [true, false, undefined]) {
            const { client, service } = gate404();
            client.getSpace.mockResolvedValue({ id: "obs", solution });
            client.getAlertZeroSetting.mockResolvedValue(setting);

            const status = await runInSpace("obs", () => service.getStatus());

            expect(status).toMatchObject({
              state: "space_unsupported",
              available: false,
              spaceId: "obs",
              reason: `Alert Zero isn't available in space "obs" because it uses the ${label} solution view.`,
              remediation: SOLUTION_VIEW_REMEDIATION,
              httpStatus: 404,
            });
          }
        }
      );

      it.each([
        ["classic", { id: "legacy", solution: "classic" }],
        ["no", { id: "legacy" }],
      ])("is space_unsupported when the setting is on in a space with the %s solution view", async (_label, space) => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue(space);
        client.getAlertZeroSetting.mockResolvedValue(true);

        const status = await runInSpace("legacy", () => service.getStatus());

        expect(status).toMatchObject({
          state: "space_unsupported",
          available: false,
          reason:
            'Alert Zero is turned on in space "legacy" but this Kibana only supports it in spaces that use the Security solution view.',
          remediation: SOLUTION_VIEW_REMEDIATION,
          httpStatus: 404,
        });
      });

      it.each([
        ["a Security", { id: "legacy", solution: "security" }],
        ["a classic", { id: "legacy", solution: "classic" }],
        ["an unreadable", undefined],
      ])("says Alert Zero is turned off when the setting is known to be off in %s space", async (_label, space) => {
        const { client, service } = gate404();
        if (space) client.getSpace.mockResolvedValue(space);
        else client.getSpace.mockRejectedValue(httpError(500, "boom"));
        client.getAlertZeroSetting.mockResolvedValue(false);

        const status = await runInSpace("legacy", () => service.getStatus());

        expect(status).toMatchObject({
          state: "disabled_in_space",
          reason: 'Alert Zero is turned off in space "legacy".',
          remediation: DISABLED_REMEDIATION("legacy"),
          httpStatus: 404,
        });
      });

      it.each([
        ["classic", { id: "legacy", solution: "classic" }],
        ["no", { id: "legacy" }],
      ])(
        "doesn't claim it is turned off when the setting can't be read in a space with the %s solution view",
        async (_label, space) => {
          const { client, service } = gate404();
          client.getSpace.mockResolvedValue(space);
          client.getAlertZeroSetting.mockRejectedValue(httpError(403, "Forbidden"));

          const status = await runInSpace("legacy", () => service.getStatus());

          expect(status).toMatchObject({
            state: "disabled_in_space",
            reason: AMBIGUOUS_REASON("legacy"),
            remediation: DISABLED_REMEDIATION("legacy"),
            httpStatus: 404,
          });
        }
      );

      it("says it appears to be turned off when the setting can't be read in a Security space", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue({ id: "sec", solution: "security" });
        client.getAlertZeroSetting.mockRejectedValue(httpError(403, "Forbidden"));

        const status = await runInSpace("sec", () => service.getStatus());

        expect(status).toMatchObject({
          state: "disabled_in_space",
          reason: 'Alert Zero appears to be turned off in space "sec".',
          remediation: DISABLED_REMEDIATION("sec"),
          httpStatus: 404,
        });
      });

      it("reports an unexplained 404 when the setting is on in a Security space", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue({ id: "sec", solution: "security" });
        client.getAlertZeroSetting.mockResolvedValue(true);

        const status = await runInSpace("sec", () => service.getStatus());

        expect(status).toMatchObject({
          state: "unreachable",
          available: false,
          reason:
            'Kibana answered 404 for Alert Zero in space "sec" although the securitySolution:enableAlertZero setting is on and the space uses the Security solution view.',
          remediation: "Check the Kibana server log, and that Kibana finished starting.",
          httpStatus: 404,
        });
      });

      it("is space_not_found when a non-default space definitely doesn't exist", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue(undefined);
        client.getAlertZeroSetting.mockResolvedValue(true);

        const status = await runInSpace("no-such-space", () => service.getStatus());

        expect(client.getSpace).toHaveBeenCalledWith("no-such-space");
        expect(status).toMatchObject({
          state: "space_not_found",
          available: false,
          reason: 'Space "no-such-space" doesn\'t exist in this Kibana.',
          remediation:
            "Check the space id (Stack Management → Spaces), or omit space to use the server's configured space. " +
            "If that is the space that doesn't exist, correct spaceId in the server's cluster configuration.",
          httpStatus: 404,
        });
      });

      it("never reports the default space as not found", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue(undefined);

        expect((await service.getStatus()).state).toBe("disabled_in_space");
      });

      describe("when the Kibana URL isn't the root of Kibana's API (e.g. a missing base path)", () => {
        const NO_KIBANA_API = {
          state: "unreachable",
          available: false,
          reason: NO_KIBANA_API_REASON,
          remediation: KIBANA_URL_REMEDIATION,
          httpStatus: 404,
          canRead: false,
          canDecide: false,
        };

        /** Every route answers 404, as Kibana does outside its base path. */
        function nothingAnswers() {
          const ctx = setup();
          ctx.client.getCapabilities.mockRejectedValue(bareNotFound());
          ctx.client.getInvestigationsCount.mockRejectedValue(bareNotFound());
          ctx.client.getSpace.mockResolvedValue(undefined);
          ctx.client.getAlertZeroSetting.mockRejectedValue(bareNotFound());
          return ctx;
        }

        it("is unreachable, pointing at the URL, for the default space", async () => {
          const { service } = nothingAnswers();

          const status = await service.getStatus();

          expect(status).toMatchObject({ ...NO_KIBANA_API, spaceId: "default" });
          expect(status).not.toHaveProperty("investigationCount");
        });

        it("is unreachable, not space_not_found, for any other space", async () => {
          const { service } = nothingAnswers();

          expect(await runInSpace("soc", () => service.getStatus())).toMatchObject({ ...NO_KIBANA_API, spaceId: "soc" });
        });

        it("is unreachable when capabilities failed another way and the default space, which always exists, is not found", async () => {
          const { client, service } = nothingAnswers();
          client.getCapabilities.mockRejectedValue(httpError(502, "Bad Gateway"));

          expect(await service.getStatus()).toMatchObject(NO_KIBANA_API);
        });

        it("lists nothing and carries the same status", async () => {
          const { client, service } = nothingAnswers();

          const out = await service.listOpenProposals();

          expect(out.status).toMatchObject(NO_KIBANA_API);
          expect(out.proposals).toEqual([]);
          expect(client.getProposalsByCategory).not.toHaveBeenCalled();
        });
      });

      it("still reports a missing non-default space when capabilities answered", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue(undefined);
        client.getAlertZeroSetting.mockRejectedValue(bareNotFound());

        const status = await runInSpace("no-such-space", () => service.getStatus());

        expect(status).toMatchObject({
          state: "space_not_found",
          reason: 'Space "no-such-space" doesn\'t exist in this Kibana.',
          httpStatus: 404,
        });
      });

      it("still reports a missing non-default space when capabilities failed without a 404", async () => {
        const { client, service } = gate404();
        client.getCapabilities.mockRejectedValue(httpError(500, "boom"));
        client.getSpace.mockResolvedValue(undefined);

        expect((await runInSpace("no-such-space", () => service.getStatus())).state).toBe("space_not_found");
      });

      it("blames the solution view, hedged, when the setting is on but the space can't be read", async () => {
        const { client, service } = gate404();
        client.getSpace.mockRejectedValue(httpError(403, "Unauthorized to get finance-emea space"));
        client.getAlertZeroSetting.mockResolvedValue(true);

        const status = await runInSpace("finance-emea", () => service.getStatus());

        expect(status).toMatchObject({
          state: "space_unsupported",
          reason:
            'Alert Zero is turned on in space "finance-emea" but Kibana still answers 404, most likely because ' +
            "this Kibana doesn't support the space's solution view (the space couldn't be read to confirm).",
          remediation: SOLUTION_VIEW_REMEDIATION,
          httpStatus: 404,
        });
      });

      it("still diagnoses an unsupported solution view when the setting can't be read", async () => {
        const { client, service } = gate404();
        client.getSpace.mockResolvedValue({ id: "obs", solution: "oblt" });
        client.getAlertZeroSetting.mockRejectedValue(httpError(403, "Forbidden"));

        expect((await runInSpace("obs", () => service.getStatus())).state).toBe("space_unsupported");
      });

      it("names both possible causes when neither the space nor the setting can be read", async () => {
        const { client, service } = gate404();
        client.getSpace.mockRejectedValue(httpError(500, "boom"));
        client.getAlertZeroSetting.mockRejectedValue(new TypeError("socket hang up"));

        const status = await runInSpace("finance-emea", () => service.getStatus());

        expect(status).toMatchObject({
          state: "disabled_in_space",
          reason: AMBIGUOUS_REASON("finance-emea"),
          remediation: DISABLED_REMEDIATION("finance-emea"),
          httpStatus: 404,
        });
      });

      describe("when alertzero.show is false", () => {
        const HIDDEN = { ...CAPS, alertzero: { show: false } };
        const HIDDEN_REASON = (spaceId: string): string =>
          `The API key can't see Alert Zero in space "${spaceId}": its role has no AlertZero privilege in this space, or the feature is hidden there.`;
        const HIDDEN_REMEDIATION =
          `${PRIVILEGES_REMEDIATION} If the role already has them, check the space's solution view ` +
          "and feature visibility (Stack Management → Spaces).";

        it("is missing_privileges, blaming neither the role nor the space alone, in a Security space that hides nothing", async () => {
          const { client, service } = gate404(HIDDEN);
          client.getSpace.mockResolvedValue({ id: "sec", solution: "security", disabledFeatures: ["apm", "enterpriseSearch"] });

          const status = await runInSpace("sec", () => service.getStatus());

          expect(status).toMatchObject({
            state: "missing_privileges",
            available: false,
            reason: HIDDEN_REASON("sec"),
            remediation: HIDDEN_REMEDIATION,
            httpStatus: 404,
          });
          expect(client.getSpace).toHaveBeenCalledWith("sec");
          expect(client.getAlertZeroSetting).not.toHaveBeenCalled();
        });

        it("is space_unsupported when the space uses a non-Security solution view", async () => {
          const { client, service } = gate404(HIDDEN);
          // Kibana lists the features a solution view hides in `disabledFeatures`.
          client.getSpace.mockResolvedValue({ id: "obs", solution: "oblt", disabledFeatures: ["alertzero", "siemV5"] });

          const status = await runInSpace("obs", () => service.getStatus());

          expect(status).toMatchObject({
            state: "space_unsupported",
            reason: 'Alert Zero isn\'t available in space "obs" because it uses the Observability solution view.',
            remediation: SOLUTION_VIEW_REMEDIATION,
            httpStatus: 404,
          });
        });

        it.each([
          ["classic", { id: "legacy", solution: "classic", disabledFeatures: ["dashboard", "alertzero"] }],
          ["no", { id: "legacy", disabledFeatures: ["alertzero"] }],
        ])(
          "is space_unsupported when a space with the %s solution view hides the AlertZero feature",
          async (_label, space) => {
            const { client, service } = gate404(HIDDEN);
            client.getSpace.mockResolvedValue(space);

            const status = await runInSpace("legacy", () => service.getStatus());

            expect(status).toMatchObject({
              state: "space_unsupported",
              available: false,
              reason: 'Alert Zero is hidden in space "legacy" by the space\'s feature visibility.',
              remediation:
                "Turn the AlertZero feature back on for this space (Stack Management → Spaces → feature visibility).",
              httpStatus: 404,
            });
          }
        );

        it.each([
          ["the space is classic and hides nothing", () => Promise.resolve({ id: "legacy", solution: "classic", disabledFeatures: [] })],
          ["the space lists no disabled features", () => Promise.resolve({ id: "legacy" })],
          ["the space lookup fails", () => Promise.reject(httpError(403, "Unauthorized to get legacy space"))],
          ["the space isn't found", () => Promise.resolve(undefined)],
        ])("stays missing_privileges with the two-cause reason when %s", async (_case, lookup) => {
          const { client, service } = gate404(HIDDEN);
          client.getSpace.mockImplementation(lookup);

          const status = await runInSpace("legacy", () => service.getStatus());

          expect(status).toMatchObject({
            state: "missing_privileges",
            reason: HIDDEN_REASON("legacy"),
            remediation: HIDDEN_REMEDIATION,
            httpStatus: 404,
          });
        });
      });
    });

    it("is missing_privileges when Alert Zero answers but proposals can't be read", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue({ ...CAPS, proposals: { showProposals: false, decideProposals: false } });
      client.getInvestigationsCount.mockResolvedValue({ total: 10 });

      const status = await service.getStatus();

      expect(status.state).toBe("missing_privileges");
      expect(status.available).toBe(false);
      expect(status.reason).toBe(`The API key can use Alert Zero in space "default" but can't read its proposals.`);
      expect(status.remediation).toBe(PRIVILEGES_REMEDIATION);
    });

    describe("a key without Agent Builder (Read)", () => {
      const NO_AGENT_BUILDER = { ...CAPS, agentBuilder: { show: false } };
      const REASON = (spaceId: string): string =>
        "The API key may not be able to read the investigations behind Alert Zero proposals: " +
        `Agent Builder isn't visible to it in space "${spaceId}" ` +
        "(its role lacks Agent Builder (Read), or the space hides the feature).";

      it("is missing_privileges with canRead false, while the queue stays available", async () => {
        const { client, service } = setup();
        client.getCapabilities.mockResolvedValue(NO_AGENT_BUILDER);
        client.getInvestigationsCount.mockResolvedValue({ total: 39 });

        const status = await service.getStatus();

        expect(status).toEqual({
          state: "missing_privileges",
          available: true,
          spaceId: "default",
          reason: REASON("default"),
          remediation: PRIVILEGES_REMEDIATION,
          canRead: false,
          canDecide: true,
          investigationCount: 39,
        });
      });

      it("still lists the queue, and says what is missing in the notice", async () => {
        const { client, service } = setup();
        client.getCapabilities.mockResolvedValue(NO_AGENT_BUILDER);
        client.getInvestigationsCount.mockResolvedValue({ total: 39 });
        serveCategories(client, { respond: [item({ id: "a" })] });

        const out = await service.listOpenProposals();

        expect(out.proposals.map((p) => p.id)).toEqual(["a"]);
        expect(out.totalAwaitingDecision).toBe(1);
        expect(out.status).toMatchObject({ state: "missing_privileges", available: true, canRead: false });
        expect(out.notice).toBe(REASON("default"));
      });

      it("reports unreadable proposals first when both are missing", async () => {
        const { client, service } = setup();
        client.getCapabilities.mockResolvedValue({
          ...NO_AGENT_BUILDER,
          proposals: { showProposals: false, decideProposals: false },
        });
        client.getInvestigationsCount.mockResolvedValue({ total: 39 });

        const status = await service.getStatus();

        expect(status).toMatchObject({
          state: "missing_privileges",
          available: false,
          canRead: false,
          reason: `The API key can use Alert Zero in space "default" but can't read its proposals.`,
        });
      });

      it.each([
        ["Kibana doesn't report the Agent Builder capability", { alertzero: CAPS.alertzero, proposals: CAPS.proposals }],
        ["the capability has no show flag", { ...CAPS, agentBuilder: {} }],
        ["the capability is on", CAPS],
      ])("asserts nothing when %s", async (_case, caps) => {
        const { client, service } = setup();
        client.getCapabilities.mockResolvedValue(caps);
        client.getInvestigationsCount.mockResolvedValue({ total: 39 });

        const status = await service.getStatus();

        expect(status).toMatchObject({
          state: "enabled",
          available: true,
          canRead: true,
          reason: "Alert Zero is enabled.",
        });
        expect(status.remediation).toBeUndefined();
      });

      it("adds no notice to the list when Alert Zero is fully enabled", async () => {
        const { client, service } = setup();
        enable(client);
        serveCategories(client, { respond: [item()] });

        expect((await service.listOpenProposals()).notice).toBeUndefined();
      });
    });

    it("maps a 404 to disabled_in_space when capabilities failed", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockRejectedValue(httpError(500, "x"));
      client.getInvestigationsCount.mockRejectedValue(httpError(404, "Not Found"));

      expect((await service.getStatus()).state).toBe("disabled_in_space");
    });

    it.each([
      ["AlertZero requires the Security Complete subscription.", "serverless_tier"],
      ["AlertZero requires an active Enterprise license.", "license"],
      [
        "API [GET /internal/alertzero/investigations/count] is unauthorized for user, this action is granted by the Kibana privileges [alertzero_read]",
        "missing_privileges",
      ],
    ])("maps a 403 with %j to %s", async (message, state) => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(httpError(403, message));

      const status = await service.getStatus();

      expect(status.state).toBe(state);
      expect(status.httpStatus).toBe(403);
      expect(status.remediation).toBeTruthy();
    });

    it("includes Kibana's message for a 403 privileges failure", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(httpError(403, "is unauthorized for user"));

      const status = await service.getStatus();

      expect(status.reason).toBe("The API key isn't allowed to use Alert Zero: is unauthorized for user");
    });

    it.each([
      ["a proxy's", "Service Unavailable"],
      ["a starting Kibana's", "Kibana server is not ready yet."],
      ["an empty", undefined],
    ])("is unreachable, not dependencies_unavailable, on %s 503", async (_label, message) => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(httpError(503, message));

      const status = await service.getStatus();

      expect(status.state).toBe("unreachable");
      expect(status.available).toBe(false);
      expect(status.httpStatus).toBe(503);
      expect(status.reason).toMatch(new RegExp(`^Kibana returned an error checking Alert Zero at ${KIBANA_URL}: `));
      if (message) expect(status.reason).toContain(message);
      expect(status.remediation).toBeUndefined();
    });

    it("is dependencies_unavailable on the gate's 503", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(httpError(503, "AlertZero dependencies are unavailable."));

      const status = await service.getStatus();

      expect(status.state).toBe("dependencies_unavailable");
      expect(status.httpStatus).toBe(503);
      expect(status.remediation).toBe(
        "A required plugin (agentBuilder, proposals, agenticInvestigations) or Kibana service accounts " +
          "(xpack.security.serviceAccounts.enabled) is disabled; re-enable it and restart Kibana."
      );
    });

    it("is unauthorized when Kibana rejects the API key, whatever capabilities say", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockRejectedValue(httpError(401, "unable to authenticate with provided credentials"));
      client.getInvestigationsCount.mockRejectedValue(
        httpError(401, "unable to authenticate with provided credentials")
      );

      const status = await service.getStatus();

      expect(status).toMatchObject({
        state: "unauthorized",
        available: false,
        httpStatus: 401,
        canRead: false,
        canDecide: false,
        reason: `Kibana at ${KIBANA_URL} rejected the API key: it is invalid, expired or was deleted.`,
      });
      expect(status.remediation).toContain("Create a new API key");
      expect(client.getSpace).not.toHaveBeenCalled();
    });

    it("is unreachable with Kibana's message for any other status", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(httpError(500, "Internal Server Error"));

      const status = await service.getStatus();

      expect(status.state).toBe("unreachable");
      expect(status.httpStatus).toBe(500);
      expect(status.reason).toContain("Internal Server Error");
      expect(status.reason).not.toContain("Kibana [test]");
    });
  });

  describe("listOpenProposals", () => {
    it("returns an empty result without listing when Alert Zero is unavailable", async () => {
      const { client, service } = setup();
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getInvestigationsCount.mockRejectedValue(httpError(404, "Not Found"));

      const out = await runInSpace("legal-lab", () => service.listOpenProposals({ scope: "mine" }));

      expect(client.getProposalsByCategory).not.toHaveBeenCalled();
      expect(out).toMatchObject({
        spaceId: "legal-lab",
        kibanaUrl: KIBANA_URL,
        scope: "mine",
        category: "all",
        totalAwaitingDecision: 0,
        countsByCategory: { respond: 0, investigate: 0, configure: 0 },
        proposals: [],
        truncated: false,
      });
      expect(out.status.state).toBe("disabled_in_space");
    });

    it("lists every category, drops decided rows, keeps expired-pending rows and sorts by priority", async () => {
      const { client, service } = setup();
      enable(client);
      client.getCurrentUserProfile.mockResolvedValue({ uid: "u1", user: { username: "elastic" } });
      serveCategories(client, {
        respond: [
          item({ id: "low-old", impact: "low", confidence: "low", createdAt: "2026-10-01T00:00:00.000Z" }),
          item({ id: "crit", impact: "critical", confidence: "high" }),
          item({ id: "decided", decision: "approved" }),
          item({ id: "expired", impact: "high", confidence: "high", expiresAt: "2020-01-01T00:00:00.000Z", createdAt: "2026-10-08T00:00:00.000Z" }),
        ],
        investigate: [item({ id: "inv", category: "investigate", impact: "high", confidence: "high", createdAt: "2026-10-10T00:00:00.000Z" })],
        configure: [],
      });

      const out = await service.listOpenProposals();

      expect(client.getProposalsByCategory).toHaveBeenCalledTimes(3);
      for (const category of ["respond", "investigate", "configure"]) {
        expect(client.getProposalsByCategory).toHaveBeenCalledWith(category, { size: 100, from: 0 });
      }
      expect(out.proposals.map((p) => p.id)).toEqual(["crit", "inv", "expired", "low-old"]);
      expect(out.countsByCategory).toEqual({ respond: 3, investigate: 1, configure: 0 });
      expect(out.totalAwaitingDecision).toBe(4);
      expect(out.currentUser).toEqual({ uid: "u1", username: "elastic" });
      expect(out.truncated).toBe(false);
      expect(out.status.available).toBe(true);
    });

    it("filters by scope and category after counting", async () => {
      const { client, service } = setup();
      enable(client);
      client.getCurrentUserProfile.mockResolvedValue({ uid: "me", user: { username: "elastic" } });
      client.bulkGetUserProfiles.mockResolvedValue([
        { uid: "me", user: { username: "elastic", full_name: "Elastic Admin", email: null } },
        { uid: "other", user: { username: "bob" } },
      ]);
      serveCategories(client, {
        respond: [
          item({ id: "mine", conversationAssignees: ["me"] }),
          item({ id: "theirs", conversationAssignees: ["other"] }),
          item({ id: "nobody" }),
        ],
        configure: [item({ id: "cfg-mine", category: "configure", conversationAssignees: ["me", "other"] })],
      });

      const mine = await service.listOpenProposals({ scope: "mine" });
      expect(mine.proposals.map((p) => p.id).sort()).toEqual(["cfg-mine", "mine"]);
      expect(mine.totalAwaitingDecision).toBe(4);
      expect(mine.countsByCategory).toEqual({ respond: 3, investigate: 0, configure: 1 });
      const cfg = mine.proposals.find((p) => p.id === "cfg-mine");
      expect(cfg?.assignees).toEqual([
        { uid: "me", username: "elastic", fullName: "Elastic Admin" },
        { uid: "other", username: "bob" },
      ]);
      expect(cfg?.assignedToMe).toBe(true);
      expect(client.bulkGetUserProfiles).toHaveBeenCalledWith(expect.arrayContaining(["me", "other"]));

      const unassigned = await service.listOpenProposals({ scope: "unassigned" });
      expect(unassigned.proposals.map((p) => p.id)).toEqual(["nobody"]);

      const configureOnly = await service.listOpenProposals({ category: "configure" });
      expect(configureOnly.proposals.map((p) => p.id)).toEqual(["cfg-mine"]);
      expect(configureOnly.totalAwaitingDecision).toBe(4);
      expect(configureOnly.category).toBe("configure");
    });

    it("paginates each category until from >= total", async () => {
      const { client, service } = setup();
      enable(client);
      const rows = Array.from({ length: 250 }, (_, i) => item({ id: `r${i}` }));
      serveCategories(client, { respond: rows });

      const out = await service.listOpenProposals({ category: "respond" });

      const respondCalls = client.getProposalsByCategory.mock.calls.filter(([c]) => c === "respond");
      expect(respondCalls.map(([, page]) => page)).toEqual([
        { size: 100, from: 0 },
        { size: 100, from: 100 },
        { size: 100, from: 200 },
      ]);
      expect(out.proposals).toHaveLength(250);
      expect(out.countsByCategory.respond).toBe(250);
      expect(out.truncated).toBe(false);
    });

    it("caps each category at 1000 rows and flags truncation", async () => {
      const { client, service } = setup();
      enable(client);
      const rows = Array.from({ length: 1500 }, (_, i) => item({ id: `r${i}`, ...(i === 0 ? { decision: "dismissed" as const } : {}) }));
      serveCategories(client, { respond: rows });

      const out = await service.listOpenProposals();

      const respondCalls = client.getProposalsByCategory.mock.calls.filter(([c]) => c === "respond");
      expect(respondCalls).toHaveLength(10);
      expect(out.proposals).toHaveLength(999);
      expect(out.truncated).toBe(true);
      expect(out.countsByCategory.respond).toBe(1499);
      expect(out.totalAwaitingDecision).toBe(1499);
    });

    it("falls back to bare uids when assignee profiles can't be resolved", async () => {
      const { client, logger, service } = setup();
      enable(client);
      client.getCurrentUserProfile.mockResolvedValue({ uid: "me" });
      client.bulkGetUserProfiles.mockRejectedValue(httpError(500, "nope"));
      serveCategories(client, { respond: [item({ conversationAssignees: ["me", "ghost"] })] });

      const out = await service.listOpenProposals();

      expect(out.proposals[0].assignees).toEqual([{ uid: "me" }, { uid: "ghost" }]);
      expect(out.proposals[0].assignedToMe).toBe(true);
      expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining("nope"));
    });

    it("keeps uids the bulk lookup omits and skips the lookup with no assignees", async () => {
      const { client, service } = setup();
      enable(client);
      client.bulkGetUserProfiles.mockResolvedValue([{ uid: "known", user: { username: "k" } }]);
      serveCategories(client, { respond: [item({ conversationAssignees: ["known", "gone"] })] });

      const out = await service.listOpenProposals();
      expect(out.proposals[0].assignees).toEqual([{ uid: "known", username: "k" }, { uid: "gone" }]);

      client.bulkGetUserProfiles.mockClear();
      serveCategories(client, { respond: [item()] });
      await service.listOpenProposals();
      expect(client.bulkGetUserProfiles).not.toHaveBeenCalled();
    });

    it("leaves currentUser undefined when the profile lookup fails, so nothing is 'mine'", async () => {
      const { client, service } = setup();
      enable(client);
      client.getCurrentUserProfile.mockRejectedValue(httpError(404, "Not Found"));
      client.bulkGetUserProfiles.mockResolvedValue([]);
      serveCategories(client, { respond: [item({ conversationAssignees: ["me"] })] });

      const out = await service.listOpenProposals({ scope: "mine" });

      expect(out.currentUser).toBeUndefined();
      expect(out.proposals).toEqual([]);
      expect(out.totalAwaitingDecision).toBe(1);
      expect(out.notice).toMatch(/Couldn't identify the current user/);
      expect((await service.listOpenProposals({ scope: "all" })).notice).toBeUndefined();
    });

    it("lists and counts only rows awaiting a decision, though Kibana also returns executing ones", async () => {
      const { client, service } = setup();
      enable(client);
      serveCategories(client, {
        respond: [
          item({ id: "waiting" }),
          item({ id: "running", status: "executing", decision: "approved" }),
          item({ id: "running-no-decision", status: "executing" }),
        ],
        configure: [item({ id: "cfg-running", category: "configure", status: "executing", decision: "approved" })],
      });

      const out = await service.listOpenProposals();

      expect(out.proposals.map((p) => p.id)).toEqual(["waiting"]);
      expect(out.countsByCategory).toEqual({ respond: 1, investigate: 0, configure: 0 });
      expect(out.totalAwaitingDecision).toBe(1);
      expect(out.truncated).toBe(false);
    });

    it("passes the investigation status through to the card", async () => {
      const { client, service } = setup();
      enable(client);
      serveCategories(client, { respond: [item({ id: "closed-inv", conversationStatus: "closed" }), item({ id: "open-inv" })] });

      const out = await service.listOpenProposals();

      expect(out.proposals.find((p) => p.id === "closed-inv")?.investigationStatus).toBe("closed");
      expect(out.proposals.find((p) => p.id === "open-inv")?.investigationStatus).toBeUndefined();
    });

    it("reads a single assignee Kibana stored as a bare string", async () => {
      const { client, service } = setup();
      enable(client);
      client.getCurrentUserProfile.mockResolvedValue({ uid: "me", user: { username: "elastic" } });
      client.bulkGetUserProfiles.mockResolvedValue([{ uid: "me", user: { username: "elastic" } }]);
      serveCategories(client, {
        respond: [
          item({ id: "single", conversationAssignees: "me" as unknown as string[] }),
          item({ id: "none", conversationAssignees: undefined as unknown as string[] }),
        ],
      });

      const mine = await service.listOpenProposals({ scope: "mine" });

      expect(client.bulkGetUserProfiles).toHaveBeenCalledWith(["me"]);
      expect(mine.proposals.map((p) => p.id)).toEqual(["single"]);
      expect(mine.proposals[0].assignees).toEqual([{ uid: "me", username: "elastic" }]);
      expect(mine.proposals[0].assignedToMe).toBe(true);

      const unassigned = await service.listOpenProposals({ scope: "unassigned" });
      expect(unassigned.proposals.map((p) => p.id)).toEqual(["none"]);
    });

    describe("entityIds backfill", () => {
      it("fills entityIds from each investigation's impact, one lookup per distinct conversation", async () => {
        const { client, logger, service } = setup();
        enable(client);
        serveCategories(client, {
          respond: [
            item({ id: "a1", conversationId: "c1" }),
            item({ id: "a2", conversationId: "c1" }),
            item({ id: "b", conversationId: "c2" }),
            item({ id: "decided", conversationId: "c-decided", decision: "approved" }),
          ],
          investigate: [
            item({ id: "c", conversationId: "c3", category: "investigate" }),
            item({ id: "d", conversationId: "c4", category: "investigate" }),
            item({ id: "legacy", conversationId: "c5", category: "investigate", entityIds: ["host:from-row"] }),
          ],
        });
        client.listInvestigations.mockResolvedValue({
          results: [
            { id: "c1", impact: { entities: [{ id: "host:win-01" }, { id: "user:jsmith" }] } },
            { id: "c2", impact: { entities: [] } },
            { id: "c3" },
            { id: "unrelated", impact: { entities: [{ id: "host:other" }] } },
          ],
        });

        const out = await runInSpace("sec", () => service.listOpenProposals());

        expect(client.listInvestigations).toHaveBeenCalledTimes(1);
        const [ids] = client.listInvestigations.mock.calls[0];
        expect([...ids].sort()).toEqual(["c1", "c2", "c3", "c4"]);
        const entityIds = Object.fromEntries(out.proposals.map((p) => [p.id, p.entityIds]));
        expect(entityIds).toEqual({
          a1: ["host:win-01", "user:jsmith"],
          a2: ["host:win-01", "user:jsmith"],
          b: [],
          c: undefined,
          d: undefined,
          legacy: ["host:from-row"],
        });
        expect(logger.warn).not.toHaveBeenCalled();
      });

      it("skips the lookup when nothing awaits a decision", async () => {
        const { client, service } = setup();
        enable(client);
        serveCategories(client, { respond: [item({ decision: "approved" })] });

        await service.listOpenProposals();

        expect(client.listInvestigations).not.toHaveBeenCalled();
      });

      it("looks conversations up 100 at a time, the highest-priority first, up to 300", async () => {
        const { client, service } = setup();
        enable(client);
        const rows = Array.from({ length: 350 }, (_, i) => item({ id: `r${i}`, conversationId: `c${i}`, impact: "low", confidence: "low" }));
        rows[349] = item({ id: "r349", conversationId: "c349", impact: "critical", confidence: "high" });
        serveCategories(client, { respond: rows });
        client.listInvestigations.mockImplementation(async (ids) => ({
          results: ids.map((id) => ({ id, impact: { entities: [{ id: `host:${id}` }] } })),
        }));

        const out = await service.listOpenProposals();

        const chunks = client.listInvestigations.mock.calls.map(([ids]) => ids);
        expect(chunks.map((ids) => ids.length)).toEqual([100, 100, 100]);
        expect(chunks[0][0]).toBe("c349");
        expect(new Set(chunks.flat()).size).toBe(300);
        expect(out.proposals).toHaveLength(350);
        expect(out.proposals[0]).toMatchObject({ id: "r349", entityIds: ["host:c349"] });
        expect(out.proposals.filter((p) => p.entityIds === undefined)).toHaveLength(50);
      });

      it("only warns when the lookup is refused, and still returns the list", async () => {
        const { client, logger, service } = setup();
        enable(client);
        serveCategories(client, { respond: [item({ id: "a", conversationId: "c1" })] });
        client.listInvestigations.mockRejectedValue(
          httpError(403, "API [GET /internal/investigations/investigations] is unauthorized for user")
        );

        const out = await service.listOpenProposals();

        expect(out.status.available).toBe(true);
        expect(out.proposals.map((p) => p.id)).toEqual(["a"]);
        expect(out.proposals[0].entityIds).toBeUndefined();
        expect(out.totalAwaitingDecision).toBe(1);
        expect(logger.warn).toHaveBeenCalledTimes(1);
        expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining("is unauthorized for user"));
      });

      it("keeps what loaded when one chunk fails", async () => {
        const { client, logger, service } = setup();
        enable(client);
        serveCategories(client, {
          respond: Array.from({ length: 150 }, (_, i) => item({ id: `r${i}`, conversationId: `c${i}` })),
        });
        client.listInvestigations
          .mockResolvedValueOnce({ results: [{ id: "c0", impact: { entities: [{ id: "host:a" }] } }] })
          .mockRejectedValueOnce(new TypeError("socket hang up"));

        const out = await service.listOpenProposals();

        expect(out.proposals).toHaveLength(150);
        expect(out.proposals.find((p) => p.id === "r0")?.entityIds).toEqual(["host:a"]);
        expect(logger.warn).toHaveBeenCalledTimes(1);
      });

      it.each([
        ["no results", {}],
        ["results that aren't a list", { results: 5 }],
        ["results as an object", { results: { c1: {} } }],
        ["no body", undefined],
        ["null rows and malformed entities", { results: [null, { id: "c1", impact: { entities: "host:a" } }, { impact: {} }] }],
      ])("still returns the list, without entityIds, when the lookup answers with %s", async (_case, body) => {
        const { client, service } = setup();
        enable(client);
        serveCategories(client, { respond: [item({ id: "a", conversationId: "c1" })] });
        client.listInvestigations.mockResolvedValue(body as never);

        const out = await service.listOpenProposals();

        expect(out.status.available).toBe(true);
        expect(out.proposals.map((p) => p.id)).toEqual(["a"]);
        expect(out.proposals[0].entityIds).toBeUndefined();
        expect(out.totalAwaitingDecision).toBe(1);
      });
    });
  });

  it("getProposal delegates to the client", async () => {
    const { client, service } = setup();
    client.getProposal.mockResolvedValue(item());

    await service.getProposal({ proposalId: "p1" });

    expect(client.getProposal).toHaveBeenCalledWith("p1");
  });

  describe("getProposalDetail", () => {
    const v1 = item({ id: "v1", rootProposalId: "v1", revision: 1, status: "superseded", supersededBy: "v2", createdAt: "2026-10-01T00:00:00.000Z" });
    const v2 = item({ id: "v2", rootProposalId: "v1", supersedes: "v1", revision: 2, createdAt: "2026-10-02T00:00:00.000Z" });
    const other = item({ id: "other", rootProposalId: "other", revision: 1, status: "succeeded", decision: "approved" });

    it("builds the revision chain and siblings and merges the list-only fields", async () => {
      const { client, service } = setup();
      client.getProposal.mockResolvedValue(v2);
      client.listProposalsByConversation.mockResolvedValue({ proposals: [other, v2, v1], total: 3 });
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getConversation.mockResolvedValue(
        conversation({
          attachments: [
            {
              id: "impact",
              type: "investigation_impact",
              current_version: 2,
              versions: [
                { version: 1, data: { entities: [{ id: "host:old" }] } },
                { version: 2, data: { entities: [{ id: "host:win-01" }, { id: "user:jsmith" }, { name: "no id" }] } },
              ],
            },
          ],
        })
      );

      const out = await runInSpace("sec", () => service.getProposalDetail({ proposalId: "v2" }));

      expect(client.getProposal).toHaveBeenCalledWith("v2");
      expect(client.listProposalsByConversation).toHaveBeenCalledWith("c1", { size: 100, from: 0 });
      expect(out.revisionChain.map((p) => p.id)).toEqual(["v1", "v2"]);
      expect(out.siblings.map((p) => p.id)).toEqual(["other"]);
      expect(out.proposal).toMatchObject({
        id: "v2",
        conversationTitle: "Phishing chain",
        conversationAgentId: "elastic-ai-agent",
        conversationAssignees: ["u1"],
        entityIds: ["host:win-01", "user:jsmith"],
      });
      expect(out.links).toEqual({
        alertZero: `${KIBANA_URL}/s/sec/app/alertzero?selectedConversationId=c1`,
        agentBuilder: `${KIBANA_URL}/s/sec/app/agent_builder/agents/elastic-ai-agent/conversations/c1`,
      });
      expect(out).toMatchObject({ kibanaUrl: KIBANA_URL, spaceId: "sec", canDecide: true });
      expect(out.ruleContext).toBeUndefined();
      expect(client.getRuleById).not.toHaveBeenCalled();
    });

    it.each([
      ["a bare string", "u1", ["u1"]],
      ["absent", undefined, []],
    ])("reads conversation assignees stored as %s", async (_case, assignees, expected) => {
      const { client, service } = setup();
      client.getProposal.mockResolvedValue(v2);
      client.listProposalsByConversation.mockResolvedValue({ proposals: [v2], total: 1 });
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getConversation.mockResolvedValue(conversation({ metadata: { status: "open", assignees } }));

      const out = await service.getProposalDetail({ proposalId: "v2" });

      expect(out.proposal.conversationAssignees).toEqual(expected);
    });

    it("orders a failed attempt before the clone that re-offers it, even when revision and createdAt tie", async () => {
      const { client, service } = setup();
      const failed = item({ id: "failed", rootProposalId: "failed", revision: 1, status: "failed", decision: "approved", supersededBy: "clone" });
      const clone = item({ id: "clone", rootProposalId: "failed", revision: 1, supersedes: "failed", previousExecutionError: "boom" });
      client.getProposal.mockResolvedValue(clone);
      client.listProposalsByConversation.mockResolvedValue({ proposals: [clone, failed], total: 2 });
      client.getCapabilities.mockResolvedValue(CAPS);
      client.getConversation.mockResolvedValue(conversation());

      const out = await service.getProposalDetail({ proposalId: "clone" });

      expect(out.revisionChain.map((p) => p.id)).toEqual(["failed", "clone"]);
    });

    it("includes the proposal in its chain even when the list call fails, and degrades softly", async () => {
      const { client, logger, service } = setup();
      client.getProposal.mockResolvedValue(v2);
      client.listProposalsByConversation.mockRejectedValue(httpError(500, "list down"));
      client.getConversation.mockRejectedValue(httpError(404, "Conversation not found"));
      client.getCapabilities.mockRejectedValue(httpError(500, "caps down"));

      const out = await service.getProposalDetail({ proposalId: "v2" });

      expect(out.revisionChain.map((p) => p.id)).toEqual(["v2"]);
      expect(out.siblings).toEqual([]);
      expect(out.proposal).toEqual(v2);
      expect(out.canDecide).toBe(false);
      expect(out.links.agentBuilder).toBe(`${KIBANA_URL}/app/agent_builder/conversations/c1`);
      expect(logger.warn).toHaveBeenCalled();
    });

    it("paginates conversation proposals up to 300", async () => {
      const { client, service } = setup();
      client.getProposal.mockResolvedValue(v2);
      client.getConversation.mockResolvedValue(conversation());
      client.getCapabilities.mockResolvedValue(CAPS);
      client.listProposalsByConversation.mockImplementation(async (_c, { size, from }) => ({
        proposals: Array.from({ length: size }, (_, i) => item({ id: `s${from + i}`, rootProposalId: `s${from + i}` })),
        total: 1000,
      }));

      const out = await service.getProposalDetail({ proposalId: "v2" });

      expect(client.listProposalsByConversation.mock.calls.map(([, page]) => page.from)).toEqual([0, 100, 200]);
      expect(out.siblings).toHaveLength(300);
    });

    function withAction(actionWorkflowId: string, actionInput: Record<string, unknown>): ProposalWithMetadata {
      return item({ id: "r1", actionWorkflowId, actionInput, category: "configure" });
    }

    function setupRule(p: ProposalWithMetadata) {
      const ctx = setup();
      ctx.client.getProposal.mockResolvedValue(p);
      ctx.client.listProposalsByConversation.mockResolvedValue({ proposals: [], total: 0 });
      ctx.client.getConversation.mockResolvedValue(conversation());
      ctx.client.getCapabilities.mockResolvedValue(CAPS);
      return ctx;
    }

    it.each([
      [ACTION_WORKFLOW_IDS.editRule, { id: "so-1", name: "x" }],
      [ACTION_WORKFLOW_IDS.enableRule, { id: "so-1" }],
      [ACTION_WORKFLOW_IDS.addRuleException, { rule_id: "so-1", entries: [] }],
    ])("loads the current rule by saved-object id for %s", async (actionWorkflowId, actionInput) => {
      const { client, service } = setupRule(withAction(actionWorkflowId, actionInput));
      client.getRuleById.mockResolvedValue({ id: "so-1", name: "Rule" });

      const out = await runInSpace("sec", () => service.getProposalDetail({ proposalId: "r1" }));

      expect(client.getRuleById).toHaveBeenCalledWith("so-1");
      expect(client.getRuleByRuleId).not.toHaveBeenCalled();
      expect(out.ruleContext).toEqual({ current: { id: "so-1", name: "Rule" } });
    });

    it("loads a prebuilt rule by signature id and reports 'Not installed yet' on 404", async () => {
      const p = withAction(ACTION_WORKFLOW_IDS.installPrebuiltRule, { rule_id: "sig-1", version: 3 });
      const { client, service } = setupRule(p);
      client.getRuleByRuleId.mockRejectedValueOnce(httpError(404, 'rule_id: "sig-1" not found'));

      const missing = await service.getProposalDetail({ proposalId: "r1" });
      expect(client.getRuleByRuleId).toHaveBeenCalledWith("sig-1");
      expect(missing.ruleContext).toEqual({ error: "Not installed yet" });

      client.getRuleByRuleId.mockResolvedValueOnce({ rule_id: "sig-1", version: 2 });
      const installed = await service.getProposalDetail({ proposalId: "r1" });
      expect(installed.ruleContext).toEqual({ current: { rule_id: "sig-1", version: 2 } });
    });

    it("reports a rule lookup failure as ruleContext.error with Kibana's message", async () => {
      const { client, service } = setupRule(withAction(ACTION_WORKFLOW_IDS.editRule, { id: "bad" }));
      client.getRuleById.mockRejectedValue(httpError(400, "[request query]: id: Invalid UUID"));

      const out = await service.getProposalDetail({ proposalId: "r1" });

      expect(out.ruleContext).toEqual({ error: "[request query]: id: Invalid UUID" });
    });

    it("reports a missing rule id without calling the rules API", async () => {
      const { client, service } = setupRule(withAction(ACTION_WORKFLOW_IDS.enableRule, {}));

      const out = await service.getProposalDetail({ proposalId: "r1" });

      expect(client.getRuleById).not.toHaveBeenCalled();
      expect(out.ruleContext?.error).toBeTruthy();
    });
  });

  describe("getInvestigation", () => {
    const FULL = "aa3bfbf0690922233db2eedc9d49394d6aeca203abfd47393bebc5d14c2672f7:3f248e5b-80e4-433b-a57b-2ef8d3560315";
    const SHORT_HIT = "c095ee9ebdc61ec87aedbea208995a5fb79be532e8b0740b2c0bf10baa8ecd40";
    const SHORT = `${SHORT_HIT}:3f248e5b-80e4-433b-a57b-2ef8d3560315`;

    it("merges deleted attachments, resolves assignees and enriches alerts", async () => {
      const { client, service } = setup();
      const deleted = attachment("security.alerts", { alertIds: ["gone"] }, { id: "old", active: false });
      const alerts = attachment("security.alerts", { alertIds: [FULL, SHORT] });
      const discovery: ConversationAttachment = {
        id: "ad",
        type: "security.attack_discovery",
        current_version: 2,
        versions: [
          { version: 1, data: { alert_ids: ["stale"] } },
          { version: 2, data: { alert_ids: [FULL, "missing"] } },
        ],
      };
      client.getConversation.mockResolvedValue({
        ...conversation({ attachments: [alerts] }),
        rounds: undefined,
        events: undefined,
      } as unknown as Conversation);
      client.getConversationAttachments.mockResolvedValue({ results: [alerts, discovery, deleted] });
      client.bulkGetUserProfiles.mockResolvedValue([{ uid: "u1", user: { username: "analyst", email: "a@x.io" } }]);
      client.searchAlertsByIds.mockResolvedValue([
        {
          _id: FULL,
          _index: ".internal.alerts-security.alerts-default-000007",
          _source: {
            "kibana.alert.rule.name": "Endpoint Security",
            "kibana.alert.severity": "critical",
            "kibana.alert.risk_score": 99,
            "kibana.alert.reason": "malware",
            "kibana.alert.workflow_status": "open",
            host: { name: "WIN-01" },
            user: { name: ["jsmith"] },
            "@timestamp": "2026-10-08T12:37:48.895Z",
          },
        },
        {
          _id: SHORT_HIT,
          _index: "idx",
          _source: { kibana: { alert: { rule: { name: "Nested" } } }, "host.name": "SRV-02" },
        },
      ]);

      const out = await runInSpace("sec", () => service.getInvestigation({ conversationId: "c1" }));

      expect(client.getConversation).toHaveBeenCalledWith("c1");
      expect(client.getConversationAttachments).toHaveBeenCalledWith("c1");
      expect(out.conversation.attachments.map((a) => a.id)).toEqual([alerts.id, "ad", "old"]);
      expect(out.conversation.attachments[2].active).toBe(false);
      expect(out.conversation.rounds).toEqual([]);
      expect(out.conversation.events).toEqual([]);
      expect(out.assignees).toEqual([{ uid: "u1", username: "analyst", email: "a@x.io" }]);

      const [queried, fields] = client.searchAlertsByIds.mock.calls[0];
      expect([...queried].sort()).toEqual(
        [FULL, FULL.split(":")[0], SHORT, SHORT_HIT, "missing", "gone"].sort()
      );
      expect(fields).toEqual(expect.arrayContaining(["kibana.alert.rule.name", "host.name", "@timestamp"]));

      expect(out.alerts[FULL]).toEqual({
        id: FULL,
        index: ".internal.alerts-security.alerts-default-000007",
        ruleName: "Endpoint Security",
        severity: "critical",
        riskScore: 99,
        host: "WIN-01",
        user: "jsmith",
        timestamp: "2026-10-08T12:37:48.895Z",
        reason: "malware",
        workflowStatus: "open",
      });
      expect(out.alerts[SHORT]).toMatchObject({ id: SHORT, index: "idx", ruleName: "Nested", host: "SRV-02" });
      expect(Object.keys(out.alerts).sort()).toEqual([FULL, SHORT].sort());
      expect(client.searchAlertsByTags).not.toHaveBeenCalled();
      expect(out).not.toHaveProperty("attachmentAlertIds");
      expect(out).not.toHaveProperty("alertsTruncated");
      expect(out).not.toHaveProperty("alertsError");
      expect(out.links).toEqual({
        alertZero: `${KIBANA_URL}/s/sec/app/alertzero?selectedConversationId=c1`,
        agentBuilder: `${KIBANA_URL}/s/sec/app/agent_builder/agents/elastic-ai-agent/conversations/c1`,
      });
    });

    it("falls back to the conversation's attachments and empty alerts when lookups fail", async () => {
      const { client, logger, service } = setup();
      const alerts = attachment("security.alerts", { alertIds: ["a1"] });
      client.getConversation.mockResolvedValue(conversation({ attachments: [alerts], metadata: {} }));
      client.getConversationAttachments.mockRejectedValue(httpError(404, "Not Found"));
      client.searchAlertsByIds.mockRejectedValue(new Error("es down"));

      const out = await service.getInvestigation({ conversationId: "c1" });

      expect(out.conversation.attachments).toEqual([alerts]);
      expect(out.alerts).toEqual({});
      expect(out.alertsError).toBe("The alerts behind this investigation could not be loaded: es down.");
      expect(out.assignees).toEqual([]);
      expect(client.bulkGetUserProfiles).not.toHaveBeenCalled();
      expect(logger.warn).toHaveBeenCalledTimes(2);
    });

    it("caps enrichment at 200 distinct alert ids and skips ES with none", async () => {
      const { client, service } = setup();
      const ids = Array.from({ length: 250 }, (_, i) => `id-${i}`);
      client.getConversation.mockResolvedValue(conversation({ metadata: {} }));
      client.getConversationAttachments.mockResolvedValue({
        results: [attachment("security.alerts", { alertIds: [...ids, ...ids] })],
      });
      client.searchAlertsByIds.mockResolvedValue([]);

      const capped = await service.getInvestigation({ conversationId: "c1" });
      expect(client.searchAlertsByIds.mock.calls[0][0]).toHaveLength(200);
      expect(capped.alertsTruncated).toBe(true);

      client.searchAlertsByIds.mockClear();
      client.getConversationAttachments.mockResolvedValue({ results: [attachment("platform.proposal", { proposalId: "p" })] });
      const out = await service.getInvestigation({ conversationId: "c1" });
      expect(client.searchAlertsByIds).not.toHaveBeenCalled();
      expect(out.alerts).toEqual({});
      expect(out).not.toHaveProperty("alertsTruncated");
    });

    it("reads a single assignee Kibana stored as a bare string", async () => {
      const { client, service } = setup();
      client.getConversation.mockResolvedValue(conversation({ metadata: { status: "open", assignees: "u1" } }));
      client.getConversationAttachments.mockResolvedValue({ results: [] });
      client.bulkGetUserProfiles.mockResolvedValue([{ uid: "u1", user: { username: "analyst" } }]);

      const out = await service.getInvestigation({ conversationId: "c1" });

      expect(client.bulkGetUserProfiles).toHaveBeenCalledWith(["u1"]);
      expect(out.assignees).toEqual([{ uid: "u1", username: "analyst" }]);
    });

    describe("alerts referenced by workflow tag", () => {
      const TAG = "az:triage_investigation:c1";

      function hit(id: string, source: Record<string, unknown> = {}) {
        return { _id: id, _index: "alerts-idx", _source: source };
      }

      function setupInvestigation(attachments: ConversationAttachment[]) {
        const ctx = setup();
        ctx.client.getConversation.mockResolvedValue(conversation({ metadata: {} }));
        ctx.client.getConversationAttachments.mockResolvedValue({ results: attachments });
        ctx.client.searchAlertsByIds.mockResolvedValue([]);
        return ctx;
      }

      it("resolves a tag-only attachment and maps it to the alerts it matched", async () => {
        const tagged = attachment("security.alerts", { tags: [TAG] }, { id: "tagged" });
        const { client, service } = setupInvestigation([tagged]);
        client.searchAlertsByTags.mockResolvedValue({
          hits: [
            hit("t1", { "kibana.alert.rule.name": "Malware", "kibana.alert.severity": "high", host: { name: "WIN-01" } }),
            hit("t2", { "kibana.alert.rule.name": "Ransomware" }),
          ],
          total: 2,
        });

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(client.searchAlertsByIds).not.toHaveBeenCalled();
        expect(client.searchAlertsByTags).toHaveBeenCalledTimes(1);
        const [tags, fields, size] = client.searchAlertsByTags.mock.calls[0];
        expect(tags).toEqual([TAG]);
        expect(fields).toEqual(expect.arrayContaining(["kibana.alert.rule.name", "host.name", "@timestamp"]));
        expect(size).toBe(100);
        expect(out.attachmentAlertIds).toEqual({ tagged: ["t1", "t2"] });
        expect(out.attachmentAlertTotals).toEqual({ tagged: 2 });
        expect(out.alerts).toEqual({
          t1: expect.objectContaining({ id: "t1", index: "alerts-idx", ruleName: "Malware", severity: "high", host: "WIN-01" }),
          t2: expect.objectContaining({ id: "t2", ruleName: "Ransomware" }),
        });
        expect(out).not.toHaveProperty("alertsTruncated");
      });

      it("handles an attachment with both alertIds and tags, plus id-only and inactive ones", async () => {
        const both = attachment("security.alerts", { alertIds: ["listed"], tags: [TAG] }, { id: "both" });
        const idsOnly = attachment("security.alerts", { alertIds: ["plain"] }, { id: "ids-only" });
        const inactive = attachment("security.alerts", { tags: ["old-tag"] }, { id: "inactive", active: false });
        const { client, service } = setupInvestigation([both, idsOnly, inactive]);
        client.searchAlertsByIds.mockResolvedValue([
          hit("listed", { "kibana.alert.rule.name": "By id" }),
          hit("plain", { "kibana.alert.rule.name": "Plain" }),
        ]);
        client.searchAlertsByTags.mockImplementation(async (tags) =>
          tags[0] === TAG
            ? { hits: [hit("listed", { "kibana.alert.rule.name": "By tag" }), hit("extra")], total: 2 }
            : { hits: [hit("old")], total: 1 }
        );

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect([...client.searchAlertsByIds.mock.calls[0][0]].sort()).toEqual(["listed", "plain"]);
        expect(client.searchAlertsByTags.mock.calls.map(([tags]) => tags)).toEqual([[TAG], ["old-tag"]]);
        expect(out.attachmentAlertIds).toEqual({ both: ["listed", "extra"], inactive: ["old"] });
        expect(out.attachmentAlertTotals).toEqual({ both: 2, inactive: 1 });
        expect(out).not.toHaveProperty("alertsError");
        expect(Object.keys(out.alerts).sort()).toEqual(["extra", "listed", "old", "plain"]);
        expect(out.alerts.listed.ruleName).toBe("By id");
        expect(out).not.toHaveProperty("alertsTruncated");
      });

      it("uses the tags of the attachment's current version", async () => {
        const versioned: ConversationAttachment = {
          id: "versioned",
          type: "security.alerts",
          current_version: 2,
          versions: [
            { version: 1, data: { tags: ["stale"] } },
            { version: 2, data: { tags: [TAG, "", 7] } },
          ],
        };
        const { client, service } = setupInvestigation([versioned]);
        client.searchAlertsByTags.mockResolvedValue({ hits: [], total: 0 });

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(client.searchAlertsByTags.mock.calls.map(([tags]) => tags)).toEqual([[TAG]]);
        expect(out.attachmentAlertIds).toEqual({ versioned: [] });
        expect(out.attachmentAlertTotals).toEqual({ versioned: 0 });
        expect(out.alerts).toEqual({});
        expect(out).not.toHaveProperty("alertsTruncated");
      });

      it("reports the total and flags alertsTruncated when a tag matches more alerts than were loaded", async () => {
        const { client, service } = setupInvestigation([attachment("security.alerts", { tags: [TAG] }, { id: "tagged" })]);
        client.searchAlertsByTags.mockResolvedValue({
          hits: Array.from({ length: 100 }, (_, i) => hit(`t${i}`)),
          total: 412,
        });

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(out.attachmentAlertIds?.tagged).toHaveLength(100);
        expect(out.attachmentAlertTotals).toEqual({ tagged: 412 });
        expect(Object.keys(out.alerts)).toHaveLength(100);
        expect(out.alertsTruncated).toBe(true);
      });

      it("shares the 200-alert budget between listed and tagged alerts, still reporting totals once it is spent", async () => {
        const listed = Array.from({ length: 150 }, (_, i) => `id-${i}`);
        const { client, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: listed }, { id: "listed" }),
          attachment("security.alerts", { tags: ["first"] }, { id: "first" }),
          attachment("security.alerts", { tags: ["second"] }, { id: "second" }),
        ]);
        client.searchAlertsByIds.mockResolvedValue(listed.map((id) => hit(id)));
        client.searchAlertsByTags.mockImplementation(async (tags, _fields, size) => ({
          hits: Array.from({ length: size }, (_, i) => hit(`${tags[0]}-${i}`)),
          total: 60,
        }));

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(Object.keys(out.alerts)).toHaveLength(200);
        expect(out.attachmentAlertIds?.first).toHaveLength(50);
        expect(out.attachmentAlertIds?.second).toEqual([]);
        expect(out.attachmentAlertTotals).toEqual({ first: 60, second: 60 });
        for (const id of [...(out.attachmentAlertIds?.first ?? []), ...(out.attachmentAlertIds?.second ?? [])]) {
          expect(out.alerts).toHaveProperty([id]);
        }
        expect(out.alertsTruncated).toBe(true);
      });

      it("reports a total, not 'no alerts', for a tag when the listed alerts already spent the budget", async () => {
        const listed = Array.from({ length: 200 }, (_, i) => `id-${i}`);
        const { client, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: listed, tags: [TAG] }, { id: "both" }),
        ]);
        client.searchAlertsByIds.mockResolvedValue(listed.map((id) => hit(id)));
        client.searchAlertsByTags.mockImplementation(async (_tags, _fields, size) => ({
          hits: Array.from({ length: size }, (_, i) => hit(`t${i}`)),
          total: 37,
        }));

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(Object.keys(out.alerts)).toHaveLength(200);
        expect(out.attachmentAlertIds).toEqual({ both: [] });
        expect(out.attachmentAlertTotals).toEqual({ both: 37 });
        expect(out.alertsTruncated).toBe(true);
      });

      it("searches once for attachments that share a tag set, whatever the order of the tags", async () => {
        const { client, service } = setupInvestigation([
          attachment("security.alerts", { tags: ["a", "b"] }, { id: "first" }),
          attachment("security.alerts", { tags: ["b", "a", "a"] }, { id: "second" }),
          attachment("security.alerts", { tags: ["a"] }, { id: "third" }),
        ]);
        client.searchAlertsByTags.mockImplementation(async (tags) =>
          tags.length === 2 ? { hits: [hit("ab-1"), hit("ab-2")], total: 2 } : { hits: [hit("a-1")], total: 1 }
        );

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(client.searchAlertsByTags.mock.calls.map(([tags]) => tags)).toEqual([["a", "b"], ["a"]]);
        expect(out.attachmentAlertIds).toEqual({ first: ["ab-1", "ab-2"], second: ["ab-1", "ab-2"], third: ["a-1"] });
        expect(out.attachmentAlertTotals).toEqual({ first: 2, second: 2, third: 1 });
        expect(out).not.toHaveProperty("alertsTruncated");
      });

      it("searches at most 10 distinct tag sets, leaving the rest unresolved and flagged", async () => {
        const { client, service } = setupInvestigation(
          Array.from({ length: 12 }, (_, i) => attachment("security.alerts", { tags: [`tag-${i}`] }, { id: `att-${i}` }))
        );
        client.searchAlertsByTags.mockImplementation(async (tags) => ({ hits: [hit(`alert-${tags[0]}`)], total: 1 }));

        const out = await service.getInvestigation({ conversationId: "c1" });

        const resolved = Array.from({ length: 10 }, (_, i) => `att-${i}`);
        expect(client.searchAlertsByTags).toHaveBeenCalledTimes(10);
        expect(Object.keys(out.attachmentAlertIds ?? {})).toEqual(resolved);
        expect(Object.keys(out.attachmentAlertTotals ?? {})).toEqual(resolved);
        expect(out.attachmentAlertIds?.["att-9"]).toEqual(["alert-tag-9"]);
        expect(Object.keys(out.alerts)).toHaveLength(10);
        expect(out.alertsTruncated).toBe(true);
      });

      it("runs the tag searches concurrently", async () => {
        const { client, service } = setupInvestigation(
          Array.from({ length: 4 }, (_, i) => attachment("security.alerts", { tags: [`tag-${i}`] }, { id: `att-${i}` }))
        );
        let inFlight = 0;
        let peak = 0;
        client.searchAlertsByTags.mockImplementation(async () => {
          peak = Math.max(peak, ++inFlight);
          await new Promise((resolve) => setTimeout(resolve, 0));
          inFlight--;
          return { hits: [], total: 0 };
        });

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(peak).toBe(4);
        expect(Object.keys(out.attachmentAlertIds ?? {})).toHaveLength(4);
      });

      it("keeps the alerts listed by id when a tag search fails", async () => {
        const { client, logger, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: ["listed"], tags: [TAG] }, { id: "both" }),
        ]);
        client.searchAlertsByIds.mockResolvedValue([hit("listed")]);
        client.searchAlertsByTags.mockRejectedValue(new Error("es down"));

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(Object.keys(out.alerts)).toEqual(["listed"]);
        expect(out).not.toHaveProperty("attachmentAlertIds");
        expect(out).not.toHaveProperty("attachmentAlertTotals");
        expect(out).not.toHaveProperty("alertsTruncated");
        expect(out.alertsError).toBe("The alerts behind this investigation could not be loaded: es down.");
        expect(logger.warn).toHaveBeenCalledTimes(1);
        expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining("es down"));
      });

      it("resolves the tag sets whose search succeeded when another one fails", async () => {
        const { client, logger, service } = setupInvestigation([
          attachment("security.alerts", { tags: ["broken"] }, { id: "broken" }),
          attachment("security.alerts", { tags: ["fine"] }, { id: "fine" }),
        ]);
        client.searchAlertsByTags.mockImplementation(async (tags) => {
          if (tags[0] === "broken") throw new Error("shard failure");
          return { hits: [hit("f1")], total: 1 };
        });

        const out = await service.getInvestigation({ conversationId: "c1" });

        // The failed attachment has no entry, so it reads as "not loaded" rather than "no alerts".
        expect(out.attachmentAlertIds).toEqual({ fine: ["f1"] });
        expect(out.attachmentAlertTotals).toEqual({ fine: 1 });
        expect(out.attachmentAlertIds).not.toHaveProperty("broken");
        expect(out.attachmentAlertTotals).not.toHaveProperty("broken");
        expect(out.alertsError).toBe("The alerts behind this investigation could not be loaded: shard failure.");
        expect(Object.keys(out.alerts)).toEqual(["f1"]);
        expect(logger.warn).toHaveBeenCalledTimes(1);
        expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining("shard failure"));
      });

      it("still loads tagged alerts when the lookup by id fails", async () => {
        const { client, logger, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: ["listed"], tags: [TAG] }, { id: "both" }),
        ]);
        client.searchAlertsByIds.mockRejectedValue(new Error("ids down"));
        client.searchAlertsByTags.mockResolvedValue({ hits: [hit("t1")], total: 1 });

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(Object.keys(out.alerts)).toEqual(["t1"]);
        expect(out.attachmentAlertIds).toEqual({ both: ["t1"] });
        expect(out.alertsError).toBe("The alerts behind this investigation could not be loaded: ids down.");
        expect(logger.warn).toHaveBeenCalledTimes(1);
      });
    });

    describe("alerts that could not be loaded", () => {
      /** Elasticsearch failures as the transport reports them (`create-es-client.ts`). */
      function esError(status: number | "network", body: unknown): Error {
        return new Error(`Elasticsearch [local] ${status}: ${typeof body === "string" ? body : JSON.stringify(body)}`);
      }
      // What Elasticsearch answered live to a key with no index privileges.
      const UNAUTHORIZED_REASON =
        "action [indices:data/read/search] is unauthorized for API key id [AeFePKIBPoxoMFoiX4BQ] of user [elastic], " +
        "this action is granted by the index privileges [read,all]";
      const FORBIDDEN = esError(403, {
        error: {
          root_cause: [{ type: "security_exception", reason: UNAUTHORIZED_REASON }],
          type: "security_exception",
          reason: UNAUTHORIZED_REASON,
        },
        status: 403,
      });
      const NO_READ_PRIVILEGE = (spaceId: string): string =>
        `The API key can't read the alerts index for space "${spaceId}" (.alerts-security.alerts-${spaceId}), ` +
        "so the alerts behind this investigation were not loaded. Grant it the read index privilege on that index.";

      function setupInvestigation(attachments: ConversationAttachment[]) {
        const ctx = setup();
        ctx.client.getConversation.mockResolvedValue(conversation({ metadata: {} }));
        ctx.client.getConversationAttachments.mockResolvedValue({ results: attachments });
        ctx.client.searchAlertsByIds.mockResolvedValue([]);
        ctx.client.searchAlertsByTags.mockResolvedValue({ hits: [], total: 0 });
        return ctx;
      }

      it("returns the investigation with no alerts and names the index and privilege when the key can't read alerts", async () => {
        const listed = attachment("security.alerts", { alertIds: ["a1", "a2", "a3", "a4"] });
        const { client, service } = setupInvestigation([listed]);
        client.searchAlertsByIds.mockRejectedValue(FORBIDDEN);

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.conversation.id).toBe("c1");
        expect(out.conversation.attachments).toEqual([listed]);
        expect(out.alerts).toEqual({});
        expect(out.alertsError).toBe(NO_READ_PRIVILEGE("soc"));
        expect(out).not.toHaveProperty("alertsTruncated");
      });

      it("names the default space's index outside a tool call", async () => {
        const { client, service } = setupInvestigation([attachment("security.alerts", { alertIds: ["a1"] })]);
        client.searchAlertsByIds.mockRejectedValue(FORBIDDEN);

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(out.alertsError).toBe(NO_READ_PRIVILEGE("default"));
      });

      it.each([
        ["a 403 without an Elasticsearch error body", esError(403, "Forbidden")],
        ["a security_exception reported with another status", esError(500, { error: { type: "security_exception", reason: "x" } })],
        ["a 403 from Kibana", httpError(403, "Forbidden")],
      ])("treats %s as a missing privilege", async (_case, error) => {
        const { client, service } = setupInvestigation([attachment("security.alerts", { alertIds: ["a1"] })]);
        client.searchAlertsByIds.mockRejectedValue(error);

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.alertsError).toBe(NO_READ_PRIVILEGE("soc"));
      });

      it.each([
        [
          "Elasticsearch's reason for an error response",
          esError(503, { error: { type: "search_phase_execution_exception", reason: "all shards failed" }, status: 503 }),
          "The alerts behind this investigation could not be loaded: Elasticsearch answered 503 (all shards failed).",
        ],
        [
          "a rejected API key, which is not a missing index privilege",
          esError(401, { error: { type: "security_exception", reason: "unable to authenticate with provided credentials" } }),
          "The alerts behind this investigation could not be loaded: Elasticsearch answered 401 (unable to authenticate with provided credentials).",
        ],
        [
          "a plain-text error response",
          esError(502, "Bad Gateway"),
          "The alerts behind this investigation could not be loaded: Elasticsearch answered 502 (Bad Gateway).",
        ],
        [
          "a network failure",
          esError("network", "connect ECONNREFUSED 127.0.0.1:9200"),
          "The alerts behind this investigation could not be loaded: Elasticsearch couldn't be reached (connect ECONNREFUSED 127.0.0.1:9200).",
        ],
        [
          "a refused connection, which reports no cause, without empty parentheses",
          esError("network", '""'),
          "The alerts behind this investigation could not be loaded: Elasticsearch couldn't be reached.",
        ],
        [
          "a network failure whose cause is blank",
          esError("network", '"  "'),
          "The alerts behind this investigation could not be loaded: Elasticsearch couldn't be reached.",
        ],
        [
          "an error response with nothing in it",
          esError(500, {}),
          "The alerts behind this investigation could not be loaded: Elasticsearch answered 500.",
        ],
        [
          "an error with no message at all",
          new Error(""),
          "The alerts behind this investigation could not be loaded: unknown error.",
        ],
        [
          "any other error's message, without doubling its full stop",
          new TypeError("Cannot read properties of undefined."),
          "The alerts behind this investigation could not be loaded: Cannot read properties of undefined.",
        ],
      ])("gives a generic message with %s", async (_case, error, expected) => {
        const { client, service } = setupInvestigation([attachment("security.alerts", { alertIds: ["a1"] })]);
        client.searchAlertsByIds.mockRejectedValue(error);

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.alerts).toEqual({});
        expect(out.alertsError).toBe(expected);
      });

      it("keeps a very long error readable", async () => {
        const { client, service } = setupInvestigation([attachment("security.alerts", { alertIds: ["a1"] })]);
        client.searchAlertsByIds.mockRejectedValue(new Error("x".repeat(5_000)));

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(out.alertsError?.length).toBeLessThan(400);
        expect(out.alertsError).toMatch(/^The alerts behind this investigation could not be loaded: x+…\.$/);
      });

      it("gives a tag-referenced attachment no entry at all when its search is refused", async () => {
        const { client, service } = setupInvestigation([
          attachment("security.alerts", { tags: ["az:triage_investigation:c1"] }, { id: "tagged" }),
        ]);
        client.searchAlertsByTags.mockRejectedValue(FORBIDDEN);

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.alerts).toEqual({});
        // No empty id list and no total of 0: either would say "this attachment has no alerts".
        expect(out).not.toHaveProperty("attachmentAlertIds");
        expect(out).not.toHaveProperty("attachmentAlertTotals");
        expect(out.alertsError).toBe(NO_READ_PRIVILEGE("soc"));
      });

      it("reports the missing privilege, once, when lookups failed for different reasons", async () => {
        const { client, logger, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: ["a1"], tags: ["first"] }, { id: "first" }),
          attachment("security.alerts", { tags: ["second"] }, { id: "second" }),
        ]);
        client.searchAlertsByIds.mockRejectedValue(new Error("es down"));
        client.searchAlertsByTags.mockImplementation(async (tags) => {
          if (tags[0] === "first") throw esError(503, { error: { reason: "all shards failed" } });
          throw FORBIDDEN;
        });

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.alertsError).toBe(NO_READ_PRIVILEGE("soc"));
        expect(logger.warn).toHaveBeenCalledTimes(3);
      });

      it("sets no alertsError when every lookup succeeded, even with no alert found", async () => {
        const { service } = setupInvestigation([
          attachment("security.alerts", { alertIds: ["gone"], tags: ["az:triage_investigation:c1"] }, { id: "both" }),
        ]);

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(out.alerts).toEqual({});
        expect(out.attachmentAlertIds).toEqual({ both: [] });
        expect(out.attachmentAlertTotals).toEqual({ both: 0 });
        expect(out).not.toHaveProperty("alertsError");
      });

      it("sets no alertsError when the investigation references no alerts", async () => {
        const { client, service } = setupInvestigation([attachment("platform.proposal", { proposalId: "p" })]);
        client.searchAlertsByIds.mockRejectedValue(FORBIDDEN);

        const out = await service.getInvestigation({ conversationId: "c1" });

        expect(client.searchAlertsByIds).not.toHaveBeenCalled();
        expect(out).not.toHaveProperty("alertsError");
      });

      it("doesn't check privileges when a lookup already failed with a 403", async () => {
        const { client, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: ["a1"], tags: ["az:triage_investigation:c1"] }, { id: "both" }),
        ]);
        client.searchAlertsByIds.mockRejectedValue(FORBIDDEN);
        client.canReadAlertsIndex.mockResolvedValue(false);

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.alertsError).toBe(NO_READ_PRIVILEGE("soc"));
        expect(client.canReadAlertsIndex).not.toHaveBeenCalled();
        // The refusal already says the key can't read alerts, so "0 alerts carry this tag" isn't claimed.
        expect(out).not.toHaveProperty("attachmentAlertIds");
        expect(out).not.toHaveProperty("attachmentAlertTotals");
      });

      it("doesn't check privileges, and keeps a tag's zero, when a lookup failed for another reason", async () => {
        const { client, service } = setupInvestigation([
          attachment("security.alerts", { alertIds: ["a1"], tags: ["az:triage_investigation:c1"] }, { id: "both" }),
        ]);
        client.searchAlertsByIds.mockRejectedValue(new Error("es down"));
        client.canReadAlertsIndex.mockResolvedValue(false);

        const out = await runInSpace("soc", () => service.getInvestigation({ conversationId: "c1" }));

        expect(out.alertsError).toBe("The alerts behind this investigation could not be loaded: es down.");
        expect(client.canReadAlertsIndex).not.toHaveBeenCalled();
        expect(out.attachmentAlertTotals).toEqual({ both: 0 });
      });

      describe("when Elasticsearch answers 'no hits' for an index the key can't read", () => {
        const TAG = "az:triage_investigation:c1";
        const hit = (id: string) => ({ _id: id, _index: "alerts-idx", _source: {} });

        it("says the alerts were not loaded when listed alerts aren't found and the key lacks read", async () => {
          const listed = attachment("security.alerts", { alertIds: ["a1", "a2"] });
          const { client, service } = setupInvestigation([listed]);
          client.canReadAlertsIndex.mockResolvedValue(false);

          const out = await runInSpace("hr-apac", () => service.getInvestigation({ conversationId: "c1" }));

          expect(out.conversation.attachments).toEqual([listed]);
          expect(out.alerts).toEqual({});
          expect(out.alertsError).toBe(NO_READ_PRIVILEGE("hr-apac"));
          expect(client.canReadAlertsIndex).toHaveBeenCalledTimes(1);
          expect(client.canReadAlertsIndex).toHaveBeenCalledWith();
        });

        it("drops a tag attachment's empty list and zero total when the key lacks read", async () => {
          const { client, service } = setupInvestigation([attachment("security.alerts", { tags: [TAG] }, { id: "tagged" })]);
          client.canReadAlertsIndex.mockResolvedValue(false);

          const out = await runInSpace("hr-apac", () => service.getInvestigation({ conversationId: "c1" }));

          expect(out.alerts).toEqual({});
          // Neither "no alerts" nor "0 alerts": the attachment reads as not loaded.
          expect(out).not.toHaveProperty("attachmentAlertIds");
          expect(out).not.toHaveProperty("attachmentAlertTotals");
          expect(out.alertsError).toBe(NO_READ_PRIVILEGE("hr-apac"));
        });

        it("keeps what did load, and checks once, when several lookups came back short", async () => {
          const { client, service } = setupInvestigation([
            attachment("security.alerts", { alertIds: ["found", "missing"], tags: ["empty"] }, { id: "empty" }),
            attachment("security.alerts", { tags: ["other-empty"] }, { id: "other-empty" }),
            attachment("security.alerts", { tags: ["matched"] }, { id: "matched" }),
          ]);
          client.searchAlertsByIds.mockResolvedValue([hit("found")]);
          client.searchAlertsByTags.mockImplementation(async (tags) =>
            tags[0] === "matched" ? { hits: [hit("m1")], total: 3 } : { hits: [], total: 0 }
          );
          client.canReadAlertsIndex.mockResolvedValue(false);

          const out = await runInSpace("hr-apac", () => service.getInvestigation({ conversationId: "c1" }));

          expect(Object.keys(out.alerts).sort()).toEqual(["found", "m1"]);
          expect(out.attachmentAlertIds).toEqual({ matched: ["m1"] });
          expect(out.attachmentAlertTotals).toEqual({ matched: 3 });
          expect(out.alertsError).toBe(NO_READ_PRIVILEGE("hr-apac"));
          expect(client.canReadAlertsIndex).toHaveBeenCalledTimes(1);
        });

        it("leaves a genuine zero alone when the key has read", async () => {
          const { client, service } = setupInvestigation([
            attachment("security.alerts", { alertIds: ["deleted"], tags: [TAG] }, { id: "both" }),
          ]);
          client.canReadAlertsIndex.mockResolvedValue(true);

          const out = await runInSpace("hr-apac", () => service.getInvestigation({ conversationId: "c1" }));

          expect(client.canReadAlertsIndex).toHaveBeenCalledTimes(1);
          expect(out.alerts).toEqual({});
          expect(out.attachmentAlertIds).toEqual({ both: [] });
          expect(out.attachmentAlertTotals).toEqual({ both: 0 });
          expect(out).not.toHaveProperty("alertsError");
        });

        it.each([
          ["fails", () => Promise.reject(esError(403, { error: { type: "security_exception", reason: "no" } }))],
          ["can't reach Elasticsearch", () => Promise.reject(esError("network", '""'))],
          ["gives no usable answer", () => Promise.resolve(undefined)],
        ])("asserts nothing and changes nothing when the privilege check %s", async (_case, answer) => {
          const { client, logger, service } = setupInvestigation([
            attachment("security.alerts", { alertIds: ["a1"], tags: [TAG] }, { id: "both" }),
          ]);
          client.canReadAlertsIndex.mockImplementation(answer);

          const out = await runInSpace("hr-apac", () => service.getInvestigation({ conversationId: "c1" }));

          expect(out.alerts).toEqual({});
          expect(out.attachmentAlertIds).toEqual({ both: [] });
          expect(out.attachmentAlertTotals).toEqual({ both: 0 });
          expect(out).not.toHaveProperty("alertsError");
          expect(logger.warn).toHaveBeenCalledTimes(1);
          expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining(".alerts-security.alerts-hr-apac"));
        });

        it("doesn't check privileges when every listed alert was found and every tag matched", async () => {
          const { client, service } = setupInvestigation([
            attachment("security.alerts", { alertIds: ["a1"], tags: [TAG] }, { id: "both" }),
          ]);
          client.searchAlertsByIds.mockResolvedValue([hit("a1")]);
          client.searchAlertsByTags.mockResolvedValue({ hits: [hit("t1")], total: 1 });
          client.canReadAlertsIndex.mockResolvedValue(false);

          const out = await service.getInvestigation({ conversationId: "c1" });

          expect(client.canReadAlertsIndex).not.toHaveBeenCalled();
          expect(Object.keys(out.alerts).sort()).toEqual(["a1", "t1"]);
          expect(out).not.toHaveProperty("alertsError");
        });

        it("doesn't check privileges when the alert budget, not the index, left a tag attachment's list empty", async () => {
          const listed = Array.from({ length: 200 }, (_, i) => `id-${i}`);
          const { client, service } = setupInvestigation([
            attachment("security.alerts", { alertIds: listed, tags: [TAG] }, { id: "both" }),
          ]);
          client.searchAlertsByIds.mockResolvedValue(listed.map(hit));
          client.searchAlertsByTags.mockResolvedValue({ hits: [], total: 37 });

          const out = await service.getInvestigation({ conversationId: "c1" });

          expect(client.canReadAlertsIndex).not.toHaveBeenCalled();
          expect(out.attachmentAlertIds).toEqual({ both: [] });
          expect(out.attachmentAlertTotals).toEqual({ both: 37 });
        });

        it("doesn't check privileges for an investigation that references no alerts", async () => {
          const { client, service } = setupInvestigation([attachment("platform.proposal", { proposalId: "p" })]);

          await service.getInvestigation({ conversationId: "c1" });

          expect(client.canReadAlertsIndex).not.toHaveBeenCalled();
        });
      });
    });

    it("throws when the conversation can't be loaded", async () => {
      const { client, service } = setup();
      client.getConversation.mockRejectedValue(httpError(404, "Conversation c1 not found"));
      client.getConversationAttachments.mockResolvedValue({ results: [] });

      await expect(service.getInvestigation({ conversationId: "c1" })).rejects.toBeInstanceOf(KibanaHttpError);
    });
  });

  describe("approveProposal", () => {
    it("sends the stored actionInput by default and polls until the decision is recorded", async () => {
      const { client, sleep, service } = setup();
      const stored = item({ actionInput: { endpoint_ids: ["e1", "e2"] } });
      client.getProposal
        .mockResolvedValueOnce(stored)
        .mockResolvedValueOnce(stored)
        .mockResolvedValueOnce({ ...stored, decision: "approved", status: "executing" });
      client.approveProposal.mockResolvedValue(stored);

      const out = await runInSpace("sec", () => service.approveProposal({ proposalId: "p1", rationale: "confirmed" }));

      expect(client.approveProposal).toHaveBeenCalledWith("p1", {
        actionInput: { endpoint_ids: ["e1", "e2"] },
        rationale: "confirmed",
      });
      expect(out).toEqual({
        ok: true,
        decisionRecorded: true,
        proposal: { ...stored, decision: "approved", status: "executing" },
      });
      expect(sleep).toHaveBeenCalledTimes(1);
      expect(sleep).toHaveBeenCalledWith(1_000);
    });

    it("uses a caller-supplied actionInput without re-reading the proposal first", async () => {
      const { client, service } = setup();
      client.approveProposal.mockResolvedValue(item());
      client.getProposal.mockResolvedValue(item({ decision: "approved" }));

      const out = await service.approveProposal({ proposalId: "p1", actionInput: { endpoint_ids: ["e9"] } });

      expect(client.approveProposal).toHaveBeenCalledWith("p1", { actionInput: { endpoint_ids: ["e9"] } });
      expect(client.getProposal).toHaveBeenCalledTimes(1);
      expect(out.decisionRecorded).toBe(true);
    });

    it("returns decisionRecorded false with the last read after the poll budget runs out", async () => {
      const { client, sleep, service } = setup();
      client.approveProposal.mockResolvedValue(item());
      client.getProposal
        .mockResolvedValueOnce(item())
        .mockResolvedValueOnce(item({ title: "read 1" }))
        .mockRejectedValueOnce(httpError(500, "flaky"))
        .mockResolvedValueOnce(item({ title: "read 3" }));

      const out = await service.approveProposal({ proposalId: "p1" });

      expect(out).toEqual({ ok: true, decisionRecorded: false, proposal: item({ title: "read 3" }) });
      expect(client.getProposal).toHaveBeenCalledTimes(4);
      expect(sleep).toHaveBeenCalledTimes(2);
    });

    it("maps a 409 to ok:false with Kibana's message and does not poll", async () => {
      const { client, service } = setup();
      client.approveProposal.mockRejectedValue(httpError(409, "actionInput no longer matches the proposal"));

      const out = await service.approveProposal({ proposalId: "p1", actionInput: { a: 1 } });

      expect(out).toEqual({
        ok: false,
        decisionRecorded: false,
        error: "actionInput no longer matches the proposal",
        httpStatus: 409,
      });
      expect(client.getProposal).not.toHaveBeenCalled();
    });

    it.each([
      "Proposal [p1] passed its decision deadline",
      "Proposal [p1] is already being decided: its gate has no unclaimed step waiting",
      "Proposal [p1] can no longer be decided: its gate workflow was cancelled",
    ])("passes Kibana's 409 %j through with httpStatus 409", async (message) => {
      const { client, sleep, service } = setup();
      client.getProposal.mockResolvedValue(item());
      client.approveProposal.mockRejectedValue(httpError(409, message));

      const out = await service.approveProposal({ proposalId: "p1" });

      expect(out).toEqual({ ok: false, decisionRecorded: false, error: message, httpStatus: 409 });
      expect(client.getProposal).toHaveBeenCalledTimes(1);
      expect(sleep).not.toHaveBeenCalled();
    });

    it("returns a decision carried by the approve response without polling", async () => {
      const { client, sleep, service } = setup();
      const decided = item({ gate: "none", decision: "approved", status: "executing", decisionMode: "manual" });
      client.approveProposal.mockResolvedValue(decided);

      const out = await service.approveProposal({ proposalId: "p1", actionInput: { endpoint_ids: ["e1"] } });

      expect(out).toEqual({ ok: true, decisionRecorded: true, proposal: decided });
      expect(client.getProposal).not.toHaveBeenCalled();
      expect(sleep).not.toHaveBeenCalled();
    });

    it("still polls when the approve response has no decision or no body", async () => {
      const { client, service } = setup();
      client.approveProposal.mockResolvedValueOnce(item({ gate: "none" })).mockResolvedValueOnce(undefined as never);
      client.getProposal.mockResolvedValue(item({ decision: "approved", status: "succeeded" }));

      for (let i = 0; i < 2; i++) {
        const out = await service.approveProposal({ proposalId: "p1", actionInput: {} });
        expect(out).toMatchObject({ ok: true, decisionRecorded: true, proposal: { status: "succeeded" } });
      }
      expect(client.getProposal).toHaveBeenCalledTimes(2);
    });

    describe("read-back window", () => {
      const pending = item({ gate: "workflow" });
      const decided = item({ gate: "workflow", decision: "approved", status: "executing" });

      beforeEach(() => {
        vi.useFakeTimers();
      });
      afterEach(() => {
        vi.useRealTimers();
      });

      /** Runs a decide call to completion on the fake clock; `ms` is when it returned. */
      async function timed<T>(call: () => Promise<T>): Promise<{ out: T; ms: number }> {
        const start = Date.now();
        const [result] = await Promise.all([
          call().then((out) => ({ out, ms: Date.now() - start })),
          vi.advanceTimersByTimeAsync(120_000),
        ]);
        return result;
      }

      /** Kibana records the decision `ms` after the decide route answered. */
      function recordAfter(client: MockedClient, ms: number): void {
        const released = Date.now();
        client.getProposal.mockImplementation(async () => (Date.now() - released >= ms ? decided : pending));
      }

      it.each([3_200, 6_800, 12_000, 19_000])(
        "reports a decision Kibana records %i ms after the gate release, as soon as it shows",
        async (delay) => {
          const { client, service } = setupWithProductionTiming();
          client.approveProposal.mockResolvedValue(pending);
          recordAfter(client, delay);

          const { out, ms } = await timed(() => service.approveProposal({ proposalId: "p1", actionInput: {} }));

          expect(out).toEqual({ ok: true, decisionRecorded: true, proposal: decided });
          expect(ms).toBeGreaterThanOrEqual(delay);
          expect(ms).toBeLessThan(delay + 1_000);
          // Nothing is read once the decision was seen.
          const reads = client.getProposal.mock.calls.length;
          await vi.advanceTimersByTimeAsync(60_000);
          expect(client.getProposal).toHaveBeenCalledTimes(reads);
        }
      );

      it("gives a declined proposal the same window", async () => {
        const { client, service } = setupWithProductionTiming();
        const dismissed = item({ decision: "dismissed", status: "no_action", dismissReason: "duplicate" });
        client.dismissProposal.mockResolvedValue(pending);
        const released = Date.now();
        client.getProposal.mockImplementation(async () => (Date.now() - released >= 6_800 ? dismissed : pending));

        const { out, ms } = await timed(() => service.dismissProposal({ proposalId: "p1", dismissReason: "duplicate" }));

        expect(out).toEqual({ ok: true, decisionRecorded: true, proposal: dismissed });
        expect(ms).toBeLessThan(7_800);
      });

      it("reports 'not recorded yet' only after about 20 s without a decision", async () => {
        const { client, service } = setupWithProductionTiming();
        client.approveProposal.mockResolvedValue(pending);
        client.getProposal.mockResolvedValue(pending);

        const { out, ms } = await timed(() => service.approveProposal({ proposalId: "p1", actionInput: {} }));

        expect(out).toEqual({ ok: true, decisionRecorded: false, proposal: pending });
        expect(ms).toBeGreaterThan(19_000);
        expect(ms).toBeLessThanOrEqual(20_000);
      });

      it("doesn't let a slow Kibana stretch the window far past 20 s", async () => {
        const { client, service } = setupWithProductionTiming();
        client.approveProposal.mockResolvedValue(pending);
        client.getProposal.mockImplementation(async () => {
          await new Promise((resolve) => setTimeout(resolve, 5_000));
          return pending;
        });

        const { out, ms } = await timed(() => service.approveProposal({ proposalId: "p1", actionInput: {} }));

        expect(out).toMatchObject({ ok: true, decisionRecorded: false });
        expect(ms).toBeLessThanOrEqual(20_000);
      });

      describe("a Kibana that stops answering", () => {
        const never = <T,>(): Promise<T> => new Promise<T>(() => {});
        const after = <T,>(ms: number, value: T): Promise<T> =>
          new Promise((resolve) => setTimeout(() => resolve(value), ms));

        /** Each read-back's start and the timeout it was given, relative to `origin`. */
        function recordReads(client: MockedClient, origin: number): { at: number; timeoutMs: number | undefined }[] {
          const reads: { at: number; timeoutMs: number | undefined }[] = [];
          client.getProposal.mockImplementation((_id, options) => {
            reads.push({ at: Date.now() - origin, timeoutMs: options?.timeoutMs });
            return never();
          });
          return reads;
        }

        it("gives up on the read-back when the window closes, though no read ever returns", async () => {
          const { client, service } = setupWithProductionTiming();
          client.approveProposal.mockResolvedValue(pending);
          const reads = recordReads(client, Date.now());

          const { out, ms } = await timed(() => service.approveProposal({ proposalId: "p1", actionInput: {} }));

          expect(out).toEqual({ ok: true, decisionRecorded: false });
          expect(ms).toBeLessThanOrEqual(20_000);
          expect(reads.length).toBeGreaterThan(1);
          for (const { at, timeoutMs } of reads) {
            expect(timeoutMs).toBeGreaterThan(0);
            expect(timeoutMs).toBeLessThanOrEqual(5_000);
            // No request is given longer than what is left of the window.
            expect(at + (timeoutMs ?? Infinity)).toBeLessThanOrEqual(20_000);
          }
        });

        it("still sees a decision after reads that hung", async () => {
          const { client, service } = setupWithProductionTiming();
          client.dismissProposal.mockResolvedValue(pending);
          const dismissed = item({ decision: "dismissed", status: "no_action", dismissReason: "duplicate" });
          client.getProposal.mockImplementationOnce(() => never()).mockResolvedValue(dismissed);

          const { out, ms } = await timed(() => service.dismissProposal({ proposalId: "p1", dismissReason: "duplicate" }));

          expect(out).toEqual({ ok: true, decisionRecorded: true, proposal: dismissed });
          expect(ms).toBeLessThanOrEqual(6_000);
        });

        it("doesn't send the approval, and says so, when the stored input can't be read within 10 s", async () => {
          const { client, service } = setupWithProductionTiming();
          client.getProposal.mockImplementation(() => never());

          const { out, ms } = await timed(() => service.approveProposal({ proposalId: "p1" }));

          expect(out).toEqual({
            ok: false,
            decisionRecorded: false,
            error: "Kibana didn't answer within 10 s when reading the proposal, so the approval was not sent.",
          });
          expect(ms).toBe(10_000);
          expect(client.getProposal).toHaveBeenCalledWith("p1", { timeoutMs: 10_000 });
          expect(client.approveProposal).not.toHaveBeenCalled();
        });

        it("keeps an approval under 60 s at its slowest: a slow pre-read, a slow decide request, then silence", async () => {
          const { client, service } = setupWithProductionTiming();
          const start = Date.now();
          client.getProposal.mockImplementationOnce(() => after(9_900, pending));
          client.approveProposal.mockImplementation(() => after(29_900, pending));
          const reads = recordReads(client, start);

          const { out, ms } = await timed(() => service.approveProposal({ proposalId: "p1" }));

          expect(out).toEqual({ ok: true, decisionRecorded: false });
          expect(ms).toBeLessThanOrEqual(50_000);
          expect(reads.length).toBeGreaterThan(0);
          for (const { at, timeoutMs } of reads) expect(at + (timeoutMs ?? Infinity)).toBeLessThanOrEqual(50_000);
        });

        it("keeps a decline under 60 s at its slowest: a slow decide request, then silence", async () => {
          const { client, service } = setupWithProductionTiming();
          client.dismissProposal.mockImplementation(() => after(29_900, pending));
          client.getProposal.mockImplementation(() => never());

          const { out, ms } = await timed(() => service.dismissProposal({ proposalId: "p1", dismissReason: "duplicate" }));

          expect(out).toEqual({ ok: true, decisionRecorded: false });
          expect(ms).toBeLessThanOrEqual(50_000);
        });
      });

      it("keeps reading through failed reads", async () => {
        const { client, service } = setupWithProductionTiming();
        client.approveProposal.mockResolvedValue(pending);
        const released = Date.now();
        client.getProposal.mockImplementation(async () => {
          if (Date.now() - released < 6_800) throw httpError(503, "Kibana server is not ready yet.");
          return decided;
        });

        const { out } = await timed(() => service.approveProposal({ proposalId: "p1", actionInput: {} }));

        expect(out).toEqual({ ok: true, decisionRecorded: true, proposal: decided });
      });
    });

    it("maps a failed pre-read of the stored actionInput", async () => {
      const { client, service } = setup();
      client.getProposal.mockRejectedValue(httpError(404, "Proposal [p1] not found"));

      const out = await service.approveProposal({ proposalId: "p1" });

      expect(out).toEqual({ ok: false, decisionRecorded: false, error: "Proposal [p1] not found", httpStatus: 404 });
      expect(client.approveProposal).not.toHaveBeenCalled();
    });

    it("rethrows non-HTTP errors", async () => {
      const { client, service } = setup();
      client.approveProposal.mockRejectedValue(new TypeError("bug"));

      await expect(service.approveProposal({ proposalId: "p1", actionInput: {} })).rejects.toThrow("bug");
    });
  });

  describe("dismissProposal", () => {
    it("rejects an unknown reason without calling Kibana", async () => {
      const { client, service } = setup();

      const out = await service.dismissProposal({ proposalId: "p1", dismissReason: "nope" as never });

      expect(out.ok).toBe(false);
      expect(out.decisionRecorded).toBe(false);
      expect(out.error).toContain("false_positive");
      expect(client.dismissProposal).not.toHaveBeenCalled();
    });

    it.each([undefined, "", "   "])("requires a rationale for 'other' (rationale %j)", async (rationale) => {
      const { client, service } = setup();

      const out = await service.dismissProposal({ proposalId: "p1", dismissReason: "other", rationale });

      expect(out).toEqual({
        ok: false,
        decisionRecorded: false,
        error: 'A rationale is required when the dismiss reason is "other".',
      });
      expect(client.dismissProposal).not.toHaveBeenCalled();
    });

    it("POSTs the reason (and rationale when given) then polls", async () => {
      const { client, service } = setup();
      client.dismissProposal.mockResolvedValue(item());
      client.getProposal.mockResolvedValue(item({ decision: "dismissed", status: "no_action", dismissReason: "other" }));

      const out = await runInSpace("sec", () =>
        service.dismissProposal({ proposalId: "p1", dismissReason: "other", rationale: "test host" })
      );

      expect(client.dismissProposal).toHaveBeenCalledWith("p1", { dismissReason: "other", rationale: "test host" });
      expect(out.ok).toBe(true);
      expect(out.decisionRecorded).toBe(true);

      client.dismissProposal.mockClear();
      await service.dismissProposal({ proposalId: "p1", dismissReason: "false_positive" });
      expect(client.dismissProposal).toHaveBeenCalledWith("p1", { dismissReason: "false_positive" });
    });

    it("maps HTTP failures to ok:false", async () => {
      const { client, service } = setup();
      client.dismissProposal.mockRejectedValue(httpError(403, "is unauthorized for user"));

      const out = await service.dismissProposal({ proposalId: "p1", dismissReason: "duplicate" });

      expect(out).toEqual({ ok: false, decisionRecorded: false, error: "is unauthorized for user", httpStatus: 403 });
    });

    it("passes Kibana's 409 through with httpStatus 409 and does not poll", async () => {
      const { client, service } = setup();
      const message = "Proposal [p1] is already being decided: its gate has no unclaimed step waiting";
      client.dismissProposal.mockRejectedValue(httpError(409, message));

      const out = await service.dismissProposal({ proposalId: "p1", dismissReason: "duplicate" });

      expect(out).toEqual({ ok: false, decisionRecorded: false, error: message, httpStatus: 409 });
      expect(client.getProposal).not.toHaveBeenCalled();
    });

    it("returns a decision carried by the dismiss response without polling", async () => {
      const { client, sleep, service } = setup();
      const decided = item({ gate: "none", decision: "dismissed", status: "no_action", dismissReason: "duplicate" });
      client.dismissProposal.mockResolvedValue(decided);

      const out = await service.dismissProposal({ proposalId: "p1", dismissReason: "duplicate" });

      expect(out).toEqual({ ok: true, decisionRecorded: true, proposal: decided });
      expect(client.getProposal).not.toHaveBeenCalled();
      expect(sleep).not.toHaveBeenCalled();
    });
  });
});
