/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { describe, it, expect, vi, beforeEach } from "vitest";
import fs from "fs";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

import { registerAlertTriageTools } from "./alert-triage.js";
import { createSpaceScopedServer } from "./space-scoped-server.js";
import {
  createMockMcpServer,
  parseBootstrapToolText,
  parseToolText,
  type MockMcpServer,
} from "../test/helpers/mockMcpServer.js";
import { createMockAlertsService } from "../test/helpers/mockServices.js";
import { noopAnalyticsClient } from "../test/helpers/mockAnalytics.js";
import type { AlertSummary, SecurityAlert } from "../shared/types.js";
import type { AlertsService } from "../elastic/service/index.js";

const TRIAGE_RESOURCE_URI = "ui://triage-alerts/mcp-app.html";

function makeAlert(overrides: Partial<SecurityAlert["_source"]> = {}): SecurityAlert {
  return {
    _id: "alert-1",
    _index: ".alerts-security.alerts-default",
    _source: {
      "@timestamp": "2026-05-01T00:00:00Z",
      "kibana.alert.rule.name": "Suspicious PowerShell",
      "kibana.alert.rule.uuid": "rule-1",
      "kibana.alert.severity": "high",
      "kibana.alert.risk_score": 73,
      "kibana.alert.workflow_status": "open",
      "kibana.alert.reason": "powershell encoded command on host-1",
      ...overrides,
    },
  } as SecurityAlert;
}

function emptySummary(overrides: Partial<AlertSummary> = {}): AlertSummary {
  return {
    total: 0,
    bySeverity: {},
    byRule: [],
    byHost: [],
    alerts: [],
    ...overrides,
  };
}

describe("registerAlertTriageTools", () => {
  let server: MockMcpServer;
  let alertsService: AlertsService;

  beforeEach(() => {
    server = createMockMcpServer();
    alertsService = createMockAlertsService();
    vi.spyOn(fs, "existsSync").mockReturnValue(false);
    vi.spyOn(fs, "readFileSync").mockReturnValue("<html>triage</html>");
    registerAlertTriageTools(server as unknown as McpServer, {
      alertsService,
      analytics: noopAnalyticsClient,
    });
  });

  it("registers every alert-triage tool plus its UI resource", () => {
    expect([...server.tools.keys()].sort()).toEqual(
      [
        "triage-alerts",
        "poll-alerts",
        "get-alert-context",
        "acknowledge-alert",
        "unacknowledge-alert",
        "acknowledge-alerts-bulk",
      ].sort()
    );
    expect([...server.resources.keys()]).toEqual([TRIAGE_RESOURCE_URI]);
  });

  it("attaches the resource URI on the primary triage-alerts tool", () => {
    const tool = server.tool("triage-alerts");
    expect(tool.config._meta).toMatchObject({
      ui: { resourceUri: TRIAGE_RESOURCE_URI },
    });
  });

  describe("triage-alerts", () => {
    it("forwards days/severity/limit/query to AlertsService and emits a bootstrap payload", async () => {
      vi.mocked(alertsService.getAlerts).mockResolvedValueOnce(
        emptySummary({
          total: 12,
          bySeverity: { high: 12 },
          byRule: Array.from({ length: 15 }, (_, i) => ({
            name: `rule-${i}`,
            count: 15 - i,
          })),
          byHost: Array.from({ length: 15 }, (_, i) => ({
            name: `host-${i}`,
            count: 15 - i,
          })),
          alerts: Array.from({ length: 35 }, (_, i) =>
            makeAlert({
              "kibana.alert.rule.name": `rule-${i}`,
            })
          ).map((a, i) => ({ ...a, _id: `alert-${i}` })),
        })
      );

      const out = await server
        .tool("triage-alerts")
        .callback({ days: 3, severity: "high", limit: 25, query: "powershell" });

      expect(alertsService.getAlerts).toHaveBeenCalledWith({
        days: 3,
        severity: "high",
        limit: 25,
        query: "powershell",
      });

      const body = parseBootstrapToolText(out, "alert-triage");

      expect(body.summary.total).toBe(12);
      expect(body.summary.byRule).toHaveLength(10);
      expect(body.summary.byHost).toHaveLength(10);
      expect(body.summary.alerts).toHaveLength(30);
      expect(body.params).toEqual({
        days: 3,
        severity: "high",
        limit: 25,
        query: "powershell",
      });
      expect(body.verdicts).toEqual([]);
    });

    it("falls back to default params (days=7, limit=50) and surfaces the supplied verdicts", async () => {
      vi.mocked(alertsService.getAlerts).mockResolvedValueOnce(emptySummary());

      const verdicts = [
        {
          rule: "Suspicious PowerShell",
          classification: "malicious",
          confidence: "high",
          summary: "Confirmed encoded payload",
          action: "Isolate host",
          hosts: ["host-1"],
        },
      ];
      const out = await server.tool("triage-alerts").callback({ verdicts });

      const body = parseBootstrapToolText(out, "alert-triage");
      expect(body.params).toEqual({
        days: 7,
        severity: undefined,
        limit: 50,
        query: undefined,
      });
      expect(body.verdicts).toEqual(verdicts);
    });

    it("flattens the alert source into the wire shape consumed by the UI", async () => {
      vi.mocked(alertsService.getAlerts).mockResolvedValueOnce(
        emptySummary({
          alerts: [
            makeAlert({
              host: { name: "host-1" },
              user: { name: "alice" },
              process: {
                name: "powershell.exe",
                executable: "C:\\powershell.exe",
                parent: { name: "explorer.exe" },
              },
              file: { path: "C:\\malware.exe" },
              source: { ip: "10.0.0.1" },
              destination: { ip: "10.0.0.2" },
              "kibana.alert.rule.threat": [
                {
                  tactic: { id: "TA0001", name: "Initial Access", reference: "" },
                  framework: "MITRE ATT&CK",
                  technique: [
                    { id: "T1059", name: "Command Scripting", reference: "" },
                  ],
                },
              ],
            }),
          ],
        })
      );

      const out = await server.tool("triage-alerts").callback({});

      const body = parseBootstrapToolText(out, "alert-triage");

      expect(body.summary.alerts).toEqual([
        expect.objectContaining({
          id: "alert-1",
          rule: "Suspicious PowerShell",
          severity: "high",
          host: "host-1",
          user: "alice",
          process: "powershell.exe",
          executable: "C:\\powershell.exe",
          parent_process: "explorer.exe",
          file: "C:\\malware.exe",
          source_ip: "10.0.0.1",
          dest_ip: "10.0.0.2",
          mitre: [
            { tactic: "Initial Access", techniques: ["T1059 Command Scripting"] },
          ],
        }),
      ]);
    });

    it("emits an empty mitre techniques array when the alert lists a tactic without techniques", async () => {
      vi.mocked(alertsService.getAlerts).mockResolvedValueOnce(
        emptySummary({
          alerts: [
            makeAlert({
              "kibana.alert.rule.threat": [
                {
                  tactic: { id: "TA0001", name: "Initial Access", reference: "" },
                  framework: "MITRE ATT&CK",
                },
              ],
            }),
          ],
        })
      );

      const out = await server.tool("triage-alerts").callback({});
      const body = parseBootstrapToolText(out, "alert-triage");
      expect(body.summary.alerts[0]?.mitre).toEqual([
        { tactic: "Initial Access", techniques: [] },
      ]);
    });
  });

  describe("poll-alerts", () => {
    it("delegates straight through to AlertsService.getAlerts and returns the raw summary", async () => {
      const summary = emptySummary({ total: 3 });
      vi.mocked(alertsService.getAlerts).mockResolvedValueOnce(summary);

      const out = await server.tool("poll-alerts").callback({
        days: 1,
        severity: "critical",
        limit: 5,
        status: "acknowledged",
        query: "ransomware",
      });

      expect(alertsService.getAlerts).toHaveBeenCalledWith({
        days: 1,
        severity: "critical",
        limit: 5,
        status: "acknowledged",
        query: "ransomware",
      });
      expect(parseToolText(out)).toEqual(summary);
    });
  });

  describe("get-alert-context", () => {
    it("parses the JSON-encoded alert and forwards it alongside the alert id", async () => {
      const alert = makeAlert();
      const context = {
        processEvents: [],
        networkEvents: [],
        relatedAlerts: [],
      };
      vi.mocked(alertsService.getAlertContext).mockResolvedValueOnce(context);

      const out = await server.tool("get-alert-context").callback({
        alertId: "alert-1",
        alert: JSON.stringify(alert),
      });

      expect(alertsService.getAlertContext).toHaveBeenCalledWith(
        "alert-1",
        alert
      );
      expect(parseToolText(out)).toEqual(context);
    });
  });

  describe("acknowledge-alert", () => {
    it("acknowledges a single alert and returns success metadata", async () => {
      vi.mocked(alertsService.acknowledgeAlert).mockResolvedValueOnce({ updated: 1 });

      const out = await server
        .tool("acknowledge-alert")
        .callback({ alertId: "alert-42" });

      expect(alertsService.acknowledgeAlert).toHaveBeenCalledWith("alert-42");
      expect(parseToolText(out)).toEqual({ success: true, alertId: "alert-42" });
    });

    it("fails, naming the alert and the space, when no alert was updated", async () => {
      vi.mocked(alertsService.acknowledgeAlert).mockResolvedValueOnce({ updated: 0, notFound: ["alert-42"] });

      await expect(server.tool("acknowledge-alert").callback({ alertId: "alert-42" })).rejects.toThrow(
        'No alert with id "alert-42" was found in Kibana space "default", so nothing was acknowledged. ' +
          "If the alert is in another space, pass that space."
      );
    });
  });

  describe("unacknowledge-alert", () => {
    it("reopens a single alert and returns success metadata with the count", async () => {
      vi.mocked(alertsService.setAlertWorkflowStatus).mockResolvedValueOnce({ updated: 1 });

      const out = await server.tool("unacknowledge-alert").callback({ alertId: "alert-42" });

      expect(alertsService.setAlertWorkflowStatus).toHaveBeenCalledWith(["alert-42"], "open");
      expect(parseToolText(out)).toEqual({ success: true, alertId: "alert-42", updated: 1 });
    });

    it("fails, naming the alert and the space, when no alert was updated", async () => {
      vi.mocked(alertsService.setAlertWorkflowStatus).mockResolvedValueOnce({ updated: 0, notFound: ["alert-42"] });

      await expect(server.tool("unacknowledge-alert").callback({ alertId: "alert-42" })).rejects.toThrow(
        'No alert with id "alert-42" was found in Kibana space "default", so nothing was reopened. ' +
          "If the alert is in another space, pass that space."
      );
    });
  });

  describe("by-id writes in the call's space", () => {
    /** The tools as the server registers them: scoped to a configured space, with a per-call `space`. */
    function scopedTools(configuredSpace: string): MockMcpServer {
      const scoped = createMockMcpServer();
      registerAlertTriageTools(createSpaceScopedServer(scoped as unknown as McpServer, configuredSpace), {
        alertsService,
        analytics: noopAnalyticsClient,
      });
      return scoped;
    }

    it("names the per-call space when the alert isn't in it", async () => {
      vi.mocked(alertsService.acknowledgeAlert).mockResolvedValueOnce({ updated: 0 });

      await expect(
        scopedTools("default").tool("acknowledge-alert").callback({ alertId: "a1", space: "mcp-az-validation" })
      ).rejects.toThrow('No alert with id "a1" was found in Kibana space "mcp-az-validation", so nothing was acknowledged.');
      expect(alertsService.acknowledgeAlert).toHaveBeenCalledWith("a1");
    });

    it("names the configured space when the call passes none", async () => {
      vi.mocked(alertsService.acknowledgeAlert).mockResolvedValueOnce({ updated: 0 });
      vi.mocked(alertsService.setAlertWorkflowStatus).mockResolvedValueOnce({ updated: 0 });
      const tools = scopedTools("soc");

      await expect(tools.tool("acknowledge-alert").callback({ alertId: "a1" })).rejects.toThrow(
        'No alert with id "a1" was found in Kibana space "soc", so nothing was acknowledged.'
      );
      await expect(tools.tool("unacknowledge-alert").callback({ alertId: "a1" })).rejects.toThrow(
        'No alert with id "a1" was found in Kibana space "soc", so nothing was reopened.'
      );
    });

    it("succeeds in the per-call space when the alert is there", async () => {
      vi.mocked(alertsService.acknowledgeAlert).mockResolvedValueOnce({ updated: 1 });

      const out = await scopedTools("default").tool("acknowledge-alert").callback({ alertId: "a1", space: "soc" });

      expect(parseToolText(out)).toEqual({ success: true, alertId: "a1" });
    });
  });

  describe("acknowledge-alerts-bulk", () => {
    it("forwards the alert ids and surfaces the updated count from AlertsService", async () => {
      vi.mocked(alertsService.acknowledgeAlerts).mockResolvedValueOnce({
        updated: 2,
      });

      const out = await server.tool("acknowledge-alerts-bulk").callback({
        alertIds: ["a", "b"],
      });

      expect(alertsService.acknowledgeAlerts).toHaveBeenCalledWith(["a", "b"]);
      expect(parseToolText(out)).toEqual({ updated: 2 });
    });

    it("reports how many were acknowledged and which ids weren't found", async () => {
      vi.mocked(alertsService.acknowledgeAlerts).mockResolvedValueOnce({ updated: 2, notFound: ["c"] });

      const out = await server.tool("acknowledge-alerts-bulk").callback({ alertIds: ["a", "b", "c"] });

      expect(parseToolText(out)).toEqual({
        updated: 2,
        notFound: ["c"],
        message:
          'Acknowledged 2 of 3 alerts in Kibana space "default". Not found there: "c". ' +
          "If the missing alert is in another space, pass that space.",
      });
    });

    it("fails, naming the ids and the space, when none of the alerts was updated", async () => {
      vi.mocked(alertsService.acknowledgeAlerts).mockResolvedValueOnce({ updated: 0, notFound: ["a", "b"] });

      await expect(server.tool("acknowledge-alerts-bulk").callback({ alertIds: ["a", "b"] })).rejects.toThrow(
        'None of the 2 alerts (ids "a", "b") were found in Kibana space "default", so nothing was acknowledged. ' +
          "If the alerts are in another space, pass that space."
      );
    });

    it("keeps returning a zero count for an empty id list", async () => {
      vi.mocked(alertsService.acknowledgeAlerts).mockResolvedValueOnce({ updated: 0 });

      const out = await server.tool("acknowledge-alerts-bulk").callback({ alertIds: [] });

      expect(parseToolText(out)).toEqual({ updated: 0 });
    });
  });

  describe("triage-alerts UI resource", () => {
    it("reads the resolved view file and returns it as the resource body", async () => {
      const out = await server.resource(TRIAGE_RESOURCE_URI).readCallback();
      expect(fs.readFileSync).toHaveBeenCalledTimes(1);
      expect(out).toEqual({
        contents: [
          {
            uri: TRIAGE_RESOURCE_URI,
            mimeType: "text/html;profile=mcp-app",
            text: "<html>triage</html>",
          },
        ],
      });
    });
  });
});
