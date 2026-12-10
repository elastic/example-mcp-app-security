/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  AlertsClient,
  AlertZeroClient,
  AttackDiscoveryClient,
  CasesClient,
  EntityDetailClient,
  EsqlClient,
  IndicesClient,
  InvestigateClient,
  RulesClient,
  SampleDataClient,
  SpacesClient,
} from "./elastic/client/index.js";
import {
  createCredentialClient,
  type CredentialClient,
} from "./elastic/credential-client/index.js";
import { createEsClient } from "./elastic/es-client/index.js";
import { createKibanaClient } from "./elastic/kibana-client/index.js";
import {
  AlertsService,
  AlertZeroService,
  AttackDiscoveryService,
  CasesService,
  EntityDetailService,
  EsqlService,
  IndicesService,
  InvestigateService,
  RulesService,
  SampleDataService,
  SpacesService,
} from "./elastic/service/index.js";
import { registerAlertTriageTools } from "./tools/alert-triage.js";
import { registerAlertZeroTools } from "./tools/alert-zero.js";
import { registerAnalyticsTools } from "./tools/analytics.js";
import { registerAttackDiscoveryTools } from "./tools/attack-discovery.js";
import { registerCaseManagementTools } from "./tools/case-management.js";
import { registerDetectionRuleTools } from "./tools/detection-rules.js";
import { registerSampleDataTools } from "./tools/sample-data.js";
import { createSpaceScopedServer } from "./tools/space-scoped-server.js";
import { registerSpaceTools } from "./tools/spaces.js";
import { registerThreatHuntTools } from "./tools/threat-hunt.js";
import { noopAnalyticsClient, type AnalyticsClient } from "./elastic/analytics/index.js";

export interface CreateServerDeps {
  /**
   * Pre-built credential client. In HTTP mode, callers should construct
   * this once at startup and reuse it across requests so we don't re-read
   * `CLUSTERS_FILE` and re-run Zod validation on every `POST /mcp`.
   * Defaults to a freshly-built one for tests and stdio callers that only
   * call `createServer()` once.
   */
  readonly credentialClient?: CredentialClient;
  /**
   * Pre-built analytics client. Must be constructed by `main.ts` so its
   * shipper, context providers, and opt-in lifecycle outlive the
   * per-request servers in HTTP mode. Wired through to each tool group
   * so handlers can emit `mcp_tool_called` via `registerTrackedAppTool`.
   */
  readonly analytics?: AnalyticsClient;
}

/**
 * Build a fresh `McpServer` wired up against the **default** configured
 * cluster.
 *
 * Cluster selection is intentionally pinned to the default cluster for the
 * moment. Once tools accept a cluster parameter, this will be replaced with
 * a per-request factory call.
 */
export function createServer(deps: CreateServerDeps = {}): McpServer {
  const credentialClient = deps.credentialClient ?? createCredentialClient();
  const credentials = credentialClient.get();
  const analytics = deps.analytics ?? noopAnalyticsClient;

  const esClient = createEsClient(credentials);
  const kibanaClient = createKibanaClient(credentials);

  const alertsService = new AlertsService({
    alertsClient: new AlertsClient({ esClient }),
  });
  const alertZeroService = new AlertZeroService({
    alertZeroClient: new AlertZeroClient({ esClient, kibanaClient }),
    kibanaUrl: credentials.kibanaUrl,
  });
  const attackDiscoveryService = new AttackDiscoveryService({
    attackDiscoveryClient: new AttackDiscoveryClient({ esClient, kibanaClient }),
  });
  const casesService = new CasesService({
    casesClient: new CasesClient({ esClient, kibanaClient }),
  });
  const entityDetailService = new EntityDetailService({
    entityDetailClient: new EntityDetailClient({ esClient }),
  });
  const esqlService = new EsqlService({
    esqlClient: new EsqlClient({ esClient }),
  });
  const indicesService = new IndicesService({
    indicesClient: new IndicesClient({ esClient }),
  });
  const investigateService = new InvestigateService({
    investigateClient: new InvestigateClient({ esClient }),
  });
  const rulesService = new RulesService({
    rulesClient: new RulesClient({ esClient, kibanaClient }),
  });
  const sampleDataService = new SampleDataService({
    sampleDataClient: new SampleDataClient({ esClient }),
    rulesService,
  });
  const spacesService = new SpacesService({
    spacesClient: new SpacesClient({ esClient, kibanaClient }),
    configuredSpace: credentials.spaceId,
  });

  const server = new McpServer({
    name: "elastic-security",
    version: "1.0.0",
  });
  const scoped = createSpaceScopedServer(server, credentials.spaceId);

  registerAlertTriageTools(scoped, { alertsService, analytics });
  registerCaseManagementTools(scoped, { casesService, analytics });
  registerDetectionRuleTools(scoped, { rulesService, analytics });
  registerThreatHuntTools(scoped, {
    esqlService,
    indicesService,
    investigateService,
    entityDetailService,
    analytics,
  });
  registerSampleDataTools(scoped, { sampleDataService, analytics });
  registerAttackDiscoveryTools(scoped, {
    attackDiscoveryService,
    casesService,
    analytics,
  });
  registerAlertZeroTools(scoped, { alertZeroService, analytics });
  registerSpaceTools(scoped, { spacesService, analytics });
  registerAnalyticsTools(scoped, { analytics });

  return server;
}
