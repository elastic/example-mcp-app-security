# Architecture

## Tool Types

- **View tools** (`triage-alerts`, `triage-attack-discoveries`, `manage-cases`, `manage-rules`, `threat-hunt`, `generate-sample-data`, `generate-attack-discovery`, `review-alert-zero-proposals`): The LLM calls these. Each returns a compact text summary AND renders an interactive UI.
- **Data and action tools** (`poll-alerts`, `get-alert-context`, `find-rules`, `get-rule`, `execute-esql`, `list-indices`, `get-mapping`, `update-case`, etc.): The UI calls these for interactivity, and the LLM can call them directly. They are registered with `visibility: ["model", "app"]` so they stay usable from skills and from hosts that don't render views, such as Claude Code.
- **App-only** (`report-analytics-event`, and the Alert Zero view's `list-alert-zero-proposals`, `get-alert-zero-proposal-detail`, `get-alert-zero-investigation`, `approve-alert-zero-proposal`, `dismiss-alert-zero-proposal`): Registered with `visibility: ["app"]`. MCP hosts (including Claude Code 2.1.280+) remove these from the LLM's tool list, so reserve this for UI plumbing and for actions the LLM should never take.

## How Views Are Built

Each view is a React app bundled into a **single self-contained HTML file** using [vite-plugin-singlefile](https://github.com/niclasfin/vite-plugin-singlefile). All CSS, JavaScript, and assets are inlined. The MCP server reads these HTML files and serves them as `ui://` resources. The MCP host renders them in a sandboxed iframe.

## How the UI Communicates

The UI (React app in iframe) communicates with the MCP server through the host:

- **`app.callServerTool()`**: UI calls data and action tools on the server
- **`app.ontoolresult`**: UI receives the tool result when the LLM calls the view tool
- **`app.ontoolinput`**: UI receives tool arguments as the LLM generates them (used for verdict streaming)
- **`app.updateModelContext()`**: UI pushes state back to the LLM's context
- **`app.sendMessage()`**: UI sends messages to the conversation (used for AI case actions)
- **`app.requestDisplayMode()`**: UI can request fullscreen

## Key Design Decisions

### Compact Tool Results
View tools return **compact summaries** (~1-5KB) to the LLM, not full Elasticsearch documents (800KB+). The UI independently loads full data via the data tools.

Data tools don't have that bound. When the LLM calls them directly it gets the same full payloads the UI does: `poll-alerts` returns up to `limit` complete alert documents (default 50), and `execute-esql` returns whatever the query selects. Skills should start from the view tools and keep data-tool calls small: pass a low `limit`, and add a `LIMIT` to ES|QL queries.

### Self-Loading UI
The UI self-loads via `callServerTool` after connecting. The `ontoolresult` callback extracts filter parameters and verdicts from the LLM's tool call.

### Intent-Aware Filtering
Multi-word search uses OR logic: "ransomware SRVWIN" matches alerts where any field contains "ransomware" OR "SRVWIN".

### AI Verdict Integration
The `triage-alerts` tool accepts an optional `verdicts` array. Claude passes structured classifications that render as visual cards in the UI.

### Progressive Investigation Graph
The graph starts with a single node. Click `+` to expand — each expansion runs pre-built ES|QL `STATS ... BY` queries. Hover to trace connections, drag to reposition, click for entity details from ES.

### Attack Discovery On-Demand
The `generate-attack-discovery` tool triggers Kibana's Attack Discovery API with any AI connector. Progress is polled via `/api/attack_discovery/generations` and shown as Kibana-style banners.

### Human-Only Alert Zero Decisions
Alert Zero proposals can isolate hosts, kill processes, and change detection rules. The tools that approve or decline a proposal are app-only: hosts that follow the MCP Apps visibility rules hide them from the LLM, so they run only when a person clicks Approve or Decline in the view. The server cannot tell the view from the model, so a host that ignores `visibility` would still list them; the bundled skill tells the model never to call them. The LLM gets three tools: `review-alert-zero-proposals` (open the queue), `get-alert-zero-proposal` (explain one proposal), and `check-alert-zero-status` (is Alert Zero available in a space, and if not, why).

### Kibana 9.x Compatibility
All Kibana API calls include `elastic-api-version: 2023-10-31` headers, `x-elastic-internal-origin: Kibana` for internal APIs, and camelCase field names.

### Kibana Spaces
Each tool call runs in one Kibana space:

1. **Resolve**: `src/server.ts` registers tools through `createSpaceScopedServer` (`src/tools/space-scoped-server.ts`), which adds an optional `space` argument to every tool except `list-spaces`, `count-by-space`, and `report-analytics-event`. A call uses its `space` argument when given, otherwise the cluster's configured `spaceId` (`default` if unset — see [Kibana space](./setup-local.md#kibana-space)).
2. **Propagate**: the handler runs inside `runInSpace(space, …)` (`src/elastic/shared/space-context.ts`), an `AsyncLocalStorage` context. Clients and services read it with `currentSpaceId()` instead of taking a space parameter.
3. **Apply**: the Kibana client prefixes every request path with `/s/<space>` (no prefix for `default`), and `spaceIndices` builds the space-suffixed Security index names: `.alerts-security.alerts-<space>`, `.alerts-security.attack.discovery.alerts-<space>`, `.adhoc.alerts-security.attack.discovery.alerts-<space>`, and `risk-score.risk-score-latest-<space>`. Alert searches treat a missing index as empty, so a space where Kibana hasn't created the alerts index yet shows no alerts instead of an error.

Two read-only tools span spaces and always run in the configured space:

- **`list-spaces`**: the spaces the API key can access (`GET /api/spaces/space`) and the configured space.
- **`count-by-space`**: open alerts (default: last 7 days) or open attack discoveries (default: last 1 day) per space, from one aggregation on `kibana.space_ids` across every space's indices.

Views call `list-spaces` after connecting. When the key can access two or more spaces, the Alert triage, Attack Discovery, Cases, Detection rules, and Alert Zero headers show a space control. Switching spaces adds `space` to the view's own tool calls for the rest of the session and calls `app.updateModelContext()` so the model passes the same `space` on follow-up calls. A view rendered by a tool call that passed `space` opens in that space (the provider reads it from `ontoolinput`) and shows "Back to <configured>". Threat Hunt and Sample Data have no space control; they use the space of the call that rendered them, or the configured space.

Not everything follows the space:

- **ES|QL and index tools**: `execute-esql` (and the `query` of `threat-hunt`) runs the query as written, and `list-indices` and `get-mapping` take an index pattern, so they read whatever indices are named, in any space. Entity detail and the investigation graph read alerts from the call's space, but `logs-endpoint.events.*` is not split by space.
- **Sample data**: alerts and the scenario's detection rules go to the call's space; events go to the shared `logs-*-default` data streams, where rules in any space can read them. Cleanup deletes by the `elastic-security-sample-data` tag from those data streams and from the call's alerts index only, and ignores per-index failures.
- **Unknown spaces**: a `space` that matches the ID pattern but doesn't exist is not rejected. Elasticsearch reads come back empty; Kibana calls fail with a status that depends on the API.

### Telemetry
The MCP App emits a small set of anonymised usage events via `@elastic/ebt`, mirrored to the user's Kibana telemetry opt-in. The shipper is fail-closed: events never leave the process unless Kibana reports `optIn === true`. See [`docs/telemetry.md`](./telemetry.md) for the event catalog and opt-out story.
