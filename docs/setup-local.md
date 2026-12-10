# Running the Server Locally

Build from source and run the MCP server on your machine.

## Prerequisites

- **Node.js 22+**
- **Elasticsearch 8.x or 9.x** with Security enabled
- **Kibana 8.x or 9.x** (for cases, rules, and attack discovery)
- `CLUSTERS_JSON` (or `CLUSTERS_FILE`) — see [Cluster configuration](#cluster-configuration) below

You need both service URLs plus a single Elasticsearch API key for full functionality.

## Creating an API key

You need an Elasticsearch API key with sufficient privileges for the operations you want to perform (reading alerts, managing cases, writing detection rules, etc.).

- **Kibana UI:** Go to **Stack Management > API Keys > Create API key**
- **Elastic docs:** [Elasticsearch API keys](https://www.elastic.co/docs/deploy-manage/api-keys/elasticsearch-api-keys)

For a quick start, a key with the `superuser` role works for all tools. For production, scope the key to the minimum required privileges — see [Minimum required permissions](permissions.md) for ready-to-paste role definitions.

Kibana API keys and Elasticsearch API keys are the same underlying credential type. This project uses the same `elasticsearchApiKey` value for both Elasticsearch and Kibana requests, so you only need to configure one API key.

## Cluster configuration

Set `CLUSTERS_JSON` to a JSON-encoded array with a single cluster:

```json
[
  {
    "name": "primary",
    "elasticsearchUrl": "https://your-cluster.es.cloud.example.com",
    "kibanaUrl": "https://your-cluster.kb.cloud.example.com",
    "elasticsearchApiKey": "your-elasticsearch-api-key",
    "sslVerify": true
  }
]
```

The config is validated at startup — bad JSON, missing fields, or unmodified placeholder URLs/keys fail fast.

### TLS verification options

Self-managed clusters with self-signed or private-CA certificates need extra TLS configuration. Two optional per-cluster fields control this:

| Field | Type | Default | Purpose |
|---|---|---|---|
| `sslVerify` | boolean | `true` | When `false`, skips TLS certificate verification. Use only with trusted self-signed dev clusters. |
| `caCertPath` | string | — | Absolute path to a PEM CA bundle file. Node uses this bundle instead of the system trust store. |

**Precedence:** `sslVerify: false` and `caCertPath` cannot both be set — the server rejects that combination at startup. If you add a CA bundle, make sure `sslVerify` is `true` (or omitted).

**Prefer `caCertPath` over `sslVerify: false`.** Pointing at your private CA keeps verification enabled; disabling verification removes protection against man-in-the-middle attacks.

Example with a custom CA bundle:

```json
[
  {
    "name": "primary",
    "elasticsearchUrl": "https://es.local:9200",
    "kibanaUrl": "https://kb.local:5601",
    "elasticsearchApiKey": "your-api-key",
    "caCertPath": "/absolute/path/to/ca.pem"
  }
]
```

Example for a trusted self-signed dev cluster (insecure — dev only):

```json
[
  {
    "name": "primary",
    "elasticsearchUrl": "https://es.local:9200",
    "kibanaUrl": "https://kb.local:5601",
    "elasticsearchApiKey": "your-api-key",
    "sslVerify": false
  }
]
```

When `sslVerify` is `false`, the server logs a warning at startup. When `caCertPath` is set, it logs an info line confirming the custom CA bundle is in use. Both messages go to stderr (visible in MCP host logs, not in the host UI).

In Claude Desktop's install dialog, the **Verify SSL/TLS Certificates** checkbox maps to `sslVerify`. Uncheck it only for trusted self-signed development clusters.

### Kibana space

The server works in Kibana's `default` space unless you set another one per cluster:

| Field | Type | Default | Purpose |
|---|---|---|---|
| `spaceId` | string | `default` | ID of the Kibana space that holds your Security data — the ID shown in the space's URL (`/s/<id>`), not its display name. Lowercase letters, digits, `_` and `-`. |

```json
[
  {
    "name": "primary",
    "elasticsearchUrl": "https://your-cluster.es.cloud.example.com",
    "kibanaUrl": "https://your-cluster.kb.cloud.example.com",
    "elasticsearchApiKey": "your-elasticsearch-api-key",
    "spaceId": "soc"
  }
]
```

Alternatively, put the space in the URL: a `kibanaUrl` ending in `/s/<id>` (e.g. `https://your-cluster.kb.cloud.example.com/s/soc`) sets the space, and the server strips the suffix. If `spaceId` and the URL suffix are both set and differ, the server refuses to start.

Use the Kibana base URL or one ending in `/s/<id>`, nothing longer. A URL copied from a page inside Kibana (e.g. one ending in `/s/soc/app/security/alerts`) is not rejected at startup, but Kibana calls then fail. If Kibana runs under a base path (`server.basePath`) that itself ends in `/s/<x>`, the server reads `<x>` as a space.

In Claude Desktop's install dialog, the optional **Kibana space** field maps to `spaceId`. Leave it empty for the `default` space.

The configured space is where every tool call runs unless it passes a `space` argument; the Alert triage, Attack Discovery, Cases, Detection rules, and Alert Zero views can also switch spaces for the session. See [Kibana Spaces](architecture.md#kibana-spaces) for how this works, and [Minimum required permissions](permissions.md) for the privileges the API key needs in each space.

Limits to know about:

- **Space IDs are not checked.** A space ID that doesn't exist (in `spaceId` or in a call's `space` argument) is accepted. Tools that read Elasticsearch show no data, and tools that call Kibana fail with an error that depends on the API (in our tests: 404, 403 or 500). Use the `list-spaces` tool to see the valid IDs.
- **Threat Hunt reads the indices you name.** Its tools accept `space`, but an ES|QL query runs against whatever indices it names, in any space. To query one space's alerts, name its index, e.g. `FROM .alerts-security.alerts-soc`.
- **Sample data is only partly space-scoped.** Sample alerts and the optional detection rules go to the space of the call. Sample events go to the shared `logs-*-default` data streams whatever the space, so enabled detection rules in other spaces that read those indices can raise alerts from them.
- **Sample data cleanup may leave data behind.** It deletes documents tagged `elastic-security-sample-data` from the sample event data streams and from the alerts index of the space it runs in. It does not delete sample alerts in other spaces (run it in each space) or the detection rules created for a scenario. It finds documents by their `tags` value and skips any data stream where the delete fails, so events stay in a data stream that doesn't index `tags` (seen with Fleet-managed endpoint data streams).
- **Sample alerts need the alerts index.** Generation won't write alerts into a space where Kibana hasn't created the Security alerts index yet. Open **Security > Alerts** in that space once (or enable a detection rule), then generate again.

### Keeping secrets out of config files

If you'd rather not put the API key in `.env` / `mcp.json` directly, set `CLUSTERS_FILE` to the absolute path of a JSON file containing the same array, and leave `CLUSTERS_JSON` unset:

```bash
CLUSTERS_FILE=/absolute/path/to/clusters.json
```

## Steps

```bash
# Clone and install
git clone https://github.com/elastic/example-mcp-app-security.git
cd example-mcp-app-security
npm install

# Configure
cp .env.example .env
# Edit .env and set CLUSTERS_JSON (or CLUSTERS_FILE) with your cluster details

# Build
npm run build

# Run
npm start
# Server is now running at http://localhost:3001/mcp
```

## Updating

To update a local build to the latest version:

```bash
git pull
npm install
npm run build
```

Then restart the server (`npm start`). Your `.env` configuration is preserved across updates.

**Checking your version:** The current version is in `package.json` (`"version"` field). You can also compare your local HEAD against the [latest release](https://github.com/elastic/example-mcp-app-security/releases/latest).

## Next Steps

With the server running, connect it to your MCP host:

- [Add to Cursor](./setup-cursor.md)
- [Add to Claude Desktop](./setup-claude-desktop.md)
- [Add to Claude.ai](./setup-claude-ai.md)
