# Minimum Required Permissions

This guide defines the least-privilege roles for the Elastic Security MCP app on **stateful (self-managed and Elastic Cloud Hosted) deployments**. Two paths:

- **[Quickstart](#quickstart--built-in-roles)** — assign a built-in Kibana role plus a small index-privileges add-on. Recommended for most users.
- **[Advanced — Custom roles](#advanced--custom-roles)** — fully scripted role JSON. Use when you need to provision via API/IaC, or want finer-grained control than the built-ins offer.

> **Space ID:** Kibana index patterns include a `<space-id>` segment (e.g., `.alerts-security.alerts-<space-id>`). For most deployments this is `default`. Replace `<space-id>` with your actual space ID throughout this guide.
>
> The app works in the space set by `spaceId` in your [cluster configuration](setup-local.md#kibana-space) (`default` if unset), and its views can switch to other spaces the key can access. Grant index privileges for every space the user will work in by repeating each `<space-id>` pattern per space (e.g. `.alerts-security.alerts-default` and `.alerts-security.alerts-soc`). Switching spaces in the UI also needs Kibana privileges in those spaces; in a custom role, list each one in `resources` (e.g. `["space:default", "space:soc"]`).

> **Serverless:** This guide targets stateful deployments. For Elastic Cloud Serverless Security projects, see [permissions-serverless.md](./permissions-serverless.md).

---

## TL;DR — Paste this in Dev Tools

If you just want a working role and aren't picky about going through the UI or using built-ins, paste these three commands into **Stack Management → Dev Tools** (as `elastic` or any user with `manage_security`). Replace `<space-id>` with your space (typically `default`) and pick a strong password.

```
PUT /_security/role/mcp_app_full
{
  "cluster": ["monitor"],
  "indices": [
    {
      "names": [
        ".alerts-security.alerts-<space-id>",
        ".alerts-security.attack.discovery.alerts-<space-id>",
        ".adhoc.alerts-security.attack.discovery.alerts-<space-id>",
        ".internal.alerts-security.alerts-<space-id>-*",
        ".internal.alerts-security.attack.discovery.alerts-<space-id>-*",
        ".internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*",
        "logs-*",
        "risk-score.risk-score-latest-*"
      ],
      "privileges": ["read", "write", "monitor", "view_index_metadata"]
    }
  ],
  "applications": [
    {
      "application": "kibana-.kibana",
      "privileges": [
        "feature_siemV5.all",
        "feature_securitySolutionCasesV3.all",
        "feature_securitySolutionTimeline.all",
        "feature_securitySolutionNotes.all",
        "feature_securitySolutionRulesV4.all",
        "feature_securitySolutionAlertsV1.all",
        "feature_securitySolutionAssistant.all",
        "feature_securitySolutionAttackDiscovery.all",
        "feature_actions.all"
      ],
      "resources": ["space:<space-id>"]
    }
  ]
}

PUT /_security/user/mcp_app_user
{
  "password": "<choose-a-strong-password>",
  "roles": ["mcp_app_full"]
}

POST /_security/api_key/grant
{
  "grant_type": "password",
  "username": "mcp_app_user",
  "password": "<the password you chose above>",
  "api_key": { "name": "mcp-app-full" }
}
```

Use the `encoded` field from the last response as the `elasticsearchApiKey` for your cluster entry in `CLUSTERS_JSON` (or `CLUSTERS_FILE`) — see [Cluster configuration](setup-local.md#cluster-configuration).

Targets **9.4+**. For 9.3 or 9.0–9.2, swap the Kibana feature names — see the [version-specific tables](#kibana-feature-privileges). For a strict read-only key, see the [Read-Only Role](#read-only-role).

Prefer built-in Kibana roles (`editor`/`viewer`) instead? See the [Quickstart](#quickstart--built-in-roles) below.

---

## Quickstart — Built-in roles

Two pre-built Kibana roles cover the entire Kibana feature surface the MCP app needs (Security, Cases, Timeline, Notes, Rules, Alerts, AI Assistant, Attack Discovery, Actions and Connectors). You only need to add a small block of **Elasticsearch index privileges** on top — Kibana feature privileges require no toggling.

### Full-featured access

**1. Create a companion role for index privileges**

Stack Management → Roles → **Create role** → name it `mcp_app_indexes_full`, grant **Cluster privilege** `monitor`, and grant the following **Index privileges**:

| Index pattern | Privileges |
|---|---|
| `.alerts-security.alerts-<space-id>` | `read`, `write`, `monitor`, `view_index_metadata` |
| `.alerts-security.attack.discovery.alerts-<space-id>` | `read`, `write`, `monitor`, `view_index_metadata` |
| `.adhoc.alerts-security.attack.discovery.alerts-<space-id>` | `read`, `write`, `monitor`, `view_index_metadata` |
| `.internal.alerts-security.alerts-<space-id>-*` | `read`, `write`, `monitor`, `view_index_metadata` |
| `.internal.alerts-security.attack.discovery.alerts-<space-id>-*` | `read`, `write`, `monitor`, `view_index_metadata` |
| `.internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*` | `read`, `write`, `monitor`, `view_index_metadata` |
| `logs-*` | `read`, `write`, `monitor`, `view_index_metadata` |
| `risk-score.risk-score-latest-*` | `read`, `monitor`, `view_index_metadata` |

> Why cluster `monitor`, index-level `monitor`, *and* `view_index_metadata`: `_cat/indices/<pattern>` (Threat Hunt's index list) needs cluster `monitor` (to enumerate indices at all) plus index-level `monitor` (which covers `indices:monitor/stats` and `indices:monitor/settings/get`). `_mapping` (Threat Hunt's field-mapping picker) needs index-level `view_index_metadata` — that's a separate privilege from `monitor`, despite the overlap in name. Neither `editor` nor `viewer` grants cluster `monitor`, so it has to come from this companion role; `viewer` also doesn't grant `view_index_metadata` on the `.internal.alerts-security.*` backing indices, which is why the companion grants it explicitly.

No Kibana-feature or application privileges in this companion role — those come from `editor`.

**2. Assign roles to a user**

Stack Management → Users → **Create user** (or edit an existing one) → assign **both** roles:

- `editor` (built-in) — covers all Kibana features for read/write Security workflows.
- `mcp_app_indexes_full` (the companion role created above).

**3. Create an API key for that user**

As an admin (e.g. logged in as `elastic`), open **Dev Tools** and grant a key on the user's behalf:

```
POST /_security/api_key/grant
{
  "grant_type": "password",
  "username": "<the user you created>",
  "password": "<their password>",
  "api_key": { "name": "mcp-app-full" }
}
```

The response includes an `encoded` field — use that as the `elasticsearchApiKey` for your cluster entry in `CLUSTERS_JSON` (or `CLUSTERS_FILE`). The key inherits the user's combined privileges from `editor` + the companion role.

### Read-only access

**1. Create a companion role for index privileges**

Stack Management → Roles → **Create role** → name it `mcp_app_indexes_readonly`, grant **Cluster privilege** `monitor`, and grant the following **Index privileges**:

| Index pattern | Privileges |
|---|---|
| `.alerts-security.alerts-<space-id>` | `read`, `monitor`, `view_index_metadata` |
| `.alerts-security.attack.discovery.alerts-<space-id>` | `read`, `monitor`, `view_index_metadata` |
| `.adhoc.alerts-security.attack.discovery.alerts-<space-id>` | `read`, `monitor`, `view_index_metadata` |
| `.internal.alerts-security.alerts-<space-id>-*` | `read`, `monitor`, `view_index_metadata` |
| `.internal.alerts-security.attack.discovery.alerts-<space-id>-*` | `read`, `monitor`, `view_index_metadata` |
| `.internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*` | `read`, `monitor`, `view_index_metadata` |
| `logs-*` | `read`, `monitor`, `view_index_metadata` |
| `risk-score.risk-score-latest-*` | `read`, `monitor`, `view_index_metadata` |

**2. Assign roles to a user**

Assign **both** `viewer` (built-in) and `mcp_app_indexes_readonly` to the user.

**3. Create an API key**

Same as above — as an admin, run `POST /_security/api_key/grant` with the read-only user's credentials and an `api_key.name` of `mcp-app-readonly`.

### What the built-ins cover

| Surface | `editor` | `viewer` |
|---|---|---|
| All Kibana features (SIEM, Cases, Timeline, Notes, Rules, Alerts, AI Assistant, Attack Discovery, Actions/Connectors) | All | Read |
| Alert acknowledgment, case CRUD, rule CRUD | Yes (via Kibana APIs) | No |
| Sample-data generation | Needs companion `write` on `logs-*` (covered above) | Disabled |
| Threat Hunt index listing | Needs companion `monitor` on target indices (covered above) | Same |

The built-ins eliminate the need to specify per-feature privileges like `feature_siemV5.all` or `feature_securitySolutionRulesV4.all`. Those names change between minor versions; the built-ins absorb the churn.

---

## Alert Zero

The Alert Zero tools review **proposals**: actions that Alert Zero's AI SOC Workers propose and a person approves or declines. They need more than the roles above.

**Prerequisites**

- An **Enterprise** license.
- The Advanced Setting `securitySolution:enableAlertZero` turned on in the space (Stack Management → Advanced Settings). It is off by default in every space.
- A space whose solution view supports Alert Zero. Use the **Security** solution view. Current Kibana also supports Classic and spaces with no solution view; some builds support only Security.
- The Alert Zero plugins and Kibana service accounts are on by default. If someone turned off `xpack.alertzero.enabled`, `xpack.proposals.enabled`, `xpack.agenticInvestigations.enabled`, or `xpack.security.serviceAccounts.enabled` in `kibana.yml`, turn it back on. Older builds need the three plugin settings set to `true`.

**Kibana feature privileges** (named as in the Kibana role editor, granted in the space you use)

| Feature | Privilege | Why |
|---|---|---|
| AlertZero | Read | See Alert Zero and its proposal queue |
| Proposed Actions | Read, or All to approve or decline | Read proposals. Approving and declining both need All |
| Agent Builder | Read | Read the investigation conversation behind a proposal |
| Agentic Investigations | Read | List the entities (hosts, users) each proposal's investigation affects. AlertZero no longer includes this access, so grant it separately. Without it everything else still works |

The built-in `editor` role grants All on every Kibana feature and `viewer` grants Read, so the Quickstart roles include these. With `viewer` you can read proposals but not approve or decline them. The custom roles in this guide (`mcp_app_full`, `mcp_app_readonly`) do not include them; add them in the role editor.

An approved action runs with the API key's privileges. The role also needs the privileges for the action itself, for example Alerts (All) to close alerts or Rules and Exceptions (All) to change a rule.

The Alert Zero tools run in the same space as the other tools: the configured space, or the space passed as `space` or picked in the view. Alert Zero is enabled per space, so turn on the Advanced Setting and grant the privileges in each space you use. To find out why Alert Zero is unavailable in a space, ask the assistant "is Alert Zero enabled?" (the `check-alert-zero-status` tool).

---

## Troubleshooting

### 401 Unauthorized

- API key is invalid, expired, or malformed
- Verify with: `curl -s -H "Authorization: ApiKey <your-key>" <ELASTICSEARCH_URL>/_security/_authenticate`

### 403 Forbidden on Kibana APIs

- Missing Kibana feature privileges — the role needs application privileges on `kibana-.kibana`. The Quickstart's `editor`/`viewer` covers these by default.
- Check which features are missing: the 403 response body usually names the required privilege.
- Common cause: forgetting to grant privileges in the correct Kibana space.

### 403 on rules-read despite granting `feature_securitySolutionRulesV4.read`

- If you've followed the documented privileges and still see 403 on rules-read endpoints (e.g. `GET /api/detection_engine/rules/_find`), add `feature_siemV4.read` to your role's read privileges (and `feature_siemV4.all` for the full-featured role) as a transitional workaround.
- The Quickstart path may already include this via the built-in `editor` / `viewer` roles.

### 403 on Threat Hunt → "list indices"

- The companion role is missing index-level `monitor` on the target index pattern.
- `_cat/indices/<pattern>` requires index-level `monitor`; cluster-level `monitor` alone is not sufficient.

### Attack Discovery returns 403

- Built-in `editor` covers the AI Assistant, Attack discovery, and Actions/Connectors feature privileges. If you scoped the key narrower than `editor`, restore those grants — Attack Discovery requires **all three** plus Rules and Alerts.

### Alert Zero is unavailable or shows no proposals

- Run the `check-alert-zero-status` tool. It names the cause (license, per-space setting, solution view, missing privilege, disabled plugin) and the fix.
- If Approve or Decline is refused, check the Proposed Actions privilege. Read is enough to view proposals, but approving and declining both need All. Approving also needs the privileges of the action itself (for example Rules: All to enable a rule).
- See [Alert Zero](#alert-zero) for the full list of requirements.

### Sample-data generation returns 403

- Companion role is missing `write` on `logs-*` and the alert backing indices. The `editor` built-in does **not** grant raw index `write`; it must come from the companion role.

### Space ID mismatch

- Index patterns use the Kibana space ID (e.g., `.alerts-security.alerts-default`)
- If using a non-default space, update all index patterns in the companion role
- The app uses the `spaceId` from your [cluster configuration](setup-local.md#kibana-space) (`default` if unset), or the space picked in the view; the key needs index privileges for that space
- The other-space counts in the Alert triage and Attack Discovery empty states only include spaces whose indices the key can read
- A space ID that doesn't exist is not rejected: tools that read Elasticsearch show no data, and tools that call Kibana fail with an error that depends on the API (in our tests: 404, 403 or 500). Check the ID with the `list-spaces` tool

### "No alerts found" but alerts exist in Kibana

- The app reads one Kibana space at a time. If the alerts are in another space, set `spaceId` in your [cluster configuration](setup-local.md#kibana-space) or switch spaces from the view header
- The companion role's index privileges may not cover the alert index for your space
- Check the space ID in the index pattern matches your Kibana space

---

## Advanced — Custom roles

Use this path when:

- You provision roles via API, Terraform, or other IaC and want a single self-contained role definition.
- You need finer-grained restriction than the built-ins offer (e.g. Cases-only, no Threat Hunt).
- Your users' built-in role assignments are managed elsewhere and you can't add `editor`/`viewer` to them.

Each role below is a single self-contained definition — no companion role required.

### Full-Featured Role

#### Cluster privileges

| Privilege | Why |
|---|---|
| `monitor` | `_cat/indices` for Threat Hunt, AI Assistant prerequisite |

#### Index privileges

**System / alert indices** (`read`, `write`, `monitor`, `view_index_metadata`):

| Index pattern | Used by |
|---|---|
| `.alerts-security.alerts-<space-id>` | Alert Triage, Attack Discovery, Detection Rules, Case Management, Sample Data cleanup |
| `.alerts-security.attack.discovery.alerts-<space-id>` | Attack Discovery |
| `.adhoc.alerts-security.attack.discovery.alerts-<space-id>` | Attack Discovery (ad-hoc generated) |
| `.internal.alerts-security.alerts-<space-id>-*` | Backing indices for the alert data stream |
| `.internal.alerts-security.attack.discovery.alerts-<space-id>-*` | Backing indices for the attack-discovery data stream |
| `.internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*` | Backing indices for the ad-hoc attack-discovery data stream |

**Data indices** (`read`, `write`, `monitor`, `view_index_metadata`):

| Index pattern | Used by |
|---|---|
| `logs-*` | Threat Hunt, Alert Triage (enrichment), Sample Data (write + cleanup) |
| `risk-score.risk-score-latest-*` | Attack Discovery (entity risk scoring) |

#### Kibana feature privileges

<details open>
<summary><strong>9.4+</strong> (recommended)</summary>

| Feature | Privilege | Why |
|---|---|---|
| Security > Security | All | Base access gate |
| Security > Cases | All | Case CRUD |
| Security > Timeline | All | Investigation timelines |
| Security > Notes | All | Timeline notes |
| Security > Rules and Exceptions | All | Rule CRUD, Attack Discovery prerequisite |
| Security > Alerts | All | Alert triage, Attack Discovery prerequisite |
| Security > Elastic AI Assistant | All | Anonymization fields for Attack Discovery |
| Security > Attack discovery | All | Generate/view/acknowledge discoveries |
| Management > Actions and Connectors | All | AI connector execution for Attack Discovery |

</details>

<details>
<summary><strong>9.3</strong> (diff from 9.4+)</summary>

- "Rules and Exceptions" and "Alerts" are combined into a single **"Rules, Alerts, and Exceptions"** feature — grant **All**
- All other features remain the same

</details>

<details>
<summary><strong>9.0 - 9.2</strong> (diff from 9.4+)</summary>

- Rules, Alerts, and Exceptions are all part of the base **"Security"** feature — grant **All**
- No separate Rules or Alerts features exist
- All other features remain the same

</details>

#### Dev Tools: Create the role

```
PUT /_security/role/mcp_app_full
{
  "cluster": ["monitor"],
  "indices": [
    {
      "names": [
        ".alerts-security.alerts-<space-id>",
        ".alerts-security.attack.discovery.alerts-<space-id>",
        ".adhoc.alerts-security.attack.discovery.alerts-<space-id>",
        ".internal.alerts-security.alerts-<space-id>-*",
        ".internal.alerts-security.attack.discovery.alerts-<space-id>-*",
        ".internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*",
        "logs-*",
        "risk-score.risk-score-latest-*"
      ],
      "privileges": ["read", "write", "monitor", "view_index_metadata"]
    }
  ],
  "applications": [
    {
      "application": "kibana-.kibana",
      "privileges": [
        "feature_siemV5.all",
        "feature_securitySolutionCasesV3.all",
        "feature_securitySolutionTimeline.all",
        "feature_securitySolutionNotes.all",
        "feature_securitySolutionRulesV4.all",
        "feature_securitySolutionAlertsV1.all",
        "feature_securitySolutionAssistant.all",
        "feature_securitySolutionAttackDiscovery.all",
        "feature_actions.all"
      ],
      "resources": ["space:<space-id>"]
    }
  ]
}
```

> Replace `<space-id>` with your Kibana space ID (typically `default`).

#### Create an API key for this role

Two-step recipe — assign the role to a user, then have an admin grant an API key that inherits the user's privileges:

```
PUT /_security/user/mcp_app_user
{
  "password": "<choose-a-strong-password>",
  "roles": ["mcp_app_full"]
}
```

Then, authenticated as an admin (e.g. `elastic`):

```
POST /_security/api_key/grant
{
  "grant_type": "password",
  "username": "mcp_app_user",
  "password": "<the password you chose above>",
  "api_key": { "name": "mcp-app-full" }
}
```

The response includes an `encoded` field — use that as the `elasticsearchApiKey` for your cluster entry in `CLUSTERS_JSON` (or `CLUSTERS_FILE`). The key inherits the user's role privileges directly.

### Read-Only Role

A strict read-only role: view everything, change nothing.

> Need to acknowledge alerts or create cases? Use the full-featured role, or build a custom role using the [per-tool privilege breakdown](#appendix-per-tool-privilege-breakdown).

#### Cluster privileges

| Privilege | Why |
|---|---|
| `monitor` | `_cat/indices` for Threat Hunt |

#### Index privileges

**All index patterns** (`read`, `monitor`, `view_index_metadata`):

| Index pattern | Used by |
|---|---|
| `.alerts-security.alerts-<space-id>` | Alert Triage, Detection Rules, Case viewing |
| `.alerts-security.attack.discovery.alerts-<space-id>` | Attack Discovery viewing |
| `.adhoc.alerts-security.attack.discovery.alerts-<space-id>` | Attack Discovery viewing |
| `.internal.alerts-security.alerts-<space-id>-*` | Backing indices for the alert data stream |
| `.internal.alerts-security.attack.discovery.alerts-<space-id>-*` | Backing indices for the attack-discovery data stream |
| `.internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*` | Backing indices for the ad-hoc attack-discovery data stream |
| `logs-*` | Threat Hunt, Alert Triage (enrichment) |
| `risk-score.risk-score-latest-*` | Attack Discovery (entity risk scoring) |

#### Kibana feature privileges (9.4+)

| Feature | Privilege | Why |
|---|---|---|
| Security > Security | Read | Base access gate |
| Security > Cases | Read | View cases |
| Security > Timeline | Read | View timelines |
| Security > Notes | Read | View notes |
| Security > Rules and Exceptions | Read | View rules |
| Security > Alerts | Read | View alerts |
| Security > Elastic AI Assistant | None | Not available in read-only |
| Security > Attack discovery | None | Not available in read-only |
| Management > Actions and Connectors | Read | List configured AI connectors (no execute) |

#### Dev Tools: Create the role

```
PUT /_security/role/mcp_app_readonly
{
  "cluster": ["monitor"],
  "indices": [
    {
      "names": [
        ".alerts-security.alerts-<space-id>",
        ".alerts-security.attack.discovery.alerts-<space-id>",
        ".adhoc.alerts-security.attack.discovery.alerts-<space-id>",
        ".internal.alerts-security.alerts-<space-id>-*",
        ".internal.alerts-security.attack.discovery.alerts-<space-id>-*",
        ".internal.adhoc.alerts-security.attack.discovery.alerts-<space-id>-*",
        "logs-*",
        "risk-score.risk-score-latest-*"
      ],
      "privileges": ["read", "monitor", "view_index_metadata"]
    }
  ],
  "applications": [
    {
      "application": "kibana-.kibana",
      "privileges": [
        "feature_siemV5.read",
        "feature_securitySolutionCasesV3.read",
        "feature_securitySolutionTimeline.read",
        "feature_securitySolutionNotes.read",
        "feature_securitySolutionRulesV4.read",
        "feature_securitySolutionAlertsV1.read",
        "feature_actions.read"
      ],
      "resources": ["space:<space-id>"]
    }
  ]
}
```

#### Create an API key for this role

```
PUT /_security/user/mcp_app_readonly_user
{
  "password": "<choose-a-strong-password>",
  "roles": ["mcp_app_readonly"]
}
```

Then, authenticated as an admin (e.g. `elastic`):

```
POST /_security/api_key/grant
{
  "grant_type": "password",
  "username": "mcp_app_readonly_user",
  "password": "<the password you chose above>",
  "api_key": { "name": "mcp-app-readonly" }
}
```

---

## Appendix: Per-Tool Privilege Breakdown

Use this appendix to build custom roles that enable only specific tools.

### Alert Triage

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| Search alerts | `monitor` | `read` on `.alerts-security.alerts-<space-id>` | Security (Read), Alerts (Read) |
| View alert context | `monitor` | `read` on `.alerts-security.alerts-<space-id>`, `logs-endpoint.events.process-*`, `logs-endpoint.events.network-*` | Security (Read), Alerts (Read) |
| Acknowledge alerts | `monitor` | `read`, `write` on `.alerts-security.alerts-<space-id>` and `.internal.alerts-security.alerts-<space-id>-*` | Security (All), Alerts (All) |

### Attack Discovery

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| View discoveries | `monitor` | `read` on `.alerts-security.attack.discovery.alerts-<space-id>`, `.adhoc.alerts-security.attack.discovery.alerts-<space-id>` | Security (Read), Attack discovery (Read) |
| Assess confidence | `monitor` | `read` on `.alerts-security.alerts-<space-id>`, `risk-score.risk-score-latest-*` | Security (Read), Attack discovery (Read) |
| Generate discoveries | `monitor` | `read` on `.alerts-security.alerts-<space-id>` | Security (All), Rules and Exceptions (All), Alerts (All), Elastic AI Assistant (All), Attack discovery (All), Actions and Connectors (All) |
| Acknowledge discoveries | `monitor` | `read`, `write` on `.alerts-security.attack.discovery.alerts-<space-id>`, `.adhoc.alerts-security.attack.discovery.alerts-<space-id>` and the matching `.internal.*-*` backing-index patterns | Security (All), Attack discovery (All) |

### Case Management

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| List/view cases | — | — | Security (Read), Cases (Read) |
| View case alerts | — | `read` on `.alerts-security.alerts-<space-id>` | Security (Read), Cases (Read), Alerts (Read) |
| Create/update cases | — | — | Security (All), Cases (All) |
| Add comments | — | — | Security (All), Cases (All) |
| Attach alerts | — | — | Security (All), Cases (All) |

### Detection Rules

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| List/view rules | — | — | Security (Read), Rules and Exceptions (Read) |
| Validate queries | — | `read` on `.alerts-security.alerts-<space-id>` | Security (Read) |
| Noisy rules report | — | `read` on `.alerts-security.alerts-<space-id>` | Security (Read), Rules and Exceptions (Read), Alerts (Read) |
| Create/patch/delete rules | — | — | Security (All), Rules and Exceptions (All) |
| Bulk action on rules (`_bulk_action`) | — | — | Security (All), Rules and Exceptions (All) |
| Toggle rules | — | — | Security (All), Rules and Exceptions (All) |
| List exceptions | — | — | Security (Read), Rules and Exceptions (Read) |
| Add exceptions | — | — | Security (All), Rules and Exceptions (All) |

### Threat Hunt

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| ES\|QL queries | `monitor` | `read` on target indices (e.g., `logs-*`) | Security (Read) |
| List indices | `monitor` | `read`, `monitor` on target indices | Security (Read) |
| Field mappings | `monitor` | `read`, `view_index_metadata` on target indices | Security (Read) |
| Entity detail | `monitor` | `read` on `logs-endpoint.events.process-*`, `logs-endpoint.events.network-*`, `.alerts-security.alerts-<space-id>` | Security (Read), Alerts (Read) |

### Sample Data

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| Check existing data | `monitor` | `read` on `.alerts-security.alerts-<space-id>`, `logs-*` | Security (Read) |
| Generate sample data | `monitor` | `read`, `write` on `logs-*`, `.alerts-security.alerts-<space-id>` and `.internal.alerts-security.alerts-<space-id>-*` | Security (All), Rules and Exceptions (All), Alerts (All) |
| Cleanup sample data | `monitor` | `read`, `write` on `logs-*`, `.alerts-security.alerts-<space-id>` and `.internal.alerts-security.alerts-<space-id>-*` | Security (All), Rules and Exceptions (All), Alerts (All) |

Sample events are written to the `logs-*-default` data streams whatever the space; only the alerts and rules follow `<space-id>`.

### Alert Zero

Also needs the [Alert Zero prerequisites](#alert-zero) (Enterprise license, per-space setting, supported solution view).

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| Check status | None | None | None. The tool reports which privilege is missing |
| Review proposals | None | None | AlertZero (Read), Proposed Actions (Read), Agent Builder (Read), Agentic Investigations (Read) |
| Explain a proposal | None | `read` on `.alerts-security.alerts-<space-id>` (alert evidence) | Same as Review proposals. Security (Read) and Rules and Exceptions (Read) add the current rule state for rule proposals |
| Approve or decline (buttons in the view) | None | None | Same as Review proposals, with Proposed Actions (All), plus the privileges of the action itself |

### Spaces

| Operation | Cluster | Index privileges | Kibana features |
|---|---|---|---|
| List spaces (`list-spaces`) | — | — | Any Kibana privilege in a space; the result lists only the spaces the key can access |
| Count alerts by space (`count-by-space`) | — | `read` on `.alerts-security.alerts-*` | — |
| Count discoveries by space (`count-by-space`) | — | `read` on `.alerts-security.attack.discovery.alerts-*`, `.adhoc.alerts-security.attack.discovery.alerts-*` | — |

`count-by-space` is a single Elasticsearch search, so it follows index privileges, not Kibana space access. It counts only the spaces whose indices the key can read (per-space patterns such as `.alerts-security.alerts-default` limit it to those spaces), and it can count a space the key has no Kibana access to.

---

## Notes

### Legacy `.siem-signals-<space-id>` index

If your cluster was upgraded from Elastic Security 8.0 or earlier, detection alerts may still exist in `.siem-signals-<space-id>` instead of `.alerts-security.alerts-<space-id>`. Add `read` (and `write` for acknowledgment) privileges on `.siem-signals-<space-id>` if you need to access these legacy alerts.
