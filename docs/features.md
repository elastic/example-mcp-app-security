# Features in Detail

## Alert Triage

![AI Verdict Cards](screenshots/alert-verdicts.png)

*Alert triage with AI verdict cards — Claude passes structured Malicious/Suspicious/Benign classifications that render inline.*

The primary SOC workflow. Claude acts as a senior analyst:

- **Intent-aware filtering**: "triage ransomware alerts" → filters by rule name, host, user, process with OR logic
- **AI verdict cards**: Claude can pass structured classifications per rule that render as colored cards
- **Summary panel**: host/rule/severity bar charts at a glance
- **Alert list grouped by host**: collapsible sections, severity-colored left borders
- **Two-pane detail view**: click any alert for metadata, process tree, network events, related alerts
- **Threat classifier**: Benign/Suspicious/Malicious buttons that auto-create cases and attach alerts
- **MITRE ATT&CK tags** throughout
- **Fullscreen toggle** and search

## Attack Discovery

![Attack Discovery](screenshots/attack-discovery.png)

*On-demand AI-powered attack chain analysis with MITRE tactics mapping and confidence scoring.*

AI-powered correlated attack chain analysis using Elastic's Attack Discovery API:

- **On-demand generation**: "run attack discovery using Opus 4.6" triggers analysis via any AI connector
- **Progress banners**: blue spinner during generation, green success when complete (Kibana-style)
- **Confidence scoring**: each finding scored by alert diversity, rule frequency, entity risk
- **Attack flow diagrams**: visual entity relationship graphs per finding
- **MITRE tactics mapping**: colored pills for each tactic in the kill chain
- **Approve/reject workflows**: bulk triage discovered attacks
- **Auto-polling**: refreshes every 10s during active generation

## Threat Hunt & Investigation Graph

![Investigation Graph](screenshots/investigation-graph.png)

*Entity investigation graph — progressive expansion, hover-to-trace, draggable nodes, real ES data on click.*

ES|QL query workbench with a Sentinel-style entity investigation graph:

- **Auto-execute**: Claude's pre-populated queries run immediately
- **Clickable entities**: user.name, host.name, IPs, process.name in results are clickable links
- **Progressive graph**: click `+` to expand one entity at a time — you control the investigation path
- **Two graph views**: Cards (left-to-right tree) and Network (D3 force-directed)
- **Hover-to-trace**: hover a node to highlight only its direct connections, everything else dims
- **Draggable nodes**: reposition nodes with edges following in real-time
- **Entity detail panel**: click a node to see real ES data (alert details, process info, network connections, activity timeline)
- **Alert highlighting**: nodes connected to alerts get red dashed rings
- **Charts**: Table/Chart toggle for aggregation queries
- **Overflow groups**: "+N more" for entity types with many connections

## Case Management

Interactive case dashboard with the Kibana Cases API:

- **Tabbed detail view**: Overview (markdown-rendered), Alerts (fetched from ES with full details), Observables (hashes, IPs, domains), Comments (with avatars and markdown)
- **Case IDs**: `#42` visible in list and detail
- **AI-generated avatars**: unique geometric SVG identicons per user
- **Markdown rendering**: case descriptions and comments rendered as rich HTML
- **AI action buttons**: Summarize case, Suggest next steps, Extract IOCs, Generate timeline — each sends a prompt to Claude via `app.sendMessage`
- **Auto-attach alerts**: classifying an alert creates a case AND attaches the alert
- **Summary stats bar**: Total, Open, In Progress, High/Critical counts
- **Refresh button** and fullscreen toggle

## Detection Rules

Rule management dashboard:

- KQL search, severity borders, enabled/disabled indicator, MITRE tags
- Rule detail with query block, validation panel
- Noisy rules analysis (top rules by alert volume with bar chart)
- Enable/disable toggle

## Alert Zero Proposals

Alert Zero is Elastic Security's AI SOC. Its Workers (AI agents such as Alert Triage and Rule Tuning) investigate and then create **proposals**: actions that wait for a person to approve or decline. This view is the review queue for those proposals:

- **Queue of pending proposals**: sorted by impact and confidence, filtered by assignment (all, mine, unassigned) and category (respond, investigate, configure)
- **Proposal detail**: every proposal field, the exact action input, revision history, and other proposals on the same investigation
- **Agent activity and evidence**: the investigation's reasoning, tool calls, attachments, and the alerts behind it
- **Human-only decisions**: Approve and Decline are buttons in the view. The model can explain a proposal and recommend a decision. The approve and decline tools are app-only, so hosts that follow the MCP Apps visibility rules keep them out of the model's reach
- **Proposed actions**: isolate host, kill or suspend process, dump process memory, close alerts as false positive, close an Attack Discovery investigation, run a deep forensics investigation, edit, create, enable or install a detection rule, add a rule exception
- **Availability check**: when Alert Zero is not available in a space, the view and the `check-alert-zero-status` tool say why and how to fix it
- **Deep links** to the proposal's investigation in Alert Zero and Agent Builder in Kibana

Requirements are in [permissions.md](./permissions.md#alert-zero).

## Sample Data Generator

Generate ECS-compliant security events:
- Windows Credential Theft, AWS Privilege Escalation, Okta Identity Takeover, Ransomware Kill Chain
- All data is tagged `elastic-security-sample-data` so cleanup can find it. Cleanup deletes the tagged events it can find and the sample alerts in the current Kibana space; it does not delete the detection rules created for a scenario
- Alerts and rules go to the current Kibana space. Events go to the shared `logs-*-default` data streams whatever the space, so enabled detection rules in other spaces that read those indices can raise alerts from them. See [Kibana space](setup-local.md#kibana-space)
