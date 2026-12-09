---
name: generate-sample-data
description: >
  Generate sample security events, attack scenarios, and synthetic alerts for Elastic
  Security. Use when demoing, populating dashboards, testing detection rules, setting
  up a POC, or when the user asks for test data, demo data, or sample alerts.
---

# Generate Security Sample Data

Generate ECS-compliant security events and synthetic alerts using the `elastic-security` MCP connector.

## Tools (via elastic-security MCP connector)

| Tool | Purpose |
|------|---------|
| `generate-sample-data` | Opens the interactive generator UI. Takes no scenario params: the user picks scenarios and the event count in the UI |
| `generate-scenario` | Generates one scenario. Params: `scenario`, `count`. The UI calls it when the user presses Generate |
| `cleanup-sample-data` | Deletes tagged sample data (see Usage for what it leaves behind) |

## Kibana spaces

These tools act in the configured Kibana space unless you pass `space` (a space ID). Call `list-spaces` to see
the spaces the API key can access and which one is configured. When the user names a space, or the view reports
that the user switched space, pass the same `space` on every follow-up call until they switch back.

- Sample alerts and the scenario's detection rules go to that space. Generation fails if Kibana has not set up
  Security alerts in the space yet; tell the user to open **Security > Alerts** there once, then retry.
- Sample events go to the shared `logs-*-default` data streams whatever the space. Enabled detection rules in
  other spaces that read those indices can raise alerts from them. Say so before generating on a cluster that
  other teams use.

## Attack Scenarios

| Scenario | Description |
|----------|-------------|
| `windows-credential-theft` | Mimikatz, procdump, credential dumping on Windows |
| `aws-privilege-escalation` | IAM policy changes, role assumption, access key creation |
| `okta-identity-takeover` | MFA factor reset, password change, session hijacking |
| `ransomware-kill-chain` | PowerShell execution, C2 beaconing, mass file encryption |

## Usage

- To let the user choose: call `generate-sample-data` with no scenario params and let them pick in the UI
- Generation writes data, so let the user start it from the UI. Call `generate-scenario` yourself only when the user explicitly asks you to generate a named scenario, e.g. `scenario: "ransomware-kill-chain"`
- All data is tagged with `elastic-security-sample-data` so cleanup can find it
- The dashboard UI has a cleanup button, and `cleanup-sample-data` does the same. Cleanup deletes the tagged
  events it can find and the sample alerts in the space it runs in. It does not delete sample alerts in other
  spaces or the detection rules created for a scenario, and it can miss events in data streams that do not
  index `tags`. Report the `deleted` count it returns; do not say everything was removed

## After Generating

Direct the user to explore in Kibana:
- **Security > Alerts** — synthetic alerts with MITRE ATT&CK mappings
- **Security > Attack Discovery** — requires an LLM connector
- **Security > Hosts** — host activity from sample events
