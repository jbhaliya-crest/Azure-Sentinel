# Cyware Intel Exchange - Push Microsoft Sentinel Alert to CTIX

## Summary

This playbook sends a Microsoft Sentinel alert to Cyware Intel Exchange (CTIX) as a STIX 2.1 bundle, with its IOCs, MITRE ATT&CK techniques, hosts and malware. In CTIX the alert becomes an incident, linked to its indicators, hosts, techniques and malware. It is triggered by an HTTP request, normally from the **Push to CTIX** button of the *Push Alerts to CTIX* section in the Cyware Intel Exchange Actions workbook.

![Cyware Intel Exchange - Push Microsoft Sentinel Alert to CTIX](./Images/Cyware-Intel-Exchange-Push-Alert-To-CTIX.png)

### Inputs

| Input | Required | Description |
|---|---|---|
| `alertId` | Yes | `SystemAlertId` of the alert in the `SecurityAlert` table |

### What is sent

| From the alert | STIX object |
|---|---|
| The alert: description, severity, product, tactics, hosts, alert ID and link | `incident`, named `<alert name> (<first 12 characters of the alert ID>)` |
| IP, domain (`dns`), URL and file hash (MD5, SHA-1, SHA-256) entities | `indicator`, one per value, with a confidence from the alert severity (High 92, Medium 65, Low 30, Informational 10) and the TLP and tags set in the playbook parameters (default: TLP:AMBER, tag `microsoft-sentinel`) |
| MITRE ATT&CK techniques and sub-techniques | `attack-pattern`: CTIX's existing technique, for example `T1059-Command and Scripting Interpreter` |
| Host entities | `identity` with `identity_class` `system` |
| Malware entities | `malware` |

Relationships: the incident is `related-to` each indicator, attack pattern, host and malware; each indicator `indicates` each malware; and each malware `uses` each attack pattern.

The alert ID is part of the incident name because CTIX merges objects that have the same name: without it, alerts from the same analytics rule would become one CTIX incident.

Not sent: internal and other non-public IP addresses (private, loopback, link-local, shared and multicast ranges), and other entity types such as accounts and mailboxes.

The incident and the indicators get the tags of the **Default Tags** parameter (default `microsoft-sentinel`), sent as STIX labels, which CTIX shows as tags. With **Default TLP** `NONE` the indicators are sent without a TLP marking; `CLEAR` is sent as TLP:WHITE and `AMBER+STRICT` as TLP:AMBER. The STIX IDs are derived from the alert ID and the values, so pushing the same alert again updates the same objects in CTIX instead of creating new ones. Timestamps are sent with millisecond precision; CTIX rejects bundles with more digits.

### How it works

1. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
2. It validates the alert ID (no quotes, backslashes or line breaks; HTTP 400 otherwise).
3. It runs a KQL query on the workspace (`POST https://api.loganalytics.io/v1/workspaces/{workspace ID}/query`) with its managed identity. The query reads the latest version of the alert and builds the STIX objects. If the alert isn't found, the run is rejected with HTTP 400.
4. For each technique, it looks up CTIX's existing attack pattern with `POST /ingestion/threat-data/list/` and the query `type IN ('attack-pattern') AND value = '<technique ID>'`, and uses its exact name, so CTIX links the incident to that technique instead of creating a new one. If none is found, the technique ID is used as the name.
5. It sends the bundle with `POST /ingestion/ingestion-api/ingest_bundle/`, with `source_name`, `collection_name` and `source_type` `CUSTOM_STIX_SOURCES`. CTIX accepts the bundle and ingests it in the background.
6. It checks the ingestion with `GET /openapi/ingestion-status/{task_id}/` every 10 seconds, for up to 2 minutes. If CTIX reports the ingestion as failed, the run is marked **Failed** with CTIX's message.
7. It responds with the alert name, the number of indicators, attack patterns and malware sent, the CTIX task ID and the ingestion state.

### Result in the workbook

Every run writes its result to the `CywareIntelExchangePlaybookResults_CL` table in the Microsoft Sentinel workspace: **Succeeded** with a confirmation, or **Failed** with the reason (the failed step and CTIX's error message). The Cyware Intel Exchange Actions workbook shows the latest result below the action. When the run fails, the playbook run is also marked **Failed**.

The table has the columns `TimeGenerated`, `RunId`, `Playbook`, `Action`, `CtixId`, `Indicator`, `Status`, `Message` and `Details`. The playbook sends the rows with the Azure Monitor Logs Ingestion API through the `CywareIntel-Results-<suffix>` data collection rule (one per workspace; the suffix is generated from the workspace), using its managed identity. The deployment creates the table and the rule, or reuses them if another Cyware Intel Exchange playbook already created them. If a row cannot be written, the playbook run is not affected.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. In CTIX, create a custom STIX source and collection for the alerts (Administration → Integration Management → STIX Source). Default names: source **Microsoft Sentinel**, collection **Microsoft Sentinel Alerts**. If they don't exist, CTIX stores the data under the source **Import** and the collection **STIX2**.
5. The Microsoft Sentinel workspace is in the same resource group as the playbook.
6. The account that deploys the playbook needs permission to create role assignments (**Owner** or **User Access Administrator** on the resource group), because the playbook's managed identity is given the **Log Analytics Reader** role on the workspace and the **Monitoring Metrics Publisher** role on the data collection rule for the playbook results.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-PushAlertToCTIX). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.
   * **CTIX Source Name**: CTIX custom STIX source the alerts are stored under (default: Microsoft Sentinel).
   * **CTIX Collection Name**: Collection of that source (default: Microsoft Sentinel Alerts).
   * **Default TLP**: TLP of the indicators: CLEAR, WHITE, GREEN, AMBER, AMBER+STRICT, RED or NONE (default: AMBER).
   * **Default Tags**: Comma-separated tags added to the incident and every indicator (default: microsoft-sentinel).

   Default TLP and Default Tags can also be changed after deployment in the Logic App designer → Parameters, without redeploying.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Push%2520Alert%2520To%2520CTIX%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Push%2520Alert%2520To%2520CTIX%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Workspace access (assigned by the deployment)

The deployment gives the playbook's managed identity the **Log Analytics Reader** role on the workspace, so it can read the alert. Right after deployment the role can take a few minutes to apply; a run in that window fails on the `Query_alert` step and can be resubmitted.

If the deploying account could not create the role assignment, assign it manually: go to the Log Analytics workspace → Access control (IAM) → Add → Add role assignment → **Log Analytics Reader** → Managed identity → Logic app → this playbook.

#### c. Allow workbook users to run the playbook

Users who run the playbook from the Cyware Intel Exchange Actions workbook need the **Logic App Operator** (or Logic App Contributor) role on this playbook or its resource group, and at least the **Reader** role on the resource group so that the playbook appears in the workbook's playbook list.

#### d. CTIX permissions

The CTIX Open API credential must belong to a CTIX user that is allowed to create intel (ingest STIX bundles).

#### e. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook. Check that the **Push Alert Playbook** dropdown shows this playbook.
2. In the *Push Alerts to CTIX* section, select an alert in the **Microsoft Sentinel Alerts** grid. The grid lists the alerts in the Time Range with their shareable IOCs; **New to CTIX** counts the IOCs that aren't CTIX indicators in Microsoft Sentinel yet. Alerts whose IOCs are all CTIX indicators already are not listed.
3. Click **Push to CTIX**, then confirm in the dialog.

To verify the result in CTIX, open one of the alert's indicators in Threat Data: its **Relations** tab shows the incident (the alert) and, if any, the malware.

When the playbook is started from the workbook, nothing waits for its HTTP response. The result (**Succeeded**, or **Failed** with the reason) is shown in the result table below the action: select the table's refresh button after running the action. The playbook's run history (Logic App → Overview → Runs history) has the details. A button stays hidden while its playbook dropdown is empty (playbook not deployed) or its fields are not filled in.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger validates the request body against its schema, so a wrong or missing field returns HTTP 400. The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "alertId": "2842b15f-e5f4-f66e-7f4a-57c8354b4f73"
}
```
