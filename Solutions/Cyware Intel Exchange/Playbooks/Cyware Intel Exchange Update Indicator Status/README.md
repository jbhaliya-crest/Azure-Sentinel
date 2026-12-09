# Cyware Intel Exchange - Update Indicator Status

## Summary

This playbook performs an action on an indicator in Cyware Intel Exchange (CTIX) with the Perform Action on Threat Data Object API (`POST /ingestion/threat-data/action/{action_type}/`), so the indicator status in CTIX follows the investigation outcome in Microsoft Sentinel. It is triggered by an HTTP request, normally from the *Update Indicator Status* section in the Cyware Intel Exchange Actions workbook. Each run acts on one indicator, given by its CTIX ID, or on every CTIX indicator with a given value.

The playbook authenticates with CTIX using OAuth 2.0 (client credentials). The CTIX Open API Access ID and Secret Key are read from Azure Key Vault at run time and are not shown in the run history.

> **Note:** This playbook works only on indicators that exist in Cyware Intel Exchange. It identifies the indicator by its CTIX object ID, or looks up the indicator value in CTIX. If the ID is not known to CTIX (for example one that was merged or removed in CTIX), CTIX rejects the action with "Object Does Not Exists" and the playbook run fails; if no CTIX indicator has the value (for example an indicator that only exists in Microsoft Sentinel from another threat intelligence feed), the run fails without changing anything. To act on an indicator that exists only in Microsoft Sentinel, first create it in CTIX with the *Add New Indicator* or *Create Bulk IOCs* playbook.

![Cyware Intel Exchange - Update Indicator Status](./Images/Cyware-Intel-Exchange-Update-Indicator-Status.png)

### Actions

The playbook supports the following eight actions of the CTIX API.

| Action | Workbook label | What it does in CTIX | Extra input |
|---|---|---|---|
| `deprecate` | Deprecate | Marks the indicator as deprecated | |
| `un_deprecate` | Undeprecate | Removes the deprecated status for a number of days | Number of days (default 180) |
| `false_positive` | Mark False Positive | Marks the indicator as a false positive | |
| `un_false_positive` | Unmark False Positive | Removes the false positive mark | |
| `manual_review` | Mark for Manual Review | Marks the indicator for manual review | |
| `reviewed` | Mark as Reviewed | Marks the indicator as manually reviewed | |
| `whitelist` | Add to Allowlist | Marks the indicator as allowed; the matching indicator in Microsoft Sentinel is also expired (see below) | |
| `un_whitelist` | Remove from Allowlist | Removes the allowed mark | |

CTIX treats *manual review* and *reviewed* as alternatives: marking an indicator as reviewed clears its manual review mark, and marking it for manual review clears the reviewed mark.

### Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `action` | Yes | | One of the actions above |
| `ctixId` | Yes | | CTIX object ID of the indicator, or the indicator value. A value is looked up with `POST /ingestion/openapi/bulk-lookup/indicator/` and the action is performed on every indicator with exactly that value (ignoring case); with no match, the run fails and nothing is changed. |
| `objectType` | No | indicator | CTIX object type |
| `undeprecateDays` | For `un_deprecate` | 180 | Whole number of days, greater than 0 |

Invalid inputs are rejected with HTTP 400 and the reason, without calling CTIX, and the run is marked **Failed** (error code `InvalidInput`).

### How it works

1. The playbook validates the inputs: the action must be one of the supported actions, `ctixId` is required, and for `un_deprecate` the number of days must be greater than 0.
2. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth token (`POST /oauth2/token/`, form body `grant_type=client_credentials&client_id=...&client_secret=...`).
3. If `ctixId` is not a CTIX ID, it looks up the value with `POST /ingestion/openapi/bulk-lookup/indicator/` and keeps the IDs of the indicators with exactly that value (ignoring case).
4. For each CTIX ID, one at a time, it performs the action with `POST /ingestion/threat-data/action/{action}/` (bearer token, no query parameters). Each call is retried twice, 10 seconds apart.
5. For the `whitelist` action only, after CTIX accepted it for every indicator, the playbook expires the indicator in Microsoft Sentinel, the same way as the *Add Indicator to Allowlist* playbook:
   * `GET /ingestion/threat-data/indicator/<CTIX ID>/basic/` reads the indicator value from CTIX, using the first CTIX ID (when a value was given, all matched indicators have that value). It also works for observables such as file names, which the bulk lookup does not return.
   * `POST .../threatIntelligence/main/queryIndicators` with the value as keyword, source `CywareIntelExchange`, and disabled indicators included.
   * It keeps the indicators whose name ends with ` - <value>` (the connector names indicators `Cyware Intel Exchange - <IOC type> - <value>`).
   * For each of them, `PUT .../threatIntelligence/main/indicators/<id>` sets `validUntil` to the current time.

   No other action touches Microsoft Sentinel. `un_whitelist` does not restore an expired Microsoft Sentinel indicator; the data connector ingests the indicator again when CTIX republishes it. Indicators from other sources are never changed, even when they have the same value.

The request body is `{"object_type": "<objectType>", "object_id": "<CTIX ID>", "data": {...}}`. The `data` object depends on the action:

| Action | `data` |
|---|---|
| `deprecate`, `false_positive`, `un_false_positive`, `manual_review`, `reviewed`, `whitelist`, `un_whitelist` | none |
| `un_deprecate` | `{"undeprecate_until": <epoch seconds, now + days>}` |

### Result

* **Success:** CTIX answers HTTP 200 ("Action Successfully Executed") for every indicator. The playbook returns HTTP 200 with `{"status": "Succeeded", "message": ..., "ctixIds": [...]}` and the run succeeds. CTIX applies the change within a few seconds. For `whitelist` the response also has `"sentinel": {"indicator": "<value>", "matched": 1, "expired": 1, "errors": []}` (the value read from CTIX, the number of Cyware Intel Exchange indicators found in Microsoft Sentinel and the number updated). `matched` is 0 when the indicator is not in Microsoft Sentinel; nothing is changed then.
* **Microsoft Sentinel update failed (`whitelist` only):** the action was performed in CTIX, but reading the value from CTIX (or CTIX returning no value) or querying/updating Microsoft Sentinel returned an error. The run ends **Failed** with the error code `SentinelExpiryError`, and the reason is written to the result table. The usual cause is a missing or not yet applied role (see Post-Deployment Instructions).
* **Value not found:** no CTIX indicator has the value. The playbook returns HTTP 404 and the run is marked **Failed** (error code `IndicatorValueNotFound`).
* **Rejected by CTIX:** for example an unknown CTIX ID. The playbook returns HTTP 502 with "Cyware Intel Exchange rejected action ..." and CTIX's response for each rejected indicator, and the run is marked **Failed** (error code `CTIXActionFailed`).
* **Key Vault or authentication problem:** the secrets cannot be read (HTTP 500, error code `KeyVaultSecretError`) or the CTIX token request fails (HTTP 401). The run is marked **Failed**.

### Result in the workbook

Every run writes its result to the `CywareIntelExchangePlaybookResults_CL` table in the Microsoft Sentinel workspace: **Succeeded** with a confirmation, or **Failed** with the reason (for example CTIX's error message). The Cyware Intel Exchange Actions workbook shows the latest result for the indicator below the action; select refresh on the result table after running the action.

The table has the columns `TimeGenerated`, `RunId`, `Playbook`, `Action`, `CtixId`, `Indicator`, `Status`, `Message` and `Details`. `Indicator` holds the indicator value: read from CTIX for the `whitelist` action, otherwise the value given as input (empty when a CTIX ID was given). The playbook sends the rows with the Azure Monitor Logs Ingestion API through the `CywareIntel-Results-<suffix>` data collection rule (one per workspace; the suffix is generated from the workspace), using its managed identity. The deployment creates the table and the rule, or reuses them if another Cyware Intel Exchange playbook already created them. If a row cannot be written, the playbook run is not affected.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. Deploy this playbook into the same resource group and subscription as the Microsoft Sentinel workspace and note the workspace name.
5. The account that deploys the playbook needs permission to create role assignments (**Owner** or **User Access Administrator** on the resource group), because the playbook's managed identity is given the **Microsoft Sentinel Contributor** role on the workspace and the **Monitoring Metrics Publisher** role on the data collection rule for the playbook results.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-UpdateIndicatorStatus). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace, in the same resource group and subscription as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Update%2520Indicator%2520Status%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Update%2520Indicator%2520Status%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Allow workbook users to run the playbook

Users who run the playbook from the Cyware Intel Exchange Actions workbook need the **Logic App Operator** (or Logic App Contributor) role on this playbook or its resource group, and at least the **Reader** role on the resource group so that the playbook appears in the workbook's playbook list.

#### c. Microsoft Sentinel Contributor role (assigned by the deployment)

Needed for the `whitelist` action. The playbook uses its system-assigned managed identity to find and update the indicator in Microsoft Sentinel, so the deployment gives it the **Microsoft Sentinel Contributor** role on the workspace. A new role assignment can take a few minutes to apply.

If the deploying account could not create the role assignment, assign it manually:

1. Go to the Microsoft Sentinel workspace's Log Analytics workspace → Access control (IAM) → Add role assignment.
2. Select the **Microsoft Sentinel Contributor** role.
3. Under Members, choose Managed identity and select the playbook (Logic app).
4. Select Review + assign.

Without this role the indicator is still marked as allowed in CTIX, but a `whitelist` run ends **Failed** with `SentinelExpiryError`. The other actions are not affected.

To remove an expired indicator from Microsoft Sentinel, deploy the **Delete Expired CTIX Indicators** playbook as well; it deletes the indicators of source `CywareIntelExchange` whose valid until time has passed.

#### d. CTIX permissions

The CTIX Open API credential must belong to a CTIX user that is allowed to perform these actions on threat data.

#### e. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

In the **Cyware Intel Exchange Actions** workbook, open the *Update Indicator Status* section:

1. Choose **Selected indicator** (select a row in the indicators table) or **Enter manually** (the CTIX ID or the indicator value).
2. Select the **Action** and fill in the extra input it needs.
3. Select **Update Indicator** and confirm.

The indicators table lists the indicators ingested from CTIX by the data connector. The change is visible in CTIX within seconds, and in the workbook after the data connector ingests the updated indicator.

When the playbook is started from the workbook, nothing waits for its HTTP response. The result (**Succeeded**, or **Failed** with the reason) is shown in the result table below the action: select the table's refresh button after running the action. The playbook's run history (Logic App → Overview → Runs history) has the details.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL). A direct call returns the result as soon as CTIX answers. The callback URL contains a signature; treat it as a secret.

Example request bodies:

```json
{ "action": "deprecate", "ctixId": "<CTIX object ID>", "objectType": "indicator" }
```

```json
{ "action": "un_deprecate", "ctixId": "<CTIX object ID>", "objectType": "indicator", "undeprecateDays": "90" }
```
