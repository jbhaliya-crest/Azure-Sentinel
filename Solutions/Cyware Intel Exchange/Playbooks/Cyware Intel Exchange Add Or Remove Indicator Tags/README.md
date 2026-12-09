# Cyware Intel Exchange - Add or Remove Indicator Tags

## Summary

This playbook adds or removes CTIX tags on a Cyware Intel Exchange (CTIX) indicator. Tags can be given by name or by CTIX tag ID; when adding, tag names that don't exist in CTIX are created. It is triggered by an HTTP request, normally from the **Update Tags** button of the *Add or Remove Tags* section in the Cyware Intel Exchange Actions workbook.

![Cyware Intel Exchange - Add or Remove Indicator Tags](./Images/Cyware-Intel-Exchange-Add-Or-Remove-Indicator-Tags.png)

### Inputs

| Input | Required | Description |
|---|---|---|
| `action` | Yes | `add` or `remove` |
| `tags` | Yes | CTIX tag names or tag IDs, as an array or a comma-separated string |
| `indicatorId` | Yes | CTIX indicator ID (the `CtixId` column of the `CywareIntelExchangeIndicators` parser), or the indicator value. A value is looked up with `POST /ingestion/openapi/bulk-lookup/indicator/` and every indicator with exactly that value (ignoring case) is updated; with no match, the run fails and nothing is changed. |

### How it works

1. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
2. It finds the indicators: a value in CTIX ID format is used as the indicator ID; any other value is looked up with `POST /ingestion/openapi/bulk-lookup/indicator/`, and every indicator with exactly that value (ignoring case) is used. With no match, the playbook responds with HTTP 404 and the run is marked **Failed**.
3. It resolves each tag to a CTIX tag ID: a value in UUID format is used as the ID; otherwise the tag is searched with `GET /ingestion/tags/?q=<name>` (exact name, ignoring case). The search also returns names that only contain the text, 100 per page, so the playbook reads the next pages until it finds the exact name or there are no more pages. When adding, a missing name is created with `POST /ingestion/tags/`; when removing, it is skipped and listed in `skippedTags`.
4. It adds the tags with `POST /ingestion/threat-data/bulk-action/add_tag/` and body `{"object_type": "indicator", "object_ids": ["<CTIX ID>", ...], "data": {"tag_id": [...]}}`, or removes them with `POST /ingestion/threat-data/bulk-action/remove_tag/` and body `{"object_type": "indicator", "object_ids": ["<CTIX ID>", ...], "data": {"tag_ids": [...]}}`. `object_ids` holds every indicator found in step 2.
5. It responds with HTTP 200, the tag IDs, the skipped tags, the indicator IDs and the CTIX response. On failure it responds with HTTP 404 (no indicator with that value), HTTP 400 (no usable tags) or HTTP 500 (another step failed, with the failed step and CTIX's reason), and the run is marked **Failed**.

### Result in the workbook

Every run writes its result to the `CywareIntelExchangePlaybookResults_CL` table in the Microsoft Sentinel workspace: **Succeeded** with a confirmation, or **Failed** with the reason (the failed step and CTIX's error message). The Cyware Intel Exchange Actions workbook shows the latest result below the action. When the run fails, the playbook run is also marked **Failed**.

The table has the columns `TimeGenerated`, `RunId`, `Playbook`, `Action`, `CtixId`, `Indicator`, `Status`, `Message` and `Details`. The playbook sends the rows with the Azure Monitor Logs Ingestion API through the `CywareIntel-Results-<suffix>` data collection rule (one per workspace; the suffix is generated from the workspace), using its managed identity. The deployment creates the table and the rule, or reuses them if another Cyware Intel Exchange playbook already created them. If a row cannot be written, the playbook run is not affected.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. The Microsoft Sentinel workspace is in the same resource group as the playbook.
5. The account that deploys the playbook needs permission to create role assignments (**Owner** or **User Access Administrator** on the resource group), because the playbook's managed identity is given the **Monitoring Metrics Publisher** role on the data collection rule for the playbook results.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-ManageIndicatorTags). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Or%2520Remove%2520Indicator%2520Tags%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Or%2520Remove%2520Indicator%2520Tags%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Allow workbook users to run the playbook

Users who run the playbook from the Cyware Intel Exchange Actions workbook need the **Logic App Operator** (or Logic App Contributor) role on this playbook or its resource group, and at least the **Reader** role on the resource group so that the playbook appears in the workbook's playbook list.

#### c. CTIX permissions

The CTIX Open API credential must belong to a CTIX user that is allowed to edit indicators and create tags.

#### d. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook. Check that the **Tags Playbook** dropdown shows this playbook.
2. Select an indicator in the **Indicators** grid, or set **Indicator Selection** to **Enter manually** and enter the indicator's CTIX ID or value.
3. In the *Add or Remove Tags* section, choose **Add tags** or **Remove tags** and enter the tags, separated by commas.
4. Click **Update Tags**, then confirm in the dialog.

The change is visible in CTIX within seconds, and in the workbook after the data connector ingests the updated indicator.

When the playbook is started from the workbook, nothing waits for its HTTP response. The result (**Succeeded**, or **Failed** with the reason) is shown in the result table below the action: select the table's refresh button after running the action. The playbook's run history (Logic App → Overview → Runs history) has the details. A button stays hidden while its playbook dropdown is empty (playbook not deployed) or its fields are not filled in.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger validates the request body against its schema, so a wrong or missing field returns HTTP 400. The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "action": "add",
  "tags": ["sentinel-confirmed", "phishing"],
  "indicatorId": "77c9429b-887f-43bf-8839-daa01e7c07d5"
}
```
