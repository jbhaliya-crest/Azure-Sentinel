# Cyware Intel Exchange - Add or Remove Tags on Threat Bulletin

## Summary

This playbook adds or removes CTIX tags on a Cyware Intel Exchange (CTIX) Threat Bulletin. Tags can be given by name or by CTIX tag ID; when adding, tag names that don't exist in CTIX are created. It is triggered by an HTTP request, normally from the **Update Bulletin Tags** button of the *Add or Remove Threat Bulletin Tags* section in the Cyware Intel Exchange Actions workbook. To tag indicators, use **Cyware Intel Exchange - Add or Remove Indicator Tags**.

![Cyware Intel Exchange - Add or Remove Tags on Threat Bulletin](./Images/Cyware-Intel-Exchange-Add-Or-Remove-Tags-On-Threat-Bulletin.png)

### Inputs

| Input | Required | Description |
|---|---|---|
| `bulletin` | Yes | The CTIX Threat Bulletin: its ID, or its exact title (case-sensitive) |
| `action` | Yes | `add` or `remove` |
| `tags` | Yes | CTIX tag names or tag IDs, as an array or a comma-separated string |

### How it works

1. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
2. It finds the bulletin. A value in CTIX ID format is used as the bulletin ID. Anything else is a title: the playbook searches with `GET /conversion/threat-bulletin/?q=<title>` (all result pages) and keeps the bulletin whose title is exactly the same, including upper and lower case, as CTIX requires unique titles only in that sense. If no bulletin has that title, or several do (possible with bulletins received from other organizations), the run stops with a Failed result and no tag is created. It then reads the bulletin with `GET /conversion/threat-bulletin/{id}/`, so a bulletin ID that doesn't exist also stops the run before any tag is created.
3. It resolves the tags the same way as **Cyware Intel Exchange - Add or Remove Indicator Tags**: missing names are created when adding and skipped when removing.
4. `PUT /conversion/threat-bulletin/{id}/` replaces the whole bulletin, so the playbook uses the bulletin read in step 2, builds the new tag list (existing tags plus or minus the given ones) and sends the bulletin back with its current title, description and status. Tags are sent as objects, `[{"id": "<tag-id>"}]`, because the bulletin API doesn't accept plain tag IDs; `server_collections` is sent as `null`.
5. It responds with HTTP 200, the bulletin ID, the bulletin's new tag IDs and the skipped tags. On failure it responds with HTTP 400 (no bulletin or several bulletins with that title, or no usable tags), HTTP 404 (the bulletin ID could not be read from CTIX) or HTTP 500 (another step failed, with the failed step and CTIX's reason), and the run is marked **Failed**.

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
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-ManageBulletinTags). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Or%2520Remove%2520Tags%2520On%2520Threat%2520Bulletin%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Or%2520Remove%2520Tags%2520On%2520Threat%2520Bulletin%2Fazuredeploy.json)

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

The CTIX Open API credential must belong to a CTIX user that is allowed to edit Threat Bulletins and tags.

#### d. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook. Check that the **Bulletin Tags Playbook** dropdown shows this playbook.
2. In the *Add or Remove Threat Bulletin Tags* section, enter the **Threat Bulletin (title or ID)**: the bulletin's exact title or its ID from CTIX (bulletins are not ingested into Microsoft Sentinel), choose **Add tags** or **Remove tags** and enter the tags, separated by commas.
3. Click **Update Bulletin Tags**, then confirm in the dialog.

The change is visible on the bulletin in CTIX within seconds. The bulletin's title, description and status are not changed.

When the playbook is started from the workbook, nothing waits for its HTTP response. The result (**Succeeded**, or **Failed** with the reason) is shown in the result table below the action: select the table's refresh button after running the action. The playbook's run history (Logic App → Overview → Runs history) has the details. A button stays hidden while its playbook dropdown is empty (playbook not deployed) or its fields are not filled in.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger validates the request body against its schema, so a wrong or missing field returns HTTP 400. The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "bulletin": "Phishing campaign Q4",
  "action": "add",
  "tags": ["sentinel-reviewed"]
}
```
