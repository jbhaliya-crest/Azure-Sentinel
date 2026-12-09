# Cyware Intel Exchange - Get Watchlist Occurrences

## Summary

This playbook returns where an indicator value on the Cyware Intel Exchange (CTIX) watchlist has been observed: the CTIX threat data objects that matched the watchlist keyword, with their source, collection and matched field. It writes the results to the custom table `CywareIntelExchangeWatchlistOccurrences_CL`, so the Cyware Intel Exchange Actions workbook can show them. It is triggered by an HTTP request, normally from the **Get Occurrences** button of the *Get Watchlist Occurrences* section in the Cyware Intel Exchange Actions workbook.

CTIX counts occurrences only for intel received after the keyword was added to the watchlist.

![Cyware Intel Exchange - Get Watchlist Occurrences](./Images/Cyware-Intel-Exchange-Get-Watchlist-Occurrences.png)

### Inputs

| Input | Required | Description |
|---|---|---|
| `value` | Yes | Indicator value to look up as a watchlist keyword, or the CTIX ID of an indicator. Matched by name, ignoring case. A CTIX ID is read with `GET /ingestion/threat-data/indicator/<id>/basic/` and replaced by the indicator's value; an ID that CTIX does not know is looked up as text |

### How it works

1. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
2. It looks for the keyword with the same name as the value (ignoring case) in the watchlist, page by page with `GET /ingestion/watchlist/` (100 per page), because the API has no filter by name. It stops at the page where the keyword is found, or at the end of the watchlist.
3. If the keyword is found, it reads all its occurrences with `GET /ingestion/watchlist/{watchlist_id}/feeds/`, 100 per page, until the last page. Each page is written to `CywareIntelExchangeWatchlistOccurrences_CL` as soon as it is read (through the Logs Ingestion API, with its managed identity), one row per occurrence, so a keyword with tens of thousands of occurrences is handled page by page.
4. When the keyword has no occurrences, it writes one row instead (`Found` is true, `TotalOccurrences` is 0) and responds with HTTP 200.
   When the value isn't on the watchlist, it writes one row with `Found` false, responds with HTTP 404 (*'<value>' is not on the CTIX watchlist. Add it with Add Indicator to CTIX Watchlist first.*), and the run ends **Failed**.
5. A keyword with many occurrences takes longer: about one CTIX call and one table write per 100 occurrences. The playbook sets no limit of its own; Azure Logic Apps allows a loop at most 5,000 rounds, so one run reads up to 500,000 occurrences. The workbook grid shows at most 10,000 rows (the latest occurrences); `TotalOccurrences` always has the full count.
6. If a step fails (for example, the Key Vault connection is not authorized), the playbook responds with HTTP 500 and the run is marked **Failed** with the failed step and the reason. No row is written for the failure itself; if it happens while the occurrences are being read, the pages written before it stay in the table, so the run can leave partial results.

### Results table

| Column | Description |
|---|---|
| TimeGenerated | Time of the playbook run |
| RunId | Logic App run ID; rows of the same run share it |
| Value | Indicator value looked up |
| CtixId | CTIX ID entered instead of a value (empty when a value was entered) |
| Found | Whether the value is on the CTIX watchlist |
| WatchlistId | CTIX watchlist entry ID |
| IsActive | Whether the watchlist entry is active |
| TotalOccurrences | Total number of occurrences in CTIX |
| ObjectId, ObjectType, ObjectName | Matched CTIX threat data object |
| MatchedField | Field the keyword matched in, for example `pattern` or `title` |
| Source, Collection | CTIX source and collection of the matched intel |
| OccurrenceTime | When the matched intel arrived in CTIX |

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. The Microsoft Sentinel workspace is in the same resource group as the playbook, and the deploying account can create role assignments (**Owner** or **User Access Administrator** on the resource group).

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-GetWatchlistOccurrences). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group as the playbook.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Get%2520Watchlist%2520Occurrences%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Get%2520Watchlist%2520Occurrences%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Results table and role (created by the deployment)

The deployment creates the table `CywareIntelExchangeWatchlistOccurrences_CL`, a data collection rule `CywareIntel-DCR-<unique ID>` that writes to it, and the **Monitoring Metrics Publisher** role on that rule for the playbook's managed identity. Nothing has to be assigned by hand.

Right after deployment the role can take a few minutes to apply; a run in that window fails with HTTP 403 on the table write and can be resubmitted. The first rows can take up to 15 minutes to appear after the table is created; later runs a few minutes.

If the deploying account could not create the role assignment, assign it manually: go to Monitor → Data Collection Rules → `CywareIntel-DCR-<unique ID>` → Access control (IAM) → Add role assignment → **Monitoring Metrics Publisher** → Managed identity → Logic app → this playbook.

#### c. Allow workbook users to run the playbook

Users who run the playbook from the Cyware Intel Exchange Actions workbook need the **Logic App Operator** (or Logic App Contributor) role on this playbook or its resource group, and at least the **Reader** role on the resource group so that the playbook appears in the workbook's playbook list.

#### d. CTIX permissions

The CTIX Open API credential must belong to a CTIX user that is allowed to view the watchlist.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook. Check that the **Watchlist Occurrences Playbook** dropdown shows this playbook.
2. In the *Get Watchlist Occurrences* section, use the indicator selected in the **Indicators** grid at the top, or set **Indicator Selection** to **Enter manually** and enter the value or the indicator's CTIX ID (for example an indicator from another threat intelligence source, or a keyword).
3. Click **Get Occurrences**, then confirm in the dialog.
4. After a few minutes, refresh the **Watchlist Occurrences for <indicator>** grid. It shows the latest lookup of the selected indicator since the workbook was opened (the **Looked Up** column shows when it ran); after reopening the workbook, select **Get Occurrences** again. Earlier lookups stay in the `CywareIntelExchangeWatchlistOccurrences_CL` table. If no results appear, check the playbook run history (Logic App → Overview → Runs history).

When the playbook is started from the workbook, nothing waits for its HTTP response, so the result is in the playbook's run history (Logic App → Overview → Runs history). A button stays hidden while its playbook dropdown is empty (playbook not deployed) or its fields are not filled in.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger validates the request body against its schema, so a wrong or missing field returns HTTP 400. The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "value": "malicious.example.com"
}
```
