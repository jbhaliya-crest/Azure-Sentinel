# Cyware Intel Exchange - Add Indicator to Watchlist

## Summary

This playbook adds an indicator value to the Cyware Intel Exchange (CTIX) watchlist, so that CTIX records every occurrence of it in incoming intel. It works for the CTIX indicator selected in the workbook and for any value typed in, such as an indicator from another threat intelligence source or a keyword. It is triggered by an HTTP request, normally from the **Add to CTIX Watchlist** button of the *Add Indicator to CTIX Watchlist* section in the Cyware Intel Exchange Actions workbook.

CTIX counts occurrences only for intel received after the value is added to the watchlist. By default CTIX allows 100 watchlist keywords per tenant.

![Cyware Intel Exchange - Add Indicator to Watchlist](./Images/Cyware-Intel-Exchange-Add-Indicator-To-Watchlist.png)

### Inputs

| Input | Required | Description |
|---|---|---|
| `value` | Yes | Indicator value to add as a watchlist keyword, or the CTIX ID of an indicator. A CTIX ID is read with `GET /ingestion/threat-data/indicator/<id>/basic/` and replaced by the indicator's value; an ID that CTIX does not know is added as text |
| `isEmailAlert` | No | Turn on CTIX email alerts for the new keyword. Default `false` |

### How it works

1. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
2. If the value is in CTIX ID format, it reads the indicator with `GET /ingestion/threat-data/indicator/<id>/basic/` and uses the indicator's value instead. If CTIX does not return the indicator, the ID itself is added as text.
3. It calls `POST /ingestion/watchlist/` with `{"name": "<value>", "is_email_alert": <isEmailAlert>}` (`false` when `isEmailAlert` is not given).
4. It responds with HTTP 200, the CTIX watchlist ID (`watchlistId`) and the CTIX response. If a step fails, for example because CTIX rejects the value ("Watchlist with this name already exists" for a value already on the watchlist), it responds with HTTP 500 and the failed step with CTIX's reason, and the run is marked **Failed**.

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
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-AddIndicatorToWatchlist). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Indicator%2520To%2520Watchlist%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Indicator%2520To%2520Watchlist%2Fazuredeploy.json)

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

The CTIX Open API credential must belong to a CTIX user that is allowed to create watchlist keywords.

#### d. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook. Check that the **Watchlist Playbook** dropdown shows this playbook.
2. In the *Add Indicator to CTIX Watchlist* section, use the indicator selected in the **Indicators** grid at the top, or set **Indicator Selection** to **Enter manually** and enter the value or the indicator's CTIX ID (for example an indicator from another threat intelligence source, or a keyword).
3. Click **Add to CTIX Watchlist**, then confirm in the dialog.

To see where the value has been observed in CTIX, use **Get Occurrences** (playbook **Cyware Intel Exchange - Get Watchlist Occurrences**).

When the playbook is started from the workbook, nothing waits for its HTTP response. The result (**Succeeded**, or **Failed** with the reason) is shown in the result table below the action: select the table's refresh button after running the action. The playbook's run history (Logic App → Overview → Runs history) has the details. A button stays hidden while its playbook dropdown is empty (playbook not deployed) or its fields are not filled in.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger validates the request body against its schema, so a wrong or missing field returns HTTP 400. The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "value": "198.51.100.23"
}
```
