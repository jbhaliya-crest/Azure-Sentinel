# Cyware Intel Exchange - Search Indicators

## Summary

This playbook searches the indicators of Cyware Intel Exchange (CTIX) by indicator type, confidence score, TLP, tag, or a created/modified date range, and writes the matching indicators to the custom table `CywareIntelExchangeIndicatorSearch_CL`. It is triggered by an HTTP request, normally from the **Search Indicators** button of the *Search Indicators* section in the Cyware Intel Exchange Actions workbook, where the analyst enters the filters. The workbook shows the matching indicators in a grid, and the same data can be used for hunting in Microsoft Sentinel or to build a watchlist.

Examples: all AMBER IP addresses with a score of 70 or more created in the last 7 days; all indicators tagged with a campaign name.

The playbook only reads from CTIX; it does not change anything there.

![Cyware Intel Exchange - Search Indicators](./Images/Cyware-Intel-Exchange-Search-Indicators.png)

### Inputs

All inputs are optional. A filter that is empty is not applied; for `iocTypes` and `tlps`, `*` is ignored too.

| Input | Description |
|---|---|
| `iocTypes` | Comma-separated indicator types: `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`, `MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SSDEEP`, `windows-registry-key`, `autonomous-system`, `mutex`, `user-account`, `file`, `directory`, `email-message`, `network-traffic`, `x509-certificate`, `mac-addr`, `software` |
| `tlps` | Comma-separated TLP values: `CLEAR`, `WHITE`, `GREEN`, `AMBER`, `AMBER+STRICT`, `RED`, `NONE` |
| `minConfidence`, `maxConfidence` | CTIX confidence score range, whole numbers from 0 to 100 |
| `tags` | Comma-separated tag names, up to 20. An indicator matches when it has any of them. Not case-sensitive |
| `dateField`, `fromDate`, `toDate` | `created` or `modified` (the time the indicator was created or modified in CTIX; `none` or empty for no date filter), with the start and end of the range as ISO 8601 date-times, for example `2026-11-01T00:00:00Z`. The filter applies when `dateField` is set and at least one of `fromDate` and `toDate` is given: `fromDate` alone means from that time on, `toDate` alone means up to that time, both together a range |
| `maxResults` | Number of indicators to return, 1 to 1000. Default 100 |
| `sort` | `-ctix_modified` (default), `ctix_modified`, `-ctix_created`, `ctix_created`, `-confidence_score` or `confidence_score` (a leading `-` means descending) |

Indicators matching all the filters that are set are returned (AND between filters, OR between the values of one filter).

### How it works

1. It checks the inputs (types, TLPs, confidence range, number of tags, `maxResults`, `sort`, `dateField`, `fromDate` and `toDate`). An invalid input, including a date that is not a valid ISO 8601 date-time, returns HTTP 400 with the reason, writes the reason to the table, and the run ends **Cancelled**.
2. It builds a CTIX query (CQL) from the filters, for example:
   `type = "indicator" AND ioc_type IN ("ipv4-addr") AND tlp IN ("AMBER") AND confidence_score >= 70 AND ctix_created >= 1793300000`
3. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
4. It runs the search: `POST /ingestion/threat-data/list/?page=1&page_size=<maxResults>&sort=<sort>` with `{"query": "<CQL>"}`. The response has the matching indicators (up to `maxResults`) and the total number of matches.
5. It writes the indicators to `CywareIntelExchangeIndicatorSearch_CL` through the Logs Ingestion API, with its managed identity, in groups of 100 rows, then a status row with the query, the total number of matches and the number returned. It responds with HTTP 200, the message and the query.

If a step fails, the playbook writes a status row with the reason and the run is marked **Failed**: HTTP 500 when the Key Vault secrets cannot be read, HTTP 401 when the CTIX token request fails, and HTTP 502 when the CTIX search fails (with CTIX's message for an HTTP 400 from CTIX).

### Results table

| Column | Description |
|---|---|
| TimeGenerated | Time of the playbook run |
| SearchId | Logic App run ID; rows of the same search share it |
| RowType | `Result` (one indicator) or `Status` (one per search: message, query, totals) |
| Message, Query, TotalMatches, ReturnedCount | Of the `Status` row |
| CtixId, Indicator, IocType | CTIX ID, value and type of the indicator |
| Confidence | CTIX confidence score (empty when CTIX has none) |
| Tlp, Severity | TLP (the analyst TLP when set) and severity |
| Tags, Sources | Tags (up to 20) and sources, as JSON |
| CtixCreated, CtixModified, ValidUntil | Times from CTIX |
| IsDeprecated, IsFalsePositive, IsAllowlisted, IsReviewed | Status flags |

Every search adds its rows to the table, and the workbook shows the latest search. Earlier searches stay in the table as history.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. The Microsoft Sentinel workspace is in the same resource group as the playbook, and the deploying account can create role assignments (**Owner** or **User Access Administrator** on the resource group).

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-SearchIndicators). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of the Cyware Intel Exchange Open API, for example `https://yourtenant.cyware.com/ctixapi`.
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`.
   * **Tenant Id**: Microsoft Entra ID tenant ID of the Key Vault (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group as the playbook.
   * **Workspace Location**: Azure region of the workspace (default: the region of the resource group).

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Search%2520Indicators%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Search%2520Indicators%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Results table and role (created by the deployment)

The deployment creates the table `CywareIntelExchangeIndicatorSearch_CL`, a data collection rule `CywareIntel-Search-<suffix>` (one per workspace; the suffix is generated from the workspace) that writes to it, and the **Monitoring Metrics Publisher** role on that rule for the playbook managed identity. Nothing has to be assigned by hand.

Right after deployment the role can take a few minutes to apply; a run in that window fails with HTTP 403 on the table write and can be run again. The first rows can take up to 15 minutes to appear after the table is created; later runs a few minutes.

If the deploying account could not create the role assignment, assign it manually: go to Monitor → Data Collection Rules → `CywareIntel-Search-<suffix>` → Access control (IAM) → Add role assignment → **Monitoring Metrics Publisher** → Managed identity → Logic app → this playbook.

#### c. Allow workbook users to run the playbook

Users who run the playbook from the Cyware Intel Exchange Actions workbook need the **Logic App Operator** (or Logic App Contributor) role on this playbook or its resource group, and at least the **Reader** role on the resource group so that the playbook appears in the workbook's playbook list.

#### d. CTIX permissions

The CTIX Open API credential must belong to a CTIX user that is allowed to view threat data.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook. Check that the **Search Indicators Playbook** dropdown shows this playbook.
2. In the *Search Indicators* section, choose the filters: **Indicator Type**, **TLP**, **Min Confidence**, **Max Confidence**, **Tags**, **Filter by Date** with **Date Range**, **Max Results** and **Sort**. A filter left at its default is not applied.
3. Click **Search Indicators**, then confirm in the dialog.
4. Wait about a minute, then select refresh on the grids below. They show the latest search since the workbook was opened.

When the playbook is started from the workbook, nothing waits for its HTTP response. The playbook's run history (Logic App → Overview → Runs history) has the details. A button stays hidden while its playbook dropdown is empty (playbook not deployed).

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. All fields are strings. The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "iocTypes": "ipv4-addr",
  "tlps": "AMBER",
  "minConfidence": "70",
  "dateField": "created",
  "fromDate": "2026-11-01T00:00:00Z",
  "maxResults": "100",
  "sort": "-ctix_modified"
}
```
