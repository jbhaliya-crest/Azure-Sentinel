# Cyware Intel Exchange Playbooks

Playbooks that run actions in Cyware Intel Exchange (CTIX) from Microsoft Sentinel. Analysts run most of them from the **Cyware Intel Exchange Actions** workbook; the last six in the table run on a schedule or from an incident.

| Folder | Playbook (Logic App name) | What it does |
|---|---|---|
| [Cyware Intel Exchange Add Or Remove Indicator Tags](Cyware%20Intel%20Exchange%20Add%20Or%20Remove%20Indicator%20Tags/README.md) | `CywareIntelExchange-ManageIndicatorTags`: Add or Remove Indicator Tags | Adds or removes CTIX tags on indicators |
| [Cyware Intel Exchange Add Note To Indicator](Cyware%20Intel%20Exchange%20Add%20Note%20To%20Indicator/README.md) | `CywareIntelExchange-AddIndicatorNote`: Add Note to Indicator | Adds a text note to indicators |
| [Cyware Intel Exchange Add Or Remove Tags On Threat Bulletin](Cyware%20Intel%20Exchange%20Add%20Or%20Remove%20Tags%20On%20Threat%20Bulletin/README.md) | `CywareIntelExchange-ManageBulletinTags`: Add or Remove Tags on Threat Bulletin | Adds or removes CTIX tags on a Threat Bulletin |
| [Cyware Intel Exchange Update Indicator Analyst Score](Cyware%20Intel%20Exchange%20Update%20Indicator%20Analyst%20Score/README.md) | `CywareIntelExchange-UpdateAnalystScore`: Update Indicator Analyst Score | Sets the analyst score of indicators |
| [Cyware Intel Exchange Add Indicator To Watchlist](Cyware%20Intel%20Exchange%20Add%20Indicator%20To%20Watchlist/README.md) | `CywareIntelExchange-AddIndicatorToWatchlist`: Add Indicator to Watchlist | Adds an indicator value to the CTIX watchlist |
| [Cyware Intel Exchange Get Watchlist Occurrences](Cyware%20Intel%20Exchange%20Get%20Watchlist%20Occurrences/README.md) | `CywareIntelExchange-GetWatchlistOccurrences`: Get Watchlist Occurrences | Returns where watchlist keywords were observed in CTIX intel |
| [Cyware Intel Exchange Push Alert To CTIX](Cyware%20Intel%20Exchange%20Push%20Alert%20To%20CTIX/README.md) | `CywareIntelExchange-PushAlertToCTIX`: Push Microsoft Sentinel Alert to CTIX | Sends an alert to CTIX with its IOCs, MITRE ATT&CK techniques and malware |
| [Cyware Intel Exchange Add New Indicator](Cyware%20Intel%20Exchange%20Add%20New%20Indicator/README.md) | `CywareIntelExchange-AddNewIndicator`: Add New Indicator | Adds a single new indicator to CTIX |
| [Cyware Intel Exchange Add Indicator To Allowlist](Cyware%20Intel%20Exchange%20Add%20Indicator%20To%20Allowlist/README.md) | `CywareIntelExchange-AddIndicatorToAllowlist`: Add Indicator to Allowlist | Adds an indicator to the CTIX allowlist and expires it in Microsoft Sentinel |
| [Cyware Intel Exchange Update Indicator Status](Cyware%20Intel%20Exchange%20Update%20Indicator%20Status/README.md) | `CywareIntelExchange-UpdateIndicatorStatus`: Update Indicator Status | Deprecates, marks as false positive, marks for review or allowlists an indicator, or undoes these |
| [Cyware Intel Exchange Enrich Vulnerability](Cyware%20Intel%20Exchange%20Enrich%20Vulnerability/README.md) | `CywareIntelExchange-EnrichVulnerability`: Enrich Vulnerability | Shows what CTIX holds on a CVE ID: scores, affected products and related threats |
| [Cyware Intel Exchange Search Indicators](Cyware%20Intel%20Exchange%20Search%20Indicators/README.md) | `CywareIntelExchange-SearchIndicators`: Search Indicators | Searches CTIX indicators by type, score, TLP, tag or date, and shows them in the workbook |
| [Cyware Intel Exchange Create Bulk IOCs](Cyware%20Intel%20Exchange%20Create%20Bulk%20IOCs/README.md) | `CywareIntelExchange-CreateBulkIOCs`: Create Bulk IOCs from Microsoft Sentinel | Scheduled: sends new indicators from other threat intelligence sources in Microsoft Sentinel to CTIX |
| [Cyware Intel Exchange Create Indicator From Incident](Cyware%20Intel%20Exchange%20Create%20Indicator%20From%20Incident/README.md) | `CywareIntelExchange-CreateIOCFromIncident`: Create Indicator from Incident | Incident trigger (automation rule or manual): creates the incident's IOCs as indicators in CTIX |
| [Cyware Intel Exchange Get Indicator Details](Cyware%20Intel%20Exchange%20Get%20Indicator%20Details/README.md) | `CywareIntelExchange-GetIndicatorDetails`: Get Indicator Details | Incident trigger (automation rule or manual): adds the CTIX details of each IOC of the incident as incident comments |
| [Cyware Intel Exchange Get Watchlist Occurrences For Incident](Cyware%20Intel%20Exchange%20Get%20Watchlist%20Occurrences%20For%20Incident/README.md) | `CywareIntelExchange-WatchlistOccForIncident`: Get Watchlist Occurrences for Incident | Incident trigger (manual): adds the CTIX watchlist occurrences of the incident's IOCs as incident comments |
| [Cyware Intel Exchange Push Incident To CTIX](Cyware%20Intel%20Exchange%20Push%20Incident%20To%20CTIX/README.md) | `CywareIntelExchange-PushIncidentToCTIX`: Push Microsoft Sentinel Incident to CTIX | Incident trigger (manual): sends the incident to CTIX as one CTIX incident with the IOCs, MITRE ATT&CK techniques, hosts and malware of all its alerts |
| [Delete Expired CTIX Indicators](Delete%20Expired%20CTIX%20Indicators/README.md) | `CywareIntelExchange-DeleteExpiredIndicators`: Delete Expired CTIX Indicators | Scheduled: deletes expired Cyware Intel Exchange indicators from Microsoft Sentinel |

Each playbook's README describes its inputs, prerequisites, deployment parameters and post-deployment steps. This page covers what the workbook playbooks share. **Delete Expired CTIX Indicators** does not use CTIX or Key Vault; see its README.

## Authentication

The CTIX Access ID, Secret Key and Base URL are stored in Azure Key Vault. At the start of each run, the playbook:

1. Reads the three secrets through its Key Vault API connection.
2. Exchanges them for a CTIX OAuth 2.0 access token with `POST {CTIX base URL}/oauth2/token/` (client credentials).
3. Sends `Authorization: Bearer <token>` on its CTIX API calls.

Every API call also sends the header `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`, so CTIX can identify calls from the Microsoft Sentinel integration.

The secret and token steps have secure inputs and outputs, so the credentials and the token are not shown in the run history.

## Before deployment: store the CTIX credentials in Key Vault

1. Create an Azure Key Vault, or use an existing one: **Azure portal > Key vaults > Create**.
2. Make sure your account can create secrets in it:
   - **Azure RBAC vault:** the **Key Vault Secrets Officer** role on the vault.
   - **Access policy vault:** an access policy with **Set**, **Get** and **List** on secrets.
3. Go to **Key vault > Objects > Secrets > Generate/Import** and create three secrets with **exactly** these names:

   | Secret name | Value |
   |---|---|
   | `CTIX-Access-ID` | CTIX Open API Access ID |
   | `CTIX-Secret-Key` | CTIX Open API Secret Key |
   | `CTIX-Base-URL` | CTIX Open API base URL, for example `https://<tenant>.cyware.com/ctixapi` |


## Deployment

Deploy each playbook's `azuredeploy.json`. The workbook playbooks take these parameters (the scheduled and incident playbooks have their own; see their READMEs):

| Parameter | Description |
|---|---|
| PlaybookName | Name of the Logic App. Keep the default so the workbook selects it automatically. |
| KeyVaultName | Name of the Key Vault that holds the CTIX secrets |
| TenantId | Microsoft Entra ID tenant of the Key Vault (Azure Portal → Microsoft Entra ID → Overview). |
| WorkspaceName | Microsoft Sentinel (Log Analytics) workspace, in the same resource group as the playbook. |
| WorkspaceLocation | Azure region of the workspace. Defaults to the region of the resource group. Not used by `CywareIntelExchange-GetWatchlistOccurrences`. |

Each playbook creates its own Key Vault API connection named `Keyvault-<playbook name>`.

Every playbook run from the workbook, except `CywareIntelExchange-GetWatchlistOccurrences`, `CywareIntelExchange-EnrichVulnerability` and `CywareIntelExchange-SearchIndicators`, writes the result of each run (Succeeded or Failed, with the reason) to the table `CywareIntelExchangePlaybookResults_CL`, which the workbook shows below each action. The deployment creates the table and the `CywareIntel-Results-<suffix>` data collection rule (one per workspace; the suffix is generated from the workspace), or reuses them, and gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the rule. The account that deploys the playbooks therefore needs **Owner** or **User Access Administrator** on the resource group.

These three write their results to their own tables so the workbook can show them, through their own data collection rules: `CywareIntelExchange-GetWatchlistOccurrences` to `CywareIntelExchangeWatchlistOccurrences_CL`, `CywareIntelExchange-EnrichVulnerability` to `CywareIntelExchangeVulnerabilityEnrichment_CL` and `CywareIntelExchange-SearchIndicators` to `CywareIntelExchangeIndicatorSearch_CL`. See their READMEs.

`CywareIntelExchange-PushAlertToCTIX` also reads the alert from the workspace, and has **CTIXSourceName** and **CTIXCollectionName**: the CTIX custom STIX source and collection the alerts are stored under. Create them in CTIX before the first push. Its **Default TLP** and **Default Tags** parameters set the TLP and tags of the indicators it sends (default: AMBER, `microsoft-sentinel`); the confidence comes from the alert severity. See its README.

## After deployment

1. **Authorize the Key Vault connection** for each playbook:
   1. Open the Logic App and go to **API connections**, then select `Keyvault-<playbook name>`.
   2. Select **Edit API connection > Authorize** and sign in, then select **Save**.

   The account you sign in with must be able to read the secrets: **Key Vault Secrets User** (RBAC vault) or **Get** and **List** on secrets (access policy vault). The playbook reads the vault as this account.

   Redeploying a playbook resets its Key Vault connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.
2. Give analysts who run the playbooks the **Logic App Operator** (or Logic App Contributor) role on them or their resource group, and at least the **Reader** role on the resource group so that the playbooks appear in the workbook's playbook lists.
3. The **Monitoring Metrics Publisher** role that the deployment gives each playbook on the results data collection rule can take up to 30 minutes to apply. Until then the workbook shows no results, but the playbooks work.

To change the credentials later, add a new version of the secret in Key Vault. The next playbook run uses it; there's no need to redeploy.

## Running from the workbook

In the **Cyware Intel Exchange Actions** workbook:

1. Select an indicator in the grid. The Time Range, IOC Type, Source and Risk Score filters, plus the indicator search box, apply to the grid. The **Open** link in each row opens the indicator in CTIX.
2. Use one of the actions below the grid, in this order: **Add New Indicator** (a new indicator typed in), **Update Indicator Status**, **Add to Allowlist**, **Update Tags**, **Add Note**, **Update Bulletin Tags** (a Threat Bulletin title or ID typed in, because bulletins are not ingested into Sentinel) and **Set Analyst Score**. Allowlisting, deprecating and other status changes are in **Update Indicator Status**.
   - Each action has its own playbook dropdown as its first field. It lists the Logic Apps whose name contains `CywareIntelExchange` and preselects the default name.
   - The actions on an indicator have an **Indicator Selection** field: **Selected indicator** uses the indicator selected in the grid; **Enter manually** takes an indicator that isn't selected, as its CTIX ID or its value.
   - A button shows once its fields are filled in; until then a hint below the fields says what to enter.
   - If a playbook isn't deployed, its dropdown is empty, its button stays hidden, and the section shows a "playbook is not deployed" message.
3. The button opens a panel showing the request. Select the button there to run the playbook.
4. The result shows in the table below the action: select the table's refresh button after the run. It shows only runs started since the workbook was opened, for the selected indicator.

The **Add Indicator to CTIX Watchlist** and **Get Watchlist Occurrences** sections work on the indicator selected in the **Indicators** grid, or on a value typed in with **Indicator Selection** set to **Enter manually** (for example an indicator from another threat intelligence source, or a keyword). Then:

- **Add to CTIX Watchlist** runs `CywareIntelExchange-AddIndicatorToWatchlist`.
- **Get Occurrences** runs `CywareIntelExchange-GetWatchlistOccurrences`. The results show in the **Watchlist Occurrences** grid a few minutes later (up to 15 minutes the first time); refresh the grid to see them. The grid shows the latest lookup of the selected indicator since the workbook was opened; after reopening the workbook, run **Get Occurrences** again.

The **Push Alerts to CTIX** section lists Microsoft Sentinel alerts (`SecurityAlert`) in the time range, with their shareable IOCs and how many are new to CTIX. Alerts whose IOCs are all CTIX indicators already are not listed. Select one, then **Push to CTIX** runs `CywareIntelExchange-PushAlertToCTIX`.

The **Enrich Vulnerability** section runs `CywareIntelExchange-EnrichVulnerability` on a CVE ID typed in, and the **Search Indicators** section runs `CywareIntelExchange-SearchIndicators` with the filters entered. Both show their results in a grid below the button; see their READMEs.

The workbook calls the playbook's `manual` HTTP trigger through the ARM action `{playbook resource ID}/triggers/manual/run`. Changes are made in CTIX and appear in the workbook after the data connector ingests the updated indicator.

## Inputs

Each workbook playbook has an HTTP Request trigger named `manual`. A request with a wrong or missing field gets HTTP 400: from the trigger's schema validation, or, for `CywareIntelExchange-AddIndicatorToAllowlist`, `CywareIntelExchange-AddNewIndicator`, `CywareIntelExchange-UpdateIndicatorStatus`, `CywareIntelExchange-EnrichVulnerability` and `CywareIntelExchange-SearchIndicators`, from the playbook's own input checks. The tag, note and analyst score playbooks take the indicator as `indicatorId`, and the status playbook as `ctixId`: its CTIX ID (the `CtixId` column of the `CywareIntelExchangeIndicators` parser, which is what the workbook sends for a selected indicator) or its value. A value is looked up in CTIX, and every indicator with that value is updated.

Each playbook responds with HTTP 200 and the CTIX response on success. On failure it responds with an error status and a message: for example 400 (invalid input), 404 (indicator, value or bulletin not found in CTIX), 401 (CTIX authentication failed) or 500, or the status CTIX returned. Each playbook's README lists its results. To test without the workbook, open the Logic App, select **Run with payload**, and paste one of the examples from the playbook's readme.
