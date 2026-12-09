# Cyware Intel Exchange - Add Indicator to Allowlist

## Summary

This playbook adds a benign indicator (for example a company IP, a trusted domain or a known-good file hash) to the Cyware Intel Exchange (CTIX) allowlist (`POST /conversion/allowed_indicators/`), so CTIX stops treating it as a threat and stops sharing it downstream. After the indicator is added, the playbook also sets the **valid until** time of the matching Cyware Intel Exchange indicator in Microsoft Sentinel to the current time, so the **Delete Expired CTIX Indicators** playbook removes it from Microsoft Sentinel the next time it runs.

It is triggered by an HTTP request, normally from the **Add to Allowlist** button of the *Add Indicator to Allowlist* section in the Cyware Intel Exchange Actions workbook.

The playbook authenticates with CTIX using OAuth 2.0 (client credentials). The CTIX Open API Access ID and Secret Key are read from Azure Key Vault at run time and are not shown in the run history. Calls to Microsoft Sentinel use the playbook's managed identity.

> **Note:** The playbook adds the indicator **by type and value**, so it also works for an indicator that does not exist in Cyware Intel Exchange. CTIX creates the allowlist entry anyway. Only indicators that the Cyware Intel Exchange data connector ingested into Microsoft Sentinel (source `CywareIntelExchange`) are expired in Microsoft Sentinel. For a value that came from another threat intelligence feed, or that is not in Microsoft Sentinel at all, no Microsoft Sentinel indicator is changed (`sentinel.matched` is 0 in the response).

![Cyware Intel Exchange - Add Indicator to Allowlist](./Images/Cyware-Intel-Exchange-Add-Indicator-To-Allowlist.png)

### Inputs

| Input | Required | Description |
|---|---|---|
| `indicatorType` | Yes | One of the supported types below. Not used when `indicatorValue` is a CTIX ID |
| `indicatorValue` | Yes | The indicator to allowlist, or its CTIX ID. A CTIX ID is read with `GET /ingestion/threat-data/indicator/<id>/basic/` and its value and type are used; an ID that CTIX does not know fails the run |
| `reason` | No | Reason for adding to the allowlist (default: Added from Microsoft Sentinel) |

### Supported indicator types

The playbook supports the 22 types that the CTIX allowlist accepts:

| Type | Value format |
|---|---|
| `ipv4-addr`, `ipv6-addr` | IP address |
| `domain-name`, `url`, `email-addr` | Domain, URL, email address |
| `autonomous-system` | `AS` followed by the number, e.g. `AS64512` |
| `MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512` | Hex hash |
| `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512` | Hex hash |
| `SSDEEP` | Fuzzy hash, e.g. `3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C` |
| `cidr` | CIDR range, e.g. `192.0.2.184/29` |
| `mutex` | Mutex name |
| `user-agent` | User agent string |
| `user-account` | Account name |
| `windows-registry-key` | Key path, e.g. `HKEY_CURRENT_USER\Software\Example` |

The type is case-sensitive (for example `SHA-256`, not `sha256`). CTIX does not allow the following types in its allowlist, so they cannot be added: artifact, file name, MAC address, process, directory, email message, network traffic, X.509 certificate, software and YARA.

Types the playbook does not support are rejected with HTTP 400 and the list of supported types, without calling CTIX.

### How it works

1. The playbook validates the inputs: the value must not be empty, and the type must be supported (the type is not checked when the value is in CTIX ID format).
2. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth token (`POST /oauth2/token/`).
3. If the value is in CTIX ID format, it reads the indicator with `GET /ingestion/threat-data/indicator/<id>/basic/` and uses the indicator's value and type from CTIX. If CTIX does not return the indicator, the playbook responds with HTTP 404 and the run is marked **Failed**.
4. It adds the indicator to the allowlist with `POST /conversion/allowed_indicators/` and body `{"type": "<type>", "values": ["<value>"], "reason": "<reason>"}`. The call is retried twice, 10 seconds apart.
5. It reads the CTIX result:

   | CTIX result | Playbook status |
   |---|---|
   | `details.new_created` has the value | **Added** |
   | `details.already_exists` has the value | **AlreadyAllowlisted** |
   | the value is in `details.invalid`, or nothing was created | Rejected: HTTP 400 and the run is marked **Failed** |
   | CTIX answers with an error status | Rejected: the playbook responds with CTIX's status code and response, and the run is marked **Failed** |

6. For **Added** and **AlreadyAllowlisted**, it expires the indicator in Microsoft Sentinel:
   * `POST .../threatIntelligence/main/queryIndicators` with the indicator value as keyword, source `CywareIntelExchange`, and disabled indicators included.
   * It keeps the indicators whose name ends with ` - <value>` (the connector names indicators `Cyware Intel Exchange - <IOC type> - <value>`).
   * For each of them, `PUT .../threatIntelligence/main/indicators/<id>` sets `validUntil` to the current time.
7. It returns the result, including how many Microsoft Sentinel indicators were found and expired.

Running the playbook again for a value that is already allowlisted also performs step 6, so it can be used to expire a Microsoft Sentinel indicator that was missed earlier.

#### How the indicator leaves Microsoft Sentinel

1. This playbook sets `validUntil` of the Cyware Intel Exchange indicator in Microsoft Sentinel to the current time.
2. The **Delete Expired CTIX Indicators** playbook deletes the indicators of source `CywareIntelExchange` whose valid until time has passed, when it runs.

Until step 2 runs, the indicator stays in Microsoft Sentinel, but it is expired. Indicators from other sources are never changed, even when they have the same value.

### Result

* **Success:** HTTP 200 with

  ```json
  {
    "status": "Added",
    "message": "198.51.100.231 was added to the Cyware Intel Exchange allowlist.",
    "details": { "invalid": [], "new_created": ["198.51.100.231"], "already_exists": [] },
    "sentinel": { "matched": 1, "expired": 1, "errors": [] }
  }
  ```

  `status` is `AlreadyAllowlisted` if the value was already in the allowlist. `sentinel.matched` is the number of Cyware Intel Exchange indicators found in Microsoft Sentinel and `sentinel.expired` the number that were updated.
* **Invalid input or value not accepted by CTIX:** HTTP 400 with the reason, for example `indicatorValue is required.` or `CTIX did not accept 'not-an-ip' as a valid ipv4-addr value.` The run is marked **Failed**.
* **Unknown CTIX ID:** HTTP 404 with the reason, for example `No indicator with CTIX ID '<id>' in CTIX.` The run is marked **Failed**.
* **Request rejected by CTIX:** the playbook responds with the status code that CTIX returned and `Cyware Intel Exchange rejected the request: <CTIX response>`. The run is marked **Failed**.
* **Microsoft Sentinel update failed:** the indicator is in the CTIX allowlist, but the Microsoft Sentinel query or update returned an error. The HTTP 200 response lists the errors in `sentinel.errors` and the run ends **Failed** with the error code `SentinelExpiryError`. The usual cause is a missing role (see the post-deployment instructions).
* **Key Vault or authentication problem:** if the secrets cannot be read, the *Handle Key Vault Error* scope responds with HTTP 500 and the run fails; if the CTIX token request fails, the playbook responds with HTTP 401 and the run fails.

When the playbook is started from the workbook, nothing waits for its HTTP response, so the *Response* steps are shown as **Skipped** in the run history. The work is still done, and a **Succeeded** run means the indicator was added and expired.

### Result in the workbook

Every run writes its result to the `CywareIntelExchangePlaybookResults_CL` table in the Microsoft Sentinel workspace: **Succeeded** with a confirmation, or **Failed** with the reason (for example CTIX's error message). The Cyware Intel Exchange Actions workbook shows the latest result for the indicator below the action; select refresh on the result table after running the action.

The table has the columns `TimeGenerated`, `RunId`, `Playbook`, `Action`, `CtixId`, `Indicator`, `Status`, `Message` and `Details`. The playbook sends the rows with the Azure Monitor Logs Ingestion API through the `CywareIntel-Results-<suffix>` data collection rule (one per workspace; the suffix is generated from the workspace), using its managed identity. The deployment creates the table and the rule, or reuses them if another Cyware Intel Exchange playbook already created them. If a row cannot be written, the playbook run is not affected.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. Deploy this playbook into the same resource group and subscription as the Microsoft Sentinel workspace and note the workspace name.
5. Deploy the **Delete Expired CTIX Indicators** playbook as well, so that allowlisted indicators are removed from Microsoft Sentinel.
6. The account that deploys the playbook needs permission to create role assignments (**Owner** or **User Access Administrator** on the resource group), because the playbook's managed identity is given the **Microsoft Sentinel Contributor** role on the workspace and the **Monitoring Metrics Publisher** role on the data collection rule for the playbook results.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-AddIndicatorToAllowlist). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of Cyware Intel Exchange. Only secure, HTTPS based URLs are allowed (e.g. https://yourtenant.cyware.com/ctixapi).
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as secrets named 'CTIX-Access-ID' and 'CTIX-Secret-Key'.
   * **Tenant Id**: Microsoft Entra ID Tenant ID where the Key Vault is located (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace, in the same resource group and subscription as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Indicator%2520To%2520Allowlist%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520Indicator%2520To%2520Allowlist%2Fazuredeploy.json)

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

The CTIX Open API credential must belong to a CTIX user that is allowed to manage the allowed indicators.

#### d. Microsoft Sentinel Contributor role (assigned by the deployment)

The playbook uses its system-assigned managed identity to find and update the indicator in Microsoft Sentinel, so the deployment gives it the **Microsoft Sentinel Contributor** role on the workspace. A new role assignment can take a few minutes to apply.

If the deploying account could not create the role assignment, assign it manually:

1. Go to the Log Analytics workspace of Microsoft Sentinel → Access control (IAM) → Add role assignment.
2. Select the **Microsoft Sentinel Contributor** role.
3. Under Members, choose Managed identity and select the playbook (Logic app).
4. Select Review + assign.

Without this role the indicator is still added to the CTIX allowlist, but the run ends **Failed** with `SentinelExpiryError`.

#### e. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

In the **Cyware Intel Exchange Actions** workbook, go to the *Add Indicator to Allowlist* section and choose the **Indicator Selection**:
* **Selected indicator**: select a row in the indicators table; the value and type are taken from that row. Types that the allowlist does not support are shown as not supported and are rejected.
* **Enter manually**: type the indicator value and select the Indicator Type (all 22 types are listed), or type the indicator's CTIX ID (the type is then read from CTIX). Use this for an indicator that is not in the indicators table.

Enter an **Allowlist Reason** (default: Added from Microsoft Sentinel), then select **Add to Allowlist** and confirm.

To verify the result:
* In CTIX, open the allowed indicators list and search for the value.
* In Microsoft Sentinel, check the indicator's valid until time:

  ```kql
  ThreatIntelIndicators
  | where ObservableValue == "<value>"
  | summarize arg_max(TimeGenerated, *) by Id
  | project TimeGenerated, SourceSystem, ObservableValue, ValidUntil, IsActive
  ```

  The table can lag by a few minutes behind the Microsoft Sentinel API.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger does not validate the request body against its schema; the playbook checks the inputs itself and responds with HTTP 400 and the reason if `indicatorValue` is empty or `indicatorType` is not a supported type (see [Result](#result)). The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{ "indicatorType": "ipv4-addr", "indicatorValue": "198.51.100.231", "reason": "Added from Microsoft Sentinel" }
```

A direct call returns the result as soon as the playbook finishes.
