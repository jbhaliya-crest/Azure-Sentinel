# Cyware Intel Exchange - Add New Indicator

## Summary

This playbook adds a single indicator to Cyware Intel Exchange (CTIX) with a title, confidence, TLP, tags and deprecation period, using the CTIX Quick Add API (`/conversion/quick-intel/create-stix/`). It is triggered by an HTTP request, normally from the **Add Indicator** button of the *Add New Indicator* section in the Cyware Intel Exchange Actions workbook.

The playbook authenticates with CTIX using OAuth 2.0 (client credentials). The CTIX Open API Access ID and Secret Key are read from Azure Key Vault at run time and are not shown in the run history.

![Cyware Intel Exchange - Add New Indicator](./Images/Cyware-Intel-Exchange-Add-New-Indicator.png)

### Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `indicatorType` | Yes | | `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`, `MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SSDEEP`, `autonomous-system`, `directory`, `windows-registry-key` |
| `indicatorValue` | Yes | | The indicator, e.g. `192.0.2.1` or `example.com` |
| `title` | No | Added from Microsoft Sentinel | Title of the intel in CTIX |
| `confidence` | No | 100 | Confidence score, 0-100 |
| `tlp` | No | AMBER | `CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT`, `RED` |
| `tags` | No | | Comma-separated tags. `created_from_sentinel` is always added |
| `deprecatesAfterDays` | No | 180 | Days after which the indicator is deprecated in CTIX |

Invalid inputs are rejected with HTTP 400 and the reason, without calling CTIX. The run is then marked **Failed** with the reason (for example `InvalidInput`).

### Supported indicator types

The playbook sends the indicator in the `indicators` object of the CTIX Quick Add Intel API, so it supports the IOC types that CTIX creates as **indicators**:

| Type | Value format |
|---|---|
| `ipv4-addr`, `ipv6-addr` | IP address |
| `domain-name`, `url`, `email-addr` | Domain, URL, email address |
| `MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512` | Hex hash |
| `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512` | Hex hash |
| `SSDEEP` | Fuzzy hash, e.g. `3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C` |
| `autonomous-system` | `AS` followed by the number, e.g. `AS64512` |
| `directory` | Path, e.g. `C:\temp\drop` |
| `windows-registry-key` | Key path, e.g. `HKEY_CURRENT_USER\Software\Example` |

The CTIX Quick Add Intel documentation lists twelve of these types: IPv4, IPv6, Domain, URL, Email, MD5, SHA1, SHA224, SHA256, SHA384, SHA512 and SSDEEP. The same endpoint also accepts the SHA3 types, autonomous system, directory and Windows registry key.

The following types are **not** offered. CTIX rejects them in the `indicators` object, or stores them as observables instead of indicators, so they would not be ingested into Microsoft Sentinel by the data connector: artifact, file name, MAC address, mutex, network traffic, process, software, user account, X.509 certificate, YARA and email message.

### How it works

1. The playbook validates the inputs (type, value, confidence 0-100, TLP, days greater than 0).
2. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth token (`POST /oauth2/token/`).
3. It creates the indicator with `POST /conversion/quick-intel/create-stix/` (bearer token). The tags are the entered tags plus `created_from_sentinel`, and `valid_until` is the number of days entered.
4. It checks the result with `GET /conversion/quick-intel/receive-report/?task_id=<task id>` every 30 seconds, for up to 20 checks or 11 minutes.

The report status returned by CTIX is handled as follows:

| `report_status` | Meaning | Playbook |
|---|---|---|
| `PENDING`, `PROCESSING` | CTIX is still creating the indicator | Keeps checking. If CTIX has not finished after 20 checks or 11 minutes, the run fails with the code `TaskNotCompleted` and the result `Failed` (the result is unknown, the indicator may still be created) |
| `CREATED` | Indicator created | Run succeeds |
| `PARTIALLY_SUCCESSFUL` | Created with some issues | Run succeeds |
| `FAILED`, `DELETED` | CTIX could not create the indicator | Run fails with CTIX's `error_message` and `failures` |

CTIX answers HTTP 400 with `report_status` `FAILED` for a failed task; the playbook treats that as a result, not as a connection error. If CTIX rejects the request itself (for example an invalid IP address), the playbook responds with the status code that CTIX returned and CTIX's message, and the run is marked **Failed**.

If the secrets cannot be read from Key Vault, the *Handle Key Vault Error* scope responds with HTTP 500 and ends the run as **Failed**. The scope is skipped when the secrets are read successfully. If the CTIX token request fails, the playbook responds with HTTP 401 and the run is marked **Failed**.

### Result in the workbook

Every run writes its result to the `CywareIntelExchangePlaybookResults_CL` table in the Microsoft Sentinel workspace: **Succeeded** with a confirmation, or **Failed** with the reason (for example CTIX's error message). The Cyware Intel Exchange Actions workbook shows the latest result for the indicator below the action; select refresh on the result table after running the action.

The table has the columns `TimeGenerated`, `RunId`, `Playbook`, `Action`, `CtixId`, `Indicator`, `Status`, `Message` and `Details`. The playbook sends the rows with the Azure Monitor Logs Ingestion API through the `CywareIntel-Results-<suffix>` data collection rule (one per workspace; the suffix is generated from the workspace), using its managed identity. The deployment creates the table and the rule, or reuses them if another Cyware Intel Exchange playbook already created them. If a row cannot be written, the playbook run is not affected.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. Deploy this playbook into the same resource group and subscription as the Microsoft Sentinel workspace and note the workspace name.
5. The account that deploys the playbook needs permission to create role assignments (**Owner** or **User Access Administrator** on the resource group), because the playbook's managed identity is given the **Monitoring Metrics Publisher** role on the data collection rule for the playbook results.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-AddNewIndicator). Keep the default so the Cyware Intel Exchange Actions workbook selects it automatically.
   * **CTIX Base URL**: Base URL of Cyware Intel Exchange. Only secure, HTTPS based URLs are allowed (e.g. https://yourtenant.cyware.com/ctixapi).
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as secrets named 'CTIX-Access-ID' and 'CTIX-Secret-Key'.
   * **Tenant Id**: Microsoft Entra ID Tenant ID where the Key Vault is located (Azure Portal → Microsoft Entra ID → Overview).
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace, in the same resource group and subscription as the playbook.
   * **Workspace Location**: Azure region of the Microsoft Sentinel workspace, for example `eastus` (default: the region of the resource group). The data collection rule for the playbook results is created in this region.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520New%2520Indicator%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Add%2520New%2520Indicator%2Fazuredeploy.json)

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

The CTIX Open API credential must belong to a CTIX user that is allowed to create intel.

#### d. Playbook results (assigned by the deployment)

The deployment gives the playbook's managed identity the **Monitoring Metrics Publisher** role on the `CywareIntel-Results-<suffix>` data collection rule, so that it can write its results. A new role assignment can take up to 30 minutes to apply; until then no results are shown in the workbook, but the playbook works.

### Using the workbook

1. In Microsoft Sentinel → Workbooks, open the *Cyware Intel Exchange Actions* workbook.
2. In the *Add New Indicator* section, select the playbook, the Indicator Type and enter the Indicator Value. Optionally set Title, Confidence, TLP, Tags and Deprecates after (in days).
3. Click **Add Indicator**, then confirm in the dialog.

When the playbook is started from the workbook, nothing waits for its HTTP response, so the *Response* steps are shown as **Skipped** in the run history. The playbook still follows the CTIX task until it completes. If CTIX cannot create the indicator, the playbook run fails with the reason (shown in the result table of the workbook and in the playbook run history). A **Succeeded** run means CTIX reported the task as created.

To verify the result in CTIX, search the indicator value in Threat Data. It is created with source **Import**, the entered TLP, the entered tags plus `created_from_sentinel`, and a valid-until date after the entered number of days.

### Calling the playbook directly

The playbook can also be called with a POST request to its HTTP trigger URL (Logic App → Overview → Trigger history → copy the callback URL), or tested with **Run with payload** in the Logic App designer. The trigger does not validate the request body against its schema; the playbook checks the inputs itself and responds with HTTP 400 and the reason if a field is missing or invalid (see [Inputs](#inputs)). The callback URL contains a signature; treat it as a secret.

Example request body:

```json
{
  "title": "Added from Microsoft Sentinel",
  "indicatorType": "ipv4-addr",
  "indicatorValue": "198.51.100.253",
  "confidence": "100",
  "tlp": "AMBER",
  "tags": "",
  "deprecatesAfterDays": "180"
}
```

A direct call returns HTTP 200 with `{"status": "Submitted", ...}` and the CTIX task ID as soon as CTIX accepts the request. If the input is invalid it returns HTTP 400 with the reason; if CTIX rejects the request it returns the status code that CTIX returned with CTIX's message.
