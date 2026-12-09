# Cyware Intel Exchange - Create Bulk IOCs from Microsoft Sentinel

## Summary

This playbook runs on a schedule, every hour by default (you can change the interval when you deploy it). It queries the Microsoft Sentinel `ThreatIntelIndicators` table for indicators that were added or updated since the previous run by any source **other than Cyware Intel Exchange**, and pushes their values to Cyware Intel Exchange (CTIX) in batches of 1000 with the Bulk Lookup and Create API (`/ingestion/threat-data/bulk-lookup-and-create/?create=true`). CTIX detects the IOC type, creates only the valid IOCs that do not already exist, and skips invalid values, so no duplicates are created.

The playbook authenticates with CTIX using OAuth 2.0 (client credentials). The CTIX Open API Access ID and Secret Key are read from Azure Key Vault at run time and are not shown in the run history.

![Cyware Intel Exchange - Create Bulk IOCs from Microsoft Sentinel](./Images/Cyware-Intel-Exchange-Create-Bulk-IOCs.png)

### Which indicators are sent

Each run covers the interval before its scheduled time (with the default 1 hour, the 10:00 run covers 09:00-10:00 UTC; with 6 hours, the 12:00 run covers 06:00-12:00 UTC), so consecutive runs neither overlap nor leave gaps. From that window, the playbook takes the latest version of each indicator and sends its value when the indicator:

* was not ingested by the Cyware Intel Exchange data connector (`SourceSystem` does not start with `CywareIntelExchange`),
* is active, not deleted and not revoked,
* has a value of at most 1000 characters.

Duplicate values are sent once, and at most 100,000 values are sent per run.

### How it works

1. **Window:** the playbook sets the window to the configured interval before the scheduled time of the run (UTC). A manual **Run trigger** covers the interval before the click.
2. **Query:** `POST /v1/workspaces/<workspace id>/query` on Log Analytics with the playbook's managed identity returns the values that meet the conditions above. If the query fails, the run ends **Failed**. If there are no values, the run ends successfully without calling CTIX.
3. **Authentication:** it reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth token (`POST /oauth2/token/`).
4. **Create:** it splits the values into batches of 1000 and sends each batch, one after the other, with `POST /ingestion/threat-data/bulk-lookup-and-create/` and query parameter `create=true`. A failed call is retried 3 times with an increasing delay (20 seconds up to 5 minutes).

   ```json
   {
     "ioc_values": ["203.0.113.211", "example.com", "..."],
     "metadata": { "tlp": "AMBER", "confidence": 100, "tags": ["created_from_sentinel"], "description": "<CTIX Description>" },
     "source": { "source_name": "Microsoft Sentinel" },
     "collection": { "collection_name": "Microsoft Sentinel Collection" }
   }
   ```

5. **Result per batch:** CTIX looks up each value and detects its type. From the response, the playbook counts:
   * `values_not_found.total_valid`: valid values that CTIX does not have yet and is creating (shown as *submittedForCreation*),
   * `found_iocs.total`: values that already exist in CTIX (not changed),
   * `values_not_found.total_invalid`: values CTIX cannot type or rejects, for example `999.1.1.1` (not created),
   * the CTIX task ID.

   The types can be mixed in one request, so the playbook sends plain values. IP addresses, domains, URLs, email addresses and file hashes are created as indicators.

### What CTIX creates

Every new indicator gets the TLP, confidence and description from the parameters, and these tags: the **CTIX Tags** you entered, `created_from_sentinel`, and `created_using_openapi_lookup` (added by CTIX). CTIX adds ` (OpenAPI)` to the source and collection names, so with the defaults they are *Microsoft Sentinel (OpenAPI)* and *Microsoft Sentinel Collection (OpenAPI)*.

CTIX scores the indicators itself, so the confidence you see in CTIX can differ from the configured value (for example 96 instead of 100). The playbook uses the same TLP, confidence, tags and description for all values of a run. Values that already exist in CTIX are not changed.

The playbook does not wait for CTIX to finish creating the indicators; CTIX creates them asynchronously a few seconds after the call.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. Deploy the playbook in the resource group and subscription of the Microsoft Sentinel workspace. The account that deploys it needs **Owner** or **User Access Administrator** on the resource group, because the deployment assigns a role to the playbook's managed identity.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-CreateBulkIOCs).
   * **CTIX Base URL**: Base URL of Cyware Intel Exchange. Only secure, HTTPS based URLs are allowed (e.g. https://yourtenant.cyware.com/ctixapi).
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as secrets named 'CTIX-Access-ID' and 'CTIX-Secret-Key'.
   * **Tenant Id**: Microsoft Entra ID Tenant ID where the Key Vault is located.
   * **Workspace Name**: Name of the Microsoft Sentinel (Log Analytics) workspace, in the same resource group and subscription as the playbook.
   * **Interval Hours**: How often the playbook runs, in hours (whole number, 1-168; default: 1). Choose it together with how quickly you need new indicators in CTIX: a longer interval means larger batches per run (at most 100,000 values per run). The query looks back for the interval plus 2 hours (at least 24 hours), so intervals above 24 hours are fully covered.
   * **CTIX Source Name**: CTIX source for the created indicators (default: Microsoft Sentinel). CTIX adds " (OpenAPI)" to the name.
   * **CTIX Collection Name**: CTIX collection for the created indicators (default: Microsoft Sentinel Collection). CTIX adds " (OpenAPI)" to the name.
   * **CTIX Description**: Description added to the created indicators (default: *Indicator collected from the Microsoft Sentinel ThreatIntelIndicators table.*)
   * **CTIXTLP**: TLP of the created indicators: CLEAR, GREEN, AMBER, AMBER+STRICT or RED (default: AMBER).
   * **CTIX Confidence**: Confidence score, 0-100 (default: 100).
   * **CTIX Tags**: Comma-separated tags. The tag `created_from_sentinel` is always added.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Create%2520Bulk%2520IOCs%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Create%2520Bulk%2520IOCs%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Grant workspace access

The deployment gives the playbook's managed identity the **Log Analytics Reader** role on the workspace, so it can query the ThreatIntelIndicators table. This is the only role the playbook needs. A new role assignment can take a few minutes to apply; a run in that window fails with HTTP 403 and the run ends **Failed**.

If the deploying account could not create the role assignment, assign it manually: go to the Log Analytics workspace → Access control (IAM) → Add → Add role assignment → **Log Analytics Reader** → Managed identity → Logic app → select this playbook.

### Run results

The `Compose_Run_Summary` action of each run shows the time window, the number of values found, how many were submitted for creation, already in CTIX or invalid, and the CTIX task IDs. The run fails when the table cannot be queried, the secrets cannot be read, CTIX authentication fails, or any batch is rejected by CTIX. A run without new indicators ends successfully without calling CTIX.

Each run covers one fixed window of the configured interval. If a run fails (or the logic app is disabled), the indicators of that window are not sent again by a later run. To resend them, run the trigger manually within one interval of their ingestion, or add the values with the *Add New Indicator* playbook.

To run the playbook manually, open the logic app and select **Overview → Run Trigger → Recurrence**. The run covers the interval before the click. Indicators appear in the `ThreatIntelIndicators` table a few minutes after they are uploaded, so run it after that.
