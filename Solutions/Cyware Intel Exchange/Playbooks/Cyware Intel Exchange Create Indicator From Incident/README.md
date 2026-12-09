# Cyware Intel Exchange - Create Indicator from Incident

## Summary

This playbook is triggered automatically by an automation rule when a Microsoft Sentinel incident is created, or manually from an incident. It collects the IOCs of the incident and creates them as STIX indicators in Cyware Intel Exchange (CTIX) with the STIX bundle ingestion API (`/ingestion/ingestion-api/ingest_bundle/`). The indicator details come from the incident itself and from the playbook parameters, so the playbook works on any incident, whatever created it (an analytics rule, an alert, a threat intelligence match or a manual incident). The result is added to the incident as a comment.

The playbook authenticates with CTIX using OAuth 2.0 (client credentials). The CTIX Open API Access ID and Secret Key are read from Azure Key Vault at run time and are not shown in the run history.

![Cyware Intel Exchange - Create Indicator from Incident](./Images/Cyware-Intel-Exchange-Create-Indicator-From-Incident.png)

### IOCs sent to CTIX

| Microsoft Sentinel entity | Value | STIX pattern |
|---|---|---|
| IP | Address | `[ipv4-addr:value = '…']` / `[ipv6-addr:value = '…']` |
| DNS | Domain name | `[domain-name:value = '…']` |
| URL | URL | `[url:value = '…']` |
| Mailbox | Primary address | `[email-addr:value = '…']` |
| File hash (MD5, SHA1, SHA256) | Hash value | `[file:hashes.'SHA-256' = '…']` |
| File | File name | `[file:name = '…']` |
| Registry key | Hive and key | `[windows-registry-key:key = '…']` |
| Account | Account name | `[user-account:account_login = '…']` |
| Mail message | Subject | `[email-message:subject = '…']` |

Duplicate values are sent once. Incidents without any of these entities end without calling CTIX (the run ends **Cancelled**).

### How it works

1. The playbook collects the IOCs from the incident entities (table above). If there are none, the run ends **Cancelled** without calling CTIX.
2. It builds one STIX indicator per IOC from the incident and the playbook parameters (see *Values used for each IOC*). The IOCs are not looked up in any Microsoft Sentinel table.
3. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth token (`POST /oauth2/token/`).
4. It finds the CTIX source and collection by exact name (case-insensitive):
   * `GET /conversion/feed-sources/` with query parameters `q=<source name>`, `page=1`, `page_size=100`.
   * `GET /conversion/feed-sources/collection/` with query parameters `source=<source id>`, `page=1`, `page_size=100`.
5. It sends the indicators as one STIX bundle with `POST /ingestion/ingestion-api/ingest_bundle/`. The call is retried twice, 10 seconds apart.

   | Case | Request body (besides `bundle`) |
   |---|---|
   | Source and collection found | `source_id`, `collection_id`, `source_type: MISCELLANEOUS` |
   | Source or collection not found | `source_name`, `collection_name`, `source_type: CUSTOM_STIX_SOURCES` |

   In the second case CTIX stores the indicators under the **Import** source, in a collection with the collection name you configured (created if it does not exist), even when a source with the configured name exists.
6. It checks the task with `GET /openapi/ingestion-status/<task_id>/` every 30 seconds, for up to 10 minutes, until CTIX has finished processing it (the state is no longer `ACCEPTED`, `PENDING`, `QUEUED`, `IN_PROGRESS` or `PROCESSING`, for example `COMPLETED`).
7. It adds a comment to the incident with the task ID, the state and a table of the IOCs sent (type, value, TLP and confidence).

### Values used for each IOC

Every indicator is built from the incident and the playbook parameters:

| CTIX indicator field | Value |
|---|---|
| Value and type | The IOC from the incident entity |
| Description | `Seen in Microsoft Sentinel incident #<number>: <title>` (from the incident) |
| External reference | Source `Microsoft Sentinel`, external ID = the incident number, description `Incident #<number>: <title>`, URL = the incident link (from the incident) |
| Labels (tags) | The labels of the incident plus the **Default Tags** parameter |
| TLP | **Default TLP** parameter |
| Confidence | From the incident severity: High 92, Medium 65, Low 30, Informational 10 |
| Valid from | Time of the run (valid until is set by CTIX) |
| Indicator type, revoked | `malicious-activity`, not revoked |

All IOCs are sent, including IOCs that Microsoft Sentinel already holds as threat intelligence (for example from another feed or from Cyware Intel Exchange). If an IOC already exists in CTIX, CTIX updates it (see *Running the playbook again*).

The description of each indicator is shown in CTIX in the **Source Details** of the indicator (not in the analyst description box). The incident link is also shown in the **External References** section of the indicator, with the incident number, description and a clickable URL.

CTIX calculates the indicator's confidence score itself, so the value shown in CTIX can differ from the confidence the playbook sends. The sent value is shown as the source confidence.

### Running the playbook again

If an IOC already exists in CTIX (for example the playbook runs again, or a second incident contains the same IOC), CTIX updates the existing indicator instead of creating a duplicate: it refreshes the modified time and the valid until date, and keeps the source, collection, TLP and tags.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters:
   * **Playbook Name**: Name of the playbook (default: CywareIntelExchange-CreateIOCFromIncident).
   * **CTIX Base URL**: Base URL of Cyware Intel Exchange. Only secure, HTTPS based URLs are allowed (e.g. https://yourtenant.cyware.com/ctixapi).
   * **Key Vault Name**: Name of the Azure Key Vault where the CTIX Access ID and Secret Key are stored as secrets named 'CTIX-Access-ID' and 'CTIX-Secret-Key'.
   * **Tenant Id**: Microsoft Entra ID Tenant ID where the Key Vault is located (Azure Portal → Microsoft Entra ID → Overview).
   * **CTIX Source Name**: CTIX source for the created indicators (default: Microsoft Sentinel). It must exist in CTIX; otherwise the indicators are created under the Import source.
   * **CTIX Collection Name**: CTIX collection of that source (default: Microsoft Sentinel Incidents). If the source or the collection is not found, the indicators are created under the Import source in a collection with this name.
   * **Default TLP**: TLP of the created indicators (default: AMBER).
   * **Default Tags**: Comma-separated tags added to every created indicator, in addition to the labels of the incident (default: microsoft-sentinel).

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Create%2520Indicator%2520From%2520Incident%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Create%2520Indicator%2520From%2520Incident%2Fazuredeploy.json)

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Grant Microsoft Sentinel access

The deployment gives the playbook's managed identity the **Microsoft Sentinel Responder** role on the resource group it is deployed to; it is used to add the incident comments. The account that deploys the playbook needs **Owner** or **User Access Administrator** on the resource group. A new role assignment can take a few minutes to apply.

Deploy the playbook in the resource group of the Microsoft Sentinel workspace. If the workspace is in another resource group, assign the role there manually (Logic app → Identity → Azure role assignments).

#### c. Attach the playbook to an automation rule or run it manually

1. In Microsoft Sentinel → Settings → Playbook permissions, allow Microsoft Sentinel to run playbooks in the playbook's resource group.
2. **Automatic**: create an automation rule that runs this playbook when an incident is created.
3. **Manual**: from an incident, select Actions → Run playbook and choose this playbook.

### Notes

* CTIX creates the indicators asynchronously. The playbook checks the CTIX task status every 30 seconds for up to 10 minutes; if CTIX is still processing after that, the incident comment says so and shows the CTIX task ID.
* If the secrets cannot be read from Key Vault, the playbook run fails with the reason.
* If CTIX authentication fails or CTIX rejects the request, a comment is added to the incident and the playbook run fails with the reason.
* Comments are not added when the incident already has 100 comments.
