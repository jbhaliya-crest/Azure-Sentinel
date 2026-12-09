# Cyware Intel Exchange - Get Indicator Details

## Summary

This playbook runs on a Microsoft Sentinel incident. It takes every IOC from the entities of the incident, looks each one up in Cyware Intel Exchange (CTIX), and adds the CTIX details of every IOC to the incident as its own comment.

A value that is not in CTIX gets a comment that says so. The playbook only reads from CTIX; it does not create or change anything there.

![Cyware Intel Exchange - Get Indicator Details](./Images/Cyware-Intel-Exchange-Get-Indicator-Details.png)

### Which entities are used

Every incident entity that is an object in CTIX is looked up, and nothing is left out because of its value (private IP addresses are looked up too):

| Incident entity | Looked up as |
|---|---|
| IP | IPv4 or IPv6 address |
| DNS resolution | Domain |
| URL | URL |
| Mailbox | Email address |
| File hash | Hash value, of any algorithm |
| File | File name |
| Registry key | Registry key (`hive\key`) |
| Account | Account name |
| Mail message | Mail subject |

Duplicate values are handled once. The playbook handles every value of the incident, up to 100 per run, which is the limit of the CTIX lookup API. If the incident has more, the playbook adds a comment that says how many were not looked up. Other entity types (host, process, cloud application and so on) are not CTIX objects and are not looked up.

### How it works

1. It collects the values from the entities of the incident. With no values, the run ends **Cancelled**.
2. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
3. **Indicator lookup:** one call for all values: `POST /ingestion/openapi/bulk-lookup/indicator/?enrichment_data=true&page_size=100` with `{"value": ["..."]}`. CTIX matches the values case-insensitively and returns the indicators it has, with the latest enrichment results. The `page_size` query parameter is needed: without it CTIX returns only 10 results. The lookup finds IP addresses, domains, URLs, emails, hashes, autonomous systems and registry keys. It does not find file names, accounts or other values that CTIX cannot recognize from the text alone.
4. **Object search:** the values the lookup did not return are searched in groups of 20 with `POST /ingestion/threat-data/list/?page=1&page_size=100` and the query `value = "<value 1>" OR value = "<value 2>" ...`. It matches the whole value exactly, ignoring case, and finds every object type. It returns the core details but no enrichment results. If it returns both an indicator and an observable for a value, the indicator is used.
5. **Relations:** for each value found in CTIX, `GET /ingestion/threat-data/<object type>/<id>/relations/?page=1&page_size=50` returns the total number of relations and the first 50, as on the object's **Relations** tab in CTIX.
6. **Comment:** one comment per value is added to the incident (`/Incidents/Comment`), as long as the incident has fewer than 100 comments (the Microsoft Sentinel limit). The comment count is checked once, when the run starts, so a run on an incident that is close to the limit can still fail to add its last comments.
7. **Failures:** if the secrets cannot be read from Key Vault, the run ends **Failed**. If CTIX authentication or the indicator lookup fails, a comment with the reason is added and the run ends **Failed**. If the object search fails, the values it should have found are reported as not in CTIX; if the relations of a value cannot be read, its comment says so with the HTTP status. IOC values are written with zero-width spaces so Microsoft Sentinel does not turn them into links.

### Comment content

Fields without a value in CTIX are left out of the comment.

| Field | Description |
|---|---|
| Indicator, Type | The value and its CTIX type |
| CTIX ID | The CTIX object ID |
| Risk score, Analyst score, TLP | As in CTIX (the analyst TLP when set). Observables such as file names have no risk score (`NA`) |
| Status flags | Reviewed, deprecated, false positive and allowlisted |
| Valid until, First seen, Last seen | Times from CTIX |
| Sources, Tags | CTIX sources and tags |
| Enrichment tools with results | Tools that returned an enrichment result (indicator lookup only) |
| Details from | *CTIX indicator lookup*, or *CTIX object search* when enrichment results are not available |

Under the table, the comment shows the relations of the value, like the **Relations** tab of the object in CTIX:

- **Relations: <total>** with the count per object type, for example *Relations: 6 (incident 3 · malware 2 · report 1)*.
- A table with the CTIX **Relationship Details** columns: Object Type, Value, Relationship Type, Direction (**Forward**: from the value to the related object; **Reverse**: from the related object to the value, as on the Forward and Reverse tabs in CTIX), Relationship Source and Created Date.
- Up to 50 relations; with more, it says how many there are and to see all of them on the Relations tab in CTIX. If the comment would be longer than Microsoft Sentinel allows (about 30,000 characters), it shows the first 20 instead. A value without relations has no relations section.

### Parameters

| Parameter | Default | Description |
|---|---|---|
| Playbook Name | CywareIntelExchange-GetIndicatorDetails | Name of the playbook |
| CTIX Base URL | | Base URL of the Open API, for example `https://yourtenant.cyware.com/ctixapi` |
| Key Vault Name, Tenant Id | | Key Vault with the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`, and its tenant |

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters described above.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Get%2520Indicator%2520Details%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Get%2520Indicator%2520Details%2Fazuredeploy.json)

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

#### c. Attach the playbook

In Microsoft Sentinel → Settings → Playbook permissions, allow the resource group of the playbook. Then create an automation rule that runs this playbook when an incident is created, or run it manually from an incident (Actions → Run playbook).
