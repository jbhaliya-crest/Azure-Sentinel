# Cyware Intel Exchange - Get Watchlist Occurrences for Incident

## Summary

This playbook runs on a Microsoft Sentinel incident, started manually with **Run playbook**. It checks every IOC from the entities of the incident against the Cyware Intel Exchange (CTIX) watchlist and adds the result to the incident as comments:

- **IOC on the watchlist:** one comment per IOC with the total number of occurrences and the latest 50 occurrences.
- **IOCs not on the watchlist:** one comment that lists them.

The playbook only reads from CTIX; it does not create or change anything there. To add a value to the watchlist, use **Add Indicator to CTIX Watchlist** in the Cyware Intel Exchange Actions workbook. To see every occurrence of a value, use **Get Watchlist Occurrences** in the same workbook.

![Cyware Intel Exchange - Get Watchlist Occurrences for Incident](./Images/Cyware-Intel-Exchange-Get-Watchlist-Occurrences-For-Incident.png)

### Which entities are used

The same entities as **Cyware Intel Exchange - Get Indicator Details**, because the CTIX watchlist can hold any value:

| Incident entity | Checked as |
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

Duplicate values are handled once. A value matches a watchlist entry when it is the same text, ignoring case and leading or trailing spaces. With no values, the run ends **Cancelled**.

### How it works

1. It collects the values from the entities of the incident.
2. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials). Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.
3. **Watchlist:** it reads the whole CTIX watchlist once with `GET /ingestion/watchlist/?page=<n>&page_size=100`, page after page, because the API has no filter by value.
4. **Occurrences:** for each value on the watchlist, `GET /ingestion/watchlist/<watchlist id>/feeds/?page=1&page_size=50`. CTIX returns the total number of occurrences and the newest occurrences first, so one call gives the latest 50.
5. **Comments** are added to the incident (`/Incidents/Comment`) as long as the incident has fewer than 100 comments (the Microsoft Sentinel limit). The comment count is checked once, when the run starts, so a run on an incident that is close to the limit can still fail to add its last comments. IOC values and matched object names are written with zero-width spaces so Microsoft Sentinel does not turn them into links.
6. **Failures:** if the secrets cannot be read from Key Vault, the run ends **Failed**. If CTIX authentication fails or the watchlist cannot be read, a comment with the reason is added and the run ends **Failed**.

### Comment content

For a value on the watchlist:

> **Cyware Intel Exchange - Watchlist occurrences**
> `203.0.113.88` is on the CTIX watchlist: **9 occurrences**.
> | Matched object | Type | Matched field | Source | Collection | Occurred |

| Column | Description |
|---|---|
| Matched object | Name of the CTIX object in which the value was observed (shortened to 120 characters) |
| Type | Type of that object, for example indicator or report |
| Matched field | Field of the object that contained the value |
| Source, Collection | Where CTIX received the object from |
| Occurred | When CTIX recorded the occurrence (UTC) |

- With more than 50 occurrences, the comment shows the latest 50 and says to use **Get Watchlist Occurrences** in the workbook for all of them. A Microsoft Sentinel comment is limited to 30,000 characters, so long values are shortened to keep 50 rows well under the limit; if the comment would still be too long, it shows the latest 20.
- A watchlist entry that is not active is marked *(the watchlist entry is inactive)*.
- A value on the watchlist with no occurrences yet gets a one-line comment that says so.
- If the occurrences of a value cannot be read, its comment says so; the other values are still handled.

### Parameters

| Parameter | Default | Description |
|---|---|---|
| Playbook Name | CywareIntelExchange-WatchlistOccForIncident | Name of the playbook |
| CTIX Base URL | | Base URL of the Open API, for example `https://yourtenant.cyware.com/ctixapi` |
| Key Vault Name, Tenant Id | | Key Vault with the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`, and its tenant |

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters described above.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Get%2520Watchlist%2520Occurrences%2520For%2520Incident%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Get%2520Watchlist%2520Occurrences%2520For%2520Incident%2Fazuredeploy.json)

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

#### c. Run the playbook

In Microsoft Sentinel → Settings → Playbook permissions, allow the resource group of the playbook. Then open an incident → Actions → **Run playbook** → select this playbook → **Run**.
