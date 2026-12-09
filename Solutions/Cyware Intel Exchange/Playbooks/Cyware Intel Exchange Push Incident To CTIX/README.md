# Cyware Intel Exchange - Push Microsoft Sentinel Incident to CTIX

## Summary

This playbook runs on a Microsoft Sentinel incident, started manually with **Run playbook**. It sends the incident to Cyware Intel Exchange (CTIX) as one STIX 2.1 bundle: **one CTIX incident for the Microsoft Sentinel incident**, linked to the IOCs, MITRE ATT&CK techniques, hosts and malware of **all its alerts**. The result is added to the incident as a comment.

It uses the same format as **Cyware Intel Exchange - Push Microsoft Sentinel Alert to CTIX**, which pushes a single alert from the Cyware Intel Exchange Actions workbook: a confidence from the severity, the TLP and tags from the playbook parameters, CTIX's existing MITRE ATT&CK techniques and the same relationships. The difference is that it creates one CTIX incident for the whole Microsoft Sentinel incident, not one per alert.

![Cyware Intel Exchange - Push Microsoft Sentinel Incident to CTIX](./Images/Cyware-Intel-Exchange-Push-Incident-To-CTIX.png)

### What is sent

| From the incident and its alerts | STIX object |
|---|---|
| The incident: description, severity, alert names, tactics, hosts, incident number, ID and link | `incident`, named `<incident title> (Incident <number>, <first 8 characters of the incident ID>)` |
| IP, domain (`dns`), URL and file hash (MD5, SHA-1, SHA-256) entities of all alerts | `indicator`, one per value, with a confidence from the **incident** severity (High 92, Medium 65, Low 30, Informational 10) and the TLP and tags set in the playbook parameters (default: TLP:AMBER, tag `microsoft-sentinel`), plus the incident labels as tags |
| MITRE ATT&CK techniques and sub-techniques of all alerts | `attack-pattern`, named after CTIX's existing technique (for example `T1059-Command and Scripting Interpreter`), so no duplicate technique is created |
| Host entities | `identity` (`identity_class: system`), named after the host |
| Malware entities | `malware` |

Relationships: the incident is `related-to` each indicator, technique, host and malware; each indicator `indicates` each malware; each malware `uses` each technique.

- Values found in several alerts are sent once.
- Internal, loopback and other non-public IP addresses are not sent.
- The CTIX incident's ID is derived from the Microsoft Sentinel incident ID, and the other IDs from their values. Pushing the incident again, for example after alerts were added to it, updates the same CTIX incident and adds the new objects. Objects of alerts that were removed from the incident stay in CTIX.
- An incident with nothing to share (no public IOCs, techniques, hosts or malware) is not pushed; the comment says so.

### How it works

1. It reads the CTIX Access ID and Secret Key from Key Vault and gets an OAuth 2.0 token (`POST /oauth2/token/`, client credentials).
2. One query on the workspace (Log Analytics API, with the playbook's managed identity) reads the incident from `SecurityIncident`, its alerts from `SecurityAlert`, and builds the STIX objects. If the incident is not in `SecurityIncident` yet (a very new incident), the run ends **Failed** with a comment; run it again a few minutes later.
3. For each technique, `POST /ingestion/threat-data/list/` with `type IN ('attack-pattern') AND value = '<technique ID>'` returns CTIX's existing attack pattern, whose name is used.
4. `POST /ingestion/threat-data/list/` with `type IN ('incident') AND value = '<CTIX incident name>'` checks whether the CTIX incident already exists, so the comment can say it was updated. If this lookup fails, the push goes on and the comment uses the normal text.
5. `POST /ingestion/ingestion-api/ingest_bundle/` sends the bundle with the CTIX source and collection set at deployment (`source_type: CUSTOM_STIX_SOURCES`).
6. `GET /openapi/ingestion-status/<task id>/` is checked every 10 seconds, for up to about 2 minutes, until CTIX reports the ingestion completed or failed.
7. A comment is added to the incident (`/Incidents/Comment`), as long as the incident has fewer than 100 comments (the Microsoft Sentinel limit).

Every CTIX call sends `Authorization: Bearer <token>` and `User-Agent: cyware/intel-exchange (microsoft-sentinel/1.0.0)`.

### Comment content

> **Cyware Intel Exchange - Push incident**
> Incident sent to CTIX as **Suspicious activity (Incident 1050, 50e65797)**, from 3 alert(s): 8 indicator(s), 3 technique(s), 0 host(s), 0 malware. CTIX ingestion: COMPLETED.
> To find it in CTIX, search Threat Data with CQL: type = "incident" AND value = "Suspicious activity (Incident 1050, 50e65797)"

When the CTIX incident already existed (the incident was pushed before), the first sentence reads:

> Incident **updated** in CTIX: **Suspicious activity (Incident 1050, 50e65797)** already existed in Cyware. From 3 alert(s): 8 indicator(s), 3 technique(s), 0 host(s), 0 malware. CTIX ingestion: COMPLETED.

The lookup matches the CTIX incident's name, which includes the incident title. If the incident was renamed since the last push, the comment uses the normal text, although the same CTIX incident is updated.

If the push fails, the comment gives the failed step and the reason, and the run ends **Failed**.

### Parameters

| Parameter | Default | Description |
|---|---|---|
| Playbook Name | CywareIntelExchange-PushIncidentToCTIX | Name of the playbook |
| CTIX Base URL | | Base URL of the Open API, for example `https://yourtenant.cyware.com/ctixapi` |
| Key Vault Name, Tenant Id | | Key Vault with the secrets `CTIX-Access-ID` and `CTIX-Secret-Key`, and its tenant |
| Workspace Name | | Microsoft Sentinel (Log Analytics) workspace, in the same resource group as the playbook |
| CTIX Source Name | Microsoft Sentinel | CTIX source the incident is stored under |
| CTIX Collection Name | Microsoft Sentinel Incidents | CTIX collection the incident is stored in |
| Default TLP | AMBER | TLP of the indicators: CLEAR, WHITE, GREEN, AMBER, AMBER+STRICT, RED or NONE. NONE sends them without a TLP marking; CLEAR is sent as TLP:WHITE and AMBER+STRICT as TLP:AMBER |
| Default Tags | microsoft-sentinel | Comma-separated tags added to the CTIX incident and every indicator; the indicators also get the labels of the incident |

Create the CTIX source and collection in CTIX first, with exactly these names. If the source does not exist, CTIX stores the objects under its default **Import** source.

### Prerequisites

1. Obtain a Cyware Intel Exchange (CTIX) Open API credential (Access ID and Secret Key) and the CTIX Base URL, for example `https://yourtenant.cyware.com/ctixapi`.
2. Create or identify an Azure Key Vault and note its name and Tenant ID.
3. Store the CTIX Access ID and Secret Key in the Key Vault as secrets named **`CTIX-Access-ID`** and **`CTIX-Secret-Key`** (Key vault → Objects → Secrets → Generate/Import).
4. The CTIX Open API credential must belong to a CTIX user that is allowed to create intel (ingest STIX bundles).
5. The Microsoft Sentinel workspace is in the same resource group as the playbook.
6. The account that deploys the playbook needs **Owner** or **User Access Administrator** on the resource group: the deployment assigns roles to the playbook's managed identity.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the parameters described above.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Push%2520Incident%2520To%2520CTIX%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FCyware%2520Intel%2520Exchange%2520Push%2520Incident%2520To%2520CTIX%2Fazuredeploy.json)

The deployment gives the playbook's managed identity:

- **Log Analytics Reader** on the workspace, to read the incident and its alerts.
- **Microsoft Sentinel Responder** on the resource group, to add the incident comment.

A new role assignment can take a few minutes to apply.

### Post-Deployment Instructions

#### a. Authorize the Key Vault connection

1. Go to your logic app → API connections → select the Key Vault connection resource (`Keyvault-<playbook name>`).
2. Go to General → Edit API connection.
3. Click Authorize and sign in with an account that has Get and List permissions on secrets in the Key Vault (**Key Vault Secrets User** on an RBAC vault).
4. Click Save.

The playbook reads the Key Vault as this account. Redeploying the playbook resets the connection: authorize it again after every redeployment. Until then, runs fail on the `Get_CTIX_Access_ID` step with **Unauthorized**.

#### b. Run the playbook

In Microsoft Sentinel → Settings → Playbook permissions, allow the resource group of the playbook. Then open an incident → Actions → **Run playbook** → select this playbook → **Run**.
