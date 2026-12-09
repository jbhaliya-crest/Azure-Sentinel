# Cyware Intel Exchange - Delete Expired CTIX Indicators

## Summary

This playbook **deletes expired threat intelligence indicators** from Microsoft Sentinel. An indicator is expired when its `validUntil` value is earlier than the current time. Only indicators whose source is `CywareIntelExchange` are deleted; indicators from any other source, and indicators that have not expired, are never deleted.

Microsoft Sentinel does not delete an indicator when it expires, so expired indicators stay on the **Threat intelligence** page until they are deleted. The playbook is **scheduled** (Recurrence trigger, every `intervalHours` hours) and uses its managed identity to call the Microsoft Sentinel REST API. It queries the expired `CywareIntelExchange` indicators 100 at a time, deletes them, and repeats until none are left (at most 150 batches or 2 hours per run).

Each run ends with one of these results:

| Run result | When |
|---|---|
| **Succeeded** | At least one expired indicator was deleted |
| **Cancelled** | No expired `CywareIntelExchange` indicator was found (normal when there is nothing to delete) |
| **Failed** (code `CTIXExpiredIndicatorCleanupFailed`) | The query or a delete failed, or the 2 hour timeout was reached |

> **Warning:** the playbook deletes expired indicators on every run, starting with the first scheduled run after deployment.

![Cyware Intel Exchange - Delete Expired CTIX Indicators](./Images/Delete-Expired-CTIX-Indicators.png)

### Prerequisites

1. Microsoft Sentinel is enabled on an existing Log Analytics workspace. Deploy the playbook into the **same resource group and subscription** as this workspace; the playbook looks for the workspace there.
2. The Cyware Intel Exchange data connector is sending indicators with the source `CywareIntelExchange`.
3. The account that deploys the playbook has **Owner** or **User Access Administrator** on the resource group: the deployment assigns a role to the playbook's managed identity.

### Deployment Instructions

1. To deploy the playbook, click the Deploy to Azure button. This launches the ARM template deployment wizard.
2. Fill in the required parameters:
    * Workspace Name (`workspaceName`): Name of the Microsoft Sentinel (Log Analytics) workspace. It must be in the same resource group and subscription that you deploy the playbook into.
    * Location (`location`): Region of the Logic App, for example `eastus`
    * Interval Hours (`intervalHours`): How often the playbook runs, in hours (whole number, minimum 1). There is no default; you must enter a value. Suggested value: `1` (runs every hour).
3. Optional parameters:
    * Playbook Name (`PlaybookName`): Name of the Logic App, 1-80 characters. Default: `CywareIntelExchange-DeleteExpiredIndicators`.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FDelete%2520Expired%2520CTIX%2520Indicators%2Fazuredeploy.json) [![Deploy to Azure Gov](https://aka.ms/deploytoazuregovernbutton)](https://portal.azure.us/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FAzure%2FAzure-Sentinel%2Fmaster%2FSolutions%2FCyware%2520Intel%2520Exchange%2FPlaybooks%2FDelete%2520Expired%2520CTIX%2520Indicators%2Fazuredeploy.json)

The deployment creates the Logic App with a system-assigned managed identity and gives it the **Microsoft Sentinel Contributor** role on the workspace.

### Post-Deployment Instructions

#### a. Role (assigned by the deployment)

The playbook needs permission to read and delete threat intelligence indicators in your Microsoft Sentinel workspace. It signs in with its own managed identity and calls the Microsoft Sentinel REST API, so the deployment gives that identity the **Microsoft Sentinel Contributor** role on the workspace. A new role assignment can take a few minutes to apply.

If the deploying account could not create the role assignment, assign it manually; until then every run fails with a `403` error:

1. In the Azure portal, open the Log Analytics workspace.
2. Select **Access control (IAM)** > **Add** > **Add role assignment**.
3. Select the role **Microsoft Sentinel Contributor**, then select **Next**.
4. Under **Assign access to**, select **Managed identity**, then **Select members**.
5. Choose the **Logic app** type, select this playbook, then select **Review + assign**.

#### b. Check that it works

1. Wait a few minutes for the role to take effect.
2. Open the playbook (Logic App) > **Overview** > **Run trigger** > **Recurrence**.
3. Open **Runs history** and select the latest run:

| Result | Meaning |
|---|---|
| **Succeeded** | Expired `CywareIntelExchange` indicators were deleted |
| **Cancelled** | There was nothing to delete (normal) |
| **Failed** with a `403` error | The role is not active yet. Wait a few minutes and run it again. |
| **Failed** with another error | Open the failed step (`Query expired` or `Delete indicator`) and check the message. |

> **Note:** the playbook starts running on its schedule as soon as it is deployed. A run in the first minutes, before the role applies, fails with a `403` error. This is expected.

#### c. Pause or stop the playbook

The playbook permanently deletes expired `CywareIntelExchange` indicators on every run. To pause it, open the Logic App > **Overview** > **Disable**.

#### d. Where the values appear in the Logic App

After deployment the values you entered are shown in the Logic App under **Logic app designer > Parameters**. These are Logic App parameters; their values are set by the template:

| Logic App parameter | Value | Used by |
|---|---|---|
| `intervalHours` | The interval you entered | Recurrence trigger |
| `subscriptionId` | The deployment subscription | Query and delete URLs |
| `resourceGroup` | The deployment resource group | Query and delete URLs |
| `indicatorSource` | `CywareIntelExchange` | Source filter in the query (`sources`) |
| `armEndpoint` | The Azure Resource Manager endpoint of the cloud | Query and delete URLs |
| `apiVersion` | `2025-09-01` | Query and delete URLs |
| `pageSize` | `100` | Query body (indicators per batch) |

* The workspace name is not a Logic App parameter. It is set in the `Init_workspace` action.
* The run start time (`runStart`) cannot be a parameter, because it is calculated with `utcNow()` at the start of every run. It is a variable.
* Editing a value in the Parameters pane changes it until the next deployment. Deploying the template again overwrites it with the template value.
