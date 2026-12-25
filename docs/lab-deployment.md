# Lesson 02 preview: safe lab-only deployment

This is NOT a request to deploy. Use only an existing personal Sentinel-enabled workspace you are authorized to administer, with a known budget and explicit approval. No client workspaces. The CI artifact contains a disabled scheduled rule with incident creation disabled. Deploying even a disabled rule changes the workspace; first review the exact target and what-if.

## Prerequisites for later

- Azure subscription, existing lab Sentinel workspace and appropriate resource-group deployment / Sentinel rule permissions.
- Azure CLI authenticated securely to the correct subscription.
- When wiring a later Azure DevOps release pipeline, use an Azure Resource Manager service connection with workload identity federation, scoped to the lab. Protect the release environment with approvals; do not grant PR jobs access to deployment credentials.
- Confirm Entra sign-in log availability before any enablement. Synthetic queries may be tested without ingesting real logs.

## Manual preview only

Download the exact reviewed CI artifact. From PowerShell (replace placeholders; no real IDs in Git):

```powershell
az account show --query "{name:name,id:id,tenant:tenantId}" -o table
az deployment group what-if --resource-group "<LAB_RESOURCE_GROUP>" --template-file "<PATH_TO_REVIEWED_ARTIFACT>/entra-invalid-password.arm.json" --parameters workspace="<LAB_WORKSPACE>" --mode Incremental
```

Confirm the target subscription, lab resource group and workspace; expected only a new or updated alert rule with the stable ID in the metadata. Stop on unexpected changes. A what-if can be incomplete or inaccurate for some providers; use portal/CLI validation and inspect the artifact as well. No deployment has been executed or cloud-validated in this starter.

After explicit approval, the future CD pipeline can use the exact same reviewed ARM artifact and incremental deployment, not Complete mode. The rule stays disabled until a separate test activation is approved. Validate in the Defender portal by rule ID and configuration. Do not create a real incident to test the starter.

## Rollback

- For a new lab rule: disable it before any other action, then remove only this specific rule after approval.
- For an update: revert the Git change and rebuild the prior reviewed artifact; keep the rule disabled for the lab.
- Re-run validation and compare exported state with the reviewed artifact. Avoid two independent systems deploying the same rule.

[Native Sentinel repository sync](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd) is an alternative CD design; don't activate it alongside a custom deployment pipeline managing the same rule. It needs separate authorization and appropriate tenant permissions.
