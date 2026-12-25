# Sentinel Detection-as-Code Lab

**Version 0.1 • Learning project • no production access**

A small original defensive detection engineering project: author KQL and metadata in Git, test with completely synthetic sign-ins, compile a deployable Sentinel rule, and validate every change in Azure DevOps. The supplied pipeline does not deploy anything.

## What you will learn

Git feature branches → pull requests → required build validation → tests → generated ARM artifact → lab-only dry run → reviewed deployment → rollback.

```text
Detection JSON + KQL
        |
        v
GitHub (feature branch)
        |
        v
PR build validation (Azure Pipelines)
        |
        +-- Metadata checks (ID, schedule, safety)
        +-- Local reference tests (positive + negative)
        +-- Build KQL and ARM JSON
        |
        v
Artifact: sentinel-detections
        |
        v     Later, explicitly approved lab only
ARM what-if -> manual review -> disabled rule -> controlled activation
```

## Lesson 01: repeated invalid Entra credentials

The rule identifies five or more invalid credential errors (50126) for the same account and IP in the last 15 minutes. It does not imply compromise, and it is not intended to detect distributed password spraying. A real deployment needs connector availability, tuning, ingestion-delay/backfill and duplicate-alert testing. We intentionally keep `enabled=false` and `createIncident=false`.

### 1. Run locally (Windows PowerShell or Linux)

Install Python 3.11+ and Git if not available. From this folder:

```powershell
python -m unittest discover -s tests -v
python tools/build.py
```

No packages, credentials or network are required. Open `dist/`:
- `entra-invalid-password.arm.json`: disabled scheduled rule, stable resource GUID.
- `entra-invalid-password.kql`: compiled production-shaped query (only test in authorized lab).
- `entra-invalid-password.synthetic-test.kql`: real KQL test query built with documentation-only IP addresses and fictional identities.

The local tests are a Python reference model and structural checks, **not execution of KQL**. To test the actual KQL, paste the synthetic query into Log Analytics in an authorized lab. Expect one row: alice@example.invalid, 192.0.2.10, FailureCount 5. Other cases are deliberately below threshold, successful, out of time range or missing identity. The fixture needs no log ingestion; running a query against a real workspace may have a cost.

### 2. Connect the GitHub repo to a personal Azure DevOps project

The source repository is public and contains only original lab code and fictional data. Fork it or clone it:

```powershell
git clone https://github.com/Anonymous4717/Sentinel-detection-as-code.git
cd Sentinel-detection-as-code
python -m unittest discover -s tests -v
python tools/build.py
```

1. Open https://dev.azure.com/ and create your own private personal DevOps project, e.g. Sentinel-DaC-Lab. Do not use your employer/client organization.
2. Pipelines → New pipeline → GitHub → select the lab repository after authorizing only the needed repository → Existing Azure Pipelines YAML file → /azure-pipelines.yml → Save and run.
3. Check tests and download the `sentinel-detections` artifact. Hosted agents require an available parallel-job allowance; local tests still work if unavailable. Check costs before provisioning a runner.
4. In GitHub, protect main with a ruleset or branch protection, requiring a pull request and the Azure Pipelines status check. First run the pipeline to discover the exact status check name. If available, require another reviewer and prevent bypasses.
5. For Azure Repos instead of GitHub, use its automatic required Build validation branch policy (Azure Repos does not use YAML PR triggers).

The provided CI pipeline uses no subscription service connection. Do not give it deployment credentials.

### 3. Practice a rejected pull request

```powershell
git checkout -b feature/tune-threshold
```

Edit the threshold in detections/entra-invalid-password.json from 5 to 6. Run the tests. The fixture expectation deliberately fails: Alice only has five failures. Decide whether this is an intended change; review the missed detection trade-off, update the expected outcome and test fixture only if appropriate, or revert the threshold. Commit and push the branch, then open a pull request to main. Check required CI validation before merging. Don't bypass it.

### 4. Optional CD (review first)

Read [docs/lab-deployment.md](docs/lab-deployment.md). The lab separates CI from deployment on purpose. No automatic connection or live deployment is included. The next lesson can implement a manually approved Azure DevOps CD stage with workload identity federation and a protected lab environment.

### 5. Suggested next lessons

- Add an independently written Windows logon anomaly rule and its own synthetic fixture.
- Build reusable metadata schema and linting for multiple rules; add test coverage for regression and false positives.
- Build a separate, manually approved Azure DevOps release pipeline and compare it with native Sentinel Repositories.
- Add detection catalog, MITRE coverage, release notes, investigation guidance and rollback history.

## Public portfolio and licensing

This learning repository is public; a license has not yet been selected. Before redistribution or accepting external contributions, the maintainer should choose a license (MIT or Apache-2.0 are common choices for original code). Do not copy employer/client detections, rules, runbooks, names, identifiers, raw logs or intellectual property. Demonstrate genuine ongoing maintenance, not artificial commits or fabricated adoption.

## References

- [Microsoft Sentinel detection lifecycle](https://learn.microsoft.com/en-us/azure/sentinel/detection-lifecycle-management-recommendations)
- [Sentinel repository connections](https://learn.microsoft.com/en-us/azure/sentinel/ci-cd-custom-content)
- [Scheduled alert rule API schema](https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/create-or-update?view=rest-securityinsights-2024-03-01)
- [Azure Pipelines for GitHub](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/github)
- [Azure Repos branch policies](https://learn.microsoft.com/en-us/azure/devops/repos/git/branch-policies)
- [Entra authentication error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)
