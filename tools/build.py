"""Compile one detection definition into a disabled Sentinel ARM rule and a KQL fixture."""
from collections import Counter
from pathlib import Path
import json
import re
import uuid

ROOT = Path(__file__).resolve().parents[1]
RULE = ROOT / "detections/entra-invalid-password.json"

def read_rule():
    return json.loads(RULE.read_text(encoding="utf-8"))

def validate(r):
    required = {"id", "name", "description", "version", "severity", "tactics",
                "techniques", "threshold", "lookback_minutes", "frequency_minutes",
                "query_file", "enabled"}
    if set(r) != required:
        raise ValueError("Unexpected or missing metadata fields")
    uuid.UUID(r["id"])
    if not r["name"].startswith("LAB - ") or not r["description"].strip():
        raise ValueError("LAB name and nonempty description required")
    if not re.fullmatch(r"\d+\.\d+\.\d+", r["version"]):
        raise ValueError("version must be major.minor.patch")
    if r["severity"] not in {"Informational", "Low", "Medium", "High"}:
        raise ValueError("Invalid severity")
    if r["tactics"] != ["CredentialAccess"] or r["techniques"] != ["T1110"]:
        raise ValueError("Unexpected ATT&CK metadata for this lesson")
    for key in ("threshold", "lookback_minutes", "frequency_minutes"):
        if type(r[key]) is not int or r[key] < 1:
            raise ValueError(f"{key}: positive integer required")
    if not 5 <= r["frequency_minutes"] <= r["lookback_minutes"] <= 1440:
        raise ValueError("Lab requires 5 <= frequency <= lookback <= 1440")
    if r["enabled"] is not False:
        raise ValueError("Lab rules must remain disabled")
    if r["query_file"] != "entra-invalid-password.kql":
        raise ValueError("Unexpected query filename")

def render_query(r, source="SigninLogs"):
    validate(r)
    q = (RULE.parent / r["query_file"]).read_text(encoding="utf-8")
    for key, value in {"SOURCE": source, "LOOKBACK": r["lookback_minutes"],
                       "THRESHOLD": r["threshold"]}.items():
        token = "{{" + key + "}}"
        if q.count(token) != 1:
            raise ValueError(f"Expected exactly one {token}")
        q = q.replace(token, str(value))
    if "{{" in q or "}}" in q:
        raise ValueError("Unresolved KQL placeholder")
    return q

def template(r):
    query = render_query(r)
    return {
      "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
      "contentVersion": "1.0.0.0",
      "parameters": {"workspace": {"type": "string"}},
      "resources": [{
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        "apiVersion": "2024-03-01",
        "name": "[concat(parameters('workspace'), '/Microsoft.SecurityInsights/', '" + r["id"] + "')]",
        "kind": "Scheduled",
        "properties": {
          "displayName": r["name"], "description": r["description"], "enabled": False,
          "severity": r["severity"], "tactics": r["tactics"], "techniques": r["techniques"],
          "query": query, "queryFrequency": f"PT{r['frequency_minutes']}M",
          "queryPeriod": f"PT{r['lookback_minutes']}M", "triggerOperator": "GreaterThan",
          "triggerThreshold": 0, "suppressionEnabled": False, "suppressionDuration": "PT1H",
          "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
          "incidentConfiguration": {"createIncident": False, "groupingConfiguration": {
              "enabled": False, "reopenClosedIncident": False, "lookbackDuration": "PT1H",
              "matchingMethod": "AllEntities", "groupByEntities": [],
              "groupByAlertDetails": [], "groupByCustomDetails": []}},
          "entityMappings": [
            {"entityType": "Account", "fieldMappings": [
              {"identifier": "Name", "columnName": "AccountName"},
              {"identifier": "UPNSuffix", "columnName": "UPNSuffix"}]},
            {"entityType": "IP", "fieldMappings": [
              {"identifier": "Address", "columnName": "IPAddress"}]}]
        }
      }]
    }

def fixture_rows():
    return json.loads((ROOT / "tests/fixture.json").read_text(encoding="utf-8"))

def expected_logic(rows, threshold, lookback):
    """Local reference model, not an actual Kusto interpreter."""
    counts = Counter()
    for offset, upn, ip, code in rows:
        if not -lookback <= offset <= 0 or code != "50126" or not ip:
            continue
        if not re.fullmatch(r"[^@]+@[^@]+", upn):
            continue
        counts[(upn.lower(), ip)] += 1
    return {pair: count for pair, count in counts.items() if count >= threshold}

def fixture_query(r):
    rows = fixture_rows()
    values = ",\n    ".join(", ".join(json.dumps(x) if isinstance(x, str) else str(x)
                                   for x in row) for row in rows)
    return ("let Fixture = datatable(OffsetMinutes:long, UserPrincipalName:string, IPAddress:string, ResultType:string) [\n    "
            + values + "\n] | extend TimeGenerated=datetime_add('minute', toint(OffsetMinutes), now());\n"
            + render_query(r, "Fixture"))

if __name__ == "__main__":
    r = read_rule()
    validate(r)
    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    (out / "entra-invalid-password.arm.json").write_text(json.dumps(template(r), indent=2)+"\n", encoding="utf-8")
    (out / "entra-invalid-password.kql").write_text(render_query(r), encoding="utf-8")
    (out / "entra-invalid-password.synthetic-test.kql").write_text(fixture_query(r), encoding="utf-8")
    print("Built disabled ARM rule, deployment KQL, and synthetic KQL test.")
