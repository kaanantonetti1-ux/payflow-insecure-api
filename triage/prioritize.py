#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    report = json.loads(trivy_json_path.read_text(encoding="utf-8"))
    findings = []
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities", []):
            findings.append({
                "cve_id": v["VulnerabilityID"],
                "package": v["PkgName"],
                "installed_version": v["InstalledVersion"],
                "asset_name": default_asset,
                "asset_context": default_context,
                "severity": v["Severity"],
                "cvss_score": v.get("CVSS", {}).get("nvd", {}).get("V3Score", 0.0),
                "exploitability": "NO_KNOWN_EXPLOIT",
            })
    return findings


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    sev_score = SEVERITY_SCORES[vuln["severity"]]
    exp_score = EXPLOITABILITY_SCORES[vuln["exploitability"]]
    score = ctx_score * sev_score * exp_score

    if score >= 18:
        priority, sla = "P0", "< 24h"
    elif score >= 12:
        priority, sla = "P1", "7 jours"
    elif score >= 6:
        priority, sla = "P2", "30 jours"
    elif score >= 2:
        priority, sla = "P3", "90 jours"
    else:
        priority, sla = "P4", "Clôturé"

    result = dict(vuln)
    result["formula"] = f"{ctx_score} x {sev_score} x {exp_score}"
    result["score"] = score
    result["priority"] = priority
    result["sla"] = sla
    return result


def ranking_table(results: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| CVE | Paquet | Contexte | Sévérité | Exploitabilité | Score | Priorité | SLA |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['cve_id']} | {r['package']} {r['installed_version']} | {r['asset_context']} | "
            f"{r['severity']} | {r['exploitability']} | {r['formula']} = {r['score']} | "
            f"{r['priority']} | {r['sla']} |"
        )
    return lines


def count_priorities(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for r in results:
        counts[r["priority"]] += 1
    return counts


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    mock_counts = count_priorities(mock_results)
    trivy_counts = count_priorities(trivy_results)

    md = ["# Rapport P0-P4 : Mock enrichi vs Trivy réel", ""]
    md += ["## 1. Synthèse", "", "| Priorité | Mock | Trivy |", "|---|---|---|"]
    for p in ["P0", "P1", "P2", "P3", "P4"]:
        md.append(f"| {p} | {mock_counts[p]} | {trivy_counts[p]} |")

    md += ["", "## 2. Classement Mock (vuln_export.json)", ""]
    md += ranking_table(mock_results)

    md += ["", "## 3. Classement Trivy réel (trivy_initial_report.json)", ""]
    md += ranking_table(trivy_results)

    md += [
        "",
        "## 4. Métadonnées absentes d'un scanner brut",
        "",
        "| Métadonnée | Mock | Trivy |",
        "|---|---|---|",
        "| Contexte d'actif | oui | non |",
        "| CISA KEV | oui | non |",
        "| Reachability | oui | non |",
        "",
    ]
    output_path.write_text("\n".join(md), encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
