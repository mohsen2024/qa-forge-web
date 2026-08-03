import os
import yaml
from typing import List, Dict, Any
from backend.tools.cicd_analyzer.pipeline_linter import CicdLinter

class CicdAuditManager:
    """
    Orchestrates CI/CD pipeline auditing for ECU software update configurations.
    Maps pipeline security findings to the standard automotive finding format.
    """
    
    def __init__(self):
        self.linter = CicdLinter()

    def audit_pipeline_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Run analysis on a specific YAML file and return findings in QA Forge format."""
        if not os.path.exists(file_path):
            return []
            
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
        except Exception as e:
            return [{
                "packet_id": 0,
                "severity": "CRITICAL",
                "protocol": "CI/CD",
                "message": f"Failed to read pipeline file: {os.path.basename(file_path)}",
                "root_cause": str(e)
            }]

        results = self.linter.analyze_pipeline(content)
        if "error" in results:
             return [{
                "packet_id": 0,
                "severity": "ERROR",
                "protocol": "CI/CD",
                "message": f"Invalid Pipeline YAML: {os.path.basename(file_path)}",
                "root_cause": results["error"]
            }]

        findings = []
        for issue in results.get("issues", []):
            findings.append({
                "packet_id": 0, # Pipeline findings are non-packet based
                "severity": issue["severity"],
                "protocol": "CI/CD",
                "message": f"[{issue['rule']}] {issue['message']}",
                "root_cause": f"Path: {issue.get('path', 'Unknown')}. This configuration violates software supply chain security standards (ISO 21434).",
                "asil_impact": self._map_to_asil(issue["severity"])
            })
            
        return findings

    def _map_to_asil(self, severity: str) -> str:
        """Map CI/CD severity to Automotive Safety Integrity Levels."""
        sev = severity.upper()
        if sev == "CRITICAL": return "ASIL-D"
        if sev == "HIGH": return "ASIL-B"
        if sev == "MEDIUM": return "ASIL-A"
        return "QM"
