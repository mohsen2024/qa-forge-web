import re
import yaml
from typing import Dict, Any, List

class CicdLinter:
    """
    Security and structural Linter for CI/CD Pipeline YAML structures 
    (GitHub Actions, GitLab CI, CircleCI). Uses heuristics to map vulnerabilities.
    """
    
    @staticmethod
    def analyze_pipeline(yaml_content: str) -> Dict[str, Any]:
        issues = []
        jobs = []
        
        try:
            pipeline = yaml.safe_load(yaml_content)
        except Exception as e:
            return {"error": f"Invalid YAML format: {str(e)}"}
            
        if not isinstance(pipeline, dict):
            return {"error": "Invalid CI/CD Pipeline format. YAML root must be a mapping/dictionary."}
            
        def evaluate_string(v_str, current_path):
            lower_v = v_str.lower()
            if re.search(r'(password|secret|api_key|token|auth)\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{8,}["\']?', v_str, re.IGNORECASE):
                if not any(safe in v_str for safe in ["$((", "${{", "secrets.", "$"]):
                    issues.append({
                        "severity": "CRITICAL",
                        "rule": "Hardcoded Secret Leakage",
                        "message": "Potential hardcoded credentials detected in plain text.",
                        "path": current_path
                    })
                    
            if "curl " in lower_v and ("| sh" in lower_v or "| bash" in lower_v):
                issues.append({
                    "severity": "HIGH",
                    "rule": "Remote Code Execution Pipeline",
                    "message": "Piping curl to a shell is deeply unsafe. Download checksum and verify first.",
                    "path": current_path
                })
                
            if "sudo " in lower_v and not "-n" in lower_v:
                issues.append({
                    "severity": "MEDIUM",
                    "rule": "Interactive Sudo",
                    "message": "Using sudo without non-interactive flags inside a runner.",
                    "path": current_path
                })

        def scan_for_issues(data, path=""):
            if isinstance(data, dict):
                for k, v in data.items():
                    new_path = f"{path}.{k}" if path else str(k)
                    
                    if k in ["image", "uses"]:
                        if isinstance(v, str) and ("latest" in v or (":" not in v and "@" not in v)):
                            issues.append({
                                "severity": "WARNING",
                                "rule": "Unpinned Docker/Action Image",
                                "message": f"Image/Action '{v}' is floating/latest. Pin to a specific SHA or tag.",
                                "path": new_path
                            })
                    
                    if isinstance(v, str):
                        evaluate_string(v, new_path)
                            
                    scan_for_issues(v, new_path)
                    
            elif isinstance(data, list):
                for idx, v in enumerate(data):
                    new_path = f"{path}[{idx}]"
                    
                    if isinstance(v, str):
                        evaluate_string(v, new_path)
                            
                    scan_for_issues(v, new_path)
                    
        # Fire recursive scan
        scan_for_issues(pipeline)
        
        # 5. Extract structural topology for the UX
        # Abstract mapping logic that broadly covers both GitLab ('stages' at root) and Github ('jobs' dictionary)
        potential_jobs_dict = pipeline.get("jobs", pipeline)
        
        for root_key, root_data in pipeline.items():
            if root_key == "jobs" and isinstance(root_data, dict):
                for job_name, job_data in root_data.items():
                    if isinstance(job_data, dict):
                        jobs.append({
                            "name": job_name,
                            "runs_on": job_data.get("runs-on", "Unknown Runner"),
                            "steps_count": len(job_data.get("steps", []))
                        })
            elif isinstance(root_data, dict) and ("script" in root_data or "image" in root_data):
                # Gitlab style top-level Jobs
                jobs.append({
                    "name": root_key,
                    "runs_on": root_data.get("image", "Default Docker/Shell"),
                    "steps_count": len(root_data.get("script", []))
                })
                
        # Sort issues by critical mass
        severity_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "WARNING": 0}
        issues = sorted(issues, key=lambda x: severity_rank.get(x["severity"], 0), reverse=True)
                
        return {
            "summary": {
                "total_jobs_detected": len(jobs),
                "total_issues_found": len(issues),
                "critical_issues": sum(1 for i in issues if i['severity'] == "CRITICAL")
            },
            "jobs": jobs,
            "issues": issues
        }
