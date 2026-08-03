import xml.etree.ElementTree as ET
from typing import Dict, List, Any

class CoverageParser:
    @staticmethod
    def parse_cobertura_xml(xml_content: str) -> Dict[str, Any]:
        """
        Parses standard Cobertura coverage.xml format into nested dicts for visualization.
        Provides file-level metrics needed for Treemaps and Gap Analysis.
        """
        try:
            root = ET.fromstring(xml_content)
            
            # Global metrics
            project_line_rate = float(root.get("line-rate", 0.0))
            project_branch_rate = float(root.get("branch-rate", 0.0))
            project_lines_valid = int(root.get("lines-valid", 0))
            project_lines_covered = int(root.get("lines-covered", 0))
            
            files_data = []
            
            packages = root.findall(".//package")
            for pkg in packages:
                pkg_name = pkg.get("name", "root")
                classes = pkg.findall(".//class")
                
                for cls in classes:
                    filename = cls.get("filename", "")
                    # Sanitize filename if needed
                    filename = filename.replace("\\", "/")
                    
                    line_rate = float(cls.get("line-rate", 0.0))
                    
                    # Calculate missing lines by iterating through lines
                    lines = cls.findall(".//line")
                    total_lines = len(lines)
                    covered_lines = sum(1 for line in lines if int(line.get("hits", 0)) > 0)
                    missing_lines = total_lines - covered_lines
                    
                    missing_line_numbers = [
                        int(line.get("number")) 
                        for line in lines if int(line.get("hits", 0)) == 0
                    ]
                    
                    files_data.append({
                        "package": pkg_name,
                        "filename": filename,
                        "line_rate": line_rate,
                        "total_lines": total_lines,
                        "covered_lines": covered_lines,
                        "missing_lines": missing_lines,
                        "missing_line_numbers": missing_line_numbers
                    })
                    
            return {
                "summary": {
                    "line_rate": project_line_rate,
                    "branch_rate": project_branch_rate,
                    "lines_valid": project_lines_valid,
                    "lines_covered": project_lines_covered,
                },
                "files": files_data
            }
        except Exception as e:
            raise ValueError(f"Failed to parse coverage.xml: {str(e)}")
