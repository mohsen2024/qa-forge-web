import sys
import os
import json
from datetime import datetime

# Ensure project root is in path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.core.reporting import ReportingService

def run_stress_test():
    """
    Stress tests the reporting service with edge cases:
    - Special Unicode characters (Latin-1 crashes)
    - Long descriptions
    - Large number of findings
    - Varied ASIL impacts
    """
    print("Starting Report Generation Stress Test...")
    
    # 1. Prepare Edge-Case Data
    data = {
        "metrics": {
            "ais_score": 42.5,
            "stats": {
                "critical": 5,
                "warning": 15,
                "info": 40,
                "ecus_affected": 8
            }
        },
        "findings": [],
        "insight": "### Security Critical Analysis\n"
                  "- Detected **MAC mismatch** in SecOC PDU.\n"
                  "- Potential `0x123` spoofing attempt from *Gateway ECU*.\n"
                  "- Integrity check value (ICV) validation failed across `15/20` frames."
    }
    
    for i in range(1, 65):
        severity = "CRITICAL" if i % 10 == 0 else ("WARNING" if i % 3 == 0 else "INFO")
        asil = "ASIL-D" if severity == "CRITICAL" else ("ASIL-B" if severity == "WARNING" else "QM")
        
        desc = (f"Finding #{i}: Integrity at - risk. "
                f"Protocol check failed. "
                f"Smart quotes and 'single quotes' should not crash PDF generation. "
                f"Value: 0x{i*16:04X}. "
                f"Long data chunk to test multi-line wrapping in PDF: " + "A" * 150)
        
        data["findings"].append({
            "packet_id": i * 100,
            "severity": severity,
            "asil_impact": asil,
            "protocol": "UDS" if i % 2 == 0 else "DoIP",
            "message": f"Violation Cluster Alpha-{(i % 5) + 1}",
            "root_cause": desc,
            "ecu": f"ECU_{i % 4}"
        })

    # 2. Generate Reports
    try:
        html_path = ReportingService.generate_html_report("expert_audit", data, "stress_test_report.html")
        pdf_path = ReportingService.generate_pdf_report("expert_audit", data, "stress_test_report.pdf")
        
        print(f"DONE - HTML Generated: {os.path.abspath(html_path)}")
        print(f"DONE - PDF Generated: {os.path.abspath(pdf_path)}")
        
    except Exception as e:
        print(f"ERROR - TEST FAILED: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    run_stress_test()
