import sys
import os

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from backend.core.reporting import ReportingService
    
    # Mock data
    data = {
        "findings": [{"severity": "CRITICAL", "asil_impact": "ASIL-D", "protocol": "DOIP", "message": "Test Finding", "description": "Details about finding"}],
        "expert_metrics": {"ais_score": 85},
        "ai_expert_insight": "### Architectural Failure\nThis is a test failure simulation.\n### Technical Explanation\nExplanation here."
    }
    
    print("Attempting to generate PDF report...")
    # Ensure output dir exists
    os.makedirs("output", exist_ok=True)
    path = ReportingService.generate_pdf_report("Automotive PCAP Analyzer", data, "test_report.pdf")
    print(f"Success! Report at {path}")

    print("Attempting to generate HTML report...")
    # This might fail if templates are missing
    path_html = ReportingService.generate_html_report("Automotive PCAP Analyzer", data, "test_report.html")
    print(f"Success! Report at {path_html}")

except Exception as e:
    print(f"FAILED with error: {type(e).__name__}: {e}")
    import traceback
    traceback.print_exc()
