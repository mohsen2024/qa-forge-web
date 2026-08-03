
import os
import sys

# Add backend to path
sys.path.insert(0, os.path.join(os.getcwd()))

from backend.core.reporting import ReportingService

def test_html_report():
    print("Testing HTML report generation...")
    data = {
        "tool_name": "Test Tool",
        "findings": [
            {"type": "Anomaly", "severity": "CRITICAL", "asil_impact": "ASIL-D", "description": "Critical failure detected with \u2014 em dash and symbols \u2022 \u2713."},
            {"type": "Warning", "severity": "WARNING", "asil_impact": "ASIL-B", "description": "Minor warning."}
        ],
        "metrics": {
            "ais_score": "85",  # String to test type casting
            "stats": {"critical": 1, "warning": 1}
        },
        "ai_expert_insight": "### Summary\n- This is **bold**\n- This is a list\n- And a `code` block."
    }
    try:
        path = ReportingService.generate_html_report("test_tool", data, "test_report.html")
        print(f"HTML report generated at: {path}")
    except Exception as e:
        print(f"HTML report generation FAILED: {e}")
        import traceback
        traceback.print_exc()

def test_pdf_report():
    print("\nTesting PDF report generation...")
    data = {
        "tool_name": "Test Tool",
        "findings": [
            {"type": "Anomaly", "severity": "CRITICAL", "asil_impact": "ASIL-D", "description": "Critical failure with Unicode symbols: \u2014 \u2022 \u2713."},
            {"type": "Warning", "severity": "WARNING", "asil_impact": "ASIL-B", "description": "Minor warning."}
        ],
        "metrics": {
            "ais_score": "85", # String to test type casting
            "stats": {"critical": 1, "warning": 1}
        },
        "ai_expert_insight": "AI Insight text with special chars."
    }
    try:
        path = ReportingService.generate_pdf_report("test_tool", data, "test_report.pdf")
        print(f"PDF report generated at: {path}")
    except Exception as e:
        print(f"PDF report generation FAILED: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    # Remove existing output dir to test auto-creation
    import shutil
    if os.path.exists("output"):
        shutil.rmtree("output")
        
    test_html_report()
    test_pdf_report()
    
    if os.path.exists("output/test_report.html") and os.path.exists("output/test_report.pdf"):
        print("\nSUCCESS: All reports generated correctly.")
    else:
        print("\nFAILURE: Some reports missing.")
