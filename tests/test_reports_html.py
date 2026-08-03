import requests
import os

def test_html_report_generation():
    url = "http://127.0.0.1:8000/api/reports/generate"
    
    payload = {
        "tool_name": "Automotive PCAP Analyzer",
        "format": "html",
        "data": {
            "findings": [
                {"type": "CRITICAL", "label": "SOME/IP Header Mismatch", "description": "The payload length field does not match the actual byte count."}
            ],
            "ai_expert_insight": "LOGICAL ROOT CAUSE ANALYSIS: The mismatched header indicates a buffer overflow vulnerability."
        }
    }
    
    print("Testing HTML Report Generation with AI Insights...")
    try:
        response = requests.post(url, json=payload, timeout=60)
        response.raise_for_status()
        data = response.json()
        
        if data.get("status") == "success":
            print(f"[SUCCESS] Report filename: {data['filename']}")
            
            # Check if file exists in output directory
            output_path = os.path.join("output", data['filename'])
            if os.path.exists(output_path):
                with open(output_path, "r", encoding="utf-8") as f:
                    content = f.read()
                    if "LOGICAL ROOT CAUSE ANALYSIS" in content:
                        print(f"[SUCCESS] Verified AI Insight is present in HTML report.")
                    else:
                        print(f"[FAILURE] AI Insight NOT found in HTML content.")
            else:
                print(f"[FAILURE] File not found at {output_path}")
        else:
            print(f"[FAILURE] Response: {data}")
            
    except Exception as e:
        print(f"[ERROR] HTML Report generation failed: {str(e)}")

if __name__ == "__main__":
    test_html_report_generation()
