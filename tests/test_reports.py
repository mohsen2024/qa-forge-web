import requests
import os

def test_report_generation():
    url = "http://127.0.0.1:8000/api/reports/generate"
    
    payload = {
        "tool_name": "Automotive PCAP Analyzer",
        "format": "pdf",
        "data": {
            "findings": [
                {"type": "CRITICAL", "label": "SOME/IP Header Mismatch", "description": "The payload length field does not match the actual byte count."}
            ],
            "ai_expert_insight": "LOGICAL ROOT CAUSE ANALYSIS: The mismatched header indicates a buffer overflow vulnerability in the gateway firmware, or a malformed message injection by a third-party node."
        }
    }
    
    print("Testing PDF Report Generation with AI Insights...")
    try:
        response = requests.post(url, json=payload, timeout=60)
        response.raise_for_status()
        data = response.json()
        
        if data.get("status") == "success":
            print(f"[SUCCESS] Report filename: {data['filename']}")
            print(f"[SUCCESS] Download URL: {data['url']}")
            
            # Check if file exists in output directory
            output_path = os.path.join("output", data['filename'])
            if os.path.exists(output_path):
                print(f"[SUCCESS] Verified file exists on disk: {output_path}")
                print(f"File size: {os.path.getsize(output_path)} bytes")
            else:
                print(f"[FAILURE] File not found at {output_path}")
        else:
            print(f"[FAILURE] Response: {data}")
            
    except Exception as e:
        print(f"[ERROR] Report generation failed: {str(e)}")

if __name__ == "__main__":
    test_report_generation()
