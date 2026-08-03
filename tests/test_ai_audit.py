import requests
import json

def test_ai_audit():
    url = "http://127.0.0.1:8000/api/pcap/ai-audit"
    
    # Mock findings from the demo PCAP
    payload = {
        "findings": [
            {
                "severity": "CRITICAL",
                "protocol": "SOME/IP",
                "message": "SOME/IP Service Discovery Timeout",
                "root_cause": "The service offer was not received within the 500ms window."
            },
            {
                "severity": "WARNING",
                "protocol": "TCP",
                "message": "Multiple Retransmissions",
                "root_cause": "Packet loss detected between 192.168.1.1 and 192.168.1.2"
            },
            {
                "severity": "CRITICAL",
                "protocol": "DoIP",
                "message": "Unauthorized DoIP Header",
                "root_cause": "Payload type 0x0001 is not allowed in this session."
            }
        ],
        "summary": {
            "total_packets_parsed": 1000,
            "unique_conversations": 12
        }
    }
    
    print(f"Testing /api/pcap/ai-audit with {len(payload['findings'])} findings...")
    try:
        response = requests.post(url, json=payload, timeout=60)
        response.raise_for_status()
        data = response.json()
        
        if "insight" in data:
            print("\n[SUCCESS] AI Root Cause Analysis Generated:")
            print("-" * 50)
            print(data["insight"])
            print("-" * 50)
        else:
            print(f"\n[FAILURE] No insight in response: {data}")
            
    except Exception as e:
        print(f"\n[ERROR] Request failed: {str(e)}")

if __name__ == "__main__":
    test_ai_audit()
