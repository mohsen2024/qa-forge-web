import asyncio
import os
import sys
import json

# Ensure we can import from the current directory
sys.path.append(os.getcwd())

from backend.tools.automotive_qa_pipeline import AutomotiveQAPipeline

async def test_full_pipeline():
    # Paths to sample data
    arxml = "samples/demo_autosar.arxml"
    pcap = "samples/demo_network.pcap"
    logs = ["samples/demo_server.log"]
    reqs = "The system shall report engine RPM and vehicle speed correctly. All safety-critical signals must be authenticated."

    print("--- Starting Pipeline Verification ---")
    pipeline = AutomotiveQAPipeline(session_id="VERIFY-TEST-001")
    
    try:
        results = await pipeline.run_full_audit(arxml, pcap, logs, reqs)
        
        print("\n--- Pipeline Results Summary ---")
        print(json.dumps(results["summary"], indent=2))
        
        print("\n--- Top PCAP Findings ---")
        for f in results["pcap"]["findings"][:3]:
            print(f"- {f['severity']}: {f['message']}")
            
        print("\n--- Log Incidents ---")
        for inc in results["logs"]["incidents"]:
             print(f"- Incident {inc['id']}: Score {inc['risk_score']} ({len(inc['findings'])} anomalies)")

        print("\n--- Coverage Heatmap ---")
        print(json.dumps(results["coverage"]["heatmap"], indent=2))

        print("\n--- VERIFICATION SUCCESSFUL ---")
        
    except Exception as e:
        print(f"\n--- VERIFICATION FAILED ---")
        print(f"Error: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test_full_pipeline())
