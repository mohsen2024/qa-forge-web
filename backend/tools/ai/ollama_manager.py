import httpx
import json
import os
from typing import List, Dict, Any, Optional

class TestGenerator:
    """
    AI-driven Test Case Generator (ISO 29119 compliant).
    Uses the local Ollama expert model to generate requirements-driven 
    negative and safety-critical test cases.
    """
    
    @staticmethod
    async def generate_from_session(session: Any, requirements: str) -> Dict[str, Any]:
        """
        Generates test cases by correlating session context (ARXML + Anomalies) 
        with provided requirements.
        """
        # 1. Build the prompt context
        context = {
            "arxml_summary": session.arxml_catalogue.get("summary") if session.arxml_catalogue else "None",
            "pcap_anomalies": [f["message"] for f in session.pcap_anomalies[:10]],
            "log_incidents": [i["description"] for i in session.log_incidents[:5]],
            "requirements": requirements
        }
        
        prompt = f"""
        Generate ISO 29119-compliant test cases based on:
        Requirements: {context['requirements']}
        System Context: {json.dumps(context)}
        
        Requirements:
        1. Precondition & Postcondition for every test.
        2. Focus on Negative Tests (Invalid signals, SecOC bypass).
        3. Include 2 Safety-Critical tests if "Brake" or "Steer" signals are present.
        4. Output format: JSON list of test objects.
        """
        
        # 2. Call Ollama
        # (Assuming OllamaExpertManager.EXPERT_MODEL_NAME exists)
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "http://localhost:11434/api/generate",
                json={
                    "model": "qa-audit-expert",
                    "prompt": prompt,
                    "stream": False,
                    "format": "json"
                },
                timeout=60.0
            )
            
            if resp.status_code == 200:
                raw_json = resp.json().get("response", "[]")
                try:
                    test_cases = json.loads(raw_json)
                    return {
                        "status": "success",
                        "test_cases": test_cases,
                        "iso_compliance": "ISO-29119"
                    }
                except:
                    return {"status": "error", "message": "Failed to parse AI output"}
            return {"status": "error", "message": f"Ollama error: {resp.text}"}

class OllamaExpertManager:
    """
    Manages the creation and specialization of the local 'QA-Audit-Expert' model.
    """
    EXPERT_MODEL_NAME = "qa-audit-expert"
    
    @staticmethod
    def get_expert_modelfile(base_model: str) -> str:
        return f"""
FROM {base_model}
PARAMETER temperature 0.1
PARAMETER top_p 0.9
SYSTEM \"\"\"
You are the **QA Audit Expert**, specialized in ISO 29119 and ISO 26262.
Your goal is to generate high-coverage, requirements-driven test cases for automotive systems.
Always output valid JSON arrays of test objects.
\"\"\"
"""
    # (Rest of the original create/check methods remain same)
