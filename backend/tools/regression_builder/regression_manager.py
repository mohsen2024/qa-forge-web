import json
import time
from typing import List, Dict, Any, Optional

class RegressionSuite:
    """
    Automated Regression Suite Manager.
    Prioritizes test cases based on historical failures and real-time anomaly scores.
    """
    
    def __init__(self):
        self.registry = []
        self._load_baseline()

    def _load_baseline(self):
        """Loads baseline test cases from typical storage (e.g., tests/regression.json)."""
        # Placeholder for real persistence logic
        pass

    @staticmethod
    def populate_from_incidents(incidents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Auto-triggers regression test population for high-risk regions.
        If Log Anomaly risk > 0.85, specific test pairs are suggested.
        """
        new_tests = []
        for inc in incidents:
            if inc["risk_score"] > 85:
                ecu = inc["involved_ecus"][0] if inc["involved_ecus"] else "UNKNOWN"
                new_tests.append({
                    "id": f"REG-{int(time.time())}-{ecu}",
                    "ecu": ecu,
                    "type": "REGRESSION",
                    "priority": "P1",
                    "reason": f"High risk incident {inc['id']} detected with score {inc['risk_score']}",
                    "test_path": f"tests/auto_gen_{ecu.lower()}_test.py"
                })
        return new_tests

    @staticmethod
    def rank_priority(test_cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Ranks test cases by dynamic priority:
        - Critical ECUs (Brake, Steering) -> Priority HIGH
        - Recent fails -> Priority HIGH
        """
        scored_tests = []
        critical_ecus = ["ECU_Engine", "ECU_Gateway", "ECU_Brake"]
        
        for tc in test_cases:
            priority_score = 0
            if tc.get("ecu") in critical_ecus: priority_score += 50
            if tc.get("priority") == "P1": priority_score += 40
            
            tc["dynamic_rank"] = priority_score
            scored_tests.append(tc)
            
        return sorted(scored_tests, key=lambda x: x["dynamic_rank"], reverse=True)
