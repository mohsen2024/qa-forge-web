import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

# Core tool imports (from backend/tools/...)
from backend.tools.arxml_fibex.signal_decoder import ArxmlAnalyzer
from backend.tools.arxml_fibex.dbc_parser import DbcAnalyzer
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
from backend.tools.log_anomaly.detector import LogAnomalyDetector
from backend.tools.ai.ollama_manager import TestGenerator
from backend.tools.ai.rca_analyzer import ExpertRCAAnalyzer
from backend.tools.regression_builder.regression_manager import RegressionSuite
from backend.tools.coverage_viz.visualizer import CoverageViz
from backend.core.traceability_manager import TraceabilityManager

logger = logging.getLogger(__name__)


@dataclass
class AuditContext:
    """
    Lightweight, typed context object passed between pipeline stages.

    FIX-ISSUE-3: Replaces the anonymous MockSession class that was defined
    inline inside run_full_audit, which was an anti-pattern — duck-typing
    is brittle, and the class was invisible outside the function scope.
    """
    arxml_catalogue: Any = None
    pcap_anomalies: List[Dict[str, Any]] = field(default_factory=list)
    log_incidents: List[Dict[str, Any]] = field(default_factory=list)


class AutomotiveQAPipeline:
    """
    Unified Orchestration Pipeline for Automotive Software Quality.
    Chains all tools in a standards-compliant, traceable workflow.
    """

    def __init__(self, session_id: str = "AUTO-PIPELINE"):
        self.session_id = session_id
        self.results = {}
        self.trace_mgr = TraceabilityManager()

    async def run_full_audit(
        self,
        arxml_path: str,
        pcap_path: str,
        log_paths: List[str],
        requirements: str,
        progress_callback: Optional[callable] = None,
        generate_tests: bool = False
    ) -> Dict[str, Any]:
        """
        Executes the full end-to-end QA audit.
        """
        def update_progress(pct: int, label: str):
            if progress_callback:
                progress_callback(pct, label)

        # Step 1: Database Injection (Context Building)
        update_progress(5, "Parsing diagnostic database...")
        arxml_results = None
        loop = asyncio.get_running_loop()
        if arxml_path and os.path.exists(arxml_path):
            is_dbc = arxml_path.lower().endswith(".dbc")
            if is_dbc:
                logger.info("Step 1: Parsing DBC database: %s", arxml_path)
                arxml_results = await loop.run_in_executor(
                    None, DbcAnalyzer.analyze_dbc, arxml_path
                )
            else:
                logger.info("Step 1: Parsing ARXML/FIBEX database: %s", arxml_path)
                # EA-C06 FIX: ArxmlAnalyzer.analyze_arxml is synchronous; run in
                # a thread pool so we never block the Uvicorn event loop. (Python 3.8 compatible)
                arxml_results = await loop.run_in_executor(
                    None, ArxmlAnalyzer.analyze_arxml, arxml_path
                )
        else:
            logger.info("Step 1: No Database provided. Skipping signal injection.")
            arxml_results = {
                "summary": {"compliance_score": None, "total_frames": 0, "total_signals": 0},
                "signal_catalogue": [],
                "network_nodes": [],
                "findings": [],
            }
        self.results["database"] = arxml_results
        self.results["arxml"] = arxml_results # Maintain legacy key for compatibility
        update_progress(20, "Analyzing PCAP traffic...")

        # Step 2: PCAP Deep-Packet Inspection (with signal injection)
        logger.info("Step 2: Analyzing PCAP traffic: %s", pcap_path)
        # EA-C06 FIX: PcapAnalyzer.analyze_pcap is synchronous. Use run_in_executor
        # so Uvicorn event loop stays unblocked. (Python 3.8 compatible)
        # We must use lambda or functools.partial to pass kwargs to executor.
        import functools
        analyze_func = functools.partial(PcapAnalyzer.analyze_pcap, pcap_path, arxml_data=arxml_results)
        pcap_results = await loop.run_in_executor(None, analyze_func)
        self.results["pcap"] = pcap_results
        update_progress(45, "Correlating multi-ECU logs...")

        # Step 3: Log Anomaly Correlation (Multi-ECU context)
        logger.info("Step 3: Correlating log files (%d files)", len(log_paths))
        log_contents = []
        for lp in log_paths:
            if os.path.exists(lp):
                with open(lp, "r", encoding="utf-8") as f:
                    log_contents.append({"name": os.path.basename(lp), "content": f.read()})
        log_results = await loop.run_in_executor(
            None, LogAnomalyDetector.analyze_logs, log_contents
        )
        self.results["logs"] = log_results
        if generate_tests:
            update_progress(60, "Generating requirement-driven tests...")
            # Step 4: AI Test Case Generation (Requirement-driven)
            logger.info("Step 4: Generating requirements-driven test cases (ISO 29119)")

            # FIX-ISSUE-3: Use module-level AuditContext dataclass instead of inline MockSession
            context = AuditContext(
                arxml_catalogue=arxml_results,
                pcap_anomalies=pcap_results.get("findings", []),
                log_incidents=log_results.get("incidents", []),
            )
            test_results = await TestGenerator.generate_from_session(context, requirements)
            self.results["tests"] = test_results
        else:
            self.results["tests"] = []
        update_progress(75, "Prioritizing regression suite...")

        # Step 5: Regression Suite Prioritization
        logger.info("Step 5: Prioritizing regression suite based on audit findings")
        # EA-C06 FIX: Move sync logic to executor
        rank_func = lambda: RegressionSuite.rank_priority(
            RegressionSuite.populate_from_incidents(log_results.get("incidents", []))
        )
        ranked_regression = await loop.run_in_executor(None, rank_func)
        self.results["regression"] = ranked_regression

        update_progress(85, "Building coverage heatmap...")
        # Step 6: Coverage Visualization & Report Synthesis
        logger.info("Step 6: Generating final coverage heatmap and cold-spot report")
        
        context = AuditContext(
            arxml_catalogue=arxml_results,
            pcap_anomalies=pcap_results.get("findings", []),
            log_incidents=log_results.get("incidents", []),
        )
        viz_results = await loop.run_in_executor(None, CoverageViz.generate_report, context)
        self.results["coverage"] = viz_results

        update_progress(90, "Synthesizing AI Expert Insight...")

        # Step 7: AI Anomaly Synthesis & Expert RCA Report
        logger.info("Step 7: Synthesizing findings for Expert RCA Report")
        try:
            expert_rca = await ExpertRCAAnalyzer.synthesize_audit(
                pcap_results=pcap_results,
                log_results=log_results,
                db_results=arxml_results,
                requirements=requirements
            )
        except Exception as ai_err:
            logger.error("AI RCA Synthesis failed: %s", str(ai_err))
            expert_rca = {"status": "error", "rca_report": "AI synthesis failed. Local LLM might be offline."}
            
        self.results["expert_rca"] = expert_rca
        update_progress(100, "Audit completed.")

        # Synthesis: Global Assessment
        pcap_ais_score = pcap_results.get("expert_metrics", {}).get("ais_score", 100)
        arxml_compliance = arxml_results["summary"].get("compliance_score")
        ai_expert_insight = expert_rca.get("rca_report", "No expert synthesis generated.")

        # Blend: if ARXML was provided and returned a score, average both; otherwise use AIS alone.
        if arxml_compliance is not None:
            global_score = int((pcap_ais_score + arxml_compliance) / 2)
        else:
            global_score = pcap_ais_score

        self.results["summary"] = {
            "session_id": self.session_id,
            "status": "COMPLETED",
            "timestamp": time.time(),
            "global_compliance_score": global_score,
            "pcap_ais_score": pcap_ais_score,
            "arxml_compliance_score": arxml_compliance,
            "critical_faults": pcap_results.get("expert_metrics", {}).get("stats", {}).get("critical", 0),
            "log_incidents": len(log_results.get("incidents", [])),
            "coverage_pct": viz_results.get("summary", {}).get("coverage_pct", 0),
            "executive_summary": ai_expert_insight,
        }

        return self.results
