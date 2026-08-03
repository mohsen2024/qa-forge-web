import asyncio
import httpx
import json
import logging
from typing import Dict, Any, List
from backend.core.prompts import PromptLibrary
from backend.core.config import settings
from backend.core.rca_context_builder import RcaContextBuilder
from backend.core.llm_client import get_llm_client
import functools

logger = logging.getLogger(__name__)


def _retrieve_rag_context(all_findings: List[Dict[str, Any]]) -> str:
    """
    Pull relevant protocol rules and historical RCA patterns from ChromaDB.
    Returns a formatted string ready to append to the findings context,
    or an empty string if RAG is not available / not yet indexed.
    Capped at 3 000 chars to respect RcaContextBuilder.CHAR_LIMIT budget.
    """
    try:
        from backend.rag.audit_rag import AuditRAG
        rag = AuditRAG()
        if not rag.is_rules_indexed():
            logger.debug("AuditRAG: rules index empty — skipping retrieval.")
            return ""
        chunks = rag.retrieve(all_findings, top_k=5)
        if not chunks:
            return ""
        joined = "\n---\n".join(chunks)
        # Hard cap to avoid blowing the token budget
        if len(joined) > 3000:
            joined = joined[:3000] + "\n[...truncated]"
        return f"\n\n[RETRIEVED PROTOCOL RULES & HISTORICAL PATTERNS]\n{joined}"
    except Exception as exc:
        logger.debug("AuditRAG retrieval skipped: %s", exc)
        return ""


class ExpertRCAAnalyzer:
    """
    Final stage AI analyzer that synthesizes findings from all diagnostic tools
    to perform a Root Cause Analysis (RCA) and ASIL assessment.
    """

    @staticmethod
    async def synthesize_audit(
        pcap_results: Dict[str, Any],
        log_results: Dict[str, Any],
        db_results: Dict[str, Any],
        requirements: str = "ISO 26262 Security Audit"
    ) -> Dict[str, Any]:
        """
        Groups findings and performs deep RCA using the expert LLM.
        """
        # 1. Collate findings into a serializable summary for the prompt
        summary = {
            "total_packets_parsed": pcap_results.get("expert_metrics", {}).get("total_packets", 0),
            "unique_conversations": pcap_results.get("expert_metrics", {}).get("unique_convs", 0),
        }

        pcap_findings = pcap_results.get("findings", [])
        log_incidents = log_results.get("incidents", [])
        db_findings = db_results.get("findings", [])

        all_findings = []
        for f in pcap_findings:
            f_copy = f.copy()
            f_copy['protocol'] = f.get('protocol', 'PCAP')
            f_copy['message'] = f.get('message', '') + f" | Cause: {f.get('root_cause', 'Unknown')}"
            all_findings.append(f_copy)

        # PCAP <-> Log timestamp correlation
        for i in log_incidents:
            ecus = ", ".join(i.get("involved_ecus", []))
            reasons = set()
            for finding in i.get("findings", []):
                for r in finding.get("reasons", []):
                    reasons.add(r)
            reasons_str = "; ".join(reasons) if reasons else "Unknown pattern"
            
            log_start = i.get("time_window", {}).get("start")
            correlated_packet_id = None
            desc = i.get("description", "")
            if isinstance(log_start, (int, float)):
                closest_p = None
                min_diff = 5.0
                for p in pcap_findings:
                    pt = p.get("timestamp")
                    if isinstance(pt, (int, float)):
                        diff = abs(pt - log_start)
                        if diff <= min_diff:
                            min_diff = diff
                            closest_p = p
                if closest_p:
                    correlated_packet_id = closest_p.get("packet_id")
                    desc += f" [CORRELATED: LOG {i['id']} ↔ PCAP frame #{correlated_packet_id}]"

            all_findings.append({
                "severity": "HIGH" if i.get("risk_score", 0) > 50 else "MEDIUM",
                "asil_impact": "QM",
                "protocol": "LOG",
                "message": f"ECUs: {ecus} | {desc} | Reasons: {reasons_str}",
                "packet_id": correlated_packet_id
            })

        for f in db_findings:
            all_findings.append({
                "severity": f.get("severity", "WARNING"),
                "asil_impact": "QM",
                "protocol": f.get("protocol", "DB"),
                "message": f.get("message", "") + f" | Cause: {f.get('root_cause', 'Unknown')}",
                "packet_id": None
            })

        ctx = RcaContextBuilder.build_context(summary, all_findings, pcap_results.get("offending_packets", []))

        if not ctx["findings_str"].strip():
            ctx["findings_str"] = "No specific anomalies detected by heuristic engines."
        if not ctx["packets_str"].strip():
            ctx["packets_str"] = "No raw packet traces captured for these anomalies."

        # ── RAG Augmentation ─────────────────────────────────────────────
        # Retrieve relevant protocol rules + historical RCA patterns and
        # append to findings_str within the existing token budget.
        rag_context = await asyncio.get_running_loop().run_in_executor(
            None, _retrieve_rag_context, all_findings
        )
        if rag_context:
            ctx["findings_str"] += rag_context
            logger.info("AuditRAG: injected %d chars of retrieved context.", len(rag_context))

        prompt = PromptLibrary.build_rca_prompt(
            summary, 
            ctx["findings_str"], 
            ctx["packets_str"], 
            asil_context=f"{requirements}\n{ctx['asil_context']}"
        )

        llm = get_llm_client(settings)
        loop = asyncio.get_running_loop()
        system = PromptLibrary.RCA_SYSTEM
        
        final_model = settings.llm_model
        if settings.llm_provider == "ollama":
            final_model = "qa-audit-expert"
            try:
                async with httpx.AsyncClient(timeout=5) as client:
                    check = await client.get(f"{settings.llm_base_url}/api/tags")
                    if check.status_code == 200:
                        models = [m["name"] for m in check.json().get("models", [])]
                        if final_model not in models and f"{final_model}:latest" not in models:
                            logger.warning("Specialised model 'qa-audit-expert' not found. Falling back to %s", settings.llm_model)
                            final_model = settings.llm_model
            except Exception as _tag_exc:
                logger.debug("Could not query Ollama model list: %s", _tag_exc)
                final_model = settings.llm_model

        delay = settings.llm_retry_delay
        last_exc: Exception = RuntimeError("No attempts made")
        for attempt in range(1, settings.llm_max_retries + 2):
            try:
                func = functools.partial(
                    llm.complete, 
                    prompt, 
                    system=system, 
                    json_mode=False, 
                    model_override=final_model, 
                    timeout=settings.llm_timeout
                )
                expert_response = await loop.run_in_executor(None, func)
                return {"status": "success", "rca_report": expert_response}
            except Exception as exc:
                last_exc = exc
                if attempt <= settings.llm_max_retries:
                    logger.warning("LLM request failed (attempt %d/%d): %s — retrying in %.0fs", attempt, settings.llm_max_retries + 1, exc, delay)
                    await asyncio.sleep(delay)
                    delay *= 2
                else:
                    logger.error("LLM request exhausted %d retries.", settings.llm_max_retries + 1)
        
        return {"status": "error", "rca_report": f"Network/Provider Error: {str(last_exc)}"}
