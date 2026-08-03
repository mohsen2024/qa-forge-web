import os
import json
import logging
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from fpdf import FPDF

logger = logging.getLogger(__name__)

# Absolute project root: two levels up from this file (backend/core/reporting.py -> project root)
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_OUTPUT_DIR   = os.path.join(_PROJECT_ROOT, "output")

class ReportingService:
    """
    Centralized service for generating professional HTML and PDF reports.
    """
    
    _template_env = None

    @staticmethod
    def _render_md(text: str) -> str:
        """
        Convert Markdown to HTML for report templates.

        FIX-ISSUE-8: Uses the 'markdown' library when available (handles
        nested lists, ordered lists, code fences, and heading level 1 which
        are all common in LLM-generated RCA reports).  Falls back to the
        old line-by-line renderer if the library is not installed.
        """
        if not text:
            return ""
        try:
            import markdown as _md_lib
            return _md_lib.markdown(
                text,
                extensions=["extra", "sane_lists"],
            )
        except ImportError:
            pass

        # ── Fallback: simple line-by-line renderer ────────────────────────
        import re
        lines = text.split('\n')
        html_parts = []
        in_list = False
        for line in lines:
            line = line.rstrip()
            if not line:
                if in_list:
                    html_parts.append('</ul>')
                    in_list = False
                html_parts.append('<br>')
                continue
            if line.startswith('### '):
                if in_list: html_parts.append('</ul>'); in_list = False
                html_parts.append(f'<h3>{line[4:]}</h3>')
            elif line.startswith('## '):
                if in_list: html_parts.append('</ul>'); in_list = False
                html_parts.append(f'<h2>{line[3:]}</h2>')
            elif line.startswith('# '):
                if in_list: html_parts.append('</ul>'); in_list = False
                html_parts.append(f'<h1>{line[2:]}</h1>')
            elif re.match(r'^[-*] ', line):
                if not in_list:
                    html_parts.append('<ul>')
                    in_list = True
                inner = ReportingService._inline_md(line[2:])
                html_parts.append(f'<li>{inner}</li>')
            elif re.match(r'^\d+\.\s', line):
                if in_list: html_parts.append('</ul>'); in_list = False
                inner = ReportingService._inline_md(re.sub(r'^\d+\.\s', '', line))
                html_parts.append(f'<p>{inner}</p>')
            else:
                if in_list: html_parts.append('</ul>'); in_list = False
                html_parts.append(f'<p>{ReportingService._inline_md(line)}</p>')
        if in_list:
            html_parts.append('</ul>')
        return '\n'.join(html_parts)

    @staticmethod
    def _inline_md(text: str) -> str:
        import re
        text = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', text)
        text = re.sub(r'\*(.+?)\*', r'<em>\1</em>', text)
        text = re.sub(r'`(.+?)`', r'<code>\1</code>', text)
        return text

    @classmethod
    def get_env(cls):
        if cls._template_env is None:
            template_path = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "..", "templates", "reports")
            )
            # BUG-L04 FIX: Use absolute path so output/ always lands beside the project root.
            os.makedirs(_OUTPUT_DIR, exist_ok=True)
            os.makedirs(template_path, exist_ok=True)
            cls._template_env = Environment(loader=FileSystemLoader(template_path))
            cls._template_env.filters['render_md'] = cls._render_md
        return cls._template_env

    @staticmethod
    def _parse_ai_root_cause(raw: str) -> dict:
        """
        LLMs sometimes wrap `ai_root_cause` in a ```json code fence.
        This helper strips the fence and parses the JSON to extract
        `root_cause` and `pcap_filter_suggestion` as clean strings.

        Returns a dict with keys 'root_cause' and 'pcap_filter_suggestion'.
        If parsing fails or the text is plain prose, the full raw string
        is returned as-is in 'root_cause'.
        """
        if not raw:
            return {"root_cause": "", "pcap_filter_suggestion": None}

        # Strip ```json ... ``` or ``` ... ``` fences
        stripped = raw.strip()
        import re as _re
        # Remove optional leading prose before the JSON block
        fence_match = _re.search(r"```(?:json)?\s*(\{.*?\})\s*```", stripped, _re.DOTALL)
        if fence_match:
            json_str = fence_match.group(1)
        elif stripped.startswith("{") and stripped.endswith("}"):
            json_str = stripped
        else:
            # Plain text — keep as-is, no pcap suggestion
            return {"root_cause": stripped, "pcap_filter_suggestion": None}

        try:
            parsed = json.loads(json_str)
            return {
                "root_cause": parsed.get("root_cause", stripped),
                "pcap_filter_suggestion": parsed.get("pcap_filter_suggestion") or parsed.get("pcap_filter"),
            }
        except (json.JSONDecodeError, ValueError):
            return {"root_cause": stripped, "pcap_filter_suggestion": None}

    @staticmethod
    def _fix_encoding(text: str) -> str:
        """
        Repair UTF-8 mojibake: text was encoded as UTF-8 but decoded as
        Windows-1252 (cp1252), producing garbled characters like â€' instead
        of a non-breaking hyphen. We reverse it by re-encoding to cp1252 to
        recover the original raw bytes, then decoding as UTF-8.
        """
        if not text:
            return text
        try:
            return text.encode("cp1252").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            # Text is already clean UTF-8 or contains genuine cp1252 chars —
            # return as-is without modification.
            return text

    @staticmethod
    def _sanitize_pdf_text(text: str) -> str:
        """Sanitize text for standard PDF fonts (Latin-1)."""
        if not text: return ""
        text = ReportingService._fix_encoding(text)
        # Thorough character mapping to prevent crashes
        mapping = {
            '\u2013': '-', '\u2014': '--', '\u2192': '->',
            '\u2018': "'", '\u2019': "'", '\u201c': '"', '\u201d': '"',
            '\u2022': '*', '\u2705': '[OK]', '\u274c': '[FAIL]',
            '\u26a0': '[!]', '\u2139': '[i]', '\u2011': '-',
        }
        for k, v in mapping.items():
            text = text.replace(k, v)
        return text.encode('latin-1', 'replace').decode('latin-1')



    @staticmethod
    def _extract_context(tool_name: str, data: dict) -> dict:
        """
        Unified data normalizer. Handles three different tool output shapes:
          1. Expert Audit  — top-level keys: pcap, logs, expert_rca, summary, database
          2. PCAP Analyzer — top-level keys: findings, expert_metrics, timeline
          3. Log Anomaly   — top-level keys: incidents, raw_anomalies, summary
        Returns a flat context dict suitable for both HTML template and PDF renderer.
        """
        fix = ReportingService._fix_encoding

        # ── 1. Detect shape ──────────────────────────────────────────────────
        is_expert_audit = "pcap" in data and "summary" in data and isinstance(data.get("summary"), dict)
        is_pcap         = "expert_metrics" in data or ("findings" in data and "timeline" in data)
        # Log Anomaly is the fallback

        # ── 2. AIS / Compliance Score ────────────────────────────────────────
        if is_expert_audit:
            pcap_section  = data.get("pcap", {})
            ais_score = float(
                data.get("summary", {}).get("global_compliance_score")
                or pcap_section.get("expert_metrics", {}).get("ais_score", 100)
            )
        elif is_pcap:
            ais_score = float(data.get("expert_metrics", {}).get("ais_score", 100))
        else:
            # Log Anomaly: derive from incident risk (lower risk → higher score)
            incidents_raw = data.get("incidents", [])
            if incidents_raw:
                avg_risk = sum(i.get("risk_score", 0) for i in incidents_raw) / len(incidents_raw)
                ais_score = max(0.0, 100.0 - avg_risk)
            else:
                ais_score = 100.0

        # ── 3. Stats / Metrics ───────────────────────────────────────────────
        if is_expert_audit:
            pcap_section = data.get("pcap", {})
            metrics = pcap_section.get("expert_metrics", {})
            pcap_summary = pcap_section.get("summary", {})
            # FIX: total_packets_parsed is the correct key in pcap summary;
            # fallback to top-level total_packets for older pipeline outputs.
            packets_analyzed = (
                pcap_summary.get("total_packets_parsed")
                or pcap_summary.get("total_packets")
                or pcap_section.get("total_packets", 0)
            )
            stats = {
                "critical":        data.get("summary", {}).get("critical_faults", metrics.get("stats", {}).get("critical", 0)),
                "error":           metrics.get("stats", {}).get("error", 0),
                "warning":         metrics.get("stats", {}).get("warning", 0),
                "total_findings":  len(pcap_section.get("findings", [])),
                "log_incidents":   data.get("summary", {}).get("log_incidents", 0),
                "coverage_pct":    data.get("summary", {}).get("coverage_pct", 0),
                "packets_analyzed": packets_analyzed,
                # ecus_affected lives in pcap expert_metrics.stats
                "ecus_affected":   metrics.get("stats", {}).get("ecus_affected", 0),
            }
        elif is_pcap:
            m = data.get("expert_metrics", {})
            pcap_summary = data.get("summary", {})
            # FIX: correct key is total_packets_parsed; fallback to total_packets
            packets_analyzed = (
                pcap_summary.get("total_packets_parsed")
                or pcap_summary.get("total_packets")
                or data.get("total_packets", 0)
            )
            stats = {
                **m.get("stats", {}),
                "total_findings": len(data.get("findings", [])),
                "packets_analyzed": packets_analyzed,
            }
        else:
            stats = {"total_incidents": len(data.get("incidents", [])),
                     "high_risk": sum(1 for i in data.get("incidents", []) if i.get("risk_score", 0) > 60)}

        # ── 4. Protocol Findings (PCAP violations) ───────────────────────────
        if is_expert_audit:
            pcap_findings = data.get("pcap", {}).get("findings", [])
        elif is_pcap:
            pcap_findings = data.get("findings", [])
        else:
            pcap_findings = []

        # Flatten any nested finding lists
        flat_findings = []
        for f in pcap_findings:
            if isinstance(f, dict):
                flat_findings.append(f)

        # Deduplicate by (protocol, severity, message) and fix encoding
        sev_order = {"CRITICAL": 0, "ERROR": 1, "WARNING": 2, "INFO": 3}
        raw_findings_count = len(flat_findings)
        deduped: dict = {}
        for f in flat_findings:
            key = (f.get("protocol", ""), f.get("severity", ""), f.get("message", ""))
            if key not in deduped:
                entry = dict(f)
                entry["count"]      = 1
                entry["message"]    = fix(f.get("message", ""))
                entry["root_cause"] = fix(f.get("root_cause", ""))
                deduped[key] = entry
            else:
                deduped[key]["count"] += 1
        deduped_findings = sorted(
            deduped.values(),
            key=lambda x: (sev_order.get(x.get("severity", "INFO"), 9), x.get("protocol", ""))
        )

        # ── 5. Log Incidents ─────────────────────────────────────────────────
        if is_expert_audit:
            incidents = data.get("logs", {}).get("incidents", [])
        else:
            incidents = data.get("incidents", [])

        # Normalize ai_root_cause on each incident: strip JSON code-fence wrappers
        # that LLMs produce and populate pcap_filter_suggestion if missing.
        _parse_rca = ReportingService._parse_ai_root_cause
        clean_incidents = []
        for inc in incidents:
            inc = dict(inc)  # shallow copy — don't mutate original
            raw_rca = inc.get("ai_root_cause", "")
            if raw_rca:
                parsed = _parse_rca(raw_rca)
                inc["ai_root_cause"] = fix(parsed["root_cause"])
                if parsed["pcap_filter_suggestion"] and not inc.get("pcap_filter_suggestion"):
                    inc["pcap_filter_suggestion"] = parsed["pcap_filter_suggestion"]
            clean_incidents.append(inc)
        incidents = clean_incidents


        # ── 6. Raw Anomalies ─────────────────────────────────────────────────
        raw_anomalies = data.get("raw_anomalies", [])
        if is_expert_audit and not raw_anomalies:
            raw_anomalies = data.get("logs", {}).get("raw_anomalies", [])

        # ── 7. PCAP Timeline ─────────────────────────────────────────────────
        if is_expert_audit:
            timeline = data.get("pcap", {}).get("timeline", [])
        else:
            timeline = data.get("timeline", [])

        # ── 8. Database / ARXML section ──────────────────────────────────────
        database = data.get("database") or data.get("arxml") or {}

        # ── 9. AI Executive Summary ──────────────────────────────────────────
        expert_rca_text = data.get("expert_rca", {}).get("rca_report", "") if isinstance(data.get("expert_rca"), dict) else ""
        summary_exec    = data.get("summary", {}).get("executive_summary", "") if isinstance(data.get("summary"), dict) else ""
        ai_insight = fix(
            data.get("ai_executive_summary")
            or expert_rca_text
            or data.get("ai_expert_insight")
            or data.get("insight")
            or summary_exec
            or ""
        )

        return {
            "tool_name":        tool_name.replace("_", " ").title(),
            "generated_at":     datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data":             data,
            "ais_score":        ais_score,
            "stats":            stats,
            "findings":         deduped_findings,
            "findings_count":   raw_findings_count,
            "deduped_count":    len(deduped_findings),
            "incidents":        incidents,
            "raw_anomalies":    raw_anomalies,
            "timeline":         timeline[:50],
            "database":         database,
            "executive_summary": ai_insight,
            "data_json": json.dumps(data, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e"),
        }

    @staticmethod
    def generate_html_report(tool_name: str, data: dict, output_filename: str) -> str:
        """Generates a styled HTML report from tool findings."""
        logger.info("Generating HTML report: tool='%s' output='%s'", tool_name, output_filename)
        env = ReportingService.get_env()
        template_name = f"{tool_name}_report.html"
        try:
            template = env.get_template(template_name)
        except Exception:
            logger.debug("Template '%s' not found, falling back to generic_report.html", template_name)
            template = env.get_template("generic_report.html")

        context = ReportingService._extract_context(tool_name, data)
        html_content = template.render(context)

        os.makedirs(_OUTPUT_DIR, exist_ok=True)
        output_path = os.path.join(_OUTPUT_DIR, output_filename)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info("HTML report saved to '%s'", output_path)
        return output_path



    @staticmethod
    def generate_pdf_report(tool_name: str, data: dict, output_filename: str) -> str:
        """Generates a professional PDF report with all tool data."""
        logger.info("Generating PDF report: tool='%s' output='%s'", tool_name, output_filename)

        ctx = ReportingService._extract_context(tool_name, data)
        ais_score     = ctx["ais_score"]
        findings      = ctx["findings"]
        incidents     = ctx["incidents"]
        raw_anomalies = ctx["raw_anomalies"]
        timeline      = ctx["timeline"]
        exec_summary  = ctx["executive_summary"]
        stats         = ctx["stats"]

        class DarkFPDF(FPDF):
            def header(self):
                self.set_fill_color(15, 23, 42)
                self.rect(0, 0, 210, 35, 'F')
                self.set_font('Helvetica', 'B', 15)
                self.set_text_color(34, 211, 238)
                self.set_xy(10, 12)
                self.cell(0, 10, "QA FORGE AUTOMOTIVE AUDIT", border=0, align='L')
                self.set_font('Helvetica', 'B', 10)
                self.set_text_color(148, 163, 184)
                self.set_xy(10, 20)
                self.cell(0, 10, f"PROTOCOL COMPLIANCE REPORT | {datetime.now().strftime('%Y-%m-%d %H:%M')}", border=0, align='L')
                self.ln(20)

        pdf = DarkFPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        pdf.set_fill_color(2, 6, 23)
        pdf.rect(0, 35, 210, 262, 'F')

        S = ReportingService._sanitize_pdf_text

        # ── Header ────────────────────────────────────────────────────────────
        pdf.set_y(45)
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(248, 250, 252)
        pdf.cell(0, 10, f"Audit Target: {ctx['tool_name']}", ln=True)
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(148, 163, 184)
        pdf.cell(0, 7, f"Generated: {ctx['generated_at']}", ln=True)
        pdf.ln(3)

        # ── AIS Score Bar ─────────────────────────────────────────────────────
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(148, 163, 184)
        pdf.cell(75, 10, "AUTOMOTIVE INTEGRITY SCORE (AIS):", ln=False)
        bar_x = pdf.get_x()
        bar_y = pdf.get_y() + 2.5
        pdf.set_fill_color(30, 41, 59)
        pdf.rect(bar_x, bar_y, 100, 5, 'F')
        score_color = (16, 185, 129) if ais_score > 80 else ((245, 158, 11) if ais_score > 50 else (239, 68, 68))
        pdf.set_fill_color(*score_color)
        pdf.rect(bar_x, bar_y, ais_score, 5, 'F')
        pdf.set_xy(182, pdf.get_y())
        pdf.set_text_color(255, 255, 255)
        pdf.cell(22, 10, f"{int(ais_score)}/100", align='R', ln=True)
        pdf.ln(2)

        # ── Stats Summary ─────────────────────────────────────────────────────
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(148, 163, 184)
        stat_parts = []
        if stats.get("total_findings") is not None:
            stat_parts.append(f"Protocol Violations: {stats['total_findings']}")
        if stats.get("critical") is not None:
            stat_parts.append(f"Critical: {stats['critical']}")
        if stats.get("packets_analyzed"):
            stat_parts.append(f"Packets Analyzed: {stats['packets_analyzed']}")
        if stats.get("log_incidents") is not None:
            stat_parts.append(f"Log Incidents: {stats['log_incidents']}")
        if stats.get("coverage_pct") is not None:
            stat_parts.append(f"Signal Coverage: {stats['coverage_pct']}%")
        if stat_parts:
            pdf.cell(0, 7, "  |  ".join(stat_parts), ln=True)
        pdf.ln(4)

        # ── Executive Summary ─────────────────────────────────────────────────
        if exec_summary:
            pdf.set_fill_color(30, 41, 59)
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(34, 211, 238)
            pdf.cell(0, 9, "  EXECUTIVE AUDIT SUMMARY", ln=True, fill=True)
            pdf.set_font("Helvetica", "I", 9)
            pdf.set_text_color(203, 213, 225)
            clean = S(exec_summary).replace('\n- ', '\n* ')
            pdf.multi_cell(0, 5, clean, border='L', fill=True)
            pdf.ln(8)

        # ── Protocol Violations (PCAP Findings) ───────────────────────────────
        if findings:
            if pdf.get_y() > 240: pdf.add_page()
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(34, 211, 238)
            pdf.cell(0, 9, f"PROTOCOL VIOLATIONS ({len(findings)} unique / {ctx['findings_count']} total)", ln=True)
            pdf.ln(2)

            # Table header
            pdf.set_fill_color(30, 41, 59)
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_text_color(148, 163, 184)
            pdf.cell(20, 7, " SEVERITY", fill=True)
            pdf.cell(18, 7, " ASIL", fill=True)
            pdf.cell(20, 7, " PROTOCOL", fill=True)
            pdf.cell(10, 7, " ×N", fill=True)
            pdf.cell(0,  7, " OBSERVATION", fill=True, ln=True)

            sev_colors = {
                "CRITICAL": (239, 68, 68),
                "ERROR":    (252, 165, 165),
                "WARNING":  (251, 191, 36),
                "INFO":     (148, 163, 184),
            }
            pdf.set_font("Helvetica", "", 7)
            for f in findings:
                if pdf.get_y() > 275: pdf.add_page()
                sev = f.get("severity", "INFO")
                r, g, b = sev_colors.get(sev, (148, 163, 184))
                pdf.set_text_color(r, g, b)
                pdf.cell(20, 5.5, f"  {sev}", border='B')
                pdf.set_text_color(255, 255, 255)
                asil = f.get("asil_impact", "QM")
                pdf.cell(18, 5.5, f"  {asil}", border='B')
                pdf.cell(20, 5.5, f"  {f.get('protocol', '')}", border='B')
                pdf.set_text_color(148, 163, 184)
                count = f.get("count", 1)
                pdf.cell(10, 5.5, f"  {count}", border='B')
                pdf.set_text_color(241, 245, 249)
                msg = S(f.get("message", ""))[:110]
                pdf.cell(0, 5.5, f"  {msg}", border='B', ln=True)

                # Root cause on next line (muted)
                rc = S(f.get("root_cause", ""))
                if rc:
                    pdf.set_text_color(100, 116, 139)
                    pdf.cell(68, 4.5, "")
                    pdf.cell(0, 4.5, f"  ↳ {rc[:120]}", ln=True)
            pdf.ln(6)

        # ── Log Incidents ─────────────────────────────────────────────────────
        if incidents:
            if pdf.get_y() > 240: pdf.add_page()
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(34, 211, 238)
            pdf.cell(0, 9, "CORRELATED LOG INCIDENTS", ln=True)
            pdf.ln(2)
            for inc in incidents[:20]:
                if pdf.get_y() > 270: pdf.add_page()
                pdf.set_fill_color(30, 41, 59)
                pdf.set_font("Helvetica", "B", 9)
                pdf.set_text_color(255, 255, 255)
                pdf.cell(0, 7, f"  INCIDENT: {inc.get('id','?')} | RISK: {int(inc.get('risk_score', 0))}", fill=True, ln=True)
                pdf.set_font("Helvetica", "", 8)
                pdf.set_text_color(203, 213, 225)
                for fnd in inc.get("findings", [])[:5]:
                    ft = S(fnd.get('text', ''))[:140]
                    pdf.cell(8, 5, "  ->")
                    pdf.multi_cell(0, 5, f"[{fnd.get('ecu','?')}] {ft}")
                if inc.get("ai_root_cause"):
                    pdf.set_fill_color(15, 23, 42)
                    pdf.set_font("Helvetica", "I", 8)
                    pdf.set_text_color(34, 211, 238)
                    rca_text = S(inc["ai_root_cause"])
                    pdf.multi_cell(0, 5, f"  AI RCA: {rca_text}", border='L', fill=True)
                pdf.ln(3)

        # ── Raw Anomalies ─────────────────────────────────────────────────────
        if raw_anomalies:
            if pdf.get_y() > 240: pdf.add_page()
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(248, 250, 252)
            pdf.cell(0, 9, "RAW HIGH-RISK TELEMETRY", ln=True)
            pdf.ln(2)
            pdf.set_fill_color(30, 41, 59)
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_text_color(148, 163, 184)
            pdf.cell(30, 7, " ECU", fill=True)
            pdf.cell(20, 7, " SCORE", fill=True)
            pdf.cell(0, 7, " LOG CONTENT", fill=True, ln=True)
            pdf.set_font("Helvetica", "", 7)
            pdf.set_text_color(241, 245, 249)
            for a in raw_anomalies[:50]:
                if pdf.get_y() > 275: pdf.add_page()
                ecu   = a.get('ecu', '-')[:15]
                score = str(a.get('score', 0))
                text  = S(a.get('text', ''))[:100]
                pdf.cell(30, 6, f" {ecu}", border='B')
                pdf.cell(20, 6, f" {score}", border='B')
                pdf.cell(0, 6, f" {text}", border='B', ln=True)

        # ── PCAP Event Timeline ───────────────────────────────────────────────
        if timeline:
            if pdf.get_y() > 240: pdf.add_page()
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(34, 211, 238)
            pdf.cell(0, 9, f"PCAP EVENT TIMELINE (first {len(timeline)} events)", ln=True)
            pdf.ln(2)
            pdf.set_font("Helvetica", "", 7)
            pdf.set_text_color(203, 213, 225)
            for ev in timeline:
                if pdf.get_y() > 275: pdf.add_page()
                ts  = f"{float(ev.get('timestamp', 0)):.3f}s"
                typ = ev.get('type', '')
                msg = S(ev.get('message', ''))[:130]
                pdf.set_text_color(148, 163, 184)
                pdf.cell(18, 4.5, f"  [{ts}]")
                pdf.set_text_color(34, 211, 238)
                pdf.cell(30, 4.5, f"{typ}:")
                pdf.set_text_color(203, 213, 225)
                pdf.cell(0, 4.5, msg, ln=True)

        os.makedirs(_OUTPUT_DIR, exist_ok=True)
        output_path = os.path.join(_OUTPUT_DIR, output_filename)
        pdf.output(output_path)
        logger.info("PDF report saved to '%s'", output_path)
        return output_path

