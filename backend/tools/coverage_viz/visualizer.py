import os
import json
from typing import List, Dict, Any, Optional

class CoverageVisualizer:
    """
    Standard Python Code Coverage Visualizer (Cobertura XML).
    Provides Treemap data and ASIL Gap Analysis for the Dashboard.
    """
    
    @staticmethod
    def generate_plotly_treemap_data(parsed_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Converts parsed Cobertura data into Plotly-compatible hierarchy.
        """
        ids = ["All Files"]
        labels = ["All Files"]
        parents = [""]
        values = [parsed_data["summary"]["line_rate"] * 100]
        
        # Track packages to avoid duplicates
        pkgs = set()
        for f in parsed_data["files"]:
            pkg = f["package"]
            if pkg not in pkgs:
                ids.append(pkg)
                labels.append(pkg)
                parents.append("All Files")
                values.append(0) # Logic placeholder, parent values can be sum
                pkgs.add(pkg)
            
            ids.append(f"{pkg}/{f['filename']}")
            labels.append(f['filename'])
            parents.append(pkg)
            values.append(f["line_rate"] * 100)
            
        return {
            "type": "treemap",
            "ids": ids,
            "labels": labels,
            "parents": parents,
            "values": values
        }

    @staticmethod
    def generate_gap_analysis(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Ranks files by missing line count for prioritized testing.
        """
        files = parsed_data["files"]
        # Sort by missing lines descending
        sorted_files = sorted(files, key=lambda x: x["missing_lines"], reverse=True)
        
        return [
            {
                "filename": f["filename"],
                "missing_lines": ", ".join(map(str, f["missing_line_numbers"][:10])) + ("..." if len(f["missing_line_numbers"]) > 10 else ""),
                "coverage_percentage": f["line_rate"] * 100
            }
            for f in sorted_files if f["missing_lines"] > 0
        ]

    @staticmethod
    def compute_asil_uncovered(parsed_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Maps uncovered lines to ISO 26262 ASIL levels using path heuristics.
        """
        asil_stats = {"QM": 0, "ASIL-A": 0, "ASIL-B": 0, "ASIL-C": 0, "ASIL-D": 0}
        
        for f in parsed_data["files"]:
            missing = f["missing_lines"]
            path = f["filename"].lower()
            
            # Heuristics for Automotive Safety
            if any(x in path for x in ["brake", "steer", "airbag", "motion", "safety", "control"]):
                asil = "ASIL-D"
            elif any(x in path for x in ["powertrain", "gateway", "battery", "v2x"]):
                asil = "ASIL-B"
            else:
                asil = "QM"
                
            asil_stats[asil] += missing

        return {
            "asil_report": asil_stats,
            "critical_uncovered": [f["filename"] for f in parsed_data["files"] if f["missing_lines"] > 0 and "control" in f["filename"].lower()][:5]
        }


class CoverageViz:
    """
    Automotive Diagnostic Coverage Visualizer (ARXML-to-Network).
    Generates heatmaps of signal coverage and identifies 'Cold Spots'.
    """
    
    @staticmethod
    def generate_report(session: Any) -> Dict[str, Any]:
        """
        Creates a coverage report by correlating ARXML signals with PCAP observations.
        """
        arxml = session.arxml_catalogue
        # Support both naming conventions used during refactor
        pcap_findings = getattr(session, "pcap_findings", []) or getattr(session, "pcap_anomalies", [])
        
        if not arxml:
            return {
                "summary": {"coverage_pct": 0, "total_signals": 0, "observed_signals": 0, "cold_spots_count": 0},
                "heatmap": {},
                "cold_spots": [],
                "recommendations": ["No ARXML/DBC database provided. Signal coverage analysis skipped."],
            }

        all_signals = arxml.get("signal_catalogue", [])
        total_count = len(all_signals)
        
        observed_signals = set()
        for f in pcap_findings:
            if "Signal" in f.get("protocol", ""):
                import re
                m = re.search(r"Signal '([^']+)'", f["message"])
                if m: observed_signals.add(m.group(1))

        cold_spots = [s for s in all_signals if s["name"] not in observed_signals]
        coverage_pct = ( (total_count - len(cold_spots)) / total_count * 100 ) if total_count > 0 else 0
        
        heatmap = {} 
        pdu_map = {} 
        for s in all_signals:
            pdu = s.get("pdu", "Unknown_PDU")
            if pdu not in pdu_map: pdu_map[pdu] = []
            pdu_map[pdu].append(s)
            
        for pdu, sigs in pdu_map.items():
            sigs_in_pdu = len(sigs)
            observed_in_pdu = len([s for s in sigs if s["name"] in observed_signals])
            heatmap[pdu] = (observed_in_pdu / sigs_in_pdu * 100) if sigs_in_pdu > 0 else 0

        recommendations = [f"Increase test coverage for {len(cold_spots)} uncovered signals."]
        if heatmap:
             lowest_pdu = min(heatmap, key=heatmap.get)
             lowest_val = round(heatmap[lowest_pdu], 1)
             recommendations.append(f"Prioritize PDU '{lowest_pdu}' which has the lowest coverage ({lowest_val}%).")

        return {
            "summary": {
                "coverage_pct": round(coverage_pct, 2),
                "total_signals": total_count,
                "observed_signals": len(observed_signals),
                "cold_spots_count": len(cold_spots)
            },
            "heatmap": heatmap,
            "cold_spots": cold_spots[:50], 
            "recommendations": recommendations
        }
