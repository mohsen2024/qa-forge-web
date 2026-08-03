import os
import logging
from typing import Dict, Any, List, Optional
import cantools
from backend.core.logger import get_logger

logger = get_logger(__name__)

class DbcAnalyzer:
    """
    Automotive DBC Parser.
    Extracts CAN/CAN-FD network definitions, nodes, and signal mappings.
    """

    @staticmethod
    def analyze_dbc(filepath: str) -> Dict[str, Any]:
        """
        Parses a Vector .dbc file and returns a structured catalogue
        compatible with the QA Forge expert engine.
        """
        if not os.path.exists(filepath):
            logger.error(f"DBC file not found", path=filepath)
            return {"error": "File not found"}

        try:
            db = cantools.database.load_file(filepath)
            
            signal_catalogue = []
            network_nodes = list(db.nodes)
            
            for msg in db.messages:
                signals = []
                for sig in msg.signals:
                    signals.append({
                        "name": sig.name,
                        "start_bit": sig.start,
                        "length": sig.length,
                        "byte_order": sig.byte_order,
                        "is_signed": sig.is_signed,
                        "scale": sig.scale,
                        "offset": sig.offset,
                        "min": sig.minimum,
                        "max": sig.maximum,
                        "unit": sig.unit,
                        "choices": sig.choices if sig.choices else None
                    })
                
                signal_catalogue.append({
                    "id": msg.frame_id,
                    "hex_id": f"0x{msg.frame_id:X}",
                    "name": msg.name,
                    "length": msg.length,
                    "is_fd": getattr(msg, 'is_fd', False),
                    "send_type": msg.send_type if hasattr(msg, 'send_type') else "Cyclic",
                    "cycle_time": msg.cycle_time if hasattr(msg, 'cycle_time') else 0,
                    "signals": signals,
                    "sender": msg.senders[0] if msg.senders else "Unknown"
                })

            summary = {
                "total_messages": len(db.messages),
                "total_nodes": len(db.nodes),
                "protocol": "CAN/CAN-FD",
                "compliance_score": 100 # Default valid DBC
            }

            logger.info("DBC parsing complete", 
                        msgs=len(db.messages), 
                        nodes=len(db.nodes))
            
            return {
                "summary": summary,
                "signal_catalogue": signal_catalogue,
                "network_nodes": [{"name": n.name} for n in db.nodes],
                "findings": []
            }

        except Exception as e:
            logger.error("DBC parsing failed", error=str(e))
            return {"error": f"Failed to parse DBC: {str(e)}"}
