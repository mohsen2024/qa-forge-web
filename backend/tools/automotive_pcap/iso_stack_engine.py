from typing import List, Dict, Any, Optional
import os
import json
import logging
from collections import OrderedDict

logger = logging.getLogger(__name__)


class ISOTPReassembler:
    """
    CAN Transport Protocol (ISO 15765-2) Reassembly logic.
    Handles Single Frames (SF), First Frames (FF), and Consecutive Frames (CF).
    Fixed: STmin violation uses exact threshold; incomplete buffers are cleaned up.
    """

    def __init__(self, buffer_timeout_s: float = 1.0):
        self.buffers = {}
        self.requested_stmin = {}
        self.buffer_timeout_s = buffer_timeout_s
        self.last_cleanup_time = 0.0

    @staticmethod
    def _decode_stmin(stmin_raw: int) -> float:
        if stmin_raw <= 0x7F:
            return float(stmin_raw)
        if 0xF1 <= stmin_raw <= 0xF9:
            return (stmin_raw - 0xF0) / 10.0
        return 0.0

    def feed(self, can_id: int, payload: bytes, timestamp: float = 0) -> Optional[Dict[str, Any]]:
        if not payload:
            return None

        # Clean up stale buffers (throttled to avoid O(N^2) overhead on every packet)
        if timestamp > 0 and (timestamp - self.last_cleanup_time > self.buffer_timeout_s / 2.0):
            stale_ids = [
                cid for cid, buf in self.buffers.items()
                if timestamp - buf.get("last_time", 0) > self.buffer_timeout_s
            ]
            for cid in stale_ids:
                logger.debug("ISOTP: Buffer timeout for CAN ID 0x%X, discarding", cid)
                del self.buffers[cid]
            self.last_cleanup_time = timestamp

        pci_byte = payload[0]
        frame_type = (pci_byte >> 4) & 0x0F

        # 0x3: Flow Control
        if frame_type == 0x3:
            if len(payload) < 3:
                return {
                    "type": "VIOLATION",
                    "severity": "ERROR",
                    "protocol": "ISO-TP",
                    "message": f"Malformed FC frame on CAN ID 0x{can_id:X}: only {len(payload)} byte(s), expected ≥3",
                    "root_cause": "ISO 15765-2: Flow Control frame must be at least 3 bytes (PCI, BS, STmin)",
                }
            fs = pci_byte & 0x0F
            bs = payload[1]
            stmin_raw = payload[2]
            stmin_ms = self._decode_stmin(stmin_raw)
            self.requested_stmin[can_id] = stmin_ms
            status_map = {0: "Continue", 1: "Wait", 2: "Overflow"}
            return {
                "type": "FC",
                "status": status_map.get(fs, "Reserved"),
                "bs": bs,
                "stmin": stmin_ms
            }

        # 0x0: Single Frame
        if frame_type == 0x0:
            length = pci_byte & 0x0F
            if length == 0:
                return {
                    "type": "VIOLATION",
                    "severity": "ERROR",
                    "protocol": "ISO-TP",
                    "message": f"Malformed SF frame on CAN ID 0x{can_id:X}: DL=0",
                    "root_cause": "ISO 15765-2: Single Frame data length must be 1–7 bytes",
                }
            return {"type": "DATA", "payload": payload[1:1+length]}

        # 0x1: First Frame
        elif frame_type == 0x1:
            if len(payload) < 2:
                return {
                    "type": "VIOLATION",
                    "severity": "ERROR",
                    "protocol": "ISO-TP",
                    "message": f"Malformed FF frame on CAN ID 0x{can_id:X}: only {len(payload)} byte(s), expected ≥2",
                    "root_cause": "ISO 15765-2: First Frame header requires at least 2 bytes (PCI + length)",
                }
            length = ((pci_byte & 0x0F) << 8) | payload[1]
            self.buffers[can_id] = {
                "total_len": length,
                "data": payload[2:],
                "expected_seq": 1,
                "last_time": timestamp,
                "stmin": self.requested_stmin.get(can_id, 0)
            }
            return {"type": "FF", "total_len": length}

        # 0x2: Consecutive Frame
        elif frame_type == 0x2:
            if can_id not in self.buffers:
                # No active multi-frame transmission – ignore or report violation
                return None

            buf = self.buffers[can_id]
            delta_ms = (timestamp - buf["last_time"]) * 1000

            seq = pci_byte & 0x0F
            expected_seq = buf.get("expected_seq", 1)
            if seq != expected_seq:
                del self.buffers[can_id]
                return {
                    "type": "VIOLATION",
                    "severity": "ERROR",
                    "protocol": "ISO-TP",
                    "message": (
                        f"CF sequence error: expected SN={expected_seq}, got SN={seq} "
                        f"(possible lost or reordered frame on CAN ID 0x{can_id:X})"
                    ),
                    "root_cause": "TP_SEQ_002: Consecutive frame sequence number must be monotonic",
                }

            buf["expected_seq"] = (expected_seq + 1) % 16

            violation = None
            stmin = buf["stmin"]
            # FIX: exact STmin check – allow 1ms slack for timing imprecision
            if stmin > 0 and delta_ms < (stmin - 0.001):
                violation = f"STmin Violation: Expected ≥{stmin}ms, got {delta_ms:.3f}ms"

            buf["data"] += payload[1:]
            buf["last_time"] = timestamp

            if len(buf["data"]) >= buf["total_len"]:
                full_data = buf["data"][:buf["total_len"]]
                del self.buffers[can_id]
                return {"type": "DATA", "payload": full_data, "violation": violation}

            if violation:
                # Report violation but continue reassembly
                return {"type": "VIOLATION", "message": violation}

        return None


class UdsStateMachine:
    """
    Tracks Diagnostic Session (0x10) and Security Access (0x27) states.
    Identifies illegal service calls or session timeouts (TesterPresent watchdog).
    Fixed: S3 timeout only resets on TesterPresent (0x3E) or session change; negative
    response to 0x10 does not change session; uses logging instead of print.
    """

    def __init__(self, s3_timeout_s: float = 5.0):
        self.nodes = {}
        self.s3_timeout_s = s3_timeout_s
        self.session_matrix = {
            0x23: [0x02, 0x03],
            0x2E: [0x02, 0x03],
            0x31: [0x03],
            0x34: [0x02],
            0x35: [0x02],
            0x36: [0x02],
            0x37: [0x02],
            0x3D: [0x02, 0x03],
            # Additional common services (allowed in all sessions)
            0x22: [0x01, 0x02, 0x03],  # ReadDataByIdentifier
            0x14: [0x01, 0x02, 0x03],  # ClearDiagnosticInformation
            0x19: [0x01, 0x02, 0x03],  # ReadDTCInformation
        }
        self.security_required = {0x34, 0x35, 0x36, 0x37, 0x2E, 0x3D}

    def update(self, node_id: str, service_id: int, sub_function: int, is_response: bool = False, timestamp: float = 0) -> List[str]:
        violations = []
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "session": 0x01,
                "security_level": 0,
                "last_tester_present": timestamp,   # last 0x3E request
                "last_session_change": timestamp,
            }

        current = self.nodes[node_id]

        # S3 timeout check: only if session != Default AND time since last TesterPresent exceeds S3_TIMEOUT
        # (ISO 14229-1: S3Server timer resets only on TesterPresent or DiagnosticSessionControl)
        if current["session"] != 0x01 and timestamp > 0:
            time_since_tp = timestamp - current["last_tester_present"]
            if time_since_tp > self.s3_timeout_s:
                logger.debug("UDS: S3 timeout on node %s, reverting to Default Session", node_id)
                violations.append("session_timeout_detected: ECU likely reverted to 0x01 (Default) due to S3 timeout")
                current["session"] = 0x01
                current["security_level"] = 0
                current["awaiting_key"] = False
                # Reset timestamp to avoid repeated immediate timeouts
                current["last_tester_present"] = timestamp
                current["last_session_change"] = timestamp

        # Update activity timestamps
        if service_id == 0x3E and not is_response:
            # TesterPresent request resets the S3 timer
            current["last_tester_present"] = timestamp
        if service_id == 0x10:
            # DiagnosticSessionControl also resets the timer (both request and positive response)
            current["last_tester_present"] = timestamp
            if is_response and sub_function != 0x7F:
                current["last_session_change"] = timestamp

        if not is_response:
            # Validate session for requested service
            if service_id in self.session_matrix:
                allowed = self.session_matrix[service_id]
                if current["session"] not in allowed:
                    violations.append(
                        f"service_sid_illegal_in_session: SID 0x{service_id:02X} called in Session 0x{current['session']:02X}"
                    )

            # Validate security access requirement
            if service_id in self.security_required and current["security_level"] == 0:
                violations.append(
                    f"security_access_required: SID 0x{service_id:02X} requires prior "
                    f"SecurityAccess (0x27) unlock but security_level is 0"
                )

        # Session change (0x10 positive response)
        if service_id == 0x10 and is_response:
            # Negative response has sub_function = 0x7F – do not change session
            if sub_function != 0x7F:
                logger.debug("UDS: Session changed on %s: 0x%02X -> 0x%02X",
                             node_id, current["session"], sub_function)
                current["session"] = sub_function
                current["security_level"] = 0
                # Reset awaiting_key for new session
                current["awaiting_key"] = False

        # Security Access (0x27) state machine
        if service_id == 0x27:
            if not is_response:
                if sub_function % 2 != 0:  # RequestSeed (odd)
                    current["awaiting_key"] = True
                elif not current.get("awaiting_key", False):
                    violations.append("security_access_sequence_error: SendKey without prior RequestSeed")
            elif is_response and sub_function % 2 == 0:
                # Positive response to SendKey (even sub-function) unlocks the level
                level = sub_function // 2
                logger.debug("UDS: Security Level for %s set to %d", node_id, level)
                current["security_level"] = level
                current["awaiting_key"] = False

        return violations

    def evaluate_final_states(self, timestamp: float) -> List[tuple]:
        """
        Sweep all ECU nodes at the end of the PCAP to catch any silent S3 timeouts
        (where the ECU remained in a non-default session and no further traffic occurred).
        Returns list of (node_id, violation_message) tuples.
        """
        violations = []
        for node_id, state in self.nodes.items():
            if state["session"] != 0x01 and timestamp > 0:
                time_since_tp = timestamp - state["last_tester_present"]
                if time_since_tp > self.s3_timeout_s:
                    logger.debug("UDS: Final state S3 timeout on node %s", node_id)
                    violations.append((
                        node_id, 
                        "silent_session_timeout_detected: ECU was left in diagnostic session "
                        f"0x{state['session']:02X} and timed out silently"
                    ))
                    # Reset state
                    state["session"] = 0x01
                    state["security_level"] = 0
                    state["awaiting_key"] = False
                    
        return violations


class SecOCAuditor:
    """
    Structural auditing for Secure On-board Communication (L7).
    Implements basic freshness counter validation and MAC verification stub.
    For production, replace with actual crypto and secure counter storage.
    """

    def __init__(self):
        # Store last seen freshness value per node (simulated monotonic counter)
        self.last_freshness = {}

    def audit(self, payload: bytes, policy: Dict[str, Any], node_id: Optional[str] = None) -> List[str]:
        violations = []
        mac_len = policy.get("default_mac_len", 4)
        fv_len = policy.get("default_freshness_len", 4)

        # Minimum length check: must have at least freshness + MAC
        if len(payload) < fv_len + mac_len:
            violations.append("payload_too_short_for_secoc")
            return violations

        # Extract freshness value (first fv_len bytes, big-endian)
        freshness = int.from_bytes(payload[:fv_len], byteorder='big')
        # MAC is next mac_len bytes
        # actual_data = payload[fv_len+mac_len:]  # not used in stub

        # BUG-H07 FIX: Freshness check must handle modular (wrap-around) counters.
        # Real SecOC uses finite-width counters (e.g. 16-bit or 32-bit) that roll
        # over from max-value back to zero.  A rollover is valid — flag it as a
        # replay only when the value is genuinely decreasing without a rollover.
        if node_id is not None:
            last_fv = self.last_freshness.get(node_id, -1)
            if last_fv >= 0:
                # Determine counter width from fv_len (bytes)
                max_val = (1 << (fv_len * 8)) - 1
                rollover_tolerance = max(1, max_val // 256)  # allow ~0.4% slack
                is_rollover = (freshness == 0 and last_fv >= max_val - rollover_tolerance)
                is_valid_sequence = freshness > last_fv or is_rollover
                if not is_valid_sequence:
                    violations.append(
                        f"freshness_value_not_monotonic: possible replay attack "
                        f"(got {freshness}, last was {last_fv})"
                    )
            self.last_freshness[node_id] = freshness

        # MAC verification stub – actual implementation would use a shared key
        # and compare computed MAC with the one in the payload
        expected_mac = policy.get("expected_mac")
        if expected_mac is not None:
            actual_mac = payload[fv_len:fv_len+mac_len]
            if actual_mac != expected_mac:
                violations.append("mac_verification_failed")

        return violations