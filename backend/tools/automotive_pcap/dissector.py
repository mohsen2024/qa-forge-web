from typing import List, Dict, Any, Optional

class SignalDissector:
    """
    Automotive Signal Multi-Protocol Dissector.
    Unpacks raw byte payloads into human-readable signals based on ARXML/DBC definitions.
    """
    @staticmethod
    def extract_signal_value(payload: bytes, start_bit: int, bit_length: int, is_little_endian: bool = True) -> Any:
        """
        Extracts a specific signal value from a byte array.
        Handles bit-level slicing across multiple bytes.
        """
        if not payload:
            return 0
            
        # Convert payload to a single large integer for bit manipulation
        # Logic: Concatenate all bytes into a bit string or large int
        total_bits = len(payload) * 8
        payload_int = int.from_bytes(payload, byteorder='big')
        
        # In most automotive standards (AUTOSAR), 
        # start_bit 0 is the LSB of the first byte.
        # We need to map the 'start_bit' to our big-int shift.
        
        # Shift to the right to align with the LSB of the target signal
        # For 'big' order conversion above:
        shift_amount = total_bits - (start_bit + bit_length)
        if shift_amount < 0:
             return 0 # Out of bounds
             
        mask = (1 << bit_length) - 1
        value = (payload_int >> shift_amount) & mask
        
        return value

    @staticmethod
    def dissect_pdu(payload: bytes, signal_defs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Dissects an entire PDU (Protocol Data Unit) into a list of signals.
        """
        results = []
        for sig in signal_defs:
            name = sig.get("name", "Unknown")
            start_bit = sig.get("start_bit", 0)
            # Default to 8-bit if length is missing in simplified ARXML context
            bit_length = sig.get("bit_length", 8) 
            
            val = SignalDissector.extract_signal_value(payload, start_bit, bit_length)
            results.append({
                "name": name,
                "value": val,
                "start_bit": start_bit,
                "length": bit_length
            })
        return results
