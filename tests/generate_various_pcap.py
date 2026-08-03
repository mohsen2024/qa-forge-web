import sys, time
sys.path.insert(0, '.')
try:
    from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
    from scapy.layers.can import CAN
except ImportError:
    print("Scapy not installed")
    sys.exit(1)

packets = []

# --- 1. DoIP (Diagnostic over IP) Anomalies ---
# Expected DoIP Port: 13400
# DOIP_V001: Routing Activation Missing Before UDS (We'll send UDS without activation)
# DOIP_V006: Routing Activation Denied (We'll simulate a NACK payload type 0x0006 != 0x10)

# Packet 1: DoIP Vehicle Identification Request (Valid)
doip_vin_req = Ether(src="00:11:22:33:44:55", dst="AA:BB:CC:DD:EE:FF") / \
               IP(src="192.168.1.10", dst="192.168.1.50") / \
               TCP(sport=50000, dport=13400) / \
               Raw(load=b'\x02\xfd\x00\x01\x00\x00\x00\x00') # Ver 0x02, Inv 0xFD, Type 0x0001
packets.append(doip_vin_req)

# Packet 2: DoIP Routing Activation Denied (Triggers DOIP_V006)
doip_act_denied = Ether(src="AA:BB:CC:DD:EE:FF", dst="00:11:22:33:44:55") / \
                  IP(src="192.168.1.50", dst="192.168.1.10") / \
                  TCP(sport=13400, dport=50000) / \
                  Raw(load=b'\x02\xfd\x00\x06\x00\x00\x00\x05\x12\x34\x00\x00\x11') # Denied (0x11 instead of 0x10)
packets.append(doip_act_denied)


# --- 2. SOME/IP Anomalies ---
# Expected SOME/IP Port: 30490
# SOMEIP_V006: Message Type Invalid (Valid is 0x00, 0x01, 0x02, 0x80, 0x81)
# SOMEIP_V008: Malformed Message (return_code == 0x09)

# Packet 3: SOME/IP with Invalid Message Type (0x03)
someip_inv_msg = Ether(src="00:11:22:33:44:55", dst="AA:BB:CC:DD:EE:FF") / \
                 IP(src="172.16.0.5", dst="172.16.0.100") / \
                 UDP(sport=30490, dport=30490) / \
                 Raw(load=b'\x12\x34\x56\x78' +  # Message ID
                         b'\x00\x00\x00\x08' +  # Length
                         b'\x11\x22\x33\x44' +  # Request ID
                         b'\x01\x01\x03\x00')   # Protocol Ver=1, IF Ver=1, Msg Type=3 (INVALID), Ret_Code=0
packets.append(someip_inv_msg)

# Packet 4: SOME/IP with Malformed Return Code (0x09)
someip_malf = Ether(src="11:22:33:44:55:66", dst="AA:BB:CC:DD:EE:FF") / \
              IP(src="172.16.0.20", dst="172.16.0.100") / \
              UDP(sport=30490, dport=30490) / \
              Raw(load=b'\xAB\xCD\xEF\x00' +  # Message ID
                      b'\x00\x00\x00\x08' +  # Length
                      b'\x11\x22\x33\x44' +  # Request ID
                      b'\x01\x01\x00\x09')   # Protocol Ver=1, IF Ver=1, Msg Type=0, Ret_Code=9 (MALFORMED)
packets.append(someip_malf)


# --- 3. PTP (Precision Time Protocol) / gPTP ---
# Expected PTP Ports: UDP 319, 320
# PTP_V001: gPTP Sync Jitter Anomaly (Normally handled implicitly if intervals are wild)
# We will inject standard PTP frames.

ptp_ann = Ether(src="00:11:22:33:44:55", dst="01:00:5E:00:01:81") / \
          IP(src="192.168.0.1", dst="224.0.1.129") / \
          UDP(sport=320, dport=320) / \
          Raw(load=b'\x0b\x02\x00\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00')
packets.append(ptp_ann)


# --- 4. CAN and SecOC / Bus Off ---
# CAN_V003: Bus Off Detection (Error flag combinations or missing acks)
# SECOC_V001: Replay Attack (Duplicate payload sequence numbers)

can_valid = CAN(identifier=0x123, length=8, data=b'\x11\x22\x33\x44\x55\x66\x77\x88')
can_secoc_1 = CAN(identifier=0x100, length=8, data=b'\x01\x02\x03\x04\xDE\xAD\xBE\xEF') # Payload with MAC/FV
can_secoc_2 = CAN(identifier=0x100, length=8, data=b'\x01\x02\x03\x04\xDE\xAD\xBE\xEF') # Replay Attack

packets.extend([can_valid, can_secoc_1, can_secoc_2])

# Write to file
wrpcap("various_protocols_demo.pcap", packets)
print("Successfully generated various_protocols_demo.pcap")
