from scapy.all import *
try:
    load_layer("can")
    load_contrib("isotp")
except:
    pass

from scapy.layers.can import CAN

def generate_anomaly_pcap(output_path: str):
    pkts = []
    start_time = time.time()
    
    print(f"--- 🛠️ GENERATING ANOMALY MASTER PCAP: {output_path} ---")

    # 1. [L2] CAN Cycle Time Violation (ID 0x123 expects 10ms)
    pkts.append(CAN(identifier=0x123, data=b"\x01\x02\x03\x04\x05\x06\x07\x08"))
    pkts[-1].time = start_time
    
    pkts.append(CAN(identifier=0x123, data=b"\x01\x02\x03\x04\x05\x06\x07\x08"))
    pkts[-1].time = start_time + 0.025 # 25ms gap (Violation!)
    
    # 2. [L4] ISO-TP (CAN-TP) Flow Control Failure (First Frame without CF)
    # FF: Type 1, Len 10, Data 22 F1 90 (VIN Read)
    pkts.append(CAN(identifier=0x7E0, data=b"\x10\x0A\x22\xF1\x90\x00\x00\x00"))
    pkts[-1].time = start_time + 0.1
    # Missing CF here!
    
    # 3. [L7] UDS Negative Response (NRC 0x31: Request Out of Range)
    # ECU response to Service 0x22
    pkts.append(CAN(identifier=0x7E8, data=b"\x03\x7F\x22\x31\x00\x00\x00\x00"))
    pkts[-1].time = start_time + 0.2
    
    # 4. [L7] SOME/IP-SD "Request Before Offer" (Sequence Violation)
    # SD Header over UDP
    sd_payload = b"\x01\x02\x81\x00\x00\x00\x00\x14" # SOME/IP SD Header
    # Entry: Request Service ID 0x1234
    sd_payload += b"\x01\x00\x00\x00\x12\x34\x56\x78\xFF\xFF\xFF\x00\x00\x00\x00\x03"
    pkts.append(Ether()/IP(dst="224.0.0.1")/UDP(dport=30490)/Raw(load=sd_payload))
    pkts[-1].time = start_time + 0.3
    
    # 5. [L7] SecOC Structural Violation (Truncated/Missing MAC)
    # Payload shorter than policy (Expected Data + 4 bytes MAC + 4 bytes Freshness)
    secoc_payload = b"\xDE\xAD\xBE\xEF" # Way too short
    pkts.append(Ether(type=0x88B5)/Raw(load=secoc_payload)) # Custom EtherType for SecOC demo
    pkts[-1].time = start_time + 0.4
    
    # 6. [L4] DoIP Routing Activation Rejection
    # DoIP Header (0x02, 0xFD), Payload Type (0x0006: Routing Activation Response)
    # Code (0x01: Routing Activation Refused - Unknown Source Address)
    doip_rej = b"\x02\xFD\x00\x06\x00\x00\x00\x09\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    pkts.append(Ether()/IP(dst="192.168.1.10")/UDP(sport=13400, dport=13400)/Raw(load=doip_rej))
    pkts[-1].time = start_time + 0.5

    # Write to PCAP
    # SocketCAN LinkType = 227
    wrpcap(output_path, pkts)
    print(f"✅ Generated {len(pkts)} packets with controlled anomalies.")

if __name__ == "__main__":
    out = "backend/tests/anomaly_demo.pcap"
    os.makedirs("backend/tests", exist_ok=True)
    generate_anomaly_pcap(out)
