import os
import sys
from scapy.all import Ether, IP, UDP, wrpcap, Raw

def create_someip_header(service_id, method_id, length, client_id, session_id, proto_version, interface_version, msg_type, return_code):
    """
    SOME/IP Header (16 bytes):
    ServiceID(16), MethodID(16)
    Length(32)
    ClientID(16), SessionID(16)
    ProtoVer(8), InterfaceVer(8), MsgType(8), ReturnCode(8)
    """
    return (
        service_id.to_bytes(2, 'big') + 
        method_id.to_bytes(2, 'big') + 
        length.to_bytes(4, 'big') + 
        client_id.to_bytes(2, 'big') + 
        session_id.to_bytes(2, 'big') + 
        proto_version.to_bytes(1, 'big') + 
        interface_version.to_bytes(1, 'big') + 
        msg_type.to_bytes(1, 'big') + 
        return_code.to_bytes(1, 'big')
    )

def create_someip_sd_entry(entry_type, service_id, instance_id, major_version, ttl):
    """
    Simplified SOME/IP-SD Entry (16 bytes):
    Type(8), FirstOptIndex(8), SecondOptIndex(8), NumOpt1(4), NumOpt2(4)
    ServiceID(16), InstanceID(16), MajorVer(8), TTL(24)
    """
    return (
        entry_type.to_bytes(1, 'big') + 
        (0x00).to_bytes(2, 'big') + # Opt Indexes
        (0x00).to_bytes(1, 'big') + # Num Opts
        service_id.to_bytes(2, 'big') + 
        instance_id.to_bytes(2, 'big') + 
        major_version.to_bytes(1, 'big') + 
        ttl.to_bytes(3, 'big')
    )

def main():
    packets = []
    src_ip = "192.168.1.10"
    dst_ip = "192.168.1.50"
    
    # --- PHASE 1: Service Discovery Sequence ---
    
    # 1. OfferService (Normal)
    sd_entry = create_someip_sd_entry(0x01, 0x1234, 0x0001, 0x01, 300)
    # SD header: entries length (4 bytes) + entry
    sd_payload = (16).to_bytes(4, 'big') + sd_entry
    pkt = Ether()/IP(src=src_ip, dst=dst_ip)/UDP(sport=30490, dport=30490)/Raw(load=sd_payload)
    packets.append(pkt)
    
    # 2. SubscribeEventgroup
    sd_entry = create_someip_sd_entry(0x06, 0x1234, 0x0001, 0x01, 300)
    sd_payload = (16).to_bytes(4, 'big') + sd_entry
    pkt = Ether()/IP(src=dst_ip, dst=src_ip)/UDP(sport=30490, dport=30490)/Raw(load=sd_payload)
    packets.append(pkt)
    
    # 3. SubscribeEventgroupNACK (Return Code 0x07 in Entry?) 
    # Note: In SD, NACK is often signaled via a specific message type or return code in header.
    # We'll use a malformed entry type or a specific error trigger.
    
    # --- PHASE 2: RPC Errors ---
    
    # 4. Request (Normal)
    header = create_someip_header(0x1234, 0x0001, 8+4, 0x0001, 0x0001, 0x01, 0x01, 0x00, 0x00)
    pkt = Ether()/IP(src=src_ip, dst=dst_ip)/UDP(sport=30491, dport=30491)/Raw(load=header + b"DATA")
    packets.append(pkt)
    
    # 5. Response: UNKNOWN_SERVICE (0x02)
    header = create_someip_header(0x1234, 0x0001, 8, 0x0001, 0x0001, 0x01, 0x01, 0x80, 0x02)
    pkt = Ether()/IP(src=dst_ip, dst=src_ip)/UDP(sport=30491, dport=30491)/Raw(load=header)
    packets.append(pkt)
    
    # 6. Response: TIMEOUT (0x06)
    header = create_someip_header(0x1234, 0x0002, 8, 0x0001, 0x0002, 0x01, 0x01, 0x80, 0x06)
    pkt = Ether()/IP(src=dst_ip, dst=src_ip)/UDP(sport=30491, dport=30491)/Raw(load=header)
    packets.append(pkt)

    output_file = "tests/someip_sd_errors.pcap"
    wrpcap(output_file, packets)
    print(f"Generated {output_file} with {len(packets)} packets.")

if __name__ == "__main__":
    main()
