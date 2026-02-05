
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def packet_analyzer(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "OTHER"

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"

        print("===================================")
        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {protocol}")

        if packet.haslayer(TCP) and packet[TCP].payload:
            print(f"Payload        : {bytes(packet[TCP].payload)}")

        elif packet.haslayer(UDP) and packet[UDP].payload:
            print(f"Payload        : {bytes(packet[UDP].payload)}")

def start_sniffing():
    print("Starting Network Sniffer... Run as Administrator.")
    sniff(prn=packet_analyzer, store=False)

if __name__ == "__main__":
    start_sniffing()
