import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP
from notify.alerts import alert
from db import init_db

class PortScanDetector:
    def __init__(self, window=10, threshold=15):
        self.window = window
        self.threshold = threshold
        self.seen = defaultdict(dict)  # source -> {(dest_ip, dest_port): timestamp}

    def process(self, src, dst, dport, now=None):
        now = now if now is not None else time.time()
        hits = self.seen[src]
        hits[(dst, dport)] = now
        for k in [k for k, t in hits.items() if now - t > self.window]:
            del hits[k]
        return len(hits) >= self.threshold

detector = PortScanDetector()

def handle(pkt):
    if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":  # SYN only
        ip, tcp = pkt[IP], pkt[TCP]
        if detector.process(ip.src, ip.dst, tcp.dport):
            alert("Possible port scan",
                  f"Source: {ip.src}\n"
                  f"Probed {len(detector.seen[ip.src])} targets in {detector.window}s\n"
                  f"Last target: {ip.dst}:{tcp.dport}",
                  priority="high", key=f"portscan-{ip.src}",
                  atype="port_scan", source=ip.src)

if __name__ == "__main__":
    init_db()
    print("Watching for port scans... (Ctrl+C to stop)")
    sniff(filter="tcp", prn=handle, store=False)
