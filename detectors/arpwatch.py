from scapy.all import sniff, ARP
from notify.alerts import alert
from db import init_db, connect

class ArpWatch:
    def __init__(self):
        self.table = {}  # ip -> mac

    def process(self, ip, mac):
        """Returns the previous MAC if this IP changed owner, otherwise None."""
        mac = mac.lower()
        old = self.table.get(ip)
        self.table[ip] = mac
        return old if old and old != mac else None

watch = ArpWatch()

def handle(pkt):
    if ARP in pkt and pkt[ARP].op == 2:  # ARP replies
        ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
        old = watch.process(ip, mac)
        if old:
            alert("Possible ARP spoofing",
                  f"IP {ip} changed from {old} to {mac.lower()}.\n"
                  "Could be a new device taking over the IP via DHCP, or a "
                  "man-in-the-middle attempt.",
                  priority="urgent", key=f"arp-{ip}",
                  atype="arp_spoof", source=mac)

if __name__ == "__main__":
    init_db()
    with connect() as c:  # preload known IP -> MAC pairs from your inventory
        for r in c.execute("SELECT ip, mac FROM devices"):
            watch.table[r["ip"]] = r["mac"]
    print("Watching ARP traffic... (Ctrl+C to stop)")
    sniff(filter="arp", prn=handle, store=False)
