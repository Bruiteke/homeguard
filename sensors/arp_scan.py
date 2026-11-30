from scapy.all import ARP, Ether, srp
from mac_vendor_lookup import MacLookup

_lookup = MacLookup()

def vendor_of(mac):
    try:
        return _lookup.lookup(mac)
    except Exception:
        return "Unknown"

def scan(subnet):
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
    answered, _ = srp(packet, timeout=3, retry=1, verbose=False)
    return [{"ip": r.psrc, "mac": r.hwsrc.lower(), "vendor": vendor_of(r.hwsrc)}
            for _, r in answered]
