import sys, time
from config import SUBNET, SCAN_INTERVAL
from db import init_db
from sensors.arp_scan import scan
from sensors.inventory import update_inventory

def main():
    init_db()
    baseline = "--baseline" in sys.argv
    while True:
        found = scan(SUBNET)
        update_inventory(found, baseline=baseline)
        print(f"{time.strftime('%H:%M:%S')} scan found {len(found)} devices")
        if baseline:
            print("Baseline saved. Now run without --baseline.")
            break
        time.sleep(SCAN_INTERVAL)

if __name__ == "__main__":
    main()
