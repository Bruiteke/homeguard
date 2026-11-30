import time
from db import connect
from notify.alerts import alert

def update_inventory(found, baseline=False):
    now = time.time()
    new_devices = []
    with connect() as c:
        for d in found:
            row = c.execute("SELECT mac FROM devices WHERE mac=?", (d["mac"],)).fetchone()
            if row:
                c.execute("UPDATE devices SET ip=?, last_seen=? WHERE mac=?",
                          (d["ip"], now, d["mac"]))
            else:
                known = 1 if baseline else 0
                c.execute("INSERT INTO devices VALUES (?,?,?,?,?,?)",
                          (d["mac"], d["ip"], d["vendor"], now, now, known))
                if not baseline:
                    new_devices.append(d)
    for d in new_devices:  # alert after the DB transaction closes
        alert("New device on network",
              f"MAC: {d['mac']}\nIP: {d['ip']}\nVendor: {d['vendor']}",
              priority="high", key=d["mac"], atype="new_device", source=d["mac"])
