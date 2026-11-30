import time
import requests
from config import NTFY_TOPIC
from db import connect

_last_sent = {}

def alert(title, details, priority="default", key=None,
          cooldown=600, atype="generic", source=""):
    """Log to SQLite and push to phone. Same key is suppressed for `cooldown` seconds."""
    now = time.time()
    k = key or title
    if now - _last_sent.get(k, 0) < cooldown:
        return False
    _last_sent[k] = now

    with connect() as c:
        c.execute("INSERT INTO alerts (ts, type, severity, source, details) VALUES (?,?,?,?,?)",
                  (now, atype, priority, source, details))

    if NTFY_TOPIC:
        try:
            requests.post(f"https://ntfy.sh/{NTFY_TOPIC}",
                          data=details.encode("utf-8"),
                          headers={"Title": title, "Priority": priority},
                          timeout=10)
        except requests.RequestException as e:
            print("Notification failed:", e)
    return True
