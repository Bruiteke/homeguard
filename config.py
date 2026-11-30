import os
from dotenv import load_dotenv

load_dotenv()
SUBNET = os.getenv("SUBNET", "192.168.1.0/24")
NTFY_TOPIC = os.getenv("NTFY_TOPIC")
DB_PATH = os.getenv("DB_PATH", "homeguard.db")
PIHOLE_DB = os.getenv("PIHOLE_DB", "/etc/pihole/pihole-FTL.db")
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL", "300"))
