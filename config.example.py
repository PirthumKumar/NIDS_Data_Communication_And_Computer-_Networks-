DB_CONFIG = {
    "host":"localhost",
    "user":"root",
    "password":"", # Your MySQL root password
    "database":"nids_db"
}

WHITELIST = [
    "192.168.x.x",    # router(default gateway)
    "192.168.x.x",    # your PC
    "192.168.x.x",    # client PC
    "127.0.0.1" # localhost
]

EMAIL_CONFIG = {
    "sender": "your_email@gmail.com",
    "receiver": "receiver_email@gmail.com",
    "password": "",                        # Gmail app password
    "smtp_server": "smtp.gmail.com",
    "smtp_port": 587
}

PORT_SCAN_WINDOW = 120  # seconds
PORT_SCAN_THRESHOLD = 10 # unique ports within 60 seconds
BRUTE_FORCE_THRESHOLD = 5 # failed attempts within 2 minutes
BRUTE_FORCE_PORTS = [22, 23, 3389, 21, 80, 443] # SSH, Telnet, RDP, FTP, HTTP, HTTPS
COOLDOWN_SECONDS = 30 # minimum seconds between same alert type per IP