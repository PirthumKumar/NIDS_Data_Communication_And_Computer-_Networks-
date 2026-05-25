import smtplib
import logging
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from config import EMAIL_CONFIG

log_dir = "logs"
os.makedirs(log_dir, exist_ok=True)

logging.basicConfig(
    filename=os.path.join(log_dir, "alerts.log"),
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def log_alert(src_ip, attack_type, severity, details):
    message = f"[{severity}] {attack_type} from {src_ip} | {details}"
    if severity == "CRITICAL":
        logging.critical(message)
    elif severity == "HIGH":
        logging.warning(message)
    else:
        logging.info(message)

    print(f"[LOG] {message}")

def send_email_alert(src_ip, attack_type, severity, details):
    if severity == "LOW":
        return

    try:
        msg = MIMEMultipart()
        msg["From"] = EMAIL_CONFIG["sender"]
        msg["To"] = EMAIL_CONFIG["receiver"]
        msg["Subject"] = f"[NIDS Alert] {severity} - {attack_type} Detected"

        body = f"""
        NIDS Security Alert
        -------------------
        Time:        {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        Attack Type: {attack_type}
        Severity:    {severity}
        Source IP:   {src_ip}
        Details:     {details}
        -------------------
        This is an automated alert from your NIDS system.
        """

        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(EMAIL_CONFIG["smtp_server"], EMAIL_CONFIG["smtp_port"]) as server:
            server.starttls()
            server.login(EMAIL_CONFIG["sender"], EMAIL_CONFIG["password"])
            server.sendmail(EMAIL_CONFIG["sender"], EMAIL_CONFIG["receiver"], msg.as_string())

        print(f"[EMAIL] Alert sent to {EMAIL_CONFIG['receiver']}")

    except Exception as e:
        print(f"[EMAIL ERROR] Failed to send email: {e}")

def trigger_alert(src_ip, attack_type, severity, details):
    log_alert(src_ip, attack_type, severity, details)
    send_email_alert(src_ip, attack_type, severity, details)