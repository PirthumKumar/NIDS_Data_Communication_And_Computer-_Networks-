import mysql.connector
from config import DB_CONFIG

def get_connection():
    return mysql.connector.connect(**DB_CONFIG)

def insert_packet(src_ip, dst_ip, src_port, dst_port, protocol, packet_size):
    conn = get_connection()
    cursor = conn.cursor()
    query = """INSERT INTO packets
                (src_ip, dst_ip, src_port, dst_port, protocol, packet_size)
                VALUES (%s, %s, %s, %s, %s, %s)"""
    cursor.execute(query, (src_ip, dst_ip, src_port, dst_port, protocol, packet_size))
    conn.commit()
    cursor.close()
    conn.close()

def insert_alert(src_ip, attack_type, severity, details):
    conn = get_connection()
    cursor = conn.cursor()
    query = """INSERT INTO alerts
                (src_ip, attack_type, severity, details)
                VALUES (%s, %s, %s, %s)"""
    cursor.execute(query, (src_ip, attack_type, severity, details))
    conn.commit()
    cursor.close()
    conn.close()

def test_connection():
    try:
        conn = get_connection()
        print("Database connected successfully!")
        conn.close()
    except Exception as e:
        print(f"Connection failed: {e}")