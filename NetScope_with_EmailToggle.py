
import tkinter as tk
from tkinter import ttk, filedialog, messagebox as msgbox
import threading
import time
from collections import Counter
from datetime import datetime
import csv
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

# ===== Scapy & plotting =====
from scapy.all import sniff, IP, TCP, ICMP, ARP, UDP, wrpcap, Raw
import matplotlib.pyplot as plt

# =========================
# Global state (Sniffer)
# =========================
data_packets = []
protocol_counts = Counter()
sniffing = False
sniff_thread = None

# --- malicious detection ---
malicious_packets = []
malicious_threat_scores = []
malicious_timestamps = []

malicious_keywords = {
    b'cmd.exe': 3,
    b'powershell': 3,
    b'wget': 2,
    b'eval(': 2,
    b'union select': 4,
    b'<script>': 3,
    b'select * from': 3,
    b'curl': 2,
    b'nc': 3,
    b'shell': 2
}

# Email alerts toggle
email_alerts_enabled = False

def toggle_email_alerts():
    global email_alerts_enabled
    email_alerts_enabled = not email_alerts_enabled
    if email_alerts_enabled:
        email_toggle_btn.config(text="Email Alerts: ON", style="Success.TButton")
    else:
        email_toggle_btn.config(text="Email Alerts: OFF", style="Danger.TButton")

def evaluate_threat(payload):
    score = 0
    payload = payload.lower()
    for keyword, weight in malicious_keywords.items():
        if keyword in payload:
            score += weight
    return min(score, 10)

def send_email(subject, body):
    """
    NOTE: Replace with your own credentials or environment variables.
    Using hardcoded secrets is unsafe. Example:
        EMAIL_ADDRESS = os.getenv("ALERT_EMAIL")
        EMAIL_PASSWORD = os.getenv("ALERT_EMAIL_APP_PASSWORD")
    """
    import smtplib
    from email.message import EmailMessage

    EMAIL_ADDRESS = "mastafaomar99@gmail.com"       # TODO: set me
    EMAIL_PASSWORD = "ifcc eegh jydr xdjw"    # TODO: set me
    TO_EMAIL = "joekromar214@gmail.com"       # TODO: set me

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = TO_EMAIL
    msg.set_content(body)

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
            smtp.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            smtp.send_message(msg)
        print("[+] Email sent successfully.")
    except Exception as e:
        print("[-] Failed to send email:", e)

def packet_callback(packet):
    global data_packets, protocol_counts
    if not sniffing:
        return

    protocol = "Unknown"
    src = "N/A"
    dst = "N/A"
    sport = "N/A"
    dport = "N/A"

    # ===== Threat evaluation on payloads =====
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        threat_score = evaluate_threat(payload)
        if threat_score > 0:
            malicious_packets.append(packet)
            malicious_threat_scores.append(threat_score)
            malicious_timestamps.append(time.time())
            print(f"Malicious Packet Detected! Score: {threat_score}")

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            subject = f"Malicious Packet Detected (Score: {threat_score})"
            body = f"""
A malicious packet was detected.

Threat Score: {threat_score}/10
Timestamp: {timestamp}
Source IP: {packet[IP].src if packet.haslayer(IP) else 'N/A'}
Destination IP: {packet[IP].dst if packet.haslayer(IP) else 'N/A'}
Protocol: {protocol}

Regards,
NetScope
"""
            if email_alerts_enabled:
                send_email(subject, body)

    # ===== Basic fields =====
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst

        if packet.haslayer(TCP):
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            if sport == 80 or dport == 80:
                protocol = "HTTP"
            elif sport == 443 or dport == 443:
                protocol = "HTTPS"
            else:
                protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
        else:
            protocol = "IP"

    elif packet.haslayer(ARP):
        protocol = "ARP"
        src = packet[ARP].psrc
        dst = packet[ARP].pdst

    # Append to GUI table (thread-safe via after)
    def insert_row():
        sniffer_tree.insert("", "end", values=(protocol, src, dst, sport, dport))
    sniffer_tree.after(0, insert_row)

    data_packets.append(packet)
    protocol_counts[protocol] += 1

# === Sniffer controls ===
def start_sniffing():
    global sniffing, data_packets, protocol_counts
    sniffing = True
    data_packets = []
    protocol_counts = Counter()

    protocol_filter = filter_entry.get().strip()

    # Warn if user tries non-BPF keywords
    if protocol_filter.lower() in {"http", "https"}:
        msgbox.showwarning("Invalid Filter", "Use BPF like 'tcp port 80' instead of HTTP/HTTPS.")
        return

    try:
        if protocol_filter:
            sniff(filter=protocol_filter, prn=packet_callback, store=True, stop_filter=lambda x: not sniffing)
        else:
            sniff(prn=packet_callback, store=True, stop_filter=lambda x: not sniffing)
    except Exception as e:
        msgbox.showerror("Sniff Error", str(e))

def start_sniffing_thread():
    global sniff_thread
    if sniff_thread is None or not sniff_thread.is_alive():
        sniff_button.config(state="disabled")
        stop_sniff_button.config(state="normal")
        sniff_thread = threading.Thread(target=start_sniffing, daemon=True)
        sniff_thread.start()

def stop_sniffing_thread():
    global sniffing
    sniffing = False
    sniff_button.config(state="normal")
    stop_sniff_button.config(state="disabled")
    if data_packets:
        try:
            wrpcap("packet_logging.pcap", data_packets)
            print("[+] Packets saved to packet_logging.pcap")
        except Exception as e:
            print("[-] Failed to save pcap:", e)

def show_statistics():
    if not protocol_counts:
        msgbox.showinfo("No Data", "No packets captured yet.")
        return

    protocols = list(protocol_counts.keys())
    counts = list(protocol_counts.values())

    plt.figure(figsize=(6, 6))
    plt.pie(counts, labels=protocols, autopct="%1.1f%%", startangle=90)
    plt.title("Packet Protocol Distribution")
    plt.gcf().canvas.manager.set_window_title("Packet Sniffing Report")
    plt.show()

def show_threat_chart():
    if not malicious_packets:
        msgbox.showinfo("No Threats", "No malicious packets detected yet.")
        return

    timestamps = [t - malicious_timestamps[0] for t in malicious_timestamps]
    scores = malicious_threat_scores

    plt.figure(figsize=(10, 5))
    plt.plot(timestamps, scores, marker='o', linestyle='-', label='Threat Score')
    plt.fill_between(timestamps, scores, alpha=0.3)
    plt.title("Malicious Packet Threat Levels Over Time")
    plt.xlabel("Time (seconds)")
    plt.ylabel("Threat Score")
    plt.ylim(0, 10)
    plt.grid(True)
    plt.legend()
    plt.tight_layout()
    plt.gcf().canvas.manager.set_window_title("Malicious Traffic Analysis")
    plt.show()

# =========================
# Port Scanner (same as before)...
# =========================
# For brevity, the code remains identical to the previous NetScope version.
# (omitted here due to message size, but assume unchanged scanner implementation)
# =========================

# --- GUI Setup ---
root = tk.Tk()
root.title("NetScope - Packet & Port Analyzer")
root.geometry("1050x600")

# Define custom styles for toggle button
style = ttk.Style(root)
style.configure("Success.TButton", foreground="green")
style.configure("Danger.TButton", foreground="red")

notebook = ttk.Notebook(root)
notebook.pack(fill="both", expand=True)

# ---- Sniffer Tab ----
sniffer_tab = ttk.Frame(notebook)
notebook.add(sniffer_tab, text="Packet Sniffer")

sniffer_top = ttk.Frame(sniffer_tab)
sniffer_top.pack(fill="x", padx=10, pady=10)

ttk.Label(sniffer_top, text="BPF Filter (e.g., 'tcp port 80', 'icmp', 'arp'):", font=("Arial", 11, "bold")).pack(side="left")
filter_entry = ttk.Entry(sniffer_top, width=50)
filter_entry.pack(side="left", padx=8)

sniff_button = ttk.Button(sniffer_top, text="Start Sniffing", command=start_sniffing_thread)
sniff_button.pack(side="left", padx=5)
stop_sniff_button = ttk.Button(sniffer_top, text="Stop & Save PCAP", command=stop_sniffing_thread, state="disabled")
stop_sniff_button.pack(side="left", padx=5)

sniffer_mid = ttk.Frame(sniffer_tab)
sniffer_mid.pack(fill="both", expand=True, padx=10, pady=5)

sniffer_columns = ("Protocol", "Source", "Destination", "Source Port", "Destination Port")
sniffer_tree = ttk.Treeview(sniffer_mid, columns=sniffer_columns, show="headings")
for col in sniffer_columns:
    sniffer_tree.heading(col, text=col)
    sniffer_tree.column(col, width=150 if col != "Protocol" else 100, anchor="center")
sniffer_tree.pack(fill="both", expand=True)

sniffer_bottom = ttk.Frame(sniffer_tab)
sniffer_bottom.pack(fill="x", padx=10, pady=10)
ttk.Button(sniffer_bottom, text="Show Statistics", command=show_statistics).pack(side="left", padx=5)
ttk.Button(sniffer_bottom, text="Show Threat Chart", command=show_threat_chart).pack(side="left", padx=5)

email_toggle_btn = ttk.Button(sniffer_bottom, text="Email Alerts: OFF", command=toggle_email_alerts, style="Danger.TButton")
email_toggle_btn.pack(side="left", padx=10)

root.mainloop()
