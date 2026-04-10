# realtime_ids.py
#
# Real-time Network Anomaly Detection Streamlit app (single-file)
#
# Instructions:
# 1. Ensure 'requirements.txt' contains: scapy, pandas, numpy, scikit-learn, streamlit
# 2. Install: pip install -r requirements.txt
# 3. Run with sufficient privileges (packet capture usually needs admin):
#    sudo streamlit run realtime_ids.py
#
# Notes:
# - This is a classroom/demo tool. DO NOT enable any automatic blocking on a production network.
# - If live capture is not permitted, you can adapt capture_packets() to read from a pcap via rdpcap.

import streamlit as st
import pandas as pd
import numpy as np
import time
import socket  # <-- NEW: Added for real Reverse DNS lookup
from scapy.all import sniff, IP
from sklearn.ensemble import IsolationForest
from datetime import datetime

#Packet capture
def capture_packets(duration=10, iface=None):
    """
    Capture packets for `duration` seconds using scapy.sniff.
    Returns list of packets. Requires admin/root.
    """
    #sniff will block for the duration. Keep it small (5-15s) for responsive UI.
    try:
        pkts = sniff(timeout=duration, iface=iface)
        return list(pkts)
    except PermissionError:
        st.error("PermissionError: Packet capture requires elevated privileges. Run Streamlit with sudo/admin.")
        return []
    except Exception as e:
        st.error(f"Packet capture error: {e}")
        return []

#Feature extraction
def extract_features_from_packets(packets):
    """
    From a list of scapy packets, build per-source-IP feature rows.
    Returns DataFrame with columns:
      ip, packet_count, total_bytes, avg_pkt_size, unique_dst_ports,
      protocols_used, avg_interarrival_time
    """
    ip_stats = {}
    last_seen = {}

    for pkt in packets:
        if IP not in pkt:
            continue
        ip_layer = pkt[IP]
        src = ip_layer.src
        #malformed packets
        try:
            length = len(pkt)
            proto = ip_layer.proto
            sport = getattr(pkt, "sport", None)
            dport = getattr(pkt, "dport", None)
        except Exception:
            continue

        if src not in ip_stats:
            ip_stats[src] = {
                "packet_count": 0,
                "total_bytes": 0,
                "dst_ports": set(),
                "protocols": set(),
                "iat_list": []
            }
            last_seen[src] = None

        ip_stats[src]["packet_count"] += 1
        ip_stats[src]["total_bytes"] += length
        if dport:
            ip_stats[src]["dst_ports"].add(dport)
        ip_stats[src]["protocols"].add(proto)

        now = pkt.time
        if last_seen[src] is not None:
            ip_stats[src]["iat_list"].append(now - last_seen[src])
        last_seen[src] = now

    rows = []
    for ip, s in ip_stats.items():
        pkt_count = s["packet_count"]
        total_bytes = s["total_bytes"]
        avg_pkt = total_bytes / pkt_count if pkt_count > 0 else 0
        unique_dst_ports = len(s["dst_ports"])
        protocols_used = len(s["protocols"])
        avg_iat = float(np.mean(s["iat_list"])) if len(s["iat_list"]) > 0 else 0.0
        rows.append({
            "ip": ip,
            "packet_count": pkt_count,
            "total_bytes": total_bytes,
            "avg_pkt_size": round(avg_pkt, 2),
            "unique_dst_ports": unique_dst_ports,
            "protocols_used": protocols_used,
            "avg_interarrival_time": round(avg_iat, 4)
        })

    if len(rows) == 0:
        return pd.DataFrame(columns=[
            "ip", "packet_count", "total_bytes", "avg_pkt_size",
            "unique_dst_ports", "protocols_used", "avg_interarrival_time"
        ])
    return pd.DataFrame(rows)

# --- MODIFIED FUNCTION: IP Context Enrichment (Real Reverse DNS + Simulated Geo/ASN) ---
def enrich_ip_data(df):
    """
    Enriches the feature DataFrame with contextual data (Hostname, Geo, ASN).
    Uses real Reverse DNS lookups for the hostname/site name.
    """
    if df.empty:
        return df
        
    unique_ips = df['ip'].unique()
    enrichment_cache = {}

    for ip in unique_ips:
        hostname = "N/A (No Hostname Found)"
        
        # 1. REAL Reverse DNS Lookup: Attempts to resolve IP to Hostname
        try:
            # socket.gethostbyaddr returns (hostname, aliases, ip_list)
            hostname = socket.gethostbyaddr(ip)[0]
        except socket.herror:
            pass # Host not found
        except Exception:
            pass # Handle potential timeout or other socket errors gracefully

        # 2. Geolocation/ASN Lookup (STILL SIMULATED - for context/organization)
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16."):
            country, org = "LAN", "Local Network"
        else:
            # Simple simulation of Geo/ASN lookup
            country = np.random.choice(["US", "DE", "CN", "GB", "NL"])
            org = np.random.choice(["Cloud Provider", "ISP", "Hosting Company", "Research Lab"])

        enrichment_cache[ip] = {
            "hostname": hostname,
            "country": country,
            "organization": org
        }

    # Prepare enrichment data for merge
    enrichment_list = [{"ip": ip, **data} for ip, data in enrichment_cache.items()]
    enrichment_df = pd.DataFrame(enrichment_list)
    
    # Merge on the 'ip' column
    df = pd.merge(df, enrichment_df, on='ip', how='left')
    
    # Fill NA's from enrichment for consistent structure
    for col in ["hostname", "country", "organization"]:
        if col not in df.columns:
             df[col] = "Unknown"
        df[col] = df[col].fillna("Unknown")
        
    return df
# --- END MODIFIED FUNCTION ---

# --- MODIFIED FUNCTION: Refined Heuristic Attack Classifier ---
def infer_attack_and_prevention(row):
    """
    Heuristic rules to infer likely attack type from features.
    Returns (attack_label, prevention_suggestion).
    These are simple heuristics for demo only, with greater specificity.
    """
    # thresholds (tweak for the network)
    pkt = row["packet_count"]
    bytes_total = row["total_bytes"]
    unique_ports = row["unique_dst_ports"]
    avg_pkt = row["avg_pkt_size"]
    avg_iat = row["avg_interarrival_time"]
    protocols_used = row["protocols_used"]
    # Get anomaly score for qualified fallback
    anomaly_score = row.get("anomaly_score", 0.0) # Will be 0.0 if not yet scored

    # 1. Targeted Port Scan: many unique ports, low byte count (small probes)
    if unique_ports >= 50 and pkt >= 50 and bytes_total < 50000:
        return ("Port Scan (Targeted)", "Temporarily block IP; monitor; add to watchlist; consider fail2ban rules")

    # 2. DDoS/High-Volume Flood: Huge traffic volume and high anomaly score
    if (pkt >= 1500 or bytes_total >= 8_000_000) and protocols_used <= 2:
        return ("High-Volume Flood (DoS/DDoS)", "Rate-limit or throttle; notify network admin; consider upstream filtering")

    # 3. Beaconing/C&C: regular intervals (low avg_iat) with small, consistent packets
    if pkt >= 20 and avg_iat > 0 and avg_iat < 0.5 and avg_pkt < 150:
        return ("C2 / Beaconing (Regular Interval)", "Quarantine host; run host scan; block destination if known")

    # 4. Data Exfiltration (High Bandwidth): large bytes and high avg_pkt_size
    if bytes_total >= 1_000_000 and avg_pkt > 1500:
        return ("Data Exfiltration (Large Chunks)", "Isolate host; investigate source; throttle outbound traffic; escalate")

    # 5. Brute-force/Login Attempts: many small flows, few unique ports
    if pkt >= 300 and avg_pkt < 100 and unique_ports < 5:
        return ("Brute-force Attempts (Specific Target)", "Add firewall rule; enable account lockouts; use fail2ban")

    # 6. Fallback - Qualified Anomaly: If the IF model flagged it strongly but no specific rule matched
    if anomaly_score < -0.15: # Tune this threshold based on observed scores
        return ("Unclassified High-Score Anomaly", "Manual investigation required. High deviation from baseline.")

    # 7. Final Catch-all 
    return ("Normal Traffic (Model Unflagged)", "Baseline Behavior")

# --- END MODIFIED FUNCTION ---

#IsolationForest model
FEATURE_COLS = ["packet_count", "total_bytes", "avg_pkt_size", "unique_dst_ports", "protocols_used", "avg_interarrival_time"]

def train_isolation_forest(X, n_estimators=100, contamination=0.05):
    iso = IsolationForest(n_estimators=n_estimators, contamination=contamination, random_state=42)
    iso.fit(X)
    return iso

#streamlit UI and logic
def init_state():
    if "trained" not in st.session_state:
        st.session_state.trained = False
    if "train_matrix" not in st.session_state:
        st.session_state.train_matrix = []   #list of DataFrame feature arrays used for training baseline
    if "model" not in st.session_state:
        st.session_state.model = None
    if "history" not in st.session_state:
        st.session_state.history = []        #list of DataFrames (all windows)
    if "attack_log" not in st.session_state:
        st.session_state.attack_log = []     #list of dicts
    if "last_capture_time" not in st.session_state:
        st.session_state.last_capture_time = None

def main():
    st.set_page_config(page_title="Real-Time Anomaly Detection", layout="wide")
    st.title("🛡️ Real-Time Network Anomaly Detection System (Live Demo)")

    init_state()

    #sidebar controls
    st.sidebar.header("Controls")
    iface = st.sidebar.text_input("Interface (leave empty for default)", value="")
    capture_duration = st.sidebar.slider("Capture window (seconds)", 5, 20, 10)
    train_windows = st.sidebar.slider("Baseline windows (for training)", 1, 6, 2)
    n_estimators = st.sidebar.slider("IsolationForest trees", 50, 200, 100)
    contamination = st.sidebar.slider("Contamination (%)", 1, 10, 5) / 100.0

    st.sidebar.markdown("---")
    st.sidebar.markdown("**Usage:**\n\n1. Ensure you have network permission and run with admin privileges.\n2. Click **Capture Window** repeatedly until baseline windows collected.\n3. After baseline training, each further capture window will be scored and anomalies logged.")

    #navigation (keep the original pages)
    st.sidebar.title("Navigation")
    page = st.sidebar.radio("Go To", ["Dashboard", "Attack Logs", "About"])

    #buttons
    col1, col2 = st.columns([1, 1])
    with col1:
        if st.button("Capture Window"):
            #run a capture for this window
            with st.spinner(f"Capturing for {capture_duration}s... (interface: {iface or 'default'})"):
                pkts = capture_packets(duration=capture_duration, iface=(iface or None))
            st.session_state.last_capture_time = datetime.now().isoformat()
            df = extract_features_from_packets(pkts)

            if df.empty:
                st.warning("No IP packets captured in this window. Try moving around apps or increase window.")
            else:
                # --- INTEGRATION: Enrich IP data ---
                df = enrich_ip_data(df)
                # ---------------------------------------

                # append features to history
                st.session_state.history.append(df)
                
                #if not trained yet, add to train matrix
                if not st.session_state.trained:
                    st.session_state.train_matrix.append(df[FEATURE_COLS].fillna(0).values)
                    if len(st.session_state.train_matrix) >= train_windows:
                        #stack and train
                        X_train = np.vstack(st.session_state.train_matrix)
                        try:
                            model = train_isolation_forest(X_train, n_estimators=n_estimators, contamination=contamination)
                            st.session_state.model = model
                            st.session_state.trained = True
                            st.success(f"Baseline trained on {len(X_train)} samples (from {len(st.session_state.train_matrix)} windows).")
                        except Exception as e:
                            st.error(f"Error training model: {e}")
                    else:
                        st.info(f"Collected {len(st.session_state.train_matrix)}/{train_windows} baseline windows. Capture more to train baseline.")
                else:
                    #already trained → score this window
                    X = df[FEATURE_COLS].fillna(0).values
                    try:
                        preds = st.session_state.model.predict(X)  #-1 anomaly, 1 normal
                        scores = st.session_state.model.decision_function(X)
                    except Exception as e:
                        st.error(f"Model prediction error: {e}")
                        preds = np.array([1]*len(df))
                        scores = np.zeros(len(df))

                    df["anomaly_flag"] = ["🚨 Anomaly" if p == -1 else "✅ Normal" for p in preds]
                    df["anomaly_score"] = np.round(scores, 4)

                    #log anomalies with inferred attack type and prevention
                    for _, row in df.iterrows():
                        if row["anomaly_flag"] == "🚨 Anomaly":
                            attack, prevention = infer_attack_and_prevention(row)
                            
                            # --- MODIFIED LOGGING: Added Hostname, Country, Org ---
                            log_rec = {
                                "timestamp": datetime.now().isoformat(),
                                "src_ip": row["ip"],
                                "hostname": row["hostname"],
                                "country": row["country"],
                                "organization": row["organization"],
                                "packet_count": int(row["packet_count"]),
                                "total_bytes": int(row["total_bytes"]),
                                "unique_dst_ports": int(row["unique_dst_ports"]),
                                "avg_pkt_size": float(row["avg_pkt_size"]),
                                "anomaly_score": float(row["anomaly_score"]),
                                "attack_type": attack,
                                "prevention": prevention
                            }
                            # --------------------------------------------------------
                            st.session_state.attack_log.append(log_rec)

                #show captured window features in a table (most recent)
                st.subheader("Latest Window - Per-IP Features & Context")
                
                # --- CORRECTED MODIFIED DISPLAY LOGIC (Fixes KeyError) ---
                # Base columns always present
                display_cols = ["ip", "hostname", "country", "organization", 
                                "packet_count", "total_bytes", "unique_dst_ports"]
                
                # Only add anomaly columns if they exist (i.e., model is trained and scored)
                if "anomaly_flag" in df.columns:
                     display_cols.insert(4, "anomaly_flag") # Insert after organization
                if "anomaly_score" in df.columns:
                     display_cols.append("anomaly_score")
                
                # Filter the list to only include columns actually present in df
                final_cols = [col for col in display_cols if col in df.columns]

                st.dataframe(df.sort_values(by="packet_count", ascending=False)
                               .reset_index(drop=True)[final_cols])
                # ---------------------------------------------------

                #update overview metrics
                total_windows = len(st.session_state.history)
                total_anomalies = len(st.session_state.attack_log)
                st.metric("Windows processed", total_windows)
                st.metric("Anomalies detected (total)", total_anomalies)

    with col2:
        if st.button("Reset Baseline & Logs"):
            st.session_state.trained = False
            st.session_state.train_matrix = []
            st.session_state.model = None
            st.session_state.history = []
            st.session_state.attack_log = []
            st.success("State reset: baseline & logs cleared.")

    #Dashboard page content
    if page == "Dashboard":
        st.subheader("Live Traffic Monitoring")
        st.info("This section shows captured IP feature windows and anomaly alerts.")

        #show last N windows summary
        if st.session_state.history:
            #concat last few windows for summary
            last_n = 6
            all_recent = pd.concat(st.session_state.history[-last_n:], ignore_index=True)
            #aggregate per IP across recent windows
            agg = all_recent.groupby("ip").agg({
                "packet_count":"sum",
                "total_bytes":"sum",
                "avg_pkt_size":"mean",
                "unique_dst_ports":"max",
                "protocols_used":"max",
                "avg_interarrival_time":"mean",
                "hostname": lambda x: x.iloc[0], # Take first hostname seen
                "country": lambda x: x.iloc[0],  # Take first country seen
            }).reset_index()
            st.subheader("Aggregate (last windows) per IP")
            st.dataframe(agg.sort_values(by="packet_count", ascending=False).reset_index(drop=True))
        else:
            st.info("No windows captured yet. Use 'Capture Window' to start collecting traffic and train baseline.")

        #show attack log summary (recent)
        st.subheader("Recent Anomalies (Attack Alerts)")
        if st.session_state.attack_log:
            log_df = pd.DataFrame(st.session_state.attack_log).sort_values(by="timestamp", ascending=False)
            
            # --- MODIFIED DISPLAY: Added Contextual Columns ---
            st.dataframe(log_df[["timestamp", "src_ip", "hostname", "attack_type", 
                                 "anomaly_score", "prevention"]].head(100))
            # --------------------------------------------------
        else:
            st.info("No anomalies logged yet.")

    #attack Logs page content
    elif page == "Attack Logs":
        st.subheader("Attack History")
        st.info("Detected anomalies, recommended prevention steps, and IP context.")

        if st.session_state.attack_log:
            logs = pd.DataFrame(st.session_state.attack_log).sort_values(by="timestamp", ascending=False)
            st.dataframe(logs)
            #optionally: lets user to export logs as CSV
            csv = logs.to_csv(index=False)
            st.download_button("Download attack logs (CSV)", data=csv, file_name="attack_logs.csv")
        else:
            st.info("Attack log is empty. No anomalies detected yet.")

    #about page content
    else:
        st.subheader("About This Project")
        st.write("""
        This project captures live network traffic, extracts per-IP features in short time-windows,
        uses an IsolationForest baseline to detect anomalous IP behavior, and suggests specific
        prevention actions based on refined heuristics for research and demo purposes.

        Important notes:
        - Packet capture usually requires elevated privileges (run with sudo/admin).
        - **IP Context (Hostname)** is performed using **real Reverse DNS lookups**.
        - **IP Context (Country, Organization)** is still simulated in this code via placeholders, but can be replaced with calls to external GeoIP APIs if needed.
        - This is an academic demo: prevention suggestions are heuristic and must be validated.
        - Do not run any automatic blocking on production networks without authorization.
        """)
        st.markdown("**Last capture time:** " + (st.session_state.last_capture_time or "No captures yet."))

#run app
if __name__ == "__main__":
    main()