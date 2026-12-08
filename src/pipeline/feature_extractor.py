import numpy as np
import logging

logger = logging.getLogger(__name__)

class FeatureExtractor:
    """Extracts ML features from flows."""
    
    FEATURE_NAMES = [
        "Protocol", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Fwd Packets Length Total", "Bwd Packets Length Total", "Fwd Packet Length Max",
        "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
        "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
        "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
        "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean",
        "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean",
        "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Fwd URG Flags",
        "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s", "Packet Length Min",
        "Packet Length Max", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
        "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
        "ACK Flag Count", "URG Flag Count", "ECE Flag Count", "Down/Up Ratio",
        "Avg Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
        "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
        "Init Fwd Win Bytes", "Init Bwd Win Bytes", "Fwd Act Data Packets", "Fwd Seg Size Min",
        "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std",
        "Idle Max", "Idle Min"
    ]

    def extract_features(self, flow):
        """Calculates features from a flow."""
        features = {name: 0.0 for name in self.FEATURE_NAMES}
        try:
            fwd_pkts = sorted(flow.fwd_packets, key=lambda x: x['timestamp'])
            bwd_pkts = sorted(flow.bwd_packets, key=lambda x: x['timestamp'])
            all_pkts = sorted(fwd_pkts + bwd_pkts, key=lambda x: x['timestamp'])
            
            if not all_pkts:
                return features
                
            features["Protocol"] = float(all_pkts[0].get('protocol', 0) or 0)
            
            duration = all_pkts[-1]['timestamp'] - all_pkts[0]['timestamp']
            features["Flow Duration"] = duration * 1e6  # in microseconds commonly
            
            features["Total Fwd Packets"] = float(len(fwd_pkts))
            features["Total Backward Packets"] = float(len(bwd_pkts))
            
            fwd_lens = [p['length'] for p in fwd_pkts]
            bwd_lens = [p['length'] for p in bwd_pkts]
            all_lens = fwd_lens + bwd_lens
            
            features["Fwd Packets Length Total"] = float(sum(fwd_lens))
            features["Bwd Packets Length Total"] = float(sum(bwd_lens))
            
            if fwd_lens:
                features["Fwd Packet Length Max"] = float(max(fwd_lens))
                features["Fwd Packet Length Min"] = float(min(fwd_lens))
                features["Fwd Packet Length Mean"] = float(np.mean(fwd_lens))
                features["Fwd Packet Length Std"] = float(np.std(fwd_lens))
                
            if bwd_lens:
                features["Bwd Packet Length Max"] = float(max(bwd_lens))
                features["Bwd Packet Length Min"] = float(min(bwd_lens))
                features["Bwd Packet Length Mean"] = float(np.mean(bwd_lens))
                features["Bwd Packet Length Std"] = float(np.std(bwd_lens))
                
            if duration > 0:
                features["Flow Bytes/s"] = float(sum(all_lens) / duration)
                features["Flow Packets/s"] = float(len(all_pkts) / duration)
                features["Fwd Packets/s"] = float(len(fwd_pkts) / duration)
                features["Bwd Packets/s"] = float(len(bwd_pkts) / duration)
                
            # Inter-arrival time (IAT) features
            if len(all_pkts) > 1:
                iats = [all_pkts[i]['timestamp'] - all_pkts[i-1]['timestamp'] for i in range(1, len(all_pkts))]
                features["Flow IAT Mean"] = float(np.mean(iats) * 1e6)
                features["Flow IAT Std"] = float(np.std(iats) * 1e6)
                features["Flow IAT Max"] = float(max(iats) * 1e6)
                features["Flow IAT Min"] = float(min(iats) * 1e6)

            if len(fwd_pkts) > 1:
                fwd_iats = [fwd_pkts[i]['timestamp'] - fwd_pkts[i-1]['timestamp'] for i in range(1, len(fwd_pkts))]
                features["Fwd IAT Total"] = float(sum(fwd_iats) * 1e6)
                features["Fwd IAT Mean"] = float(np.mean(fwd_iats) * 1e6)
                features["Fwd IAT Std"] = float(np.std(fwd_iats) * 1e6)
                features["Fwd IAT Max"] = float(max(fwd_iats) * 1e6)
                features["Fwd IAT Min"] = float(min(fwd_iats) * 1e6)

            if len(bwd_pkts) > 1:
                bwd_iats = [bwd_pkts[i]['timestamp'] - bwd_pkts[i-1]['timestamp'] for i in range(1, len(bwd_pkts))]
                features["Bwd IAT Total"] = float(sum(bwd_iats) * 1e6)
                features["Bwd IAT Mean"] = float(np.mean(bwd_iats) * 1e6)
                features["Bwd IAT Std"] = float(np.std(bwd_iats) * 1e6)
                features["Bwd IAT Max"] = float(max(bwd_iats) * 1e6)
                features["Bwd IAT Min"] = float(min(bwd_iats) * 1e6)
                
            # TCP flags
            for p in all_pkts:
                flags = p.get('tcp_flags', '') or ''
                if 'F' in flags: features["FIN Flag Count"] += 1.0
                if 'S' in flags: features["SYN Flag Count"] += 1.0
                if 'R' in flags: features["RST Flag Count"] += 1.0
                if 'P' in flags: features["PSH Flag Count"] += 1.0
                if 'A' in flags: features["ACK Flag Count"] += 1.0
                if 'U' in flags: features["URG Flag Count"] += 1.0
                if 'E' in flags: features["ECE Flag Count"] += 1.0

            for p in fwd_pkts:
                flags = p.get('tcp_flags', '') or ''
                if 'P' in flags: features["Fwd PSH Flags"] += 1.0
                if 'U' in flags: features["Fwd URG Flags"] += 1.0

            if len(fwd_pkts) > 0:
                features["Down/Up Ratio"] = float(len(bwd_pkts) / len(fwd_pkts))

            if all_lens:
                features["Packet Length Min"] = float(min(all_lens))
                features["Packet Length Max"] = float(max(all_lens))
                features["Packet Length Mean"] = float(np.mean(all_lens))
                features["Packet Length Std"] = float(np.std(all_lens))
                features["Packet Length Variance"] = float(np.var(all_lens))
                features["Avg Packet Size"] = float(np.mean(all_lens))
                
            features["Avg Fwd Segment Size"] = features["Fwd Packet Length Mean"]
            features["Avg Bwd Segment Size"] = features["Bwd Packet Length Mean"]
            features["Subflow Fwd Packets"] = features["Total Fwd Packets"]
            features["Subflow Fwd Bytes"] = features["Fwd Packets Length Total"]
            features["Subflow Bwd Packets"] = features["Total Backward Packets"]
            features["Subflow Bwd Bytes"] = features["Bwd Packets Length Total"]
            
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            
        return features
