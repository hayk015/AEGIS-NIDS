"""
Main CLI entry point for the Real-Time Network Intrusion Detection System (NIDS).
Provides subcommands for preprocessing, model training, evaluation, dashboard, and live capture.
"""
import os
import sys
import time
import argparse

# Add project root to sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

def print_banner():
    banner = r"""
========================================================================
     _   _ _____ _____   _____   ______           _ _   _______ _           
    | \ | |_   _|  __ \ / ____| |  ____|         | (_) |__   __(_)          
    |  \| | | | | |  | | (___   | |__   _ __  ___| |_     | |   _ _ __ ___  
    | . ` | | | | |  | |\___ \  |  __| | '_ \/ __| | |    | |  | | '_ ` _ \ 
    | |\  |_| |_| |__| |____) | | |____| | | \__ \ | |    | |  | | | | | | |
    |_| \_|_____|_____/|_____/  |______|_| |_|___/_|_|    |_|  |_|_| |_| |_|
                                                                            
        Real-Time Network Intrusion Detection System with Ensemble ML
========================================================================
"""
    print(f"\033[96m{banner}\033[0m")

def run_preprocess(args):
    print("\033[92m[*] Starting Preprocessing Pipeline on CICIDS2017 dataset...\033[0m")
    from src.preprocessing import DataPreprocessor
    dataset_dir = os.path.join(BASE_DIR, "Dataset") if os.path.exists(os.path.join(BASE_DIR, "Dataset")) else os.path.join(BASE_DIR, "dataset")
    output_dir = os.path.join(dataset_dir, "processed")
    models_dir = os.path.join(BASE_DIR, "models")
    preprocessor = DataPreprocessor(dataset_dir, output_dir, models_dir)
    preprocessor.run_pipeline()
    print("\033[92m[+] Preprocessing completed successfully!\033[0m")

def run_train(args):
    models = [args.model] if args.model != "all" else ["rf", "et", "xgb"]
    print(f"\033[92m[*] Training models: {', '.join(models).upper()}...\033[0m")
    
    if "rf" in models:
        print("\n\033[93m[*] Training Random Forest...\033[0m")
        from src.train_random_forest import main as train_rf
        train_rf()
        
    if "et" in models:
        print("\n\033[93m[*] Training Extra Trees...\033[0m")
        from src.train_extra_trees import main as train_et
        train_et()
        
    if "xgb" in models:
        print("\n\033[93m[*] Training XGBoost...\033[0m")
        from src.train_xgboost import main as train_xgb
        train_xgb()
        
    print("\n\033[92m[+] Training phase completed!\033[0m")

def run_compare(args):
    print("\033[92m[*] Comparing Ensemble Models...\033[0m")
    from src.compare_models import main as compare
    compare()
    print("\033[92m[+] Model comparison completed!\033[0m")

def run_dashboard(args):
    print("\033[92m[*] Launching Stitch Enterprise SOC Dashboard...\033[0m")
    import subprocess
    frontend_path = os.path.join(BASE_DIR, "frontend", "frontend.py")
    if not os.path.exists(frontend_path):
        frontend_path = os.path.join(BASE_DIR, "frontend.py")
    subprocess.run([sys.executable, frontend_path])

def run_capture(args):
    print("\033[92m[*] Starting Real-Time Console Packet Capture & Detection...\033[0m")
    from src.packet_capture import PacketCapture
    from src.flow_builder import FlowBuilder
    from src.feature_extractor import FeatureExtractor
    from src.predictor import Predictor
    from src.alert_manager import AlertManager
    
    flow_builder = FlowBuilder(time_window=args.window)
    extractor = FeatureExtractor()
    predictor = Predictor(model_name=args.model_name)
    alert_mgr = AlertManager()
    
    if predictor.model is None:
        print("\033[91m[-] No trained model found in models/! Train a model first using 'python main.py train'.\033[0m")
        return
        
    print(f"\033[94m[*] Model loaded: {getattr(predictor.model, '__class__', 'Unknown').__name__}\033[0m")
    print(f"\033[94m[*] Monitoring interface: {args.interface or 'Default'} | Time Window: {args.window}s\033[0m")
    print("\033[94m[*] Press Ctrl+C to terminate capture.\033[0m\n")
    
    sniffer = PacketCapture()
    
    def process_flow(flow):
        feats = extractor.extract_features(flow)
        pred = predictor.predict(feats, is_scaled=False)
        
        flow_info = {
            'src_ip': flow.tuple_key[0],
            'dst_ip': flow.tuple_key[1],
            'src_port': flow.tuple_key[2],
            'dst_port': flow.tuple_key[3],
            'protocol': flow.tuple_key[4]
        }
        alert = alert_mgr.process_prediction(pred, flow_info)
        if alert:
            print(f"\033[91m[ALERT] {flow_info['src_ip']}:{flow_info['src_port']} -> "
                  f"{flow_info['dst_ip']}:{flow_info['dst_port']} | "
                  f"ATTACK DETECTED | Confidence: {pred['probability']:.2%} | Latency: {pred['processing_time_ms']:.1f}ms\033[0m")
        elif pred['label'] == 'ATTACK':
            print(f"\033[93m[RATE-LIMITED] {flow_info['src_ip']} -> {flow_info['dst_ip']} | "
                  f"Attack detected but alert suppressed (rate-limited within 30s) | Conf: {pred['probability']:.2%}\033[0m")
        else:
            print(f"\033[92m[NORMAL] {flow_info['src_ip']} -> {flow_info['dst_ip']}:{flow_info['dst_port']} | Normal Traffic\033[0m")

    try:
        sniffer.start(interface=args.interface, callback=flow_builder.add_packet)
        while True:
            time.sleep(1)
            for flow in flow_builder.get_expired_flows():
                process_flow(flow)
    except KeyboardInterrupt:
        print("\n\033[93m[*] Stopping packet sniffer...\033[0m")
        sniffer.stop()
        for flow in flow_builder.flush_all():
            process_flow(flow)
        stats = alert_mgr.get_stats()
        print(f"\n[+] Session summary: Analyzed: {stats['total_packets']} | Normal: {stats['normal_count']} | Attacks: {stats['attack_count']} | Alerts: {stats['alert_count']}")

def run_simulate(args):
    print("\033[92m[*] Starting Real-Time Traffic Simulation & Attack Detection...\033[0m")
    import random
    import joblib
    import numpy as np
    from src.predictor import Predictor
    from src.alert_manager import AlertManager
    from src.explainability import ModelExplainer
    
    predictor = Predictor(model_name=args.model_name)
    alert_mgr = AlertManager()
    
    if predictor.model is None:
        print("\033[91m[-] No trained model found in models/! Train a model first using 'python main.py train'.\033[0m")
        return
        
    explainer = ModelExplainer(predictor.model, predictor.feature_columns)
    
    # Load test dataset for replay simulation
    x_path = os.path.join(BASE_DIR, "Dataset", "processed", "X_test.pkl")
    if not os.path.exists(x_path):
        x_path = os.path.join(BASE_DIR, "dataset", "processed", "X_test.pkl")
    if not os.path.exists(x_path):
        x_path = os.path.join(BASE_DIR, "data", "processed", "X_test.pkl")

    y_path = os.path.join(BASE_DIR, "Dataset", "processed", "y_test.pkl")
    if not os.path.exists(y_path):
        y_path = os.path.join(BASE_DIR, "dataset", "processed", "y_test.pkl")
    if not os.path.exists(y_path):
        y_path = os.path.join(BASE_DIR, "data", "processed", "y_test.pkl")
    cols_path = os.path.join(BASE_DIR, "models", "feature_columns.pkl")
    
    if not (os.path.exists(x_path) and os.path.exists(y_path)):
        print("\033[91m[-] Processed test data not found. Please run 'python main.py preprocess' first.\033[0m")
        return
        
    X_test = joblib.load(x_path)
    y_test = joblib.load(y_path)
    feature_cols = joblib.load(cols_path)
    
    attack_indices = np.where(y_test == 1)[0]
    normal_indices = np.where(y_test == 0)[0]
    
    print(f"\033[94m[*] Active Model: {getattr(predictor.model, '__class__', 'Unknown').__name__}\033[0m")
    print(f"\033[94m[*] Simulating {args.count} flows (Delay: {args.delay}s per flow | Attack probability: {args.attack_ratio:.0%})...\033[0m\n")
    
    for i in range(1, args.count + 1):
        is_attack = random.random() < args.attack_ratio
        idx = random.choice(attack_indices) if is_attack else random.choice(normal_indices)
        
        sample = {col: float(val) for col, val in zip(feature_cols, X_test[idx])}
        pred = predictor.predict(sample, is_scaled=True)
        
        flow_info = {
            'src_ip': f"192.168.1.{random.randint(10, 200)}" if not is_attack else f"10.0.5.{random.randint(2, 50)}",
            'dst_ip': f"172.16.0.{random.randint(1, 20)}",
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 21, 53, 8080]),
            'protocol': random.choice([6, 17])
        }
        
        alert = alert_mgr.process_prediction(pred, flow_info)
        
        if alert:
            explanation = explainer.explain(sample)
            top_feats = ", ".join([f"{item['name']}" for item in explanation.get('top_features', [])[:3]])
            print(f"\033[91m[ALERT #{i:02d}] {flow_info['src_ip']}:{flow_info['src_port']} -> "
                  f"{flow_info['dst_ip']}:{flow_info['dst_port']} | "
                  f"ATTACK DETECTED | Confidence: {pred['probability']:.2%} | "
                  f"Latency: {pred['processing_time_ms']:.2f}ms | Factors: [{top_feats}]\033[0m")
        elif pred['label'] == 'ATTACK':
            print(f"\033[93m[RATE-LIMITED #{i:02d}] {flow_info['src_ip']} -> {flow_info['dst_ip']}:{flow_info['dst_port']} | "
                  f"Attack detected (Alert suppressed: source rate-limited) | Confidence: {pred['probability']:.2%} | Latency: {pred['processing_time_ms']:.2f}ms\033[0m")
        else:
            print(f"\033[92m[NORMAL #{i:02d}] {flow_info['src_ip']} -> {flow_info['dst_ip']}:{flow_info['dst_port']} | "
                  f"Normal Traffic | Prob: {pred['probability']:.2%} | Latency: {pred['processing_time_ms']:.2f}ms\033[0m")
                  
        time.sleep(args.delay)
        
    stats = alert_mgr.get_stats()
    print(f"\n\033[96m================================================================================")
    print(f"                      SIMULATION SUMMARY")
    print(f"================================================================================")
    print(f"  Total Flows Evaluated: {stats['total_packets']}")
    print(f"  Normal Flows          : {stats['normal_count']}")
    print(f"  Malicious Flows       : {stats['attack_count']}")
    print(f"  Alerts Generated      : {stats['alert_count']}")
    print(f"================================================================================\033[0m")

def main():
    if os.name == 'nt':
        os.system('color')
        
    print_banner()
    
    parser = argparse.ArgumentParser(description="Real-Time Network Intrusion Detection System CLI")
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")
    
    # Preprocess
    subparsers.add_parser("preprocess", help="Run preprocessing on CICIDS2017 dataset")
    
    # Train
    train_parser = subparsers.add_parser("train", help="Train ensemble models")
    train_parser.add_argument("--model", choices=["rf", "ada", "xgb", "all"], default="all", help="Model to train (default: all)")
    
    # Compare
    subparsers.add_parser("compare", help="Compare performance of trained models")
    
    # Dashboard
    subparsers.add_parser("dashboard", help="Launch Stitch Enterprise SOC dashboard")
    
    # Capture
    cap_parser = subparsers.add_parser("capture", help="Run live real-time packet capture and detection")
    cap_parser.add_argument("--interface", type=str, default=None, help="Network interface to monitor")
    cap_parser.add_argument("--window", type=float, default=5.0, help="Flow aggregation window in seconds (default: 5.0)")
    cap_parser.add_argument("--model-name", type=str, default=None, help="Model filename (default: best_model.txt)")
    
    # Simulate
    sim_parser = subparsers.add_parser("simulate", help="Simulate real-time traffic and attack flows")
    sim_parser.add_argument("--count", type=int, default=25, help="Number of flows to simulate (default: 25)")
    sim_parser.add_argument("--delay", type=float, default=0.3, help="Delay between flows in seconds (default: 0.3)")
    sim_parser.add_argument("--attack-ratio", type=float, default=0.35, help="Probability of attack flow (default: 0.35)")
    sim_parser.add_argument("--model-name", type=str, default=None, help="Model filename (default: best_model.txt)")
    
    args = parser.parse_args()
    
    if args.command == "preprocess":
        run_preprocess(args)
    elif args.command == "train":
        run_train(args)
    elif args.command == "compare":
        run_compare(args)
    elif args.command == "dashboard":
        run_dashboard(args)
    elif args.command == "capture":
        run_capture(args)
    elif args.command == "simulate":
        run_simulate(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
