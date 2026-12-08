"""
Master Unified Launcher for AEGIS-NIDS.
Run backend, frontend, simulation, or automated tests from a single command.

Usage:
    python run.py                # Interactive command selector
    python run.py --frontend     # Launch Stitch Enterprise web dashboard
    python run.py --backend      # Launch Backend REST API service
    python run.py --both         # Launch Backend and Frontend concurrently
    python run.py --simulate     # Run console real-time traffic simulation
    python run.py --test         # Run full unit and integration test suite
    python run.py --train        # Train all ensemble models
    python run.py --compare      # Compare model evaluation benchmarks
"""
import os
import sys
import subprocess
import argparse
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def print_banner():
    banner = """
========================================================================
    ___   ______ _____  _____ _____       _   _ _____ _____   _____ 
   / _ \ |  ____/ ____||_   _/ ____|     | \ | |_   _|  __ \ / ____|
  / /_\ \| |__ | |  __   | || (___ ______|  \| | | | | |  | | (___  
  |  _  ||  __|| | |_ |  | | \___ \______| . ` | | | | |  | |\___ \ 
  | | | || |___| |__| | _| |_|___) |     | |\  |_| |_| |__| |____) |
  \_| |_/|______\_____||_____|_____/      |_| \_|_____|_____/|_____/ 
                                                                    
         Enterprise Network Intrusion Detection System
========================================================================
"""
    print(banner)

def get_backend_script():
    p = os.path.join(BASE_DIR, "backend", "backend.py")
    return p if os.path.exists(p) else os.path.join(BASE_DIR, "backend.py")

def get_frontend_script():
    p = os.path.join(BASE_DIR, "frontend", "frontend.py")
    return p if os.path.exists(p) else os.path.join(BASE_DIR, "frontend.py")

def run_backend(port=8000):
    cmd = [sys.executable, get_backend_script(), "--mode", "api", "--port", str(port)]
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print("\n[+] Backend service stopped.")

def run_frontend(port=8501):
    cmd = [sys.executable, get_frontend_script(), "--port", str(port)]
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print("\n[+] Frontend dashboard stopped.")

def run_both():
    print("[*] Starting Backend API service on port 8000...")
    backend_proc = subprocess.Popen([sys.executable, get_backend_script(), "--mode", "api", "--port", "8000"])
    time.sleep(2)
    print("[*] Starting Frontend Dashboard on port 8501...")
    try:
        frontend_proc = subprocess.run([sys.executable, get_frontend_script(), "--port", "8501"])
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[*] Terminating Backend API process...")
        backend_proc.terminate()
        print("[+] Both services stopped cleanly.")

def run_simulate(count=20):
    cmd = [sys.executable, os.path.join(BASE_DIR, "main.py"), "simulate", "--count", str(count), "--delay", "0.2"]
    subprocess.run(cmd)

def run_tests():
    cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    subprocess.run(cmd)

def run_train():
    cmd = [sys.executable, os.path.join(BASE_DIR, "main.py"), "train", "--model", "all"]
    subprocess.run(cmd)

def run_compare():
    cmd = [sys.executable, os.path.join(BASE_DIR, "main.py"), "compare"]
    subprocess.run(cmd)

def interactive_menu():
    print_banner()
    print("""
Select an action to execute:
  [1] Start Frontend Dashboard (Stitch Enterprise Web UI)
  [2] Start Backend REST API Service
  [3] Start Both (Backend API + Frontend UI)
  [4] Run Real-Time Traffic & Attack Simulation
  [5] Run Full Automated Test Suite (17 Tests)
  [6] Compare Ensemble Models Benchmark
  [7] Train All Ensemble Models (RF, AdaBoost, XGBoost)
  [0] Exit
""")
    try:
        choice = input("Enter option [0-7]: ").strip()
        print("")
        if choice == "1":
            run_frontend()
        elif choice == "2":
            run_backend()
        elif choice == "3":
            run_both()
        elif choice == "4":
            run_simulate()
        elif choice == "5":
            run_tests()
        elif choice == "6":
            run_compare()
        elif choice == "7":
            run_train()
        elif choice == "0":
            print("[*] Goodbye.")
        else:
            print("[!] Invalid option selected.")
    except KeyboardInterrupt:
        print("\n[*] Exiting.")

def main():
    parser = argparse.ArgumentParser(description="AEGIS-NIDS Unified Master Launcher")
    parser.add_argument("--frontend", action="store_true", help="Launch Frontend Web Dashboard")
    parser.add_argument("--backend", action="store_true", help="Launch Backend REST API Service")
    parser.add_argument("--both", action="store_true", help="Launch both Backend and Frontend concurrently")
    parser.add_argument("--simulate", action="store_true", help="Run Console Traffic Simulation")
    parser.add_argument("--test", action="store_true", help="Run Full Test Suite")
    parser.add_argument("--train", action="store_true", help="Train All Ensemble Models")
    parser.add_argument("--compare", action="store_true", help="Run Model Comparison Benchmark")
    parser.add_argument("--port", type=int, default=None, help="Custom port number")
    
    args = parser.parse_args()

    if args.frontend:
        run_frontend(port=args.port or 8501)
    elif args.backend:
        run_backend(port=args.port or 8000)
    elif args.both:
        run_both()
    elif args.simulate:
        run_simulate()
    elif args.test:
        run_tests()
    elif args.train:
        run_train()
    elif args.compare:
        run_compare()
    else:
        interactive_menu()

if __name__ == "__main__":
    main()
