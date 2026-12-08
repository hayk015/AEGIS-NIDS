#!/usr/bin/env python
"""
AEGIS-NIDS Backend Entry Point Proxy.
Routes directly to backend/backend.py.
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from backend.backend import main

if __name__ == "__main__":
    main()
