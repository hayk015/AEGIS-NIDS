#!/usr/bin/env python
"""
AEGIS-NIDS Frontend Entry Point Proxy.
Routes directly to frontend/frontend.py.
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from frontend.frontend import main

if __name__ == "__main__":
    main()
