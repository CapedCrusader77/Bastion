"""FastAPI entrypoint for Vercel and ASGI runners."""

import os
import sys

# Ensure backend directory is in Python path for absolute imports inside app package
backend_dir = os.path.dirname(os.path.abspath(__file__))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from app.main import app

# Expose app for ASGI / Vercel
__all__ = ["app"]

