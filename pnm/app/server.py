"""Compatibility shim — prefer pnm.app.main / python -m pnm."""
from pnm.app.main import app, create_app, main

__all__ = ["app", "create_app", "main"]

if __name__ == "__main__":
    main()
