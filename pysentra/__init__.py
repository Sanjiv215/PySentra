"""pysentra: authorization-gated local web security scanner & universal code auditor."""

import importlib.metadata

try:
    __version__ = importlib.metadata.version("pysentra")
except Exception:
    __version__ = "1.3.1"

__all__ = ["__version__"]
