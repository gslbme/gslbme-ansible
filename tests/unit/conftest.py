"""Make the shared test doubles (tests/unit/support/fakes.py) importable."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "support"))
