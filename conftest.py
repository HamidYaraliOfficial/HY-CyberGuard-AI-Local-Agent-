"""
conftest.py

Ensures the project root is importable when running `pytest` from
anywhere inside this project, so test files can do plain imports like
`from scope import ScopeManifest` without needing manual sys.path hacks
in every test file.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
