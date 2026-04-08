"""
Root-level conftest.py — loaded by pytest before any test or child conftest.

When the solutions/ directory is present (instructor testing environment),
this inserts it at the front of sys.path so the reference implementation
is used instead of the student stubs.  When solutions/ is absent (student
environment), this file has no effect.
"""

import os
import sys

_root = os.path.dirname(os.path.abspath(__file__))
_solutions = os.path.join(_root, "solutions")

if os.path.isdir(_solutions) and _solutions not in sys.path:
    sys.path.insert(0, _solutions)
