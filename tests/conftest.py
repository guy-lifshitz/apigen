import sys
from pathlib import Path

_TESTS = Path(__file__).resolve().parent
_REPO = _TESTS.parent
for _p in (str(_TESTS), str(_REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
