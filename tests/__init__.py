import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
# The .cor check's tools come from an SDK release (tools/sdktools.py, T321 S1); the tests take a local tarball and need no network:
# `python3 -I tools/sdktools.py --fetch .sdk` puts the newest release's tarball and SHA256SUMS there once.
os.environ.setdefault("REGISTRY_SDK_TARBALL", os.path.join(ROOT, ".sdk"))
import warnings
warnings.simplefilter("ignore", ResourceWarning)
