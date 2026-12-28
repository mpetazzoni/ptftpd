import os
import sys

# Allow running pytest directly from the repository root without installing
# the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
