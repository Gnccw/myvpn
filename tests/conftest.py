import os
import tempfile

_root = tempfile.mkdtemp(prefix="vpnd-test-")
os.environ.setdefault("VPND_APP_DIR", _root)
os.environ.setdefault("VPND_STATE", os.path.join(_root, "state.json"))
