"""Select a preserved runner revision explicitly, never reinterpret old receipts."""
import sys
from . import catalogue as c


def kit(profile_id):
    if profile_id == "serialized-native-honest-v1":
        sys.path.insert(0, str(c.ROOT / "evaluation"))
        from kemkit import contract, native, receipts
    elif profile_id == "serialized-native-honest-v2":
        from .native_v2 import contract, native, receipts
    elif profile_id == "serialized-native-honest-v3":
        from .native_v3 import contract, native, receipts
    else:
        raise ValueError("Unknown native measurement profile")
    return contract, native, receipts


def kit_for_build(build):
    for name in ("serialized-native-honest-v1", "serialized-native-honest-v2", "serialized-native-honest-v3"):
        selected = kit(name)
        if build["kit_sources"] == selected[1].source_inventory():
            return selected
    raise ValueError("Unknown or changed runner; use its archived revision")
