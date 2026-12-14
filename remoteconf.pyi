from typing import Any

__version__: str

def load_seed(data: bytes, *, max_age_ms: int | None) -> dict[str, Any]: ...
