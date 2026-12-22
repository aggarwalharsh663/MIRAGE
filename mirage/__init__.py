"""MIRAGE isolation sandbox package."""
from typing import Any


def __getattr__(name: str) -> Any:
    if name in ("DockerUnavailableError", "RunResult", "run_tool"):
        from mirage import sandbox

        return getattr(sandbox, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["DockerUnavailableError", "RunResult", "run_tool"]
