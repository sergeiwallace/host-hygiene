import os
import time


def mark(label: str) -> None:
    path = os.environ.get("HH_TRACE")
    if not path:
        return
    test = os.environ.get("PYTEST_CURRENT_TEST", "-").split(" ")[0]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{time.monotonic():.4f} {os.getpid()} {test} {label}\n")
