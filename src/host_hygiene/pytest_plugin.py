"""pytest plugin: each controller session's basetemp sits in an owner root owned by pytest."""

from __future__ import annotations

import os
import tempfile
import warnings
from pathlib import Path

import pytest

from host_hygiene import owner

LABEL = "pytest"
PRODUCER = "host-hygiene-pytest-plugin"
BASETEMP = "basetemp"
_ROOT_ATTR = "_host_hygiene_owner_root"


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    if getattr(config, "workerinput", None) is not None or config.option.basetemp:
        return
    try:
        root = owner.create_root(
            Path(tempfile.gettempdir()), label=LABEL, pid=os.getpid(), producer=PRODUCER
        )
    except (OSError, owner.OwnerError) as error:
        warnings.warn(
            f"host-hygiene could not create an owner root; pytest keeps its default basetemp: "
            f"{type(error).__name__}: {error}",
            stacklevel=1,
        )
        return
    setattr(config, _ROOT_ATTR, root)
    config.option.basetemp = str(root / BASETEMP)


def owner_root(config: pytest.Config) -> Path | None:
    return getattr(config, _ROOT_ATTR, None)
