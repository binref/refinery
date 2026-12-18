"""
Shared dependencies. Each shared dependency is stored in a submodule.
"""
from __future__ import annotations

from typing import Callable

from refinery.lib.dependencies import LazyDependency, Mod
from refinery.units import Unit


class GlobalDependenciesDummy(Unit, abstract=True):
    """
    The sole purpose of this unit is to collect shared dependencies.
    """


def dependency(name: str, level: int = 0, more: str | None = None, disabled: bool = False):
    """
    This decorator is used to install a shared dependency.
    """
    def decorator(imp: Callable[[], Mod]):
        if disabled:
            def _disabled_import():
                raise ImportError(F'The dependency {name} is disabled.')
            imp = _disabled_import
        dep = LazyDependency(imp, name, level, more)
        if not disabled:
            dep.register(GlobalDependenciesDummy)
        return dep()
    return decorator
