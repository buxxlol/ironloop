"""Where facts come from. Collecting only reads; changes go through actions.py."""

import copy
import sys

from . import actions
from .actions import ActionError


def attempt(read, *args):
    """None means "could not check", which the report shows. It is never treated as safe."""
    try:
        return read(*args)
    except (ActionError, OSError, ValueError, KeyError, IndexError):
        return None


class Host:
    kind = id = label = ""

    def collect(self) -> dict:
        raise NotImplementedError

    def ready(self, action: dict) -> None:
        """Raise ActionError if this change cannot be made right now."""

    def apply(self, action: dict) -> None:
        actions.lookup(action).run(action["args"])


class PracticeHost(Host):
    """A made-up machine full of holes. Fixes change its facts and nothing on the real computer."""

    LABELS = {"windows": "the practice Windows PC", "linux": "the practice Linux server",
              "bot": "the practice Discord bot"}

    def __init__(self, kind: str, facts: dict):
        self.kind, self.id, self.label = kind, f"practice-{kind}", self.LABELS[kind]
        self.facts = copy.deepcopy(facts)

    def collect(self) -> dict:
        return copy.deepcopy(self.facts)

    def apply(self, action: dict) -> None:
        actions.lookup(action).pretend(self.facts, copy.deepcopy(action["args"]))


def this_machine(folder: str | None = None, server_fixes: bool = False) -> Host:
    if sys.platform == "win32":
        from .windows import WindowsHost
        return WindowsHost(folder)
    if sys.platform.startswith("linux"):
        from .linux import LinuxHost
        return LinuxHost(folder, server_fixes)
    raise ActionError("ironloop checks Windows and Linux machines")
