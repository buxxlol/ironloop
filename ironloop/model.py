from dataclasses import dataclass, field


@dataclass(frozen=True)
class Check:
    """One thing red knows how to look for. All of this text is fixed, so it is safe to show an AI."""

    name: str
    why: str
    manual: str
    # What an attacker needs first, and what this weakness then gives them (see routes.py).
    needs: str = ""
    gives: str = ""
    step: str = ""


@dataclass(frozen=True)
class Finding:
    check: str
    key: str  # tells apart two findings of the same check, such as two ports
    severity: int  # 1 low, 2 medium, 3 high, 4 critical
    title: str  # never contains text read from the machine
    detail: str = ""  # may contain names and paths from the machine: display only
    action: dict | None = None  # {"kind": ..., "args": ...} from actions.py, or None if manual
    warning: str = ""
    boost: float = 0.0  # extra ease from exploit data, 0 to 1

    @property
    def id(self) -> str:
        return f"{self.check}:{self.key}" if self.key else self.check


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)  # never silently treated as safe
