"""The confusion matrix and the numbers that follow from it. None where the formula divides by zero."""
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Matrix:
    tp: int
    tn: int
    fp: int
    fn: int

    @classmethod
    def of(cls, pairs: Iterable[tuple[bool, bool]]) -> "Matrix":
        """pairs of (is an attack, was flagged)."""
        pairs = list(pairs)
        return cls(tp=pairs.count((True, True)), tn=pairs.count((False, False)),
                   fp=pairs.count((False, True)), fn=pairs.count((True, False)))

    @property
    def precision(self) -> float | None:
        return _share(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return _share(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float | None:
        return _share(2 * self.tp, 2 * self.tp + self.fp + self.fn)

    @property
    def accuracy(self) -> float | None:
        return _share(self.tp + self.tn, self.tp + self.tn + self.fp + self.fn)

    @property
    def false_alarm_rate(self) -> float | None:
        return _share(self.fp, self.fp + self.tn)


def _share(part: int, whole: int) -> float | None:
    return part / whole if whole else None
