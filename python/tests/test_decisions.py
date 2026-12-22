"""The table of docs/DECISIONS.md shows every decision's status.

GitHub takes the column count from the header, drops the surplus cells of a row and fills in missing ones without a
warning, so a row with the wrong number of cells is shown with a wrong or an empty status.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

DECISIONS = Path(__file__).resolve().parents[2] / "docs" / "DECISIONS.md"
HEADER = ["Id", "Decision", "Status"]


def cells(row: str) -> list[str]:
    """The cells of one row, split as GitHub does: at every pipe with no backslash before it, code spans included."""
    inner = re.sub(r"(?<!\\)\|$", "", row.strip().removeprefix("|"))
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", inner)]


def statuses(text: str) -> dict[str, str]:
    """The status of every decision; ValueError when a row would not be shown as it is written."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if cells(line) == HEADER), None)
    if start is None:
        raise ValueError("no decision table")
    found: dict[str, str] = {}
    for line in lines[start + 2 :]:
        if not line.strip():
            break
        row = cells(line)
        if len(row) != len(HEADER):
            raise ValueError(f"{row[0]}: {len(row)} cells, the header has {len(HEADER)}")
        if not row[-1]:
            raise ValueError(f"{row[0]}: empty status")
        if row[0] in found:
            raise ValueError(f"{row[0]}: listed twice")
        found[row[0]] = row[-1]
    return found


def table(*rows: str) -> str:
    return "\n".join(["# Decisions", "", "| Id | Decision | Status |", "| --- | --- | --- |", *rows, ""])


def test_every_decision_has_the_header_s_cells_and_a_status() -> None:
    text = DECISIONS.read_text(encoding="utf-8")
    found = statuses(text)
    # Every line that starts like a decision is in the table, so none escapes the check.
    assert list(found) == re.findall(r"^\s*\|?\s*(D-\d+)\s*\|", text, re.M)
    assert found


def test_an_escaped_pipe_does_not_separate_cells() -> None:
    assert statuses(table(r"| D-01 | a \| b, `c \| d` | approved \| applied |")) == {"D-01": r"approved \| applied"}


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ("| D-01 | text. Status: approved |", "2 cells"),
        ("| D-01 | text | 2026-12-05 | approved |", "4 cells"),
        ("| D-01 | an unescaped `a | b` | approved |", "4 cells"),
        (r"| D-01 | text \| approved |", "2 cells"),
        ("| D-01 | text |  |", "empty status"),
    ],
)
def test_a_missing_a_surplus_and_an_empty_cell_are_rejected(row: str, message: str) -> None:
    with pytest.raises(ValueError, match=f"D-01: {message}"):
        statuses(table("| D-00 | text | approved |", row))
