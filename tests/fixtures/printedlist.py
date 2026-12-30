"""Reads a list that a command printed, cell by cell: a line's words alone do not show which column they are in."""

import re
from itertools import pairwise, takewhile

CELL = re.compile(r"\S+(?: \S+)*")  # more than one space is between two columns


def printed_rows(output: str, *titles: str) -> list[tuple[str, ...]]:
    """The rows, each as its cells, of the list with these column titles. There must be one such list, not more. It has no
    borders and its rows are indented. No cell may wrap: set COLUMNS."""
    lines = output.splitlines()
    heads = [k for k, line in enumerate(lines) if CELL.findall(line) == [*titles]]
    assert len(heads) == 1, f"{len(heads)} lists with the columns {', '.join(titles)} in:\n{output}"
    starts = [cell.start() for cell in CELL.finditer(lines[heads[0]])]
    rows = takewhile(lambda line: line.startswith("  "), lines[heads[0] + 1:])
    return [tuple(row[a:b].strip() for a, b in pairwise([0, *starts[1:], None])) for row in rows]
