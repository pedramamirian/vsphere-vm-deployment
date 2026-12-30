"""A person at the terminal, for the tests of what is shown and asked before something is changed."""

import contextlib
import re
from types import SimpleNamespace

import pytest

from vsphere_vm_deployment import ui

CTRL_C, CTRL_D = KeyboardInterrupt, EOFError  # as an answer: the person leaves the question (CTRL_D: or the terminal is gone)
_people = []  # everyone who was at the terminal in this test


def picked(choices, line):
    """What stands behind the one line of a menu that starts with this text: a person chooses what they read."""
    found = [value for text, value, *_ in choices if text.startswith(line)]
    assert len(found) == 1, f"{len(found)} lines that can be chosen start with {line!r}: {[text for text, *_ in choices]}"
    return found[0]


class Person:
    """Someone who answers questions, each with the next answer: a text, the start of a menu's line, or of each line to tick
    (a list), or CTRL_C or CTRL_D. `(start of the question, answer)` is for that question only. A function is called when the
    question comes, for what someone else does meanwhile, and returns the answer.

    One more question than answers is an error, and so is an answer that nobody asks for: the program left a question out."""

    def __init__(self, *answers):
        self.answers, self.asked, self.wrong = list(answers), [], []
        _people.append(self)

    @contextlib.contextmanager
    def _noted(self):
        """What goes wrong is said at the end of the test too: a command that a test runs turns an exception into an exit code."""
        try:
            yield
        except Exception as e:
            self.wrong.append(str(e))
            raise

    def says(self, question, choices=None, validate=None):
        """The next answer. The question stands in the output where a terminal shows it: below what was shown before it."""
        self.asked.append(question)
        ui.console.print(question, markup=False)
        with self._noted():
            assert self.answers, f"nobody expected this question: {question}"
            answer = self.answers.pop(0)
            if isinstance(answer, tuple):
                expected, answer = answer
                assert question.startswith(expected), f"instead of {expected!r} came: {question}"
            if callable(answer) and answer not in (CTRL_C, CTRL_D):
                answer = answer()
        if answer in (CTRL_C, CTRL_D):
            raise answer  # nothing is wrong: what the program makes of it is for the test to say
        with self._noted():
            if choices is not None:
                lines = [(c.title, c.value) for c in choices if not c.disabled]  # a greyed-out line cannot be chosen
                answer = [picked(lines, line) for line in answer] if isinstance(answer, list) else picked(lines, answer)
            accepted = validate is None or validate(answer)
            assert accepted is True, f"{question}: {answer!r} is not accepted: {accepted}"
        return answer

    def types_a_number(self, question, menu):
        """The one in front of the line that the person reads in the menu above the question. An empty answer is Enter alone."""
        line = self.says(question)
        with self._noted():
            numbers = re.findall(rf"(\d+)\) {re.escape(line)}", menu) if line else [""]
            assert len(numbers) == 1, f"{question}: {len(numbers)} lines start with {line!r}: {menu}"
        return numbers[0]

    def reads_numbered_menus(self, monkeypatch):
        """They are printed as text, and the answer is typed: questionary has no part in it."""
        lines, show = [], ui.console.print
        monkeypatch.setattr(ui.console, "print", lambda *a, **k: (lines.extend(x for x in a if isinstance(x, str)), show(*a, **k))[1])
        monkeypatch.setattr(ui.console, "input", lambda prompt: self.types_a_number(prompt.strip(), lines[-1]))


def nobody_is_there():
    """At the start of a test (conftest.py)."""
    _people.clear()


def every_answer_was_asked_for():
    """At the end of a test (conftest.py): the questions that were expected came, and no others."""
    for person in _people:
        assert not person.wrong, person.wrong
        assert not person.answers, f"never asked for: {person.answers}. Asked: {person.asked}"


def at_a_terminal(monkeypatch, *answers) -> list[str]:
    """Someone answers the program's questions with these in turn (see Person). Returns the questions, as they are asked. The program is
    told that there is a terminal, and what draws a question and reads the keys is replaced: questionary, and the console's input for
    a numbered menu. What becomes of a question that is left is up to the program's own code."""
    person = Person(*answers)
    monkeypatch.setattr(ui, "_has_terminal", lambda: True)
    for kind in ("text", "password", "select", "checkbox"):
        monkeypatch.setattr(ui.questionary, kind, lambda question, choices=None, validate=None, **k: SimpleNamespace(
            unsafe_ask=lambda: person.says(question, choices, validate)))
    person.reads_numbered_menus(monkeypatch)
    return person.asked


class AskedToTrust(ui.Prompter):
    """Someone who is asked about a server's certificate (see Person). `offered`: what could be chosen the last time."""

    def __init__(self, *answers):
        super().__init__(True)
        self.interactive, self.offered, self.person = True, [], Person(*answers)

    def numbered(self, question, choices, **more):
        self.offered = [value for _line, value in choices]
        with pytest.MonkeyPatch.context() as now:
            self.person.reads_numbered_menus(now)
            return super().numbered(question, choices, **more)


def shown_before(question: str, output: str) -> str:
    """The words that were on the screen when this question came."""
    shown, found, _after = " ".join(output.split()).partition(" ".join(question.split()))
    assert found, f"not asked: {question}\n{output}"
    return shown
