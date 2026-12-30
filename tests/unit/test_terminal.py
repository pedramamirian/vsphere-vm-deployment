"""The person at the terminal that other tests rely on (fixtures/terminal.py): whatever goes wrong between them and the program
must fail the test, also when the program or a command that the test runs catches the error."""

import contextlib
import re

import pytest
import terminal
from terminal import CTRL_C, CTRL_D, at_a_terminal

from vsphere_vm_deployment.errors import UserAborted
from vsphere_vm_deployment.ui import Prompter

HOSTS = [("esx-a  (16 cores)", "a"), ("esx-b  (8 cores)", "b"), ("esx-c  (4 cores)", "c", "maintenance mode")]
TRUST = [("Trust for this session", "once"), ("Trust and remember", "always"), ("Cancel", "decline")]


@pytest.mark.parametrize(("answers", "ask", "wrong"), [
    ([], lambda p: p.confirm("Delete it?"), "nobody expected this question: Delete it?"),
    (["yes", "no"], lambda p: p.confirm("Delete it?"), "never asked for: ['no']"),
    ([("Delete web01?", "yes")], lambda p: p.confirm("Delete web02?"), "instead of 'Delete web01?' came: Delete web02?"),
    (["sure"], lambda p: p.confirm("Delete it?"), "'sure' is not accepted: Answer yes or no"),
    ([""], lambda p: p.password("Password:"), "'' is not accepted: Required"),
    (["esx"], lambda p: p.select("Host:", HOSTS[:2]), "2 lines that can be chosen start with 'esx'"),
    ([["esx-c"]], lambda p: p.checkbox("Hosts:", HOSTS), "0 lines that can be chosen start with 'esx-c'"),  # it is greyed out
    ([[]], lambda p: p.checkbox("Hosts:", HOSTS), "[] is not accepted: Pick at least 1"),
    (["Trust"], lambda p: p.numbered("Trust it?", TRUST, default="decline"), "2 lines start with 'Trust'"),
    ([["web01"]], lambda p: p.text("Name:", validate=lambda text: bool(text.strip())), "'list' object has no attribute 'strip'")])
def test_what_goes_wrong_fails_the_test_even_when_the_error_is_caught(monkeypatch, answers, ask, wrong):
    at_a_terminal(monkeypatch, *answers)
    with contextlib.suppress(Exception):
        ask(Prompter(interactive=True))
    with pytest.raises(AssertionError, match=re.escape(wrong)):
        terminal.every_answer_was_asked_for()
    terminal.nobody_is_there()


def test_every_kind_of_question_gets_the_answer_that_the_person_means(monkeypatch, capsys):
    meanwhile = []
    asked = at_a_terminal(monkeypatch, ("Delete", "yes"), "web01", " secret ", "esx-b", ["esx-b", "esx-a"], "Trust and remember", "",
                          lambda: meanwhile.append("changed") or "no")
    p = Prompter(interactive=True)
    assert p.confirm("Delete it?") is True and p.text("Name:") == "web01" and p.password("Password:") == " secret "
    assert p.select("Host:", HOSTS) == "b" and p.checkbox("Hosts:", HOSTS) == ["b", "a"]
    assert p.numbered("Trust it?", TRUST, default="decline") == "always"
    assert p.numbered("Trust it?", TRUST, default="decline") == "decline"  # Enter alone
    assert meanwhile == [] and p.confirm("Go on?", default=True) is False and meanwhile == ["changed"]
    assert asked == ["Delete it? (yes/no, suggested: no)", "Name:", "Password:", "Host:", "Hosts:", "Trust it?", "Trust it?",
                     "Go on? (yes/no, suggested: yes)"]
    shown = capsys.readouterr().err
    assert [q for q in shown.splitlines() if q in asked] == asked and "secret" not in shown


@pytest.mark.parametrize("keys", [CTRL_C, CTRL_D])
@pytest.mark.parametrize("ask", [
    lambda p: p.confirm("Go on?", default=True), lambda p: p.text("Name:", default="web01"), lambda p: p.password("Password:"),
    lambda p: p.integer("How many?", default=1), lambda p: p.select("Host:", HOSTS[:2], default="a"),
    lambda p: p.checkbox("Hosts:", HOSTS, minimum=0), lambda p: p.numbered("Trust it?", TRUST, default="once")])
def test_a_question_that_is_left_has_no_answer(monkeypatch, ask, keys):
    """Not even the suggested one. The program ends the command, or goes on as the place says that catches this."""
    at_a_terminal(monkeypatch, keys)
    with pytest.raises(UserAborted, match="Cancelled by user"):
        ask(Prompter(interactive=True))
