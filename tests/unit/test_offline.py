"""The tests' own promise: nothing they do reaches another computer."""

import socket

import pytest


def test_a_test_that_would_reach_another_computer_fails():
    """Two image tests replaced a function that downloads no longer used, so they asked the real server for a file."""
    for host in ("images.example.test", "192.0.2.10"):
        with pytest.raises(pytest.fail.Exception, match=f"tried to reach {host}"):
            socket.create_connection((host, 443), timeout=1)
