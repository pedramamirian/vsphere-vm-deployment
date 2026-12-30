"""Exceptions that carry a user-facing explanation and, where possible, a hint on how to fix it.

They are shown on screen and saved in a batch's results file, and they quote what servers and libraries said: secrets
are taken out when the error is made, so every place that shows it is covered."""

from __future__ import annotations


class VmDeployError(Exception):
    """Base error. `hint` is shown to the user under the message."""

    exit_code = 1

    def __init__(self, message: str, hint: str | None = None):
        from .logsetup import scrub

        self.message = scrub(message)
        self.hint = scrub(hint) if hint else hint
        super().__init__(self.message)

    def add(self, sentence: str) -> None:
        """One more sentence for the message, e.g. what the failure left behind."""
        from .logsetup import scrub

        self.message = f"{self.message.rstrip('.')}. {scrub(sentence)}"
        self.args = (self.message,)


class UserAborted(VmDeployError):
    """The user declined a prompt (certificate, EULA, plan confirmation) or pressed Ctrl-C."""

    exit_code = 130


class MissingInput(VmDeployError):
    """A value is required but we are running non-interactively (--yes) and the manifest lacks it."""

    exit_code = 2


class ConfigError(VmDeployError):
    exit_code = 2


class TrustError(VmDeployError):
    """A TLS certificate could not be validated and was not trusted by the user."""


class AuthError(VmDeployError):
    pass


class CredentialsRejected(AuthError):
    """The identity provider said that the credentials themselves are wrong, not that something else failed."""


class LicenseRestricted(VmDeployError):
    """The target host runs the free vSphere Hypervisor license; the vSphere API is read-only."""

    exit_code = 3


class ImageError(VmDeployError):
    pass


class ChecksumMismatch(ImageError):
    pass


class InsecureRedirect(VmDeployError):
    """A server sends the request on to an address it must not go to (from HTTPS to plain HTTP, or credentials to
    anywhere else)."""


class PreflightError(VmDeployError):
    pass


class DeploymentError(VmDeployError):
    pass
