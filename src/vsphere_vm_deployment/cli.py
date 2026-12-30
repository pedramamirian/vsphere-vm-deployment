"""Command-line interface (`vmdeploy`)."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.markup import escape as esc
from rich.table import Table
from rich.text import Text

from . import __version__, credentials, crypto
from .errors import ConfigError, DeploymentError, UserAborted, VmDeployError
from .logsetup import FILE_ONLY, current_log_file, setup_logging
from .profiles import (
    AUTH_DESCRIPTIONS,
    AuthMethod,
    OAuthSettings,
    Profile,
    ProfileStore,
    UnusableProfile,
    profile_name_error,
)
from .ui import Prompter, console, error, warn
from .units import local_date

log = logging.getLogger(__name__)

# pretty_exceptions_show_locals: a crash report never lists the variables, which may hold a password.
app = typer.Typer(no_args_is_help=True, rich_markup_mode="rich", add_completion=False,
                  pretty_exceptions_show_locals=False,
                  help="Deploy VMs to vCenter Server / ESXi from OVA, OVF or ISO images, entirely from the terminal.")
profile_app = typer.Typer(no_args_is_help=True, help="Manage connection profiles (one per vCenter / ESXi host).")
trust_app = typer.Typer(no_args_is_help=True, help="Manage trusted TLS certificates.")
images_app = typer.Typer(no_args_is_help=True, help="Local images, presets and the download cache.")
app.add_typer(profile_app, name="profile")
app.add_typer(trust_app, name="trust")
app.add_typer(images_app, name="images")
access_app = typer.Typer(no_args_is_help=True, help="Create or remove a least-privilege deploy account "
                                                    "(run by an administrator).")
app.add_typer(access_app, name="access")
keyprovider_app = typer.Typer(no_args_is_help=True, help="vCenter key providers (needed for a virtual TPM, "
                                                         "e.g. Windows 11).")
app.add_typer(keyprovider_app, name="keyprovider")

_state = {"verbose": 0, "json": False, "profile": None}

ProfileOpt = Annotated[str | None, typer.Option("--profile", "-p", help="Connection profile to use.")]
YesOpt = Annotated[bool, typer.Option("--yes", "-y", help="Non-interactive: confirm in advance, take answers "
                                                          "from the manifest/flags, fail if anything is missing.")]
FingerprintOpt = Annotated[list[str] | None, typer.Option(
    "--trust-fingerprint", help="Sign in only if the server presents a certificate with this SHA-256 fingerprint, and "
                                "accept that one for this run (verify it out-of-band first).")]


def _version_cb(value: bool) -> None:
    if value:
        console.print(f"vsphere-vm-deployment {__version__}")
        raise typer.Exit()


@app.callback()
def _main(verbose: Annotated[int, typer.Option("--verbose", "-v", count=True,
                                               help="-v shows each step's details, -vv adds API debug output.")] = 0,
          version: Annotated[bool, typer.Option("--version", help="Show the version and exit.", is_eager=True,
                                                callback=_version_cb)] = False,
          profile: Annotated[str | None, typer.Option("--profile", "-p", hidden=True)] = None) -> None:
    # Documented after the command (`vmdeploy doctor -p lab`), like every option; accepted before it too
    # (`vmdeploy -p lab doctor`), unlisted, so that order is not an error.
    _state["verbose"], _state["profile"] = verbose, profile
    setup_logging(verbose)
    from .paths import log_dir_problem

    problem = log_dir_problem()
    if problem:
        log.warning("%s", problem, extra=FILE_ONLY)
        warn(problem)
    log.info("vsphere-vm-deployment %s, Python %s, args %s", __version__, sys.version.split()[0], sys.argv[1:])


# ------------------------------------------------------------------------------------------------ helpers
def _resolve_profile(name: str | None, prompter: Prompter, manifest_profile: str | None = None) -> Profile:
    store = ProfileStore()
    name = name or _state["profile"] or manifest_profile or store.default_name()
    if name:
        return store.get(name)
    if servers := store.servers():  # e.g. the default one was removed: never pick a server for the user
        if not prompter.interactive:
            raise ConfigError("There is no default connection profile, and none was named.",
                              hint=f"Name one with --profile (there are: {', '.join(servers)}), or choose a default "
                                   "with `vmdeploy profile default NAME`.")
        console.print("There is no default connection profile. `vmdeploy profile default NAME` sets one.")
        return store.get(prompter.select("Which profile (server) should be used now?",
                                         [(f"{n}  ({server})", n) for n, server in servers.items()],
                                         field_name="--profile", auto_single=False))
    if not prompter.interactive:
        raise ConfigError("No connection profile configured.",
                          hint="Create one with `vmdeploy profile add` or pass --profile.")
    console.print("[bold]No connection profile yet - let's create one.[/]")
    return _profile_wizard(prompter, store)


def _default_profile_name(host: str) -> str:
    """The suggested profile name: a host name's first label (vcsa.example.com -> vcsa), or a whole IP address
    with '-' separators (192.0.2.5 -> 192-0-2-5; its first part alone, "192", would say nothing). IPv6 keeps all
    eight groups (2001:db8::1 -> 2001-db8-0-0-0-0-0-1): two addresses never share a name, which `profile add
    --yes` would take as replacing the other server's profile."""
    import ipaddress

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:  # lower case: VCSA.example.com is the same server as vcsa.example.com, and so its profile
        return re.sub(r"[^a-z0-9_-]", "-", host.split(".")[0].lower())
    if ip.version == 4:
        return str(ip).replace(".", "-")
    groups = "-".join(f"{int(g, 16):x}" for g in ipaddress.IPv6Address(int(ip)).exploded.split(":"))
    scope = getattr(ip, "scope_id", None)
    return groups + (f"-{re.sub(r'[^a-z0-9]', '-', scope.lower())}" if scope else "")


def _profile_wizard(p: Prompter, store: ProfileStore, **given) -> Profile:
    with p.section("New connection profile"):
        host = given.get("host") or p.text("vCenter Server or ESXi host (FQDN or IP):", field_name="--host",
                                           validate=lambda s: bool(s.strip()) or "Required")
        host = host.strip()
        port = given.get("port") or 443
        m = re.fullmatch(r"(\[[^\]]+\]|[^:\[\]]+):(\d+)", host)  # host:port or [ipv6]:port
        if m:
            host, port = m.group(1).strip("[]"), int(m.group(2))
        elif re.fullmatch(r"\[[^\]]+\]", host):  # [ipv6] without a port: stripped here too for the default
            host = host[1:-1]                    # profile name below (Profile strips them as well)
        name = given.get("name") or p.text("Profile name:", default=_default_profile_name(host),
                                           field_name="--name", assume_default=True,
                                           validate=lambda s: profile_name_error(s.strip()) or True)
        name = name.strip()
        if profile_name_error(name):
            raise ConfigError(f"Invalid profile name '{name}': {profile_name_error(name)}.")
        auth = given.get("auth") or p.select("Sign-in method:", [(AUTH_DESCRIPTIONS[m], m) for m in AuthMethod],
                                             default=AuthMethod.PASSWORD, field_name="--auth", assume_default=True)
        auth = AuthMethod(auth)
        oauth = None
        if auth in (AuthMethod.OAUTH_PASSWORD, AuthMethod.OAUTH_CLIENT_CREDENTIALS):
            console.print("[dim]Federated sign-in needs your identity provider's OAuth token endpoint and the client ID "
                          "registered for vCenter. See docs/authentication.md.[/]")
            oauth = OAuthSettings(
                token_url=given.get("token_url") or p.text("OAuth token endpoint URL:", field_name="--token-url"),
                client_id=given.get("client_id") or p.text("OAuth client ID:", field_name="--client-id"),
                scope=given.get("scope") or p.text("Scope:", default="openid", assume_default=True))
        username = given.get("username")
        if username is None and auth in (AuthMethod.PASSWORD, AuthMethod.OAUTH_PASSWORD):
            username = p.text("Username (leave empty to be asked every time):", default="", assume_default=True) or None
        remember = given.get("remember")
        if auth in (AuthMethod.PASSWORD, AuthMethod.OAUTH_PASSWORD) and not username:
            # A saved password belongs to one account; with the username asked each time there is none to save.
            if remember:
                warn("A password is saved only for a profile with a username; it will be asked for every time.")
            remember = False
        if remember is None and auth != AuthMethod.OAUTH_TOKEN:
            if credentials.keychain_available():
                remember = p.confirm("Save the password / client secret in the OS keychain after the first "
                                     "successful sign-in?", default=False, assume=False)
            else:
                remember = False
                warn("No OS keychain is available, so the password will be asked for every time.")
        profile = Profile(name=name, host=host, port=port, auth=auth, username=username, oauth=oauth,
                          remember_secret=bool(remember))
        old = next((pr for pr in store.list() if pr.name == name), None)
        if old is not None:
            another = ((old.host, old.port) != (profile.host, profile.port)
                       or bool(old.username and profile.username and old.username.lower() != profile.username.lower()))
            if another and not p.interactive and not given.get("name"):
                # --yes chose this name by default (vcsa.site-a and vcsa.site-b are both "vcsa"): never replace the
                # profile of another server or account, and delete its saved password, without --name asking for it.
                # Adding a user to a profile that had none, or changing how one signs in, is an update.
                raise ConfigError(f"A profile named '{name}' already exists for another server or account "
                                  f"({old.username or 'no user'} at {old.endpoint}).",
                                  hint="Choose a name for this one with --name.")
            if not p.confirm(f"A profile named '{name}' already exists ({old.endpoint}). Replace it?", default=False,
                             assume=True, field_name="--name"):
                raise UserAborted("Nothing was changed.", hint="Choose another name with --name.")
        if old is not None and old.remember_secret and (
                not profile.remember_secret or credentials.binding(old) != credentials.binding(profile)):
            # A saved secret is bound to its server, account and token endpoint (credentials.binding): a profile
            # for another target can never read it. Deleted when the target changes or the keychain is turned off.
            dropped, ok = credentials.delete_secrets(old)
            if dropped:
                p.record("Keychain", f"deleted the {' and '.join(dropped)} saved for the old '{name}'")
            if not ok:
                _warn_secret_left(old)
        store.save(profile, make_default=given.get("make_default", False))
        p.record("Profile saved", f"{profile.name} -> {profile.endpoint} ({auth.value})")
        if store.default_name() is None:
            _say_no_default(store)
    return profile


def _run(fn):
    """Run a command body with consistent error reporting and exit codes."""
    try:
        return fn()
    # Every outcome is also written to the log file, so a log attached to a bug report shows how the run ended.
    except UserAborted as e:
        log.warning("Stopped: %s", e.message, extra=FILE_ONLY)
        # As text: messages name "[datastore] paths" and [IPv6] servers, which Rich markup would swallow.
        console.print(Text(e.message, style="yellow"))
        if e.hint:
            console.print(Text(f"  hint: {e.hint}"))
        raise typer.Exit(e.exit_code) from None
    except ValidationError as e:
        details = "; ".join(f"{'.'.join(str(x) for x in err['loc']) or 'value'}: {err['msg']}" for err in e.errors())
        log.error("Invalid value: %s", details, extra=FILE_ONLY)
        error(f"Invalid value: {details}")
        raise typer.Exit(2) from None
    except VmDeployError as e:
        log.error("%s%s", e.message, f" (hint: {e.hint})" if e.hint else "", extra=FILE_ONLY)
        error(e.message, e.hint)
        lf = current_log_file()
        if lf:
            console.print(f"[dim]Log: {esc(str(lf))}[/]")
        raise typer.Exit(e.exit_code) from None
    except KeyboardInterrupt:
        log.warning("Cancelled with Ctrl-C", extra=FILE_ONLY)
        console.print("[yellow]Cancelled.[/]")
        raise typer.Exit(130) from None
    except typer.Exit:
        raise
    except Exception as e:  # noqa: BLE001
        from pyVmomi import vim, vmodl

        from .tasks import fault_message

        log.exception("Unexpected error")
        bug = ("This is probably a bug. Please open an issue and attach the log file (secrets are removed from it "
               "automatically).")
        if isinstance(e, vim.fault.NotAuthenticated):
            error(f"vSphere: {fault_message(e)}", "The session expired (vCenter and ESXi end idle sessions, after "
                                                  "30 minutes by default). Run the command again.")
        elif isinstance(e, vmodl.MethodFault):  # its text, not pyVmomi's dump of the whole fault object
            error(f"Unexpected error from vSphere: {fault_message(e)}", bug)
        else:
            error(f"Unexpected error: {e}", bug)
        lf = current_log_file()
        if lf:
            console.print(f"[dim]Log: {esc(str(lf))}[/]")
        raise typer.Exit(1) from None


def _needs_yes(yes: bool, action: str) -> None:
    """For a command that changes something: without a terminal to confirm it in, it needs `--yes`. Checked before
    signing in; every confirmation checks it again (Prompter.confirm)."""
    Prompter(interactive=not yes).require_consent(action)


def _connect(profile_name: str | None, yes: bool, fingerprints: list[str] | None):
    from .connection import connect
    from .trust import TrustManager

    p = Prompter(interactive=not yes)
    profile = _resolve_profile(profile_name, p)
    trust = TrustManager(prompter=p, assume_fingerprints=fingerprints or [])
    return connect(profile, p, trust), p


# ------------------------------------------------------------------------------------------------ deploy
@app.command()
def deploy(
    manifest: Annotated[Path | None, typer.Option("--file", "-f", help="Deployment manifest (YAML).")] = None,
    local: Annotated[str | None, typer.Option("--local", help="Image file in the images/ folder (or a path).",
                                              show_default=False)] = None,
    local_pick: Annotated[bool, typer.Option("--pick-local", help="Choose from the files in images/.")] = False,
    url: Annotated[str | None, typer.Option("--url", help="Download an .ova or .iso from this URL.")] = None,
    preset: Annotated[str | None, typer.Option("--preset", help="Named image, e.g. ubuntu-lts.")] = None,
    datastore_file: Annotated[str | None, typer.Option("--datastore-file", help='ISO, OVA or OVF already on a datastore: '
                                                       '"[datastore1] folder/file.iso".')] = None,
    datastore_iso: Annotated[str | None, typer.Option("--datastore-iso",
                                                      help='ISO already on a datastore: "\\[datastore1] iso/x.iso".')] = None,
    sha256: Annotated[str | None, typer.Option("--sha256", help="Expected SHA-256 of the image.")] = None,
    profile: ProfileOpt = None,
    yes: YesOpt = False,
    replace: Annotated[bool, typer.Option("--replace", help="Delete and re-create the VM with the same name in the "
                                                            "target folder.")] = False,
    trust_fingerprint: FingerprintOpt = None,
    json_out: Annotated[bool, typer.Option("--json", help="Print a JSON summary on stdout when done.")] = False,
    batch: Annotated[bool, typer.Option("--batch", help="Deploy the same image to several hosts and datastores "
                                                        "(a manifest with `batch:` implies it).",
                                        rich_help_panel="Batch")] = False,
    parallel: Annotated[int | None, typer.Option("--parallel", min=1, max=64, help="Batch: VMs built at the same "
                                                 "time (default 4).", rich_help_panel="Batch")] = None,
    parallel_uploads: Annotated[int | None, typer.Option("--parallel-uploads", min=1, max=32,
                                                         help="Batch: uploads from this computer at the same time "
                                                              "(default 2).", rich_help_panel="Batch")] = None,
    per_host: Annotated[int | None, typer.Option("--per-host", min=1, max=64, help="Batch: VMs built on one host at "
                                                 "the same time (default 2; at most 8 on vCenter).",
                                                 rich_help_panel="Batch")] = None,
    stop_on_failure: Annotated[bool, typer.Option("--stop-on-failure", help="Batch: start no new VMs after one "
                                                  "fails (for troubleshooting).", rich_help_panel="Batch")] = False,
    keep_failed: Annotated[bool, typer.Option("--keep-failed", help="Batch: keep a VM that failed half-way "
                                              "instead of deleting it.", rich_help_panel="Batch")] = False,
    retry_failed: Annotated[Path | None, typer.Option("--retry-failed", metavar="RESULTS.json|latest",
                                                      help="Batch: deploy only the VMs a results file lists as "
                                                           "failed, skipped or not started (`latest`: the newest "
                                                           "in the log folder).",
                                                      rich_help_panel="Batch")] = None,
) -> None:
    """Deploy a VM, or a batch of them: sign in, discover, pick the image, answer what is missing, review, deploy.

    A batch exits with 0 when every VM deployed, 4 when some did and some did not, and 1 when none did."""
    from .deploy import Deployment, DeployOptions
    from .manifest import read_manifest
    from .transfer import check_sha256

    def body():
        # A retry needs nothing but its results file: the manifest, image, profile and batch options that run used
        # are taken from it unless given again here (its answers are reused inside the batch).
        retry_file = _results_files([retry_failed])[0] if retry_failed else None
        first = _retry_settings(retry_file, manifest is not None, bool(
            local or local_pick or url or preset or datastore_iso or datastore_file)) if retry_file else {}
        man = manifest or first.get("manifest")
        if first.get("manifest_gone") and not manifest:
            # its answers only hold what that run asked: what the manifest set is asked again (or missing, --yes)
            gone = first["manifest_gone"]
            if yes:
                raise ConfigError(f"That run's manifest {gone} is not there any more.",
                                  hint="Give it with -f, or run without --yes to answer what it set again.")
            warn(f"That run's manifest {gone} is not there any more: what it set (names, targets, sizing, ...) is "
                 "asked again; the answers that run was asked are reused.")
        sha = check_sha256(sha256)  # a typo is refused before anything is read or downloaded
        sources = [(flag, kind, v) for flag, kind, v in (
            ("--local", "local", local), ("--url", "url", url), ("--preset", "preset", preset),
            ("--datastore-iso", "datastore", datastore_iso), ("--datastore-file", "datastore", datastore_file)) if v]
        if local_pick:
            sources.append(("--pick-local", "local", ""))
        if len(sources) > 1:
            raise ConfigError(f"Use only one image source; given: {', '.join(f for f, _, _ in sources)}.",
                              hint="Choose one of --local, --pick-local, --url, --preset, --datastore-iso, "
                                   "--datastore-file.")
        m, man_sha = read_manifest(man)
        if man and not manifest and yes and man_sha != (first.get("manifest_sha256") or "").lower():
            # Confirmed then was what the file said then. Without --yes, the review says it and asks.
            was = "was changed since" if first.get("manifest_sha256") else "may have been changed since (it recorded no "\
                                                                           "SHA-256 of it)"
            raise ConfigError(f"That run's manifest {man} {was}. Nothing was changed.",
                              hint=f"To retry with the manifest as it is now, give it: -f {man}")
        kind, value = (sources[0][1], sources[0][2]) if sources else (None, None)
        if kind is None and first.get("source"):
            src = first["source"]
            if not src.get("redacted"):
                kind, value = src["kind"], src["value"]
                sha = sha or src.get("sha256")
            elif yes:  # interactive runs ask for the image again, as for a URL typed at the question
                raise ConfigError("That run's image URL held a password or token, which results files never keep.",
                                  hint="Give it again with --url (the image is checked against the first run's "
                                       "SHA-256).")
            else:
                warn("That run's image URL held a password or token, which results files never keep: choose the "
                     "image again (it is checked against the first run's SHA-256).")
        batch_flags = {"--batch": batch, "--parallel": parallel, "--parallel-uploads": parallel_uploads,
                       "--per-host": per_host, "--stop-on-failure": stop_on_failure, "--keep-failed": keep_failed,
                       "--retry-failed": retry_failed}
        is_batch = m.batch is not None or any(v not in (None, False) for v in batch_flags.values())
        if is_batch and not batch and m.batch is None and not retry_failed:  # a retry is always a batch
            used = ", ".join(k for k, v in batch_flags.items() if v not in (None, False))
            raise ConfigError(f"{used} only work(s) for a batch.",
                              hint="Add --batch (or a `batch:` section in the manifest).")
        p = Prompter(interactive=not yes)
        p.require_consent("Deploying a batch" if is_batch else "Deploying a VM")
        prof = _resolve_profile(profile or _state["profile"] or first.get("profile"), p, m.profile)
        opts = DeployOptions(profile=prof, manifest=m, image_kind=kind, image_value=value or None, sha256=sha,
                             interactive=not yes, replace=replace, trust_fingerprints=trust_fingerprint or [])
        if not is_batch:
            _print_result(Deployment(opts).run(), json_out)
            return 0
        from .batch import BatchDeployment, BatchOptions

        o = first.get("options") or {}
        doc = BatchDeployment(opts, BatchOptions(
            parallel=parallel or o.get("parallel"), parallel_uploads=parallel_uploads or o.get("parallel_uploads"),
            per_host=per_host or o.get("per_host"), stop_on_failure=stop_on_failure or bool(o.get("stop_on_failure")),
            keep_failed=keep_failed or bool(o.get("keep_failed")), retry_file=retry_file,
            manifest_path=str(Path(man).resolve()) if man else None, manifest_sha256=man_sha)).run()
        if json_out:
            sys.stdout.write(json.dumps(doc, indent=2) + "\n")
        return doc["exit_code"]

    code = _run(body)
    if code:
        raise typer.Exit(code)


def _retry_settings(path: Path, manifest_given: bool = False, image_given: bool = False) -> dict:
    """What a batch's results file says about how it was run: its manifest (`manifest_gone` when it is not there
    any more) and the SHA-256 it had, image source, profile and batch options. Says what it takes. A file that is not a
    valid results file is refused here, before anything it names is opened. What is `given` again is not taken."""
    from .results import other_computer, read

    doc = read(path)
    out: dict = {"manifest_sha256": doc.get("manifest_sha256")}
    taken: list[str] = []
    man = None if manifest_given else doc.get("manifest")
    source = {} if image_given else doc.get("source") or {}
    local = source.get("value") if source.get("kind") == "local" else None
    for what, named, flag in (("manifest", man, "-f"), ("image", local, "--local")):
        if named and (where := other_computer(named, path)):
            raise ConfigError(f"{Path(path).name} names a{'n' if what == 'image' else ''} {what} on another computer "
                              f"({where}). It was not opened: that would sign this computer in there.",
                              hint=f"If it is right, give it again: {flag} {named}")
    if man:
        if Path(man).is_absolute() and Path(man).is_file():
            out["manifest"] = Path(man)
            taken.append(f"manifest {man}")
        else:
            out["manifest_gone"] = man  # said (or refused with --yes) by deploy
    src = source
    if src:
        out["source"] = src
        if not src.get("redacted"):  # a URL with a password or token: given again with --url
            taken.append(f"image --{'datastore-file' if src['kind'] == 'datastore' else src['kind']} "
                         f"{src.get('value')}")
    if doc.get("profile"):
        out["profile"] = doc["profile"]
        taken.append(f"profile {doc['profile']}")
    if doc.get("options"):
        out["options"] = doc["options"]
    if taken:
        console.print(Text("As that run: " + "; ".join(taken) + " (give them again here to change them).",
                           style="dim"), soft_wrap=True)
    return out


def _print_result(result: dict, json_out: bool) -> None:
    t = Table(show_header=False, box=None, padding=(0, 2))
    t.add_row("[bold]VM", esc(f"{result['vm']} ({result['moid']})"))
    t.add_row("[bold]Where", esc(f"{result['datacenter']}, {result['target']}, datastore {result['datastore']}"))
    if result.get("ip"):
        t.add_row("[bold]IP address", esc(result["ip"]))
    console.print(t)
    if result.get("iso_install") and result.get("powered_on") and result.get("windows"):
        console.print("\n[bold green]Deployment complete.[/] Windows Setup is waiting in the VM console (press a key "
                      "when it says 'Press any key to boot from CD or DVD'). Open the console to install Windows and "
                      "enter your product key or activate it later. Afterwards install VMware Tools "
                      "(VM > Guest OS > Install VMware Tools) for the best drivers:")
    elif result.get("iso_install") and result.get("powered_on"):
        console.print("\n[bold green]Deployment complete.[/] The VM has booted from the ISO and the operating system "
                      "installer is waiting in the VM console. Open the console to install the OS:")
    elif not result.get("powered_on"):
        console.print("\n[bold green]Deployment complete.[/] The VM is powered off. Power it on and open its console "
                      "when you are ready:")
    elif result.get("guest_user"):  # cloud-init set it up: ready to use
        console.print("\n[bold green]Deployment complete.[/] The VM is ready. Its console:")
    else:
        console.print("\n[bold green]Deployment complete.[/] Next step: open the VM's console to finish setting it "
                      "up or to use it:")
    console.print(f"  {esc(result['console_url'])}")  # an IPv6 host is in [brackets]: not markup
    client = ("In the ESXi Host Client choose 'Console' on that page" if result.get("on_esxi") else
              "In the vSphere Client choose 'Launch Web Console' on that page")
    console.print(f"  [dim]({client}. If the link does not open the VM directly, search for "
                  f"'{esc(result['vm'])}'.)[/]")
    if result.get("ip"):
        console.print(f"  Or connect with SSH: [bold]ssh {esc(result.get('guest_user') or '<user>')}@"
                      f"{esc(result['ip'])}[/]")
    lf = current_log_file()
    if lf:
        console.print(f"[dim]Log: {esc(str(lf))}[/]")
    if json_out:
        sys.stdout.write(json.dumps(result, indent=2) + "\n")


# ------------------------------------------------------------------------------------------------ profiles
@profile_app.command("add")
def profile_add(
    host: Annotated[str | None, typer.Option(help="vCenter / ESXi FQDN or IP.")] = None,
    name: Annotated[str | None, typer.Option(help="Profile name.")] = None,
    port: Annotated[int, typer.Option(help="HTTPS port.")] = 443,
    auth: Annotated[AuthMethod | None, typer.Option(help="Sign-in method.")] = None,
    username: Annotated[str | None, typer.Option(help="Username (optional).")] = None,
    token_url: Annotated[str | None, typer.Option(help="OAuth token endpoint (federated sign-in).")] = None,
    client_id: Annotated[str | None, typer.Option(help="OAuth client ID (federated sign-in).")] = None,
    remember: Annotated[bool | None, typer.Option("--remember/--no-remember",
                                                  help="Save the secret in the OS keychain.")] = None,
    default: Annotated[bool, typer.Option("--default", help="Make this the default profile.")] = False,
    yes: YesOpt = False,
) -> None:
    """Create a connection profile."""
    _run(lambda: _profile_wizard(Prompter(not yes), ProfileStore(), host=host, name=name, port=port, auth=auth,
                                 username=username, token_url=token_url, client_id=client_id, remember=remember,
                                 make_default=default))


@profile_app.command("list")
def profile_list() -> None:
    """Show all profiles."""
    def body():
        store = ProfileStore()
        default = store.default_name()
        t = Table("", "Name", "Endpoint", "Sign-in", "User", "Keychain")
        for pr in store.list():  # as text: "[fd00::10]:443" is not a style tag
            t.add_row("*" if pr.name == default else "", esc(pr.name), esc(pr.endpoint), pr.auth.value,
                      esc(pr.username or ""), "yes" if pr.remember_secret else "no")
        console.print(t if store.list() else "No profiles yet. Create one with `vmdeploy profile add`.")
    _run(body)


@profile_app.command("remove")
def profile_remove(name: str) -> None:
    """Delete a profile and its saved secrets."""
    def body():
        store = ProfileStore()
        try:
            profile = store.get(name)  # "No profile named ..." with the list of profiles
        except UnusableProfile:  # hand-edited, or written by another version: removed all the same
            profile = None
        ok = credentials.delete_secrets(profile)[1] if profile is not None else True
        was_default = store.remove(name)
        console.print(f"Removed profile '{esc(name)}'.")
        if was_default:
            _say_no_default(store)
        if profile is None:
            warn(f"The profile could not be read, so a password or client secret saved for it was not looked up. "
                 f"If one was saved, delete it in the OS keychain: service '{credentials.SERVICE}', an entry "
                 f"starting with '{name}:'.")
        elif not ok:
            _warn_secret_left(profile)
    _run(body)


def _say_no_default(store: ProfileStore) -> None:
    """The default profile was removed: another one is never made the default without being asked for, because every
    command without --profile would then go to another server."""
    if left := store.servers():
        warn(f"There is no default profile now. Choose one with `vmdeploy profile default NAME` ({', '.join(left)}), or "
             "name one with --profile in each command.")


def _warn_secret_left(profile: Profile) -> None:
    """A saved secret could not be deleted (keychain locked or unavailable). It is bound to the profile's server and
    account, so no profile for another server or account can read it; say where it is, to delete by hand."""
    entries = " and ".join(f"'{credentials.entry_name(profile, kind)}'" for kind in credentials.KINDS)
    warn(f"A password or client secret saved for '{profile.name}' ({profile.endpoint}) could not be removed from the "
         f"OS keychain (is it locked?). It is bound to that server and account: no profile for another server or "
         f"account can read it. Delete it later in the keychain: service '{credentials.SERVICE}', entry {entries}.")


@profile_app.command("default")
def profile_default(name: str) -> None:
    """Set the default profile."""
    _run(lambda: (ProfileStore().set_default(name), console.print(f"Default profile: {esc(name)}")))


@app.command("forget-secret")
def forget_secret(name: Annotated[str, typer.Argument(help="Profile name")]) -> None:
    """Remove a saved password / client secret from the OS keychain."""
    def body():
        profile = ProfileStore().get(name)  # secrets are saved for a profile's server and account
        removed, ok = credentials.delete_secrets(profile)
        if removed:
            console.print(f"Removed: {', '.join(removed)}")
        if not ok:
            warn("The OS keychain could not be changed (is it locked?): a saved secret may still be there. Unlock "
                 "it and run this command again.")
        elif not removed:
            console.print("Nothing saved for that profile.")
    _run(body)


# ------------------------------------------------------------------------------------------------ trust
@trust_app.command("list")
def trust_list() -> None:
    """Show remembered certificates and trusted vCenter root CAs, and what each root CA counts for."""
    from .trust import CertInfo, TrustStore, has_port, shown

    def body():
        data = TrustStore().entries()
        t = Table("Endpoint", "Subject", "SHA-256", "Expires", title="Pinned certificates")
        for ep, e in data["pins"].items():
            t.add_row(esc(ep), shown(e.get("subject") or "?"), CertInfo.pretty(e["sha256"])[:47] + "...",
                      esc(str(e.get("not_after") or "?")[:10]))
        console.print(t)
        t2 = Table("vCenter", "Certificates", "Added", "Counts for", title="Trusted vCenter root CAs")
        for src, e in data["cas"].items():
            t2.add_row(esc(src), str(len(e["pems"])), local_date(str(e.get("added") or "")),
                       "this vCenter and the ESXi hosts it manages" if has_port(src) else
                       "[yellow]nothing: it does not say which vCenter. Remove it, then `trust add --vcenter-ca`[/]")
        console.print(t2)
    _run(body)


@trust_app.command("add")
def trust_add(host: str, port: Annotated[int, typer.Option(help="HTTPS port.")] = 443,
              vcenter_ca: Annotated[bool, typer.Option("--vcenter-ca", help="Trust vCenter's root CA bundle (from "
                                                       "/certs/download.zip) for this vCenter, also after a certificate "
                                                       "renewal, and the ESXi hosts it manages.")] = False,
              trust_fingerprint: Annotated[list[str] | None, typer.Option(
                  "--trust-fingerprint", help="Remember exactly the certificate with this SHA-256 fingerprint, without "
                                              "asking (verify it out-of-band first). Replaces the one remembered so "
                                              "far. With --vcenter-ca: required for the download, not remembered.",
              )] = None) -> None:
    """Optional: check and trust a certificate ahead of time, or replace a remembered one after a renewal. Normally you are
    asked during the first run."""
    from .trust import TrustManager, shown

    def body():
        tm = TrustManager(prompter=Prompter(True), assume_fingerprints=trust_fingerprint or [])
        server = esc(f"{host}:{port}")  # an IPv6 address may be given in [brackets]
        if vcenter_ca:
            n = tm.trust_vcenter_ca(host, port)
            console.print(f"Trusted {n} root CA certificate(s) from {server}, for this vCenter and the ESXi hosts it "
                          "manages.")
            if tm.store.pin(f"{host}:{port}"):
                console.print("[yellow]This server's certificate is remembered too, and it must keep presenting that "
                              "one: after a renewal, connections stop until you replace it. To rely on the CA alone, run "
                              f"`vmdeploy trust remove {server}` (it forgets both), then this command again.[/]",
                              soft_wrap=True)
        else:
            d = tm.enroll(host, port)
            console.print(f"{server}: {esc(d.describe())} ({shown(d.cert.subject)})")
    _run(body)


@trust_app.command("remove")
def trust_remove(endpoint: Annotated[str, typer.Argument(help="host:port, as `trust list` shows it")]) -> None:
    """Forget the remembered certificate and the root CA saved for a server."""
    from .trust import TrustStore

    def body():
        gone = TrustStore().remove(endpoint)
        console.print(f"Removed: {' and '.join(gone)}." if gone else "Nothing matched.")
    _run(body)


# ------------------------------------------------------------------------------------------------ inventory / doctor
def _clock_check(conn) -> str | None:
    """Compare the server's clock with this computer's. Sign-in tokens (SSO, federation) fail when clocks
    drift too far apart, and task times in vCenter no longer match local logs."""
    from datetime import UTC, datetime

    try:
        server = conn.si.CurrentTime()
    except Exception:  # noqa: BLE001
        return None
    if server.tzinfo is None:
        server = server.replace(tzinfo=UTC)
    skew = (server - datetime.now(UTC)).total_seconds()
    if abs(skew) < 60:
        return "in sync with this computer"
    direction = "behind" if skew < 0 else "ahead of"
    amount = f"{abs(skew) / 60:.0f} min" if abs(skew) >= 90 else f"{abs(skew):.0f} s"
    warn(f"The server's clock is {amount} {direction} this computer's. Check NTP on the server (and this "
         "computer): large differences break single sign-on and make vCenter task times disagree with logs.")
    return f"[yellow]{amount} {direction} this computer[/]"


# ------------------------------------------------------------------------------------------------ access
def _check_admin(conn) -> None:
    """Stop early, before any question, if the signed-in account cannot manage roles and permissions."""
    from . import privileges

    missing = privileges.check(conn, {"access_admin": conn.content.rootFolder})
    if missing is None:
        warn("This server cannot report privileges; continuing, and the server will refuse what is not allowed.")
        return
    ids = [i for i in missing.get("access_admin", []) if not (conn.is_vcenter and i.startswith("Host.Local."))]
    if ids:
        raise ConfigError(f"The signed-in account ({conn.user}) cannot manage roles, permissions or users "
                          f"(missing: {', '.join(ids)}).",
                          hint="Run this with an administrator's profile, e.g. -p <admin-profile>. The deploy account "
                               "itself never needs these privileges.")


def _check_folder_admin(conn, vm_folder) -> None:
    """Creating and labelling a folder needs a few more administrator privileges; check before the plan."""
    from . import privileges

    missing = privileges.check(conn, {"access_admin_folder": vm_folder,
                                      "access_admin_label": conn.content.rootFolder})
    if missing is None and not privileges.none_exposed(conn):
        warn("Whether this account may create and label folders could not be read; if not, vCenter refuses it, and "
             "setup takes the access away again.")
    ids = [i for group in (missing or {}).values() for i in group]
    if ids:
        raise ConfigError(f"The signed-in account cannot create and label folders (missing: {', '.join(ids)}).",
                          hint="Choose an existing folder with --folder instead, or sign in as an administrator.")


def _ask_image_datastores(p: Prompter, conn, dc, ds_names: list[str], given: list[str] | None):
    """(copy-rights datastores, see-only datastores) for the deploy account's image picker.

    Default ("all"): the account sees every datastore (Browse), and gets copy rights (Browse + Low level file
    operations) only where ISO/OVA files are found now. Images added elsewhere later are still visible and are
    then copied through the deploying computer."""
    from . import isolib

    total = len(dc.hosts)
    others = sorted((d for d in dc.datastores.values() if d.usable and d.name not in ds_names),
                    key=lambda d: (d.where(total), d.display_name.lower()))
    if not others:
        return [], []
    with console.status("Looking for ISO and OVA files on all datastores..."):
        holding = sorted({i.datastore for i in isolib.find_images(dc) if i.datastore not in ds_names})
    if holding:
        console.print("ISO/OVA files found on: " + esc(", ".join(
            dc.datastores[n].host_label(total).split("  (")[0] for n in holding)))
    else:
        console.print("[dim]No ISO/OVA files found on the other datastores right now.[/]")
    console.print("[dim]Already included as deploy datastore(s): "
                  f"{esc(', '.join(dc.datastores[n].display_name for n in ds_names))}.[/]")
    every = [d.name for d in others]
    choice = None
    names = list(given or [])
    if names and [n.lower() for n in names] == ["all"]:
        choice = "all"
    elif names and [n.lower() for n in names] == ["none"]:
        choice = "none"
    elif names:
        by_display = {d.display_name: d.name for d in dc.datastores.values()}
        names = [by_display.get(n, n) for n in names]
        unknown = [n for n in names if n not in dc.datastores]
        if unknown:
            raise ConfigError(f"--image-datastore not found: {', '.join(unknown)}",
                              hint=f"Use all, none, or datastore names: {', '.join(sorted(dc.datastores))}")
        return [n for n in names if n not in ds_names], []
    if choice is None:
        choice = p.select("Which datastores may the account find images on?", [
            (f"All {len(every)} datastores: see every image; copy rights only where images are now "
             f"({len(holding)}) (recommended)", "all"),
            ("Choose datastores (copy rights on the ones you tick)", "choose"),
            (f"None: only the datastore(s) it deploys to "
             f"({', '.join(dc.datastores[n].display_name for n in ds_names)}); images on other datastores won't be "
             "visible", "none"),
        ], default="all", field_name="--image-datastore", assume_default=True, auto_single=False)
    if choice == "all":
        return holding, [n for n in every if n not in holding]
    if choice == "none":
        return [], []
    picked = p.checkbox("Datastores the account may find and copy images from:",
                        [(d.host_label(total) + ("  [has images]" if d.name in holding else ""), d.name)
                         for d in others], field_name="--image-datastore", minimum=0)
    return picked, []


def _pick(p: Prompter, given: str | None, question: str, choices: list[tuple[str, str]], flag: str) -> str:
    """Use a value from the command line if given (checked against the choices), otherwise ask."""
    if given is not None:
        values = [v for _, v in choices]
        if given not in values:
            raise ConfigError(f"{flag} '{given}' not found.", hint=f"Available: {', '.join(values) or 'none'}")
        return given
    return p.select(question, choices, field_name=flag)


def _pick_many(p: Prompter, given: list[str] | None, question: str, choices: list[tuple[str, str]],
               flag: str) -> list[str]:
    if given:
        values = [v for _, v in choices]
        unknown = [g for g in given if g not in values]
        if unknown:
            raise ConfigError(f"{flag} not found or not usable from the chosen cluster/host: {', '.join(unknown)}",
                              hint=f"Available: {', '.join(values) or 'none'}")
        return list(given)
    if len(choices) == 1:  # taken without asking: say so
        p.record(question.rstrip(":"), f"{choices[0][0]} (the only one available)")
    return p.checkbox(question, choices, field_name=flag)


def _pick_covering(p: Prompter, given: list[str] | None, question: str, choices: list[tuple[str, str]], flag: str,
                   hosts: set[str], hosts_of, what: str) -> list[str]:
    """_pick_many, then a check that every chosen host can use one of the picks: a host left without a datastore
    (or network) the account may use is one it cannot deploy to, which is easy to miss in a long list. Asked to
    choose again, or to keep the choice; said as a warning when the answers were given."""
    while True:
        picked = _pick_many(p, given, question, choices, flag)
        covered = set().union(*(set(hosts_of(n)) for n in picked)) if picked else set()
        missing = sorted(hosts - covered)
        if not missing:
            return picked
        shown = ", ".join(missing[:8]) + (f" and {len(missing) - 8} more" if len(missing) > 8 else "")
        warn(f"No chosen {what} on {shown}: the account could not deploy VMs there.")
        if given or not p.interactive or p.select(f"Choose the {what}s again?", [
                (f"Choose the {what}s again", "again"), ("Keep this choice", "keep")], auto_single=False) == "keep":
            return picked


def _upn(user: str) -> str:
    """The sign-in name for a profile: user@domain, whichever form was typed."""
    if "\\" in user:
        domain, name = user.split("\\", 1)
        return f"{name}@{domain.lower()}"
    return user


@access_app.command("setup")
def access_setup(
    profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None,
    user: Annotated[str | None, typer.Option(
        help="vCenter: an existing user to give deploy access (user@domain). ESXi: the local user to create.")] = None,
    datacenter: Annotated[str | None, typer.Option(help="vCenter: datacenter.")] = None,
    folder: Annotated[str | None, typer.Option(help="vCenter: an existing VM folder, e.g. /Lab ('/' = the "
                                                    "datacenter's top VM folder).")] = None,
    new_folder: Annotated[str | None, typer.Option("--new-folder", help="vCenter: create this VM folder for the "
                                                   "account (recommended), e.g. vmdeploy-ops or Lab/vmdeploy-ops "
                                                   "inside an existing folder. It stays when the access is "
                                                   "removed.")]
    = None,
    compute: Annotated[list[str] | None, typer.Option(help="vCenter: cluster or standalone host to deploy to "
                                                            "(repeat for several: a batch deploys to many).")] = None,
    datastore: Annotated[list[str] | None, typer.Option(help="vCenter: datastore the account may use "
                                                             "(repeat for more).")] = None,
    network: Annotated[list[str] | None, typer.Option(help="vCenter: network the account may use "
                                                           "(repeat for more).")] = None,
    image_datastore: Annotated[list[str] | None, typer.Option(
        "--image-datastore", help="vCenter: which datastores the account may find images on. 'all' (default): see "
                                  "every datastore, copy rights where images are; 'none'; or datastore names "
                                  "(repeatable) for copy rights only there.")] = None,
    role_name: Annotated[str, typer.Option(help="Name of the role to create.")] = "vmdeploy-deployer",
    new_profile: Annotated[str | None, typer.Option(help="Name of the connection profile to create for the deploy "
                                                         "account (default: <profile>-deployer).")] = None,
    remember: Annotated[bool | None, typer.Option("--remember/--no-remember", help="ESXi: save the generated "
                                                  "password in the OS keychain (default: show it once).")] = None,
) -> None:
    """Create a least-privilege deploy account. Sign in as an administrator; nothing changes until you confirm."""
    from . import access
    from .inventory import discover
    from .logsetup import register_secret

    def body():
        _needs_yes(yes, "Creating a deploy account")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            console.print(
                "[bold]Least-privilege deploy account[/]\n"
                "You are signed in as an administrator. vmdeploy will prepare an account that can only deploy VMs "
                "where you allow it, so day-to-day deployments never use administrator credentials. You will see "
                "the full plan before anything is created; `vmdeploy access remove` takes the access away again.")
            _check_admin(conn)
            # before any question: a role of this name that setup did not create is never changed
            access.refuse_other_roles(conn, access.validate_role_name(role_name),
                                      [role_name] + ([role_name + access.READ_SUFFIX] if conn.is_vcenter else []))
            if conn.is_vcenter:
                inv = discover(conn)
                with p.section("Who and where"):
                    dc_name = _pick(p, datacenter, "Datacenter:", [(n, n) for n in sorted(inv.datacenters)],
                                    "--datacenter")
                    dc = inv.datacenters[dc_name]
                    principal = user or p.text(
                        "Existing vCenter user who will deploy VMs (user@domain):", field_name="--user",
                        validate=lambda s: ("@" in s or "\\" in s) or "Use user@domain")
                    # Validate early, and check the user exists before any plan: vCenter users cannot be created
                    # through the vSphere API, so a missing one is the administrator's step, explained here.
                    if access.user_missing(conn, access.normalize_principal(principal)):
                        raise ConfigError(
                            f"vCenter does not know the user {principal}. vmdeploy gives an existing user deploy "
                            "access; it cannot create vCenter users (the vSphere API does not allow it).",
                            hint="Create it first in the vSphere Client: Administration > Single Sign On > Users and "
                                 "Groups > Users, choose the domain (for example vsphere.local), Add, enter a user "
                                 "name and password, Add. Do not add it to any group (vmdeploy grants exactly the "
                                 "rights it needs). Then run `vmdeploy access setup` again. An Active Directory user "
                                 "works too, if vCenter is joined to the domain. Nothing was changed.")
                    top = access.rights_at_top(conn, access.normalize_principal(principal))
                    if top:
                        sample = ", ".join(top[:3]) + (f" and {len(top) - 3} more" if len(top) > 3 else "")
                        raise ConfigError(
                            f"{principal} already has rights across this vCenter ({len(top)} privilege(s), e.g. "
                            f"{sample}), from its own permission, a group (for example Administrators) or a global "
                            "permission. Setup would replace them with read-only access at the top of the "
                            "inventory, so this account cannot be used.",
                            hint="Use a dedicated account that is in no group and has no other permissions (README, "
                                 "Step 4: how to create one). Nothing was changed.")
                    create_name = None
                    create_parent = "/"
                    chosen_folder = folder  # local copy: `folder` is the command-line option
                    if chosen_folder is not None and new_folder is not None:
                        raise ConfigError("Use either --folder (an existing folder) or --new-folder, not both.")
                    if new_folder is not None:
                        create_parent, create_name = access.split_folder_path(new_folder)
                        if create_parent not in dc.folders:
                            raise ConfigError(f"--new-folder: the folder {create_parent} does not exist.",
                                              hint="Existing folders: " + ", ".join(sorted(dc.folders)))
                    elif chosen_folder is None:
                        if not p.interactive:
                            raise ConfigError("Where may the account create VMs?",
                                              hint="Pass --new-folder NAME (recommended: a folder just for this "
                                                   "account) or --folder PATH (an existing folder).")
                        console.print(
                            "[bold]Where may this account create VMs?[/] Its deploy rights (create, change, power on/off "
                            "and delete VMs) apply only inside the folder you choose, including its subfolders. "
                            "Everywhere else it can only look. A new folder just for it keeps your existing VMs out of "
                            "its reach. You can rename or move the folder later in the vSphere Client: the rights "
                            "belong to the folder and move with it. (VMs moved out of the folder are no longer managed "
                            "by this account.)")
                        pick = p.select("VM folder the account may create VMs in:",
                                        [("Create a new folder for this account (recommended)", "__new__")]
                                        + [(path, path) for path in sorted(dc.folders)],
                                        default="__new__", field_name="--folder", auto_single=False)
                        if pick == "__new__":
                            if len(dc.folders) > 1:
                                create_parent = p.select(
                                    "Where should the new folder go?",
                                    [("At the top of the datacenter (recommended)", "/")]
                                    + [(f"Inside {path}", path) for path in sorted(dc.folders) if path != "/"],
                                    default="/", auto_single=False)
                            siblings = access.child_names(dc.folders, create_parent)
                            create_name = p.text(
                                "Name of the new folder:",
                                default=access.suggest_folder_name(principal, siblings), assume_default=True,
                                validate=lambda s: access.folder_name_error(s.strip(), siblings) or True).strip()
                        else:
                            chosen_folder = pick
                    if create_name is not None:
                        problem = access.folder_name_error(create_name, access.child_names(dc.folders, create_parent))
                        if problem:
                            raise ConfigError(f"--new-folder '{create_name}': {problem}.")
                        _check_folder_admin(conn, dc.folders[create_parent])
                        folder_path = (create_parent.rstrip("/") + "/" + create_name)
                    else:
                        folder_path = _pick(p, chosen_folder, "VM folder the account may create VMs in:",
                                            [(path, path) for path in sorted(dc.folders)], "--folder")
                    existing_vms = [] if create_name else access.vms_in_folder(conn, dc.folders[folder_path])
                    if existing_vms:
                        shown = ", ".join(existing_vms[:5]) + (" ..." if len(existing_vms) > 5 else "")
                        warn(f"{folder_path} already holds {len(existing_vms)} VM(s) ({shown}). The account will be "
                             "able to change, power off and delete them too. A dedicated, empty folder is safer.")
                    computes = [(f"Cluster {c}", c) for c in sorted(dc.clusters)] + \
                               [(f"Host {h}", h) for h, hi in sorted(dc.hosts.items()) if not hi.cluster]
                    targets = _pick_many(p, compute, "Clusters or hosts the account may deploy to (several for "
                                                     "batches):", computes, "--compute")
                    # Each cluster, or standalone host's compute resource, granted without propagation (see
                    # access.py). Not the root resource pool: vCenter refuses permissions on that sub-entity.
                    hosts: set[str] = set()
                    placement: list[tuple[str, object]] = []
                    for target in targets:
                        if target in dc.clusters:
                            hosts |= set(dc.clusters[target].hosts)
                            placement.append((f"Cluster {target}", dc.clusters[target].obj))
                        else:
                            hosts.add(target)
                            placement.append((f"Host {target}", dc.hosts[target].obj.parent))
                    total = len(dc.hosts)
                    ds_names = _pick_covering(
                        p, datastore, "Datastores the account may use:",
                        [(d.host_label(total), d.name) for d in dc.datastores_for(hosts) if d.usable], "--datastore",
                        hosts, lambda n: dc.datastores[n].hosts, "datastore")
                    net_names = _pick_covering(
                        p, network, "Networks the account may connect VMs to:",
                        [(n.label(), n.name) for n in dc.usable_networks(hosts)], "--network",
                        hosts, lambda n: dc.networks[n].hosts or hosts, "network")
                    image_names, browse_names = _ask_image_datastores(p, conn, dc, ds_names, image_datastore)
                plan = access.build_vcenter_plan(
                    conn, principal=principal, role_name=role_name,
                    folder=(folder_path, None if create_name else dc.folders[folder_path]),
                    new_folder=(dc.folders[create_parent], create_name) if create_name else None,
                    compute=placement, datastores=[(n, dc.datastores[n].obj) for n in ds_names],
                    networks=[(n, dc.networks[n].obj) for n in net_names],
                    image_datastores=[(n, dc.datastores[n].obj) for n in image_names],
                    browse_datastores=[(n, dc.datastores[n].obj) for n in browse_names])
            else:
                with p.section("Deploy account"):
                    principal = user or p.text("Name of the local ESXi user to create:", default="vmdeploy",
                                               field_name="--user", assume_default=True)
                plan = access.build_esxi_plan(conn, username=principal, role_name=role_name)
                existing_vms = access.vms_in_folder(conn, conn.content.rootFolder)
                if existing_vms:
                    warn(f"This host already runs {len(existing_vms)} VM(s). A standalone ESXi host has no VM folders "
                         "to limit access with, so the account will be able to change, power off and delete them "
                         "too.")
                register_secret(plan.password)
                if access.local_user_exists(conn, plan.principal):
                    raise ConfigError(f"A local user '{plan.principal}' already exists on this host. Nothing was changed.",
                                      hint="Choose another name with --user. If the user is left from an earlier setup, take its "
                                           "access away with `vmdeploy access remove`; then, if nobody uses it, "
                                           f"{access.BY_HAND['user']}.")

            # Every question is asked before the plan, so nothing is asked after vCenter/ESXi has been changed.
            store = ProfileStore()
            existing_names = {pr.name for pr in store.list()}

            def _name_check(s: str):
                s = s.strip()
                if not s:
                    return True  # empty = skip
                if s in existing_names:
                    return f"A profile named '{s}' already exists"
                return profile_name_error(s) or True

            if new_profile is not None:
                name = new_profile.strip()
                if (problem := _name_check(name)) is not True:
                    raise ConfigError(f"--new-profile '{name}': {problem}.")
            else:
                default_name = f"{conn.profile.name}-deployer"
                while default_name in existing_names:
                    default_name += "-2"
                name = p.text("Connection profile to create for this account (empty to skip):",
                              default=default_name, assume_default=True, validate=_name_check).strip()
            keep = False
            if plan.password and name:
                keep = remember if remember is not None else (credentials.keychain_available() and p.confirm(
                    "Save the generated password in the OS keychain? (No = it is shown once at the end)",
                    default=False, assume=False))

            access.refuse_other_roles(conn, role_name, sorted({g.role for g in plan.grants}), plan)
            clash = access.conflicts(conn, plan)
            if clash:
                raise ConfigError(f"{plan.principal} already has permissions that setup would overwrite:\n  "
                                  + "\n  ".join(clash),
                                  hint="Use a dedicated account that is only used for deployments (README, Step 4). "
                                       "Nothing was changed.")
            inherited = access.inherited_rights(conn, plan)
            if inherited:
                raise ConfigError(
                    f"{plan.principal} already has rights here, through a group (for example vCenter's "
                    "Administrators) or a permission higher up. vSphere lets a permission set on an object replace "
                    "those, so setup would reduce what this account can do on:\n  " + "\n  ".join(inherited),
                    hint="Use a dedicated account that is in no group and has no other permissions (README, Step 4: "
                         "how to create one). Nothing was changed.")
            if inherited is None:
                warn(f"Could not check whether {plan.principal} already has rights through a group or a permission "
                     "higher up (vCenter did not say). If it does, setup's permissions would replace them on the "
                     "objects below: use a dedicated account.")

            with p.section("Plan: nothing has been changed yet"):
                who = (f"{plan.principal} (new local user, password generated)" if plan.create_local_user
                       else plan.principal)
                console.print(f"Account: [bold]{esc(who)}[/]")
                console.print(f"Role [bold]{esc(plan.role_name)}[/]: {len(plan.privileges)} deploy privileges "
                              "(docs/least-privilege.md lists them)")
                if reused := access.existing_roles(conn, plan):
                    console.print(f"Already there from an earlier setup, and left as they are: {esc(', '.join(reused))}.")
                t = Table("Granted on", "Role", "Also applies to objects inside")
                for g in plan.grants:
                    t.add_row(esc(g.label), esc(g.role), "yes" if g.propagate else "no")
                console.print(t)
                if plan.new_folder:
                    console.print(f"New VM folder: [bold]{esc(folder_path)}[/], labelled in the vSphere Client "
                                  f"(Custom Attributes: {access.FOLDER_MARKER_FIELD} = \"Created by vmdeploy access "
                                  "setup\"). `vmdeploy access remove` takes the access away and leaves the folder: whether it "
                                  "is really empty, only an account that sees everything can tell.")
                if any(g.role == plan.browse_role_name for g in plan.grants):
                    console.print("Datastores marked 'see image files': the account can list and read the files there "
                                  "(Browse datastore), so every ISO/OVA in vCenter shows up when it deploys. It cannot "
                                  "change anything there.")
                if any(g.role == plan.images_role_name for g in plan.grants):
                    console.print("Image datastores: the account can also copy ISO/OVA files from there to its own "
                                  "datastores (fast, host to host). 'Low level file operations', which copying needs, "
                                  "also lets it rename or delete files on those datastores.")
                if conn.is_vcenter:
                    console.print(f"Deploy rights apply only to VMs in [bold]{esc(folder_path)}[/] and its subfolders; the "
                                  "account can look at, but not change, everything else. You can rename or move the "
                                  "folder later: the rights move with it.")
                console.print(f"Local profile: [bold]{esc(name)}[/]" + (" (password in the OS keychain)" if keep else "")
                              if name else "Local profile: none")
                if not p.confirm("Create this access?", default=False, assume=True):
                    raise UserAborted("Cancelled. Nothing was changed.")
            access.apply(conn, plan)
            told = plan.password is None
            try:
                _finish_access_setup(conn, plan, p, store, name, keep)
                told = True
            finally:  # the new user exists: also after an error or Ctrl+C, its password is not lost
                if not told:
                    _show_new_password(plan)
    _run(body)


def _show_new_password(plan, more: str = "") -> None:
    console.print(f"[bold]Password for {esc(plan.principal)}:[/] {esc(plan.password)}\n"
                  f"[yellow]Shown once. It is not saved anywhere{more}.[/]")


def _finish_access_setup(conn, plan, p: Prompter, store: ProfileStore, name: str, keep: bool) -> None:
    """After the access was created: check its role, save the local profile, and show or save the new user's password."""
    from . import access

    p.record("Access created for", plan.principal)
    dropped = access.missing_from_role(conn, plan.role_name)
    if dropped:
        warn(f"The server stored role {plan.role_name} without: {', '.join(dropped)}. Deployments that need these will "
             "fail; please report this with the log file.")

    login = _upn(plan.principal) if conn.is_vcenter else plan.principal
    if not name:
        if plan.password:
            _show_new_password(plan)
        return
    try:
        deploy_profile = Profile(name=name, host=conn.profile.host, port=conn.profile.port,
                                 auth=AuthMethod.PASSWORD, username=login, remember_secret=keep)
        if keep and not credentials.set_secret(deploy_profile, plan.password):  # bound to this profile
            keep = False  # not saved: the password is shown once below instead
            deploy_profile = deploy_profile.model_copy(update={"remember_secret": False})
        store.save(deploy_profile)
    except Exception as e:  # noqa: BLE001 - vSphere was already changed; say so and how to finish
        raise VmDeployError(
            f"The access was created, but the local profile '{name}' could not be saved: {e}",
            hint=f"Create it yourself: vmdeploy profile add --name <name> --host {conn.profile.host} "
                 f"--port {conn.profile.port} --auth password --username {login} --no-remember") from e
    p.record("Profile saved", f"{name} (keychain: {'yes' if keep else 'no'})")
    if plan.password and not keep:
        _show_new_password(plan, "; you will be asked for it when you deploy")
    console.print(f"Deploy with this account: [bold]vmdeploy deploy -p {esc(name)}[/]   "
                  f"Remove it again: [bold]vmdeploy access remove -p {esc(conn.profile.name)}[/]")


@access_app.command("audit")
def access_audit(profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None) -> None:
    """Read-only report of everything vmdeploy created and any leftovers (roles, permissions, folders, VMs, files)."""
    from . import audit

    def body():
        conn, _p = _connect(profile, yes, trust_fingerprint)
        with conn:
            console.print(f"[bold]Audit of {esc(conn.profile.endpoint)}[/] as {esc(conn.user)}. "
                          "Read-only: nothing is changed.")
            with console.status("Reading roles, permissions, folders, VMs and datastore files..."):
                sections = audit.run(conn)
            for s in sections:
                if s.clean:
                    console.print(f"[green]  ✔ {esc(s.title)}: nothing found[/]")
                    continue
                console.print(f"[bold cyan]  ℹ {esc(s.title)}[/]" if s.reminder else
                              f"[bold yellow]  ! {esc(s.title)}[/]")
                if s.rows:
                    t = Table(*s.columns)
                    for row in s.rows:
                        t.add_row(*(esc(str(c)) for c in row))  # "[datastore] path" is not a style tag
                    console.print(t)
                    if s.advice:
                        console.print(f"    [dim]{esc(s.advice)}[/]")
                if s.note:
                    console.print(f"    [yellow]{esc(s.note)}[/]")
            found = [s.title for s in sections if s.rows and not s.reminder]
            unchecked = [s.title for s in sections if s.note]
            reminders = [s for s in sections if s.reminder and s.rows]
            if not found and not unchecked:
                console.print("[bold green]Nothing created by vmdeploy is left, and no orphaned VM files were found.[/]")
            else:
                if found:
                    console.print(f"[bold]Found something in: {esc(', '.join(found))}.[/]")
                if unchecked:
                    console.print(f"[yellow]Not checked (see above): {esc(', '.join(unchecked))}.[/]")
            if reminders:
                console.print("[cyan]Reminder: check the account(s) listed under "
                              f"'{esc(reminders[0].title)}' and delete any that are no longer needed.[/]")
    _run(body)


# ------------------------------------------------------------------------------------------------ key provider
NoPasswordOpt = Annotated[bool, typer.Option("--no-password", help="Do not protect the backup file with a password "
                                             "(not recommended).")]
OutOpt = Annotated[Path | None, typer.Option("--out", "-o", help="Where to save the backup (.p12). Default: "
                                             "<provider>-<date>.p12 in the current folder.")]


@keyprovider_app.command("list")
def keyprovider_list(profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None) -> None:
    """List vCenter's key providers: type, default, and whether a Native Key Provider is backed up."""
    from . import keyprovider as kp

    def body():
        conn, _p = _connect(profile, yes, trust_fingerprint)
        with conn:
            if not conn.is_vcenter:
                raise ConfigError("Key providers belong to vCenter; this is an ESXi host.",
                                  hint=crypto.no_vtpm_on_esxi(conn))
            provs = kp.providers(conn)
            if not provs:
                console.print("No key provider is configured. Add one with [bold]vmdeploy keyprovider add[/].")
                return
            kp.show_table(provs)
            try:
                used, unchecked = kp.vm_keys(conn)
            except DeploymentError as e:  # informational here: the rest of the list still helps
                warn(f"{e.message} Which VMs use each key provider is not shown.")
                used, unchecked = None, []
            for k in provs if used is not None else []:
                vms = used.get(k.name, [])
                console.print(f"VMs using {esc(k.name)}'s keys (virtual TPM or encryption): "
                              + (esc(", ".join(vms)) if vms else "none"))
            for name in sorted(set(used or ()) - {k.name for k in provs}):
                console.print(f"[yellow]VMs using keys from '{esc(name)}', which is not configured in vCenter:[/] "
                              f"{esc(', '.join(used[name]))} (vCenter cannot give them their keys until it is restored from its backup).")
            if unchecked:
                console.print("[yellow]VMs whose keys could not be checked (vCenter cannot read their configuration, "
                              f"e.g. their storage is unavailable):[/] {esc(', '.join(unchecked))}")
            if any(k.native and k.backed_up is False for k in provs):
                console.print("Back up a Native Key Provider with [bold]vmdeploy keyprovider backup[/]; vCenter only "
                              "uses it after that.")
            if not any(k.default for k in provs):
                console.print("[yellow]None is the default, so new virtual TPMs cannot get a key.[/] "
                              "`vmdeploy keyprovider add` sets a new one as the default.")
            if any(k.native for k in provs):
                tpm = any(k.native and k.tpm_required for k in provs)
                console.print("Where a Native Key Provider works: only on hosts in a cluster"
                              + (", and with 'Hosts need a TPM' only on hosts with a physical TPM 2.0:" if tpm else ":"))
                t = Table("Host", "Cluster", "TPM 2.0", "Details")
                hosts = kp.host_tpms(conn)
                for host, cluster, has, desc in hosts:
                    t.add_row(esc(host), esc(cluster) if cluster else "[yellow]none (standalone)[/]",
                              {True: "[green]yes[/]", False: "[yellow]no[/]", None: "?"}[has], esc(desc))
                console.print(t)
                if not any(cluster for _h, cluster, _t, _d in hosts):
                    console.print("[yellow]No host is in a cluster, so no VM can use a Native Key Provider yet.[/] "
                                  + esc(crypto.NEEDS_CLUSTER))
    _run(body)


@keyprovider_app.command("add")
def keyprovider_add(
    name: Annotated[str | None, typer.Option("--name", help="Name of the new Native Key Provider.")] = None,
    tpm_required: Annotated[bool, typer.Option("--tpm-required", help="Use it only on hosts with a physical TPM 2.0 "
                                               "(leave off unless every host has one).")] = False,
    default: Annotated[bool | None, typer.Option("--default/--no-default", help="Make it vCenter's default key "
                                                 "provider once its backup is saved (default: yes when there is no "
                                                 "default yet).")] = None,
    backup: Annotated[bool, typer.Option("--backup/--no-backup", help="Back it up right away (vCenter only uses it "
                                         "after a backup).")] = True,
    out: OutOpt = None,
    no_password: NoPasswordOpt = False,
    profile: ProfileOpt = None,
    yes: YesOpt = False,
    trust_fingerprint: FingerprintOpt = None,
) -> None:
    """Add a Native Key Provider (free, built into vCenter) for virtual TPMs, back it up and make it the default."""
    from . import keyprovider as kp

    def body():
        kp.refuse_unsaved_default(default, backup)
        _needs_yes(yes, "Adding a key provider")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            kp.require_manageable(conn)
            kp.add_flow(conn, p, name=name, tpm_required=tpm_required, make_default=default, backup=backup, out=out,
                        no_password=no_password)
    _run(body)


@keyprovider_app.command("backup")
def keyprovider_backup(
    provider: Annotated[str | None, typer.Option("--provider", help="Native Key Provider to back up (default: "
                                                 "the only one, or asked).")] = None,
    out: OutOpt = None,
    no_password: NoPasswordOpt = False,
    profile: ProfileOpt = None,
    yes: YesOpt = False,
    trust_fingerprint: FingerprintOpt = None,
) -> None:
    """Back up a Native Key Provider (vCenter only uses one after a backup). Works when the vSphere Client's
    'Back up' fails because vCenter is named by its IP address."""
    from . import keyprovider as kp

    def body():
        _needs_yes(yes, "Backing up a key provider (vCenter uses it from then on)")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            kp.require_manageable(conn)
            natives = kp.native_providers(conn)
            if not natives:
                raise ConfigError("This vCenter has no Native Key Provider.",
                                  hint="Add one with `vmdeploy keyprovider add` (it is backed up as part of that).")
            kp.show_table(natives)
            names = [k.name for k in natives]
            if provider and provider not in names:
                raise ConfigError(f"No Native Key Provider named '{provider}'.", hint=f"Found: {', '.join(names)}.")
            not_backed = [k.name for k in natives if k.backed_up is False]
            name = provider or p.select("Key provider to back up:", [(n, n) for n in names],
                                        default=(not_backed or names)[0], field_name="--provider")
            kp.backup_flow(conn, p, name, out, no_password)
    _run(body)


@keyprovider_app.command("default")
def keyprovider_default(
    provider: Annotated[str | None, typer.Option("--provider", help="Key provider to make the default.")] = None,
    profile: ProfileOpt = None,
    yes: YesOpt = False,
    trust_fingerprint: FingerprintOpt = None,
) -> None:
    """Make a key provider vCenter's default (new virtual TPMs get their keys from it)."""
    from . import keyprovider as kp

    def body():
        _needs_yes(yes, "Changing the default key provider")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            kp.require_manageable(conn)
            provs = kp.providers(conn)
            if not provs:
                raise ConfigError("This vCenter has no key provider.", hint="Add one with `vmdeploy keyprovider add`.")
            kp.show_table(provs)
            names = [k.name for k in provs]
            if provider and provider not in names:
                raise ConfigError(f"No key provider named '{provider}'.", hint=f"Found: {', '.join(names)}.")
            name = provider or p.select("Key provider to make the default:", [(n, n) for n in names],
                                        field_name="--provider")
            chosen = next(k for k in provs if k.name == name)
            if chosen.native and chosen.backed_up is False:
                raise ConfigError(f"{name} is not backed up yet, so vCenter does not use it, and it was not made the default.",
                                  hint=f"Run `vmdeploy keyprovider backup --provider {name}` first. If you just did, wait a "
                                       "minute until vCenter shows it as backed up.")
            if not p.confirm(f"Make {name} vCenter's default key provider?", default=True, assume=True):
                raise UserAborted("Nothing was changed.")
            kp.set_default(conn, name)
            console.print(f"[green]{esc(name)} is now the default key provider.[/]")
    _run(body)


@keyprovider_app.command("remove")
def keyprovider_remove(
    provider: Annotated[str | None, typer.Option("--provider", help="Key provider to remove.")] = None,
    accept_other_use: Annotated[bool, typer.Option("--accept-other-use", help="Remove it although an ESXi host or a cluster "
                                                   "uses it or may use it (never although a VM does).")] = False,
    profile: ProfileOpt = None,
    yes: YesOpt = False,
    trust_fingerprint: FingerprintOpt = None,
) -> None:
    """Remove a key provider. Refused while any VM still uses it (those VMs could not start again), or while a
    VM's configuration cannot be read (it might use it). vCenter itself does not refuse that."""
    from . import keyprovider as kp

    def body():
        _needs_yes(yes, "Removing a key provider")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            kp.require_manageable(conn)
            provs = kp.providers(conn)
            if not provs:
                raise ConfigError("This vCenter has no key provider.")
            kp.show_table(provs)
            names = [k.name for k in provs]
            if provider and provider not in names:
                raise ConfigError(f"No key provider named '{provider}'.", hint=f"Found: {', '.join(names)}.")
            name = provider or p.select("Key provider to remove:", [(n, n) for n in names], field_name="--provider")
            kp.remove_flow(conn, p, next(k for k in provs if k.name == name), given=bool(provider),
                           accept_other_use=accept_other_use)
    _run(body)


@access_app.command("remove")
def access_remove(
    profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None,
    role_name: Annotated[str, typer.Option(help="Name of the role setup created.")] = "vmdeploy-deployer",
    delete_user: Annotated[list[str] | None, typer.Option(hidden=True)] = None,
    delete_vms: Annotated[bool, typer.Option("--delete-vms", help="Also delete the VMs that this account deployed into its "
                                             "folder, together with its access. Default: keep them.")] = False,
    delete_iso: Annotated[bool | None, typer.Option(
        "--delete-iso/--keep-iso", help="With deleted VMs: also delete the ISO copies they used if nothing else uses "
                                        "them. Default: ask (keep with --yes).")] = None,
) -> None:
    """Take away the access that `access setup` gave: permissions, roles, local profile and saved password.

    A role that is not known to be setup's, or that others have too, is always kept. So are the VM folder, the custom attribute
    and a local ESXi user: the end of the report says what is left and how to delete it."""
    from . import access

    def body():
        if delete_user:
            raise ConfigError(f"--delete-user is no longer available, and nothing was changed. {access.UNSEEN}",
                              hint="Run `vmdeploy access remove` without it to take the access away. Then, if nobody uses the "
                                   f"user, {access.BY_HAND['user']}.")
        _needs_yes(yes, "Removing a deploy account's access")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            _check_admin(conn)
            found = access.find_existing(conn, role_name)
            # A role that is not shown to be setup's is never deleted, whatever is answered or given here.
            unproven = [k for k in found.kept if not k.ours]
            kept = "; ".join(f"role {k.name}: {k.why()}" for k in found.kept)
            where = access.role_admin(conn)
            if unproven and (found.nothing_to_remove and not found.folders or any(k.name == role_name for k in unproven)):
                # What else setup made is named here as well. How to delete it is not: the access may still be in use.
                staying = _not_deleted(conn, found)
                raise ConfigError(f"Nothing was changed. {kept[0].upper()}{kept[1:]}.",
                                  hint=f"vmdeploy only deletes roles it can tell are its own. Manage this one in {where}: "
                                       "deleting a role there also takes it away from everyone who has it. If an earlier "
                                       "setup made it: see the README, \"When a role is not recognised\"."
                                       + (f" {staying}" if staying else "")
                                       + ("" if conn.is_vcenter else f" {UNKNOWN_USERS}"))
            if found.kept and found.nothing_to_remove and not found.folders:
                console.print(f"Nothing else to remove. Kept {esc(kept)}. Take it away from them in {where}, then run "
                              "this again.")
                _say_what_stays(conn, found, roles=False)
                return
            accounts = found.principals()
            principals = {x.lower() for x in accounts}

            def is_deploy_profile(pr: Profile) -> bool:
                if pr.name == conn.profile.name or pr.host != conn.profile.host or not pr.username:
                    return False
                try:
                    key = access.normalize_principal(pr.username) if conn.is_vcenter else pr.username
                except ConfigError:
                    return False
                return key.lower() in principals

            store = ProfileStore()
            profiles = [pr for pr in store.list() if is_deploy_profile(pr)]
            kept_others = found.others()
            if found.empty and not profiles:
                console.print(f"No access created by `vmdeploy access setup` (role '{esc(role_name)}') was found.")
                if kept_others:
                    console.print(f"[dim]Folders vmdeploy created for other accounts or setups (not touched): "
                                  f"{esc(kept_others)}. Check the role name (--role-name).[/]")
                _say_what_stays(conn, found)
                if not conn.is_vcenter:
                    console.print(f"[dim]{UNKNOWN_USERS}[/]")
                return
            # VMs in the account's folder(s): asked about before the account's rights and profile are gone
            # (afterwards only an administrator can delete them). Names and Notes of every VM, one request per folder. A VM is
            # deleted only if the plan said so AND the same holds right before its deletion (access.delete_planned).
            leftover_vms = access.vms_in_folders(conn, found.vm_folders(conn), found.permissions)
            deletable = [r for _, recs in leftover_vms for r in recs if r.ours and not r.kept]
            to_remove = bool(found.permissions or found.roles or profiles)

            with p.section("To be removed"):
                t = Table("What", "Details")  # names are escaped: '[' is allowed in folder and role names
                for perm in found.permissions:
                    t.add_row("Permission", esc(f"{perm.principal} on {access.entity_label(perm.entity)}"))
                for n in found.roles:
                    t.add_row("Role", esc(n))
                for pr in profiles:
                    t.add_row("Local profile", f"{esc(pr.name)} and its saved password, if any")
                if to_remove:
                    console.print(t)
                else:
                    console.print(f"Nothing: no permission or role that `vmdeploy access setup` made (role '{esc(role_name)}') was "
                                  "found.")
                for k in found.kept:
                    warn(f"Role {k.name} is kept: {k.why()}. Manage it in {where}.")
                if found.unrecorded:
                    warn("Only the computer that ran `vmdeploy access setup` knows every permission it set. If that was another "
                         "one, cancel and run `vmdeploy access remove` there.")
                if kept_others:
                    console.print(f"[dim]Not touched: folders vmdeploy created for other accounts or setups: "
                                  f"{esc(kept_others)}.[/]")
                if staying := _not_deleted(conn, found):
                    console.print(esc(staying))
                vm_action = "delete" if delete_vms else "keep"
                if leftover_vms:
                    vt = Table("VM in the account's folder", "Folder", "Deployed by this account")
                    for fname, recs in leftover_vms:
                        for r in recs:
                            vt.add_row(esc(r.name), esc(fname), "no, not even by vmdeploy: KEPT" if not r.ours else
                                       esc(f"KEPT: {r.kept}") if r.kept else "yes")
                    console.print(vt)
                    total = sum(len(recs) for _, recs in leftover_vms)
                    if not deletable:
                        warn(f"{total} VM(s) in the account's folder are kept.")
                    elif not delete_vms and p.interactive:
                        vm_action = p.select(
                            f"The account's folder still holds {total} VM(s). What should happen to them?", [
                                ("Keep them (remove only the access; later they can only be deleted one by one, with "
                                 "`vmdeploy destroy`)", "keep"),
                                (f"Delete the {len(deletable)} listed with \"yes\" now (power off + delete), then remove the "
                                 "access", "delete"),
                                ("Cancel (nothing is changed)", "cancel")], default="keep", auto_single=False)
                        if vm_action == "cancel":
                            raise UserAborted("Cancelled. Nothing was changed.")
                    elif not delete_vms:
                        warn(f"{total} VM(s) in the account's folder are kept. --delete-vms deletes the ones that this account "
                             "deployed, but only together with its access. Later: one by one, with `vmdeploy destroy`.")
                if not to_remove:  # no VM is deleted either: no account loses its deploy permission on their folder
                    _say_what_stays(conn, found, _kept_vms(leftover_vms))
                    return
                if not p.confirm("Remove all of this?", default=False, assume=True):
                    raise UserAborted("Cancelled. Nothing was changed.")

            def shown(text: str) -> None:  # as it happens: a failure part-way still shows what was already done
                p.record("Removed", text)

            deleted_isos: list[tuple[str | None, str]] = []
            if vm_action == "delete":
                _deleted, deleted_isos = access.delete_planned(conn, leftover_vms, found.permissions, warn, on_removed=shown)
            planned_kept = {k.name for k in found.kept}
            try:
                access.remove(conn, found, on_removed=shown)
            except BaseException:
                warn("The removal stopped part-way: what is listed above was removed, the rest may still be there. Run "
                     "`vmdeploy access remove` again to finish it.")
                with contextlib.suppress(Exception):  # why it stopped matters more
                    access.forget_access(conn, (), found.removed)
                raise
            for perm in found.changed:
                warn(f"The permission of {perm.principal} on {access.entity_label(perm.entity)} was changed by someone "
                     "else in the meantime, so it was kept.")
            for k in found.kept:
                if k.name not in planned_kept:  # given to someone since the plan
                    warn(f"Role {k.name} was kept: {k.why()}.")
            access.forget_access(conn, found.roles.values(), found.removed)
            access.record_removed(conn.profile.endpoint, accounts)
            secrets_left, default_gone = [], False
            for pr in profiles:
                _secret, ok = credentials.delete_secrets(pr)
                default_gone = store.remove(pr.name) or default_gone
                log.info("Removed: Local profile %s", pr.name, extra=FILE_ONLY)
                shown(f"Local profile {pr.name}")
                if not ok:
                    secrets_left.append(pr)
            for pr in secrets_left:
                _warn_secret_left(pr)
            if default_gone:
                _say_no_default(store)
            _offer_iso_cleanup(conn, p, deleted_isos, delete_iso)
            if accounts:
                left = access.remaining_permissions(conn, accounts)
                console.print("[bold]Permissions these accounts still have:[/] " + (
                    "could not be read. Check them" if left is None else
                    f"{esc('; '.join(left))}. Check them" if left else
                    "none that your account sees. There may be more")
                    + (" in the vSphere Client: one on an object that is hidden from your account, a global permission and one "
                       "through a group are not listed here." if conn.is_vcenter else
                       " in the ESXi Host Client: one on an object that is hidden from your account and one through a group are "
                       "not listed here."))
            _say_what_stays(conn, found, _kept_vms(leftover_vms), accounts if conn.is_vcenter else [])
            if accounts and conn.is_vcenter and not found.folders:
                console.print("[dim]A folder that you created yourself for this account stays too.[/]")
    _run(body)


def _kept_vms(folder_vms) -> list[str]:
    """The names of the VMs in the account's folder that vmdeploy deployed, for whichever account, and that are still there."""
    return [r.name for _folder, recs in folder_vms for r in recs if r.ours and not r.deleted]


UNKNOWN_USERS = "Users of the host that a setup from another computer made are not known here."


def _not_deleted(conn, found) -> str:
    """What `access remove` will not delete, and why, in one paragraph; "" when there is nothing."""
    from . import access

    staying = access.for_a_person(conn, found)
    return (f"Not deleted: {'; '.join(f'{what} ({state})' for what, state, _todo in staying)}. {access.UNSEEN}" if staying
            else "")


def _say_what_stays(conn, found, vms: list[str] = (), accounts: list[str] = (), roles: bool = True) -> None:
    """What `access remove` leaves for a person to check and delete. Nothing is said when nothing is left."""
    from . import access

    lines = [f"{what}: {state}. {todo}." for what, state, todo in access.for_a_person(conn, found)]
    if vms:
        lines.append(f"{len(vms)} VM(s) deployed by vmdeploy: {', '.join(vms[:10])}{' ...' if vms[10:] else ''}. To delete one: "
                     "`vmdeploy destroy NAME` (shows the VM and asks), or the vSphere Client.")
    if roles:
        lines += [f"Role {k.name}: {k.why()}. Manage it in {access.role_admin(conn)}." for k in found.kept]
    if accounts:
        lines.append(f"The account itself: {', '.join(accounts)}. The vSphere API cannot delete vCenter Single Sign-On users: "
                     "delete it in the vSphere Client (Administration > Single Sign On > Users and Groups), or in the directory "
                     "it is from.")
    if lines:
        console.print("[bold]Still there, for you to delete by hand if nobody uses it:[/]")
        for line in lines:
            console.print(f"- {esc(line)}")


@app.command()
def doctor(profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None) -> None:
    """Check the connection, licence, API version and the account's privileges."""
    from . import privileges
    from .inventory import discover

    def body():
        conn, _p = _connect(profile, yes, trust_fingerprint)
        with conn:
            t = Table(show_header=False, box=None, padding=(0, 2))
            t.add_row("Server", esc(conn.product))
            t.add_row("API", esc(f"{conn.about.apiType} {conn.about.apiVersion}"))
            t.add_row("Signed in as", esc(conn.user))
            from .trust import shown

            t.add_row("Certificate", f"{esc(conn.decision.describe())} ({shown(conn.decision.cert.subject)})")
            from .crypto import key_provider

            kp = key_provider(conn)
            t.add_row("Key provider", {"yes": "[green]available[/]", "no": "[yellow]none[/]",
                                       "unknown": "unknown"}[kp.status] + f" ({esc(kp.detail)}; needed for a virtual TPM)")
            clock_note = _clock_check(conn)
            if clock_note:
                t.add_row("Server clock", clock_note)
            inv = discover(conn)
            for dc in inv.datacenters.values():
                t.add_row(esc(f"Datacenter {dc.name}"), f"{len(dc.clusters)} cluster(s), {len(dc.hosts)} host(s), "
                                                   f"{len(dc.datastores)} datastore(s), "
                                                   f"{len(dc.usable_networks())} VM network(s)")
            console.print(t)
            unknown = privileges.unknown_ids(conn)
            if unknown:
                warn(f"Privilege IDs not known to this server (please report): {', '.join(unknown)}")
            root = conn.content.rootFolder
            missing = privileges.check(conn, {g: root for g in ("folder", "resource_pool", "datastore", "network",
                                                                "virtual_machine")})
            if missing is None:
                warn("This server cannot report privileges; skipped.")
            elif missing:
                scope = privileges.deploy_scope(conn, inv)
                if scope is not None:
                    console.print("This account is [bold]restricted[/]: it does not have the deploy privileges "
                                  "everywhere. It can deploy here:")
                    st = Table(show_header=False, box=None, padding=(0, 2))
                    for kind, names in scope.items():
                        st.add_row(f"  {kind}", esc(", ".join(names)) if names else "[red]none[/]")
                    console.print(st)
                    lacking = [k for k, names in scope.items() if not names]
                    if lacking:
                        console.print(f"[yellow]Nothing usable for: {', '.join(lacking)}. Deployments will fail "
                                      "until an administrator grants it (for example with `vmdeploy access setup`).[/]")
                        for kind in lacking:
                            for label, ids in privileges.closest_partial(kind):
                                console.print(f"  [yellow]{kind}: {esc(label)} has some, but is missing "
                                              f"{', '.join(ids)}[/]")
                    else:
                        console.print("[green]Everything a deployment needs is available in the places above.[/]")
                if scope is None or _state["verbose"]:
                    console.print("[yellow]Privileges missing at the top of the inventory (they may still be granted "
                                  "on specific folders/clusters):[/]")
                    for g, ids in missing.items():
                        console.print(f"  {g}: {', '.join(ids)}")
                    on_parent = privileges.on_parent_ids(conn)
                    if on_parent:
                        console.print("[dim]Privileges the server checks on the parent object (e.g. the folder holding "
                                      f"a VM): {', '.join(on_parent)}[/]")
            else:
                console.print("[green]All required privileges are granted at the top of the inventory.[/]")
            from .access import find_all_setups
            setups = find_all_setups(conn)
            if setups:
                console.print(f"Role(s) named like those of `vmdeploy access setup`: {esc(', '.join(setups))}. "
                              "An administrator can take that access away with `vmdeploy access remove`.")
                from .access import missing_from_role
                for role_name in setups:
                    lacking_privs = missing_from_role(conn, role_name)
                    if lacking_privs:
                        warn(f"Role {role_name} on the server is missing: {', '.join(lacking_privs)}.")
            for w in conn.warnings:
                warn(w)
            console.print("[green]Doctor finished.[/]")
    _run(body)


@app.command()
def inventory(profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None) -> None:
    """Show datacenters, clusters, hosts, datastores and networks."""
    from .inventory import GiB, discover

    def body():
        conn, _ = _connect(profile, yes, trust_fingerprint)
        with conn:
            for dc in discover(conn).datacenters.values():
                console.rule(esc(f"Datacenter {dc.name}"))
                th = Table("Host", "Cluster", "State", "Cores", "RAM free/total", "vCPU alloc")
                for h in dc.hosts.values():
                    th.add_row(esc(h.name), esc(h.cluster or "-"), "maintenance" if h.maintenance else h.connection_state,
                               str(h.cpu_cores), f"{h.mem_free_gb:.0f}/{h.mem_bytes / GiB:.0f} GB",
                               str(h.allocated_vcpus) if h.allocation_known else "?")
                console.print(th)
                td = Table("Datastore", "Type", "Free", "Capacity", "Provisioned", "Hosts")
                for d in dc.datastores.values():
                    td.add_row(esc(d.display_name), esc(d.type), f"{d.free / GiB:.0f} GB", f"{d.capacity / GiB:.0f} GB",
                               f"{d.provisioned / max(d.capacity, 1) * 100:.0f}%", str(len(d.hosts)))
                console.print(td)
                tn = Table("Network", "Type")
                for n in dc.usable_networks():
                    tn.add_row(esc(n.label().rsplit("  (", 1)[0]), esc(n.label().rsplit("  (", 1)[-1].rstrip(")")))
                console.print(tn)
    _run(body)


@app.command("list")
def list_vms(profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None) -> None:
    """List VMs that were deployed by this tool."""
    from . import vmnotes
    from .inventory import vm_properties

    def body():
        conn, _ = _connect(profile, yes, trust_fingerprint)
        with conn:
            # One bulk read for every VM (it downloaded each VM's whole configuration, then 3 requests per VM)
            rows = vm_properties(conn, ["name", "config.annotation", "runtime.powerState", "guest.ipAddress"])
            t = Table("VM", "Power", "IP", "Deployed")
            for _vm, props in sorted(rows, key=lambda row: str(row[1].get("name", ""))):
                notes = props.get("config.annotation")
                if vmnotes.is_marked(notes):
                    t.add_row(esc(str(props.get("name", "?"))), str(props.get("runtime.powerState", "?")),
                              esc(str(props.get("guest.ipAddress") or "")),  # reported by the guest
                              esc(vmnotes.field(notes, "deployed")))  # anyone may edit Notes: never markup
            console.print(t)
    _run(body)


@app.command()
def destroy(name: Annotated[str | None, typer.Argument(help="The VM to delete (or use --batch).")] = None,
            profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None,
            datacenter: Annotated[str | None, typer.Option(help="Datacenter that holds the VM.")] = None,
            force: Annotated[bool, typer.Option("--force", help="Allow deleting VMs not created by this tool.")] = False,
            delete_iso: Annotated[bool | None, typer.Option(
                "--delete-iso/--keep-iso", help="Also delete the ISO copy (vmdeploy-iso/) the VM used, if no other VM "
                                                "uses it. Default: ask (keep with --yes).")] = None,
            batch: Annotated[list[Path] | None, typer.Option(
                "--batch", metavar="RESULTS.json|latest",
                help="Delete the VMs a batch deployed, from its results file (repeat for a batch and its "
                     "retries; `latest`: the newest in the log folder): one sign-in, one list, one confirmation. "
                     "Only VMs this tool deployed, on the server they were deployed to.")] = None
            ) -> None:
    """Power off and permanently delete a VM, or every VM of a batch (only VMs this tool deployed, unless --force)."""
    from .deploy import Deployment  # noqa: F401 - shared helpers
    from .inventory import find_vm_with

    def check_arguments() -> None:
        if batch and (name or datacenter or force):
            raise ConfigError("--batch takes the VMs from the results file: leave out the VM name, --datacenter and "
                              "--force.")
        if not batch and not name:
            raise ConfigError("Name the VM to delete, or use --batch RESULTS.json.",
                              hint="`vmdeploy list` shows the VMs vmdeploy deployed; `vmdeploy destroy --batch latest` "
                                   "deletes the newest batch's VMs (`vmdeploy logs` lists the batches).")

    def batch_body() -> int:
        from .batch import destroy_batch

        check_arguments()
        files = _results_files(batch)  # before signing in: a missing file is refused straight away
        _needs_yes(yes, "Deleting a batch's VMs")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            code, used_isos = destroy_batch(conn, p, files)
            _offer_iso_cleanup(conn, p, used_isos, delete_iso)
        return code

    if batch:
        code = _run(batch_body)
        if code:
            raise typer.Exit(code)
        return

    def body():
        check_arguments()
        _needs_yes(yes, f"Deleting '{name}'")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            from . import isocopies
            from .inventory import IDENTITY_PROPS, changed_since_read, discover, existing_vm

            root = None
            dcs = discover(conn, datacenter).datacenters
            if datacenter:
                if datacenter not in dcs:
                    raise ConfigError(f"No datacenter named '{datacenter}'.")
                root = dcs[datacenter].vm_folder
            # the VM, its Notes and its CD/DVD drives in one read (an unreadable configuration is simply missing)
            found = find_vm_with(conn, name, [*IDENTITY_PROPS, "config.hardware.device"], root=root)
            if found is None:
                raise ConfigError(f"No VM named '{name}'.")
            vm, props = found
            seen = existing_vm(vm, props, *dcs.values())
            if not seen.marked and not force:
                raise ConfigError(f"'{name}' was not deployed by this tool.", hint="Use --force to delete it anyway.")
            # a name alone does not say which VM it is: show the server and the place too
            if not p.confirm(f"Permanently delete '{name}' ({seen.where}) on {conn.profile.endpoint} and its disks? "
                             "This cannot be undone.", default=False, assume=True):
                raise UserAborted("Nothing was deleted.")
            if why := changed_since_read(conn, seen):  # the confirmation may have waited a long time
                raise DeploymentError(f"'{name}' was not deleted: {why}")
            from .access import delete_vm

            attached = [path for _dc, path in isocopies.copies_attached(props.get("config.hardware.device"), None)]
            dc_name = isocopies.datacenter_of(vm) if attached else None
            used_isos = [(dc_name, path) for path in attached]
            delete_vm(vm, name)  # powers it off first; logged there
            console.print(f"[green]Deleted '{esc(name)}'.[/]")
            if conn.managed_by:
                # Seen on vCenter 8.0.3: a VM deleted on a managed host directly stays in vCenter as "(orphaned)".
                console.print(f"[yellow]This host is managed by vCenter Server {esc(conn.managed_by)}, which may "
                              f"still list '{esc(name)}' as (orphaned). Remove it there: right-click > Remove from "
                              "Inventory (its files are already deleted). Deleting through vCenter avoids this.[/]")
            _offer_iso_cleanup(conn, p, used_isos, delete_iso)
    _run(body)


def _offer_iso_cleanup(conn, p: Prompter, copies: list[tuple[str | None, str]], delete_iso: bool | None) -> None:
    """Separately from deleting VMs: offer to delete the vmdeploy ISO copies they used, if nothing else uses them.
    Default is to keep them (they make the next deployment to that datastore faster). `copies`: (datacenter name,
    path) pairs from isocopies.copies_attached (destroy) or access.delete_planned."""
    if not copies:
        return
    from . import isocopies
    from .inventory import discover

    pairs = sorted(set(copies), key=lambda c: (c[1], c[0] or ""))  # the same path may be in two datacenters
    kept = f"The ISO cop{'y was' if len(pairs) == 1 else 'ies were'} kept"
    try:
        usage = isocopies.iso_usage(conn)
    except VmDeployError as e:  # the VM is already deleted: keep the copies rather than guess
        warn(f"{e.message} {kept}; `vmdeploy images prune` can delete unused copies later.")
        return
    unused = [(dc, pth) for dc, pth in pairs if not usage.of(pth)]
    for pth in sorted({pth for _dc, pth in pairs if usage.of(pth)}):
        console.print(f"[dim]Kept {esc(pth)}: still used by {esc(', '.join(usage.of(pth)))}.[/]")
    if not unused:
        return
    if usage.doubt:
        if delete_iso is not False:
            warn(f"{kept}: {usage.doubt}. `vmdeploy images prune` can delete unused copies later.")
        return
    in_several = {pth for pth, n in Counter(pth for _dc, pth in pairs).items() if n > 1}

    def named(dc, pth):  # the same path in two datacenters: say which copy is meant
        return f"{pth} in datacenter {dc}" if dc and pth in in_several else pth

    inv = discover(conn)
    for dc, pth in unused:
        if why := isocopies.shared_doubt(conn, inv, pth, dc):
            console.print(f"[dim]Kept {esc(named(dc, pth))}: {esc(why)}.[/]")
            continue
        if delete_iso is None:
            remove = p.confirm(f"Also delete the ISO copy {named(dc, pth)}? No other VM uses it; keeping it makes the "
                               "next deployment to this datastore faster.", default=False, assume=False,
                               field_name="--delete-iso")
        else:
            remove = delete_iso
        if not remove:
            console.print(f"[dim]Kept {esc(named(dc, pth))} (`vmdeploy images prune` lists and deletes unused copies "
                          "later).[/]")
            continue
        try:
            isocopies.delete_unused(conn, inv, pth, dc)
            p.record("Deleted ISO copy", named(dc, pth))
        except isocopies.StillNeeded as e:  # e.g. attached to a VM while the question was open
            warn(e.message)


# ------------------------------------------------------------------------------------------------ images
@images_app.command("list")
def images_list() -> None:
    """Show local images, cached downloads and presets."""
    _run(_list_images)


def _list_images() -> None:
    from .images import cache_entries, list_local_images, load_presets
    from .paths import images_dir

    # The folder is printed on its own line: as a table title a long path wraps a few characters per line.
    local = list_local_images()
    console.print(f"[bold]Local images[/] for --local / --pick-local, in: {esc(str(images_dir()))}", highlight=False)
    if local:
        t = Table("File", "Size")
        for f in local:
            t.add_row(esc(f.name), f"{f.stat().st_size / 2**30:.2f} GB")
        console.print(t)
    else:
        console.print("  (none yet: copy .ova, .ovf or .iso files into that folder)")
    t2 = Table("File", "Size", "SHA-256", "Source", title="Download cache")
    for f, meta in cache_entries():
        sha = meta.get("sha256")
        t2.add_row(esc(f.name), f"{f.stat().st_size / 2**30:.2f} GB", esc(f"{str(sha)[:16]}..." if sha else "unknown"),
                   esc(str(meta.get("url") or "")))
    console.print(t2)
    t3 = Table("Preset", "Description", title="Presets (--preset)")
    for n, pr in load_presets().items():
        t3.add_row(n, pr.description)
    console.print(t3)


@images_app.command("pull")
def images_pull(preset: Annotated[str | None, typer.Option(help="Preset to download.")] = None,
                url: Annotated[str | None, typer.Option(help="URL to download.")] = None,
                sha256: Annotated[str | None, typer.Option(help="Expected SHA-256 of the image.")] = None,
                refresh: Annotated[bool, typer.Option("--refresh", help="Download it again, even if a copy is in the "
                                                      "cache.")] = False) -> None:
    """Download and verify an image into the cache without deploying it."""
    from rich.progress import BarColumn, Progress, TextColumn

    from .images import resolve
    from .transfer import check_sha256
    from .ui import SizeColumn, SpeedColumn

    def body():
        if bool(preset) == bool(url):
            raise ConfigError("Give exactly one of --preset or --url.")
        sha = check_sha256(sha256)
        with Progress(TextColumn("{task.description}"), BarColumn(), SizeColumn(), SpeedColumn(),
                      console=console) as prog:
            def factory(desc, total):
                tid = prog.add_task(esc(desc), total=total)
                return lambda n: prog.advance(tid, n)
            img = resolve("preset" if preset else "url", preset or url, sha256=sha, prompter=Prompter(False),
                          progress_factory=factory, refresh=refresh)
        console.print(f"[green]Ready:[/] {esc(str(img.path))}\n  {esc(img.integrity)}")
        for w in img.warnings:
            warn(w)
    _run(body)


@images_app.command("prune")
def images_prune(profile: ProfileOpt = None, yes: YesOpt = False, trust_fingerprint: FingerprintOpt = None,
                 delete_unused: Annotated[bool, typer.Option(
                     "--delete-unused", help="With --yes: delete every copy no VM uses (without --yes you choose).")]
                 = False) -> None:
    """List the ISO copies vmdeploy left on datastores (vmdeploy-iso/), which VMs use them, and delete unused ones."""
    from . import isocopies, isolib
    from .inventory import discover
    from .units import human_size

    def body():
        if delete_unused:  # without it this only lists them
            _needs_yes(yes, "Deleting the unused ISO copies")
        conn, p = _connect(profile, yes, trust_fingerprint)
        with conn:
            inv = discover(conn)
            skipped: list[str] = []
            with console.status("Looking for vmdeploy-iso/ folders on all datastores..."):
                found = isocopies.copies(inv, skipped)
                usage = isocopies.iso_usage(conn)
                empty = isocopies.empty_folders(inv)
            if skipped:
                console.print(f"[yellow]Not searched ({len(skipped)} datastore(s) this account may not browse): "
                              f"{esc(', '.join(sorted(skipped)))}.[/]")
            if empty:
                console.print("Empty vmdeploy-iso/ folder(s): "
                              + esc(", ".join(f"[{name}] vmdeploy-iso" for _dc, name, _o in empty)))
                if p.confirm("Delete the empty folder(s)? (nothing is in them)", default=True,
                             assume=delete_unused, field_name="--delete-unused"):
                    for dc, name, obj in empty:
                        if isocopies.delete_empty_folder(conn, dc, name, obj):
                            p.record("Deleted empty folder", f"[{name}] vmdeploy-iso")
            if not found:
                console.print("No ISO copies found in vmdeploy-iso/ folders.")
                return
            t = Table("Where", "ISO copy", "Size", "Used by")
            unused = []
            several = len(inv.datacenters) > 1  # datastore names repeat across datacenters: say which one
            doubts: dict[str, None] = {}  # each reason once, in the order found
            for iso in found:
                who = usage.of(iso.full)
                doubt = "" if who else usage.doubt or isocopies.shared_doubt(conn, inv, iso.full,
                                                                             iso.datacenter or None)
                if doubt:
                    doubts[doubt] = None
                elif not who:
                    unused.append(iso)
                where = iso.label().split(" › ", 1)[0]
                t.add_row(esc(f"{iso.datacenter}: {where}" if several else where), esc(iso.full),
                          human_size(iso.size), esc(", ".join(who)) if who else
                          "[yellow]not found out[/]" if doubt else "[green]no VM[/]")
            console.print(t)
            console.print("[dim]Copies are kept so later deployments to that datastore need no upload or copy. Copies "
                          "in use by a VM cannot be deleted here. A VM of another vCenter Server that shares the "
                          "datastore is not seen.[/]")
            if any(isolib.is_upload(i.path) for i in found):
                console.print("[dim]A name with '.vmdeploy-upload-' in it: that ISO is being uploaded right now, its upload "
                              "broke off, or it could not be given its own name. Keep it while somebody deploys an ISO "
                              "to that datastore.[/]")
            for doubt in doubts:
                warn(f"A copy marked 'not found out' is kept: {doubt}.")
            if not unused:
                if doubts and delete_unused:
                    raise DeploymentError("Nothing was deleted: whether a VM uses the copies could not be found out "
                                          "(see above).")
                console.print("Nothing to delete." if doubts else "Every copy is in use; nothing to delete.")
                return
            if not p.interactive:
                picked = list(range(len(unused))) if delete_unused else []
                if not delete_unused:
                    console.print(f"{len(unused)} unused copy(ies). Run again with --delete-unused to delete them.")
            else:
                picked = p.checkbox("Which unused copies should be deleted? (space to tick, Enter to continue)",
                                    [((f"{i.datacenter}: " if several else "")
                                      + f"{i.full}  ({human_size(i.size)})", n) for n, i in enumerate(unused)],
                                    minimum=0)
            if picked and p.confirm(f"Delete {len(picked)} ISO copy(ies)? The original images are not affected.",
                                    default=False, assume=True):
                usage = isocopies.iso_usage(conn)  # again: the list may have been open for a long time
                if usage.doubt:
                    raise DeploymentError(f"Nothing was deleted: {usage.doubt}.")
                for n in picked:
                    iso = unused[n]
                    try:
                        isocopies.delete_unused(conn, inv, iso.full, iso.datacenter or None, usage)
                        p.record("Deleted ISO copy", iso.full)
                    except isocopies.StillNeeded as e:
                        warn(e.message)
            elif not picked:
                console.print("Nothing deleted.")
    _run(body)


@images_app.command("clear-cache")
def images_clear() -> None:
    """Delete downloaded images and OVA/OVF copies read from datastores from this computer's cache."""
    def body():
        from .images import cache_entries, clear_cache

        n, size = clear_cache()
        console.print(f"Removed {n} cached image(s), {size / 2**30:.1f} GB freed.")
        if left := [f.name for f, _meta in cache_entries()]:
            raise ConfigError(f"Could not delete {', '.join(left)}.",
                              hint="Another run may be using it. Try again when that has ended.")
    _run(body)


# ------------------------------------------------------------------------------------------------ logs
def _results_files(values: list[Path]) -> list[Path]:
    """Results files from the command line, with `latest` and bare file names looked up in the log folder; says
    which file `latest` picked, since its name is not in front of the user."""
    from .logfiles import LATEST, results_file

    out = []
    for v in values:
        f = results_file(v)
        if not f.is_file():  # refused here, before signing in
            raise ConfigError(f"No results file {v}.", hint="`vmdeploy logs` lists the batch results files: give a "
                                                            "path, a file name from the log folder, or `latest`.")
        if str(v).lower() == LATEST and f != v:
            console.print(Text("Newest results file: ", style="dim") + Text(str(f)), soft_wrap=True)
        out.append(f)
    return out


@app.command()
def logs(folder: Annotated[str | None, typer.Option(
             "--folder", metavar="PATH|default",
             help="Keep logs and batch results files in this folder from now on, e.g. a synced (OneDrive) or "
                  "network folder that outlasts a logoff and is reachable from other computers, and that only "
                  "you can write to. `default` goes back to the standard folder.")] = None,
         count: Annotated[int, typer.Option("--count", "-n", min=1, help="How many of each to list.")] = 10) -> None:
    """Show where logs and batch results files are kept and list the recent ones, or choose the folder."""
    def body():
        if folder is not None:
            _set_log_folder(folder)
        else:
            _show_logs(count)
    _run(body)


def _set_log_folder(value: str) -> None:
    import tempfile

    from . import paths
    from .logfiles import inside_git_repository

    old = paths.log_dir()
    settings = paths.read_settings()
    if value.strip().lower() == "default":
        settings.pop("log_folder", None)
        paths.write_settings(settings)
        new = paths.default_log_dir()
        console.print(Text("Logs and batch results files go to the standard folder again: ") + Text(str(new)),
                      soft_wrap=True)
    else:
        new = Path(value).expanduser().absolute()
        try:
            new.mkdir(parents=True, exist_ok=True)
            # A new file with a name of its own, created exclusively: a file or link already in the folder (one
            # others can write to) is never opened, so nothing it points to is written to.
            fd, probe = tempfile.mkstemp(prefix=".vmdeploy-write-test-", dir=new)
            os.close(fd)
            os.unlink(probe)
        except OSError as e:
            raise ConfigError(f"Cannot use {new} for logs: {e.strerror or e}.",
                              hint="Choose a folder you can create files in.") from None
        settings["log_folder"] = str(new)
        paths.write_settings(settings)
        console.print(Text("From now on, logs and batch results files go to: ") + Text(str(new), style="bold"),
                      soft_wrap=True)
        console.print(Text("Keep it a folder only you can write to: a results file in it decides what "
                           "`deploy --retry-failed` deploys and what `destroy --batch` deletes.", style="dim"),
                      soft_wrap=True)
        repo = inside_git_repository(new)
        if repo:
            warn(f"This folder is inside a Git repository ({repo}). Logs and results files name your vCenter, "
                 "hosts, VMs and addresses (never passwords): make sure Git ignores the folder (.gitignore), so "
                 "they are never committed or published.")
    if os.environ.get("VMDEPLOY_LOG_DIR"):
        warn(f"VMDEPLOY_LOG_DIR is set ({os.environ['VMDEPLOY_LOG_DIR']}) and comes first: remove it to use "
             "this folder.")
    try:
        moved_away = old.resolve() != new.resolve() and any(old.iterdir())
    except OSError:
        moved_away = False
    if moved_away:
        console.print(Text(f"Files already in {old} stay there; copy them over to see them in `vmdeploy logs`.",
                           style="dim"), soft_wrap=True)
    console.print("[dim]This setting is kept on this computer, for your user: set it once on each computer.[/]")


def _show_logs(count: int) -> None:
    from . import isolib, paths
    from .logfiles import batch_files, log_files, read_batch, stamp_of

    folder = paths.log_dir()
    source = {"env": "set by VMDEPLOY_LOG_DIR", "setting": "chosen with vmdeploy logs --folder",
              "default": "the standard folder"}[paths.log_dir_source()]
    console.print(Text("Log folder: ", style="bold") + Text(str(folder)) + Text(f"  ({source})", style="dim"),
                  soft_wrap=True)

    batches = batch_files()
    if batches:
        t = Table(title=f"Batch results, newest first ({min(count, len(batches))} of {len(batches)})",
                  title_justify="left", title_style="bold")
        for col in ("Started", "Datacenter", "Image", "Deployed", "File"):
            t.add_column(col, overflow="fold")
        for f in batches[:count]:
            b = read_batch(f)
            when = b.started.strftime("%Y-%m-%d %H:%M") if b.started else "?"
            if not b.readable:
                t.add_row(when, "", "", "[red]cannot be read[/]", esc(f.name))
                continue
            style = "yellow" if b.deployed or not b.finished else "red"
            if b.deployed == b.total and b.finished:
                style = "green"
            result = f"{b.deployed} of {b.total}" + (f" ({b.problems} with problems)" if b.problems else "") + (
                "" if b.finished else " (running, or stopped before its end)")
            # a local or datastore image by its file name: its full path made the table too wide to read
            t.add_row(when, esc(b.datacenter), esc(isolib.file_name(b.image) if b.image else ""),
                      f"[{style}]{result}[/]", esc(f.name))
        console.print(t)
    else:
        console.print("No batch results files yet.")

    current = current_log_file()
    logfiles = [f for f in log_files() if f != current]  # not this command's own, just started
    if logfiles:
        t = Table(title=f"Log files, newest first ({min(count, len(logfiles))} of {len(logfiles)})",
                  title_justify="left", title_style="bold")
        for col in ("Date", "File", "Size"):
            t.add_column(col, overflow="fold")
        for f in logfiles[:count]:
            when = stamp_of(f)
            try:
                size = f"{max(1, round(f.stat().st_size / 1024))} KB"
            except OSError:
                size = "?"
            t.add_row(when.strftime("%Y-%m-%d %H:%M:%S") if when else "?", esc(f.name), size)
        console.print(t)

    if batches:
        console.print("[dim]Use a results file by its name or `latest`, e.g. vmdeploy destroy --batch latest, "
                      "or vmdeploy deploy --retry-failed latest.[/]")
    if paths.log_dir_source() == "default":
        console.print("[dim]To keep them somewhere that outlasts a logoff or is reachable from other computers: "
                      "vmdeploy logs --folder PATH[/]")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
