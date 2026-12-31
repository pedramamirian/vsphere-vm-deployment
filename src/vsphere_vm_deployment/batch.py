"""Batch deployment: one image, the same settings, many targets, built in parallel (`vmdeploy deploy --batch`).

The plan is made once, with the same questions as for one VM plus the batch's own (targets, names, hostnames,
addresses), then checked per VM and reviewed as a whole. Nothing changes in vCenter/ESXi before that review is
confirmed. Each VM is then built by its own builder, over its own session, with no questions: a failure stays with
its VM. See docs/design/batch-deployment.md; the rules that need no vCenter are in batchplan.py.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import fnmatch
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from pyVmomi import vim
from rich.live import Live
from rich.markup import escape as esc
from rich.table import Table
from rich.text import Text

from . import __version__, compat, isolib, localstate, netcheck, results, vmnotes
from . import ovf as ovflib
from .batchplan import (
    BUILDING,
    DEPLOYED,
    FAILED,
    HOSTNAME_KEYS,
    LEFT_BEHIND,
    NAME_KEYS,
    NOT_STARTED,
    PARTLY_EXIT_CODE,
    PROBLEM,
    SKIPPED,
    UNRESOLVED,
    SpaceUse,
    Spot,
    address_list,
    check_parallel,
    check_pattern,
    distribute,
    exit_code,
    expand,
    fit_datastores,
    hostname_label,
    pool_addresses,
    range_problem,
    recovery,
    retry_names,
    safe_vm_name,
    short_host,
    tally_by_host,
)
from .connection import bound_to, clone_session, ensure_session, keep_alive
from .deploy import (
    STEPS,
    Deployment,
    DeployOptions,
    Plan,
    image_name_hint,
    next_free_vm_name,
    privilege_targets,
    suggest_vm_name,
)
from .errors import ConfigError, DeploymentError, UserAborted, VmDeployError
from .inventory import (
    IDENTITY_PROPS,
    ClusterInfo,
    DatastoreInfo,
    ExistingVM,
    GiB,
    HostInfo,
    changed_since_read,
    collect,
    existing_vm,
    existing_vms,
    freed_by_deleting,
    server_uuid,
    vm_properties,
    vm_to_replace,
)
from .logfiles import later_retries
from .logsetup import current_log_file, register_secret, safe_url, scrub, set_log_label
from .manifest import BatchAddresses, BatchSpec, GuestNetwork, Provisioning
from .ovf import OvfPackage
from .paths import default_log_dir, ensure, log_dir, log_dir_problem
from .privileges import UNREAD, none_exposed, replace_problems
from .privileges import check as check_privileges
from .tasks import fault_message
from .ui import DeploymentView, Prompter, console, duration, plain, saved_answers, warn
from .units import human_size

log = logging.getLogger(__name__)

PLAN_STEPS = [s for s in STEPS if s[0] in ("connect", "discover", "image", "inspect", "configure", "preflight", "plan")]
STAGE_STEPS = [("upload_iso", "Place the ISO on a datastore", 5), ("copies", "Copy it to the other datastores", 3)]
REVIEW_FULL_LIST = 40  # more VMs than this: the review lists them per host (problems are always listed in full)
# Threads per build slot: the extra ones are VMs that are built and only wait for their guest's address (each with
# its own vCenter session, polled every few seconds).
WAITING_PER_BUILD = 4
KEEP_ALIVE_S = 300  # servers end a session that is idle for 30 minutes (their default; it can be set shorter)


@dataclass
class BatchOptions:
    """Command-line settings that override the manifest's `batch:` section."""
    parallel: int | None = None
    parallel_uploads: int | None = None
    per_host: int | None = None
    stop_on_failure: bool = False
    keep_failed: bool = False
    retry_file: Path | None = None
    manifest_path: str | None = None
    manifest_sha256: str | None = None  # of what was read from it


@dataclass
class Target:
    """Where some of the batch's VMs go: a host, or a DRS cluster (host None), with its resource pool and
    datastore."""
    label: str
    host: HostInfo | None
    cluster: ClusterInfo | None
    pool: object
    pool_path: str
    entry: int | None = None  # its batch.targets[] entry (for messages); None when picked interactively
    datastore: DatastoreInfo | None = None
    datastore_spec: str | None = None
    count: int | None = None
    ovf: dict[str, str] = field(default_factory=dict)
    problem: str | None = None  # e.g. the host is in maintenance mode: its VMs are skipped
    compat_key: str | None = None

    @property
    def drs(self) -> bool:
        return self.host is None

    def hosts(self, dc) -> set[str]:
        if self.host:
            return {self.host.name}
        return {n for n in self.cluster.hosts if n in dc.hosts and dc.hosts[n].usable}

    @property
    def key(self) -> str:
        """Where the per-host limit applies: the host, or the whole DRS cluster."""
        return self.host.name if self.host else f"cluster {self.cluster.name}"

    @property
    def where(self) -> str:
        return self.host.name if self.host else f"{self.cluster.name} (DRS)"


@dataclass(eq=False)  # each VM is itself (used as a key, e.g. by the space check)
class Slot:
    """One VM of the batch, from planning to its result."""
    n: int
    i: int
    target: Target
    name: str = ""
    pattern_name: str = ""  # the name before a clash was resolved (what --retry-failed matches)
    hostname: str | None = None
    address: str | None = None
    address_problem: str | None = None  # a range with no free address left for it: a check failure at the review
    plan: Plan | None = None
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    clash: bool = False
    replace_vm: ExistingVM | None = None
    left: list[str] = field(default_factory=list)  # VMs that other runs left for it, by name: somebody has to look at them first
    unresolved: bool = False  # what became of one of them is not known
    status: str = "ready"  # ready, building, then deployed | problem | failed | skipped | not-started
    step: str | None = None
    error: str | None = None
    hint: str | None = None
    kept: bool = False
    created: bool = False  # a VM was created before it failed (and was then deleted, unless kept)
    cleanup_failed: bool = False  # deleting that half-built VM failed: it is still there (destroy --batch lists it)
    unconfirmed: bool = False  # interrupted while it was created, and the server could not say whether it exists; or its
    #   build ended without a result
    folder_left: dict | None = None  # its folder on the datastore, unless that is known to be gone (Deployment.folder_left)
    vm_id: str | None = None  # its ID and instance UUID, from the moment it exists: what destroy --batch goes by
    vm_uuid: str | None = None
    replaced: str | None = None  # the VM it replaces: "deleted", or "unfinished" (its deletion stopped part-way)
    result: dict | None = None
    row: RowView | None = None


# ================================================================================================ the plan
class BatchDeployment(Deployment):
    def __init__(self, opts: DeployOptions, bopts: BatchOptions):
        super().__init__(opts, steps=PLAN_STEPS)
        self.view.title = f"vsphere-vm-deployment {__version__}: batch"
        self.b: BatchSpec = opts.manifest.batch or BatchSpec()
        self.batch_spec = self.b
        self.bo = bopts
        self.keep_failed = bopts.keep_failed or self.b.keep_failed
        self.stop_on_failure = bopts.stop_on_failure or self.b.on_failure == "stop"
        self.n_vms = bopts.parallel or self.b.parallel.vms
        self.n_uploads = bopts.parallel_uploads or self.b.parallel.uploads
        self.n_per_host = bopts.per_host or self.b.parallel.per_host
        self.name_conflict = "replace" if opts.replace else self.b.name_conflict
        self.retry: set[str] | None = None
        self.retry_doc: dict | None = None
        self.retry_runs: list[tuple[Path, dict]] = []  # the file that is retried and the runs it retried, newest first
        self.retry_gone: str | None = None  # the earlier run's file that is not there any more
        self.retry_notes: list[str] = []  # for the review
        self.half_built: dict[str, str] = {}  # pattern name -> name of the VMs that run may have left incomplete
        self.other_retries: list[tuple[Path, dict]] = []  # retries of those that the file that is retried does not know of
        self.known_runs: list[dict] = []  # what the files of all of them say
        self.unknown_run: str | None = None  # why there can be an earlier run that is not in retry_runs
        if bopts.retry_file:
            self.retry_runs, self.retry_gone = results.with_earlier(Path(bopts.retry_file))
            doc = self.retry_runs[0][1]
            self.retry = retry_names(doc)
            if not self.retry:
                raise ConfigError(f"{bopts.retry_file} lists no failed, skipped or not-started VMs: nothing to retry.")
            self.retry_doc = doc
            self.half_built = {r.get("pattern_name") or r["name"]: r["name"] for r in doc["vms"]
                               if r["status"] == BUILDING or r.get("unconfirmed") or r.get("cleanup_failed")}
            self.other_retries = later_retries(self.retry_runs)
            self.known_runs = [doc for _f, doc in self.retry_runs + self.other_retries]
            self.unknown_run = results.unknown_run(self.retry_runs, self.retry_gone)
            answers = doc.get("answers")
            if isinstance(answers, dict) and answers:
                # each question is answered as in the first run while that answer still fits; "Change my answers"
                # at the review asks them all again
                self.p.replay = answers
                console.print(Text(f"Retrying {len(self.retry)} VM(s) of {Path(bopts.retry_file).name} with the "
                                   "same answers as that run (Change my answers at the review to change any).",
                                   style="dim"), soft_wrap=True)
            elif not opts.manifest.batch:
                console.print(Text(f"{Path(bopts.retry_file).name} has no saved answers (written by an older "
                                   "version): answer the questions the same way as that run.", style="yellow"),
                              soft_wrap=True)
        self.targets: list[Target] = []
        self.slots: list[Slot] = []
        self.batch_warnings: list[str] = []
        self.compats: dict[str, compat.Compat] = {}
        self.hostname_pattern: str | None = "{name}"
        self.addresses: BatchAddresses | None = None
        self._ip_uses: list | None = None  # addresses in use, read once per pass when a range is handed out
        self.stop_new = threading.Event()
        self.cancel = threading.Event()
        self.interrupted = False  # Ctrl+C was pressed once
        # The signed-in session is shared: one builder at a time asks it for a clone ticket.
        self.clone_lock = threading.Lock()
        self.server_id: str | None = None  # which server the VMs are on (for the results file)
        self.started = datetime.now()
        # in the results file and in each VM's Notes: `destroy --batch` deletes only VMs whose Notes name the file's batch
        self.batch_id = str(uuid.uuid4())
        self.manifest_sha256 = bopts.manifest_sha256
        self.file = ResultsFile(f"batch-{self.started:%Y%m%d-%H%M%S}")
        self.build_t0: float | None = None  # when the confirmed batch started changing things (ISO staging, builds)

    # ------------------------------------------------------------------------------------- entry point
    def run(self) -> dict:
        self.p.require_consent("Deploying a batch")  # before signing in and downloading anything
        if self.retry_doc is not None:
            confirm_ended(self.p, *self.retry_runs[0])
        try:
            with self.view:
                try:
                    inv = self._prepare()
                    self._plan_and_review(inv)
                except (VmDeployError, KeyboardInterrupt) as e:
                    self.view.fail_running(getattr(e, "message", "cancelled") if not isinstance(e, KeyboardInterrupt)
                                           else "cancelled")
                    raise
                except Exception:
                    self.view.fail_running("unexpected error (see log)")
                    raise
            ready = [s for s in self.slots if s.status == "ready"]
            # the review may have been open longer than vCenter's idle timeout: an interactive run asks for the
            # password again (whoever is at the keyboard must know it); a --yes run signs in again by itself
            if ready and ensure_session(self.conn, self.p) and not self.p.interactive:
                console.print(Text(f"The session had expired while the review was open: signed in again as "
                                   f"{self.conn.user}.", style="dim"))
            self.server_id = server_uuid(self.conn)
            self.build_t0 = time.monotonic()
            if ready:
                self._start_results()
            try:
                if ready and self.image.is_iso:
                    self._stage_isos(ready)
                self._execute()
            except BaseException:
                self.save_progress()  # what is known by now; the file keeps saying that the batch did not finish
                raise
            return self._finish()
        finally:
            if self.pkg:
                self.pkg.close()
            if self.conn:
                self.conn.close()

    def _start_results(self) -> None:
        """The results file, before anything is changed. From here on it is saved again whenever a VM starts, exists or
        ends, so that a run that is killed leaves a record of what it had made (as far as it had got to know)."""
        path = self.save_progress()
        if path:
            console.print(Text(f"Results are saved while the batch runs: {path}", style="dim"), soft_wrap=True)
        else:
            console.print("[yellow]! The results file cannot be written now (the log says why). If this batch is "
                          "stopped, nothing says which VMs it made: look for them with `vmdeploy list`.[/]")

    def save_progress(self) -> Path | None:
        """Never fails a build: a file that cannot be written is said in the log, and tried again."""
        try:
            return self.file.write(self._results)
        except Exception as e:  # noqa: BLE001
            log.warning("could not save the batch's progress: %s", e)
            return None

    def _check_server(self) -> None:
        """A retry goes to the server of the run it retries. Its names, answers and addresses mean something else on
        another one, and `destroy --batch` could not take both runs."""
        if self.retry_doc is None:
            return
        name, where = self.retry_runs[0][0].name, self.conn.profile.endpoint
        theirs = results.server_of(self.retry_doc) or next(
            (s for r in self.retry_doc["vms"] if (s := results.server_of(self.retry_doc, r))), None)
        here = server_uuid(self.conn)
        if theirs and here and theirs != here.lower():
            raise ConfigError(f"{name}: that batch was deployed to another server than {where}. Nothing was changed.",
                              hint="Sign in to that server with -p PROFILE, or deploy here without --retry-failed.")
        if theirs and here:
            return
        what = (f"{name} does not say which server that batch was deployed to" if not theirs else
                f"Which server {where} is could not be read, so whether {name} belongs to it is not known")
        if not self.p.interactive:
            raise ConfigError(what + ". Nothing was changed.", hint="Run it without --yes to check and confirm it, or "
                                                                    "deploy without --retry-failed.")
        self.retry_notes.append(f"{what}. Make sure that it is this one.")

    def _check_retry_image(self) -> None:
        """A retry deploys the image the first run deployed: a preset such as ubuntu-lts may have a newer build by
        now, and a file may have been replaced. Interactive: said in the review. --yes: refused."""
        if self.retry_doc is None:
            return
        first = self.retry_doc.get("image_sha256")
        now = getattr(self.image, "sha256", None)
        if first and now and first.lower() == now.lower():
            return
        if not first or not now:
            what = (f"Whether {self.image.display} is still the image the first run deployed "
                    f"({self.retry_doc.get('image') or '?'}) is not known: the SHA-256 of one of them is not")
            if first and not self.p.interactive:  # it was known then, so this is another source
                raise ConfigError(what + ".", hint="Use the same image source, or deploy without --retry-failed.")
            self.batch_warnings.append(what + ".")
            return
        what = (f"The image is not the one the first run deployed ({self.retry_doc.get('image') or '?'}, SHA-256 "
                f"{first[:12]}…; now {self.image.display}, {now[:12]}…): the retried VMs would differ from the others")
        if not self.p.interactive:
            same = (f"A preset always gives the newest build: give the first run's build with --url or --local, and "
                    f"--sha256 {first}" if self.image.source_kind == "preset" else
                    f"Use the same image (e.g. --sha256 {first} with the same source)")
            raise ConfigError(what + ".", hint=same + ", or deploy without --retry-failed.")
        self.batch_warnings.append(what + ".")

    def _earlier_image_sha256(self) -> str | None:
        return (self.retry_doc or {}).get("image_sha256")

    def _note_retry_differences(self) -> None:
        """What is not as in the run that is retried, for the review."""
        doc = self.retry_doc
        if doc is None:
            return
        self.batch_warnings += self.retry_notes
        then = (doc.get("manifest_sha256") or "").lower()
        if doc.get("manifest") and self.manifest_sha256 and not then:
            self.batch_warnings.append("Whether the manifest is still as that run used it is not known (its results file has "
                                       "no SHA-256 of it): its settings now apply to the retried VMs.")
        if then and self.manifest_sha256 and then != self.manifest_sha256:
            self.batch_warnings.append("The manifest is not the one that run used (changed since, or another file): its "
                                       "settings now apply to the retried VMs.")
        if doc.get("datacenter") and doc["datacenter"] != self.plan.dc.name:
            self.batch_warnings.append(f"That run deployed to datacenter {doc['datacenter']}, this one deploys to "
                                       f"{self.plan.dc.name}.")

    def _plan_and_review(self, inv) -> None:
        v = self.view
        while True:
            self._renew_session()  # the image may have taken longer than the server keeps an idle session
            v.start("configure")
            self.plan = self._configure(inv)
            self._check_retry_image()
            self._note_retry_differences()
            v.done("configure", f"{len(self.slots)} VM(s) on {len(self.targets)} target(s)")
            self._renew_session()
            v.start("preflight")
            self._preflight()
            blocked = sum(1 for s in self.slots if s.blockers)
            warned = bool(self.batch_warnings) or any(s.warnings for s in self.slots)
            if blocked:
                v.done("preflight", f"{blocked} of {len(self.slots)} VM(s) cannot be deployed", status="warn")
            else:
                v.done("preflight", "all checks passed" if not warned else "passed, with warnings",
                       status="warn" if warned else "done")
            v.start("plan")
            if self._review_plan():
                break
            v.reset("configure", "preflight", "plan")
            self.p.start_revision()
        v.done("plan", "confirmed")

    # ------------------------------------------------------------------------------------- questions
    def _configure(self, inv) -> Plan:
        p = self.p
        self.batch_warnings, self.compats = [], {}  # "Change my answers" starts again from here
        dcs = list(inv.datacenters.values())
        with p.section("Placement"):
            dc, by_iso = self._choose_datacenter(dcs)
            plan = Plan(dc=dc)
            p.record("Datacenter", dc.name + (" (where the chosen ISO is)" if by_iso else ""))
            plan.folder_path, plan.folder = self._ask_folder(dc)
            self.targets = self._ask_targets(dc)
            mode, count = self._ask_distribution()
        first = self.targets[0]  # questions that need one compute resource (e.g. guest OS list) ask it here
        plan.host, plan.cluster, plan.pool, plan.pool_path = first.host, first.cluster, first.pool, first.pool_path
        plan.batch_hosts = set().union(*(t.hosts(dc) for t in self.targets))

        if self.image.is_iso:
            with p.section("Guest operating system"):
                self._ask_guest_os(plan)
        with p.section("Sizing"):
            self._ask_sizing(plan)
        spots = [Spot(t.key, self._free_mb(t, dc), t.count) for t in self.targets]
        self.assignment = distribute(spots, mode, count, plan.memory_mb or 0)
        how = ""
        if mode == "total":
            how = " (spread by free memory)"
            if self.retry_runs:
                if planned := self._planned_assignment():
                    self.assignment, how = planned, " (placed as in the first run)"
                else:
                    self.batch_warnings.append("Where the first run put each VM is not known for all of this batch's VMs, "
                                               "so they are spread again by the hosts' free memory now: a retried VM can "
                                               "go to another host, and get another name if it has the host's in it.")
        p.record("VMs", f"{len(self.assignment)} on {len(self.targets)} target(s){how}")
        with p.section("VM names"):
            pattern = self._ask_names()
        with p.section("Storage"):
            self._ask_target_datastores(dc)
            plan.datastore = first.datastore
            if all(t.datastore.is_vsan for t in self.targets):
                plan.provisioning = Provisioning.THIN
                p.record("Disks", "thin (vSAN: the datastore's default storage policy is applied)")
            else:
                plan.provisioning = self._ask_provisioning()
                p.record("Disks", f"{plan.provisioning.value} provisioning")
            plan.extra_disks = [(size, prov or plan.provisioning) for size, prov in plan.extra_disks]
        with p.section("Networking"):
            self._ask_networks(plan)
        if self.image.is_iso:
            with p.section("Virtual hardware"):
                self._ask_iso_hardware(plan)
        else:
            with p.section("Virtual hardware"):
                self._ask_compat(plan)
                plan.nested_hv = self._ask_nested(plan)
            self._ask_guest(plan)
            self._ask_ovf_options(plan)
            self._check_target_properties()
        self._finish_configure(plan)
        with p.section("Per-VM settings"):
            self._ask_per_vm(plan)
        self.slots = self._make_slots(plan, pattern)
        return plan

    def _check_target_properties(self) -> None:
        """The targets' own OVF properties, checked like the shared ones; the values are checked for each VM."""
        known = {pr.key: pr for pr in self.pkg.info.properties}
        for t in self.targets:
            if unknown := sorted(set(t.ovf) - set(known)):
                raise ConfigError(f"batch.targets[{t.entry}].ovf.properties has keys the image does not define: "
                                  f"{', '.join(unknown)}",
                                  hint=f"Image properties: {', '.join(sorted(known)) or '(none)'}")

    def _planned_assignment(self) -> list[tuple[int, int]] | None:
        """A total number of VMs is spread by the hosts' free memory, which is another one by the time of a retry: its
        VMs go where the first run put them, so that they keep their hosts and names. From the results files; None when
        these do not say it for every VM, or not for the same number of VMs or the targets of now."""
        rows = {r["n"]: r.get("host") for _f, doc in self.retry_runs for r in doc["vms"] if isinstance(r.get("n"), int)}
        spot = {t.where: k for k, t in enumerate(self.targets)}
        numbers = range(self.b.start, self.b.start + len(self.assignment))
        if sorted(rows) != list(numbers) or not set(rows.values()) <= set(spot):
            return None
        on: dict[int, int] = {}
        out = []
        for n in numbers:
            k = spot[rows[n]]
            on[k] = on.get(k, 0) + 1
            out.append((k, on[k]))
        return out

    def _ask_targets(self, dc) -> list[Target]:
        """The manifest's batch.targets, or a checklist of hosts and clusters."""
        targets = self._manifest_targets(dc) if self.b.targets else self._pick_targets(dc)
        seen: dict[str, int] = {}
        for k, t in enumerate(targets):
            if t.key in seen:
                raise ConfigError(f"{t.where} is chosen twice in the batch's targets.",
                                  hint="Name each host or DRS cluster once (use count for more VMs on it).")
            seen[t.key] = k
        if not targets:
            raise ConfigError("The batch has no targets.", hint="Choose at least one host or cluster.")
        usable = [t for t in targets if not t.problem]
        self.p.record("Targets", ", ".join(t.where + (f" [{t.problem}]" if t.problem else "") for t in targets)
                      if len(targets) <= 8 else f"{len(usable)} usable of {len(targets)} chosen")
        return targets

    def _host_target(self, dc, h: HostInfo, entry: int | None, spec=None) -> Target:
        if h.cluster:
            c = dc.clusters[h.cluster]
            root, root_name = c.resource_pool, c.name
        else:
            c = None
            root = dc.standalone_pools.get(h.name)
            root_name = next((k for k, v in dc.resource_pools.items() if "/" not in k and root is not None
                              and v._moId == root._moId), h.name)
        t = Target(label=h.name, host=h, cluster=c, pool=root, pool_path=root_name, entry=entry)
        self._apply_spec(dc, t, spec)
        if not h.usable:
            t.problem = f"host {h.name} is " + ("in maintenance mode" if h.maintenance else h.connection_state)
        return t

    def _cluster_target(self, dc, c: ClusterInfo, entry: int | None, spec=None) -> Target:
        t = Target(label=f"{c.name} (DRS)", host=None, cluster=c, pool=c.resource_pool, pool_path=c.name, entry=entry)
        self._apply_spec(dc, t, spec)
        if not t.hosts(dc):
            t.problem = f"cluster {c.name} has no usable host"
        return t

    def _apply_spec(self, dc, t: Target, spec) -> None:
        """A manifest entry's own datastore, count, OVF properties and resource pool (or the shared pool)."""
        selects = bool(spec and (spec.host or spec.cluster or spec.folder or spec.hosts_matching))
        pool_only = bool(spec and spec.resource_pool and not selects)  # _pool_target sets that pool itself
        want_pool = None if pool_only else ((spec.resource_pool if spec else None) or self.m.placement.resource_pool)
        if want_pool:
            key = want_pool if want_pool in dc.resource_pools and want_pool.split("/")[0] == t.pool_path \
                else f"{t.pool_path}/{want_pool.strip('/')}"
            if key not in dc.resource_pools:
                raise ConfigError(f"Resource pool '{want_pool}' not found for {t.where}.",
                                  hint="Pools: " + ", ".join(k for k in dc.resource_pools
                                                             if k.split("/")[0] == t.pool_path))
            t.pool, t.pool_path = dc.resource_pools[key], key
        if spec:
            t.datastore_spec, t.count = spec.datastore, spec.count
            t.ovf = dict(spec.ovf.properties) if spec.ovf else {}

    def _manifest_targets(self, dc) -> list[Target]:
        out: list[Target] = []
        for k, spec in enumerate(self.b.targets):
            f = f"batch.targets[{k}]"
            if spec.host:
                h = dc.hosts.get(spec.host)
                if not h:
                    raise ConfigError(f"{f}: host '{spec.host}' not found.", hint=f"Hosts: {', '.join(sorted(dc.hosts))}")
                out.append(self._host_target(dc, h, k, spec))
            elif spec.cluster:
                c = dc.clusters.get(spec.cluster)
                if not c:
                    raise ConfigError(f"{f}: cluster '{spec.cluster}' not found.",
                                      hint=f"Clusters: {', '.join(sorted(dc.clusters)) or '(none)'}")
                if spec.drs:
                    if not c.drs:
                        raise ConfigError(f"{f}: DRS is off on cluster {c.name}, so it cannot place the VMs.",
                                          hint="Remove `drs: true` to deploy to each of its hosts.")
                    out.append(self._cluster_target(dc, c, k, spec))
                else:
                    out += [self._host_target(dc, dc.hosts[n], k, spec) for n in sorted(c.hosts) if n in dc.hosts]
            elif spec.folder or spec.hosts_matching:
                if spec.folder:
                    want = "/" + spec.folder.strip("/")
                    hosts = [h for h in dc.hosts.values()
                             if (_host_folder(h) + "/").startswith(want.rstrip("/") + "/")]
                    what = f"host folder '{spec.folder}'"
                else:
                    hosts = [h for h in dc.hosts.values()
                             if fnmatch.fnmatchcase(h.name.lower(), spec.hosts_matching.lower())]
                    what = f"the pattern '{spec.hosts_matching}'"
                if not hosts:
                    raise ConfigError(f"{f}: no host matches {what}.", hint=f"Hosts: {', '.join(sorted(dc.hosts))}")
                out += [self._host_target(dc, h, k, spec) for h in sorted(hosts, key=lambda h: h.name)]
            else:  # a resource pool on its own: where the account cannot see hosts (hosted VMware clouds)
                out.append(self._pool_target(dc, spec, k, f))
        return out

    def _pool_target(self, dc, spec, k: int, f: str) -> Target:
        want = spec.resource_pool.strip("/")
        keys = [key for key in dc.resource_pools if key == want or key.endswith("/" + want)]
        if len(keys) != 1:
            raise ConfigError(f"{f}: resource pool '{spec.resource_pool}' " + ("is ambiguous" if keys else "not found")
                              + ".", hint="Pools: " + ", ".join(sorted(dc.resource_pools)))
        owner = keys[0].split("/")[0]
        if owner in dc.clusters:
            c = dc.clusters[owner]
            if not c.drs:
                raise ConfigError(f"{f}: cluster {c.name} has DRS off, so it cannot place VMs in that pool.",
                                  hint="Name the hosts instead (host or hosts_matching), with resource_pool.")
            t = self._cluster_target(dc, c, k, spec)
        else:
            h = next((dc.hosts[n] for n, pool in dc.standalone_pools.items()
                      if pool is not None and dc.resource_pools.get(owner) is not None
                      and pool._moId == dc.resource_pools[owner]._moId), None)
            if h is None:
                raise ConfigError(f"{f}: could not tell which host or cluster owns '{spec.resource_pool}'.")
            t = self._host_target(dc, h, k, spec)
        t.pool, t.pool_path = dc.resource_pools[keys[0]], keys[0]
        return t

    def _pick_targets(self, dc) -> list[Target]:
        p = self.p
        hosts = sorted(dc.hosts.values(), key=lambda h: h.name)  # a long list asks for a name pattern first (ui)
        choices: list[tuple] = []
        for c in sorted(dc.clusters.values(), key=lambda c: c.name):
            usable = [n for n in c.hosts if n in dc.hosts and dc.hosts[n].usable]
            if c.drs:
                choices.append((f"Cluster {c.name}: let DRS place the VMs ({len(usable)} usable host(s))",
                                ("drs", c.name), None if usable else "no usable host"))
            choices.append((f"Cluster {c.name}: every usable host ({len(usable)})", ("cluster", c.name),
                            None if usable else "no usable host"))
        for h in hosts:
            why = None if h.usable else ("maintenance mode" if h.maintenance else h.connection_state)
            choices.append((h.label() + (f"  [cluster {h.cluster}]" if h.cluster else ""), ("host", h.name), why))
        picked = p.checkbox("Deploy to:", choices, field_name="batch.targets")
        out: list[Target] = []
        for kind, name in picked:
            if kind == "drs":
                out.append(self._cluster_target(dc, dc.clusters[name], None))
            elif kind == "cluster":
                out += [self._host_target(dc, dc.hosts[n], None) for n in sorted(dc.clusters[name].hosts)
                        if n in dc.hosts and dc.hosts[n].usable]
            else:
                out.append(self._host_target(dc, dc.hosts[name], None))
        unique: dict[str, Target] = {}
        for t in out:  # a host ticked on its own and through its cluster is used once
            unique.setdefault(t.key, t)
        return list(unique.values())

    def _ask_distribution(self) -> tuple[str, int | None]:
        p, b = self.p, self.b
        several = len(self.targets) > 1 or any(t.drs for t in self.targets)
        if "distribution" in b.model_fields_set or not several:
            mode = b.distribution
        else:
            each = "each host or DRS cluster" if any(t.drs for t in self.targets) else "each host"
            mode = p.select("How many VMs?", [
                (f"The same number on {each}", "per_host"),
                ("A total number, with more on hosts that have more free memory", "total")],
                default="per_host", field_name="batch.distribution", assume_default=True)
        count = b.count
        if count is None and mode == "per_host" and not all(t.count for t in self.targets):
            count = p.integer("VMs on each:", default=1, field_name="batch.count", maximum=1000) \
                if p.would_ask("batch.count") else 1
        elif count is None and mode == "total":
            count = p.integer("How many VMs in total?", default=len(self.targets), field_name="batch.count",
                              maximum=1000)
        return mode, count

    @staticmethod
    def _free_mb(t: Target, dc) -> float:
        """Memory still free where the target's VMs run (all of a DRS cluster's usable hosts together)."""
        return sum(dc.hosts[n].mem_free_gb * 1024 for n in t.hosts(dc) if n in dc.hosts)

    def _ask_names(self) -> str | None:
        b, p = self.b, self.p
        if b.names:
            if len(b.names) != len(self.assignment):
                raise ConfigError(f"batch.names has {len(b.names)} name(s) for {len(self.assignment)} VMs.",
                                  hint="Give one name per VM, or use a pattern in batch.name.")
            p.record("VM names", ", ".join(b.names[:4]) + (", ..." if len(b.names) > 4 else ""))
            return None
        base = name_base(self.pkg, self.image)
        suggested = f"{base}-{{n:02}}"

        def valid(s: str):
            try:
                check_pattern(s, "VM name pattern")
            except ConfigError as e:
                return e.message
            dup = _first_repeat(self._names_for(s))
            if dup:
                return (f"'{dup}' would be the name of several VMs (names must be unique in the VM folder): add "
                        "{n}, or {host} with {i}")
            return True

        if b.name is None and p.interactive:
            console.print(Text("  Names come from a pattern. The suggestion gives:"))
            console.print(Text(f"    {_name_span(self._names_for(suggested))}", style="cyan"))
            if len(self.targets) > 1:
                console.print(Text("  To number the VMs on each host separately, include the host: ")
                              + Text(f"{base}-{{host}}-{{i:02}}", style="cyan"))
            console.print(Text("  {n} = 1, 2, 3…   {n:02} = 01, 02, 03…   {host} = the host's name   "
                               "{i} = the VM's number on its host", style="dim"))
        pattern = b.name or p.text("VM name pattern:", default=suggested, field_name="batch.name", validate=valid)
        names = self._names_for(pattern)
        if "{datastore}" in pattern:  # not chosen yet: shown in the review
            p.record("VM names", f"{pattern}  ({len(names)} VMs; {{datastore}} is filled in once the datastores "
                                 "are chosen)")
        else:
            p.record("VM names", _name_span(names, ends_only=True)
                     + (f"  ({len(names)} VMs)" if len(names) > 1 else ""))
        return pattern

    def _names_for(self, pattern: str) -> list[str]:
        """Every VM's name from a pattern, in batch order (before name clashes are resolved)."""
        return [safe_vm_name(expand(pattern, self._values(k), NAME_KEYS)) for k in range(len(self.assignment))]

    def _values(self, k: int) -> dict[str, object]:
        """Placeholder values of the k-th VM (before its datastore is known: {datastore} is filled in later)."""
        ti, i = self.assignment[k]
        t = self.targets[ti]
        host = short_host(t.host.name) if t.host else t.cluster.name
        return {"n": self.b.start + k, "i": i, "host": host,
                "datastore": t.datastore.display_name if t.datastore else "datastore"}

    def _ask_target_datastores(self, dc) -> None:
        p = self.p
        choose_each = None
        for t in self.targets:
            hosts = t.hosts(dc) or ({t.host.name} if t.host else set())
            candidates = sorted((d for d in dc.datastores.values() if d.usable and hosts and hosts <= d.hosts),
                                key=lambda d: -d.free)
            f = f"batch.targets[{t.entry}].datastore" if t.entry is not None else "batch.targets[].datastore"
            if t.datastore_spec and t.datastore_spec != "auto":
                ds = dc.datastores.get(t.datastore_spec)
                if not ds:
                    raise ConfigError(f"{f}: datastore '{t.datastore_spec}' not found.",
                                      hint=f"Datastores: {', '.join(sorted(dc.datastores))}")
                t.datastore = ds
                if not hosts <= ds.hosts and not t.problem:
                    t.problem = f"datastore {ds.display_name} is not mounted on {t.where}"
                elif not ds.usable and not t.problem:
                    t.problem = f"datastore {ds.display_name} is not accessible (or in maintenance mode)"
                continue
            if not candidates:
                t.datastore = next(iter(dc.datastores.values()), None)
                t.problem = t.problem or f"no usable datastore is mounted on {t.where}"
                continue
            if t.datastore_spec == "auto" or len(candidates) == 1:
                t.datastore = candidates[0]
                continue
            if t.problem:  # its VMs are skipped anyway: no question for it
                t.datastore = candidates[0]
                continue
            # Each answer is kept under its own key (answer_key): one manifest field can answer several of these
            # questions (every host of a cluster entry), and a retry must give each host its own datastore again.
            if choose_each is None:
                several = sum(1 for x in self.targets if not x.datastore_spec) > 1
                choose_each = "each" if not several else p.select(
                    "Datastores:", [("The one with the most free space on each host", "auto"),
                                    ("Choose for each host", "each")],
                    default="auto", field_name=f, answer_key="batch.datastore_choice")
            if choose_each == "auto":
                t.datastore = candidates[0]
            else:
                t.datastore = p.select(f"Datastore on {t.where}:", [(d.label(), d) for d in candidates],
                                       default=candidates[0], field_name=f, answer_key=f"batch.datastore[{t.key}]")
        shown = [f"{t.where}: {t.datastore.display_name}" for t in self.targets if t.datastore]
        p.record("Datastores", ", ".join(shown) if len(shown) <= 6 else f"{len(shown)} chosen (see the review)")

    def _ask_compat(self, plan: Plan) -> None:
        """VM compatibility for every target: one version that all their hosts support (a version some hosts
        cannot run fails only those VMs, at the checks)."""
        image_version = self.pkg.info.hardware_version if self.pkg else None
        for t in self.targets:
            cr = t.cluster.obj if t.cluster else t.host.obj.parent
            t.compat_key = getattr(cr, "_moId", str(id(cr)))
            if t.compat_key not in self.compats:
                self.compats[t.compat_key] = compat.discover(cr, plan.dc.obj, host=t.host.obj if t.host else None,
                                                             image=image_version)
        found = list(self.compats.values())
        common = compat.Compat(image=image_version)
        lists = [set(c.supported) for c in found if c.supported]
        if lists:
            common.supported = sorted(set.intersection(*lists), key=compat.number)
        defaults = [c.host_default for c in found if c.host_default and (not lists or c.host_default in
                                                                         common.supported)]
        common.host_default = min(defaults, key=compat.number) if defaults else None
        policy = next((c for c in found if c.policy), None)
        if policy:
            common.policy, common.policy_source = policy.policy, policy.policy_source
        given = self.m.hardware.hardware_version
        if given:
            key = common.resolve(given)
        else:
            options = common.options()
            prefer_upgrade = self.image.is_iso or self.image.source_kind == "preset"
            default = common.recommended(prefer_upgrade=prefer_upgrade)
            if not options:
                key = image_version
            elif len(options) == 1:
                key = options[0][1]
            else:
                key = self.p.select("VM compatibility (virtual hardware version), for every target host:", options,
                                    default=default, field_name="hardware.hardware_version", assume_default=True,
                                    auto_single=False)
        plan.hardware_version = key
        plan.compat_upgrade = bool(image_version and key and compat.number(key) > compat.number(image_version))
        plan.warnings.extend(common.warnings(key))
        self.p.record("VM compatibility", compat.describe(key)
                      + (f"  (upgraded from the image's version {compat.number(image_version)})"
                         if plan.compat_upgrade else ""))

    def _ask_per_vm(self, plan: Plan) -> None:
        """Hostnames and addresses: per VM, the same for all, or left to the image."""
        p, b = self.p, self.b
        props = list(plan.ovf_properties.values()) + [v for t in self.targets for v in t.ovf.values()]
        uses_address = any("{address}" in str(v) for v in props)
        if plan.guest:
            if b.hostname:
                choice = b.hostname
            else:
                choice = p.select("Hostnames:", [("The same as each VM's name", "{name}"),
                                                 ("A pattern (e.g. web{n:02})", "__pattern__"),
                                                 ("Leave it to the image (vmdeploy does not set one)", "skip")],
                                  default="{name}", field_name="batch.hostname", assume_default=True,
                                  answer_key="batch.hostname_choice")  # the pattern below is batch.hostname
                if choice == "__pattern__":
                    def valid(s: str):
                        try:
                            check_pattern(s, "hostname pattern", hostname=True)
                        except ConfigError as e:
                            return e.message
                        return True
                    choice = p.text("Hostname pattern ({name}, {n}, {n:02}, {host}, {i}):", default="{name}",
                                    field_name="batch.hostname", validate=valid)
            self.hostname_pattern = None if choice == "skip" else choice
            p.record("Hostnames", "left to the image" if choice == "skip" else choice)
        else:
            self.hostname_pattern = None
            if b.hostname and b.hostname != "skip":
                raise ConfigError("batch.hostname is set, but no guest settings are applied to these VMs.",
                                  hint="Hostnames are set through cloud-init (guest settings on a cloud-init image), "
                                       "or use {hostname} in an OVF property. Remove batch.hostname otherwise.")
        if plan.guest or uses_address:
            from .cloudinit import sets_dhcp_identifier

            by_mac = sets_dhcp_identifier(plan.guest)
            dhcp = "DHCP, identified by MAC address" if by_mac else "DHCP"
            if b.addresses:
                self.addresses = b.addresses
            elif p.would_ask("batch.addresses.mode"):
                mode = p.select("Guest IP addresses:", [
                    ("DHCP (the guest identifies itself by its MAC address, so reservations by MAC work)" if by_mac
                     else "DHCP (nothing is written: the image's default)", "dhcp"),
                    ("Static, from a range or a list", "static")], default="dhcp", field_name="batch.addresses.mode")
                self.addresses = BatchAddresses(mode="dhcp") if mode == "dhcp" else self._ask_static_addresses()
            else:
                self.addresses = BatchAddresses(mode="dhcp")
            a = self.addresses
            if a.mode == "dhcp" and (a.dns or a.search):
                if not plan.guest:
                    raise ConfigError("batch.addresses: dns and search with mode: dhcp go in through cloud-init (guest "
                                      "settings), which these VMs do not get.",
                                      hint="Remove them, or set them in the image's own OVF properties.")
                dhcp += f", DNS {', '.join([*a.dns, *a.search])}"
            p.record("Addresses", dhcp if a.mode == "dhcp" else f"static: {a.range or ', '.join(a.addresses)}"
                     + (f", gateway {a.gateway}" if a.gateway else ""))
        elif b.addresses and (b.addresses.mode == "static" or b.addresses.dns or b.addresses.search):
            raise ConfigError("batch.addresses is set, but nothing applies addresses to these VMs.",
                              hint="Addresses go in through cloud-init (guest settings on a cloud-init image) or an "
                                   "OVF property that uses {address}. An ISO install sets its address in the "
                                   "installer.")
        else:
            self.addresses = None

    def _ask_static_addresses(self) -> BatchAddresses:
        """A range or list, the prefix, gateway and DNS servers, each checked as it is typed (a typo is asked
        again, instead of ending the run once every other question is answered), then all of them together with
        the prefix (network or broadcast addresses, the gateway in every address's subnet)."""
        p = self.p
        from .netcheck import dns_error, gateway_error, suggested_gateway

        count = len(self.assignment)  # every VM of the batch has its address, also those a retry leaves out
        while True:
            text = p.text("Addresses: a range to take free ones from (192.0.2.50-192.0.2.69), or a list, one per VM "
                          "(192.0.2.50, 192.0.2.61):", field_name="batch.addresses.range",
                          validate=lambda s: addresses_problem(s, count) or True).strip()
            rng, listed = split_addresses(text)
            first = (listed[0] if listed else (rng or "").replace(" ", "").split("-")[0]).split("/")[0]
            prefix = p.integer("Prefix length (e.g. 24):", default=24, maximum=32,
                               field_name="batch.addresses.prefix")
            subnet = f"{first}/{prefix}"
            gw = p.text("Default gateway:", default=suggested_gateway(subnet), field_name="batch.addresses.gateway",
                        validate=lambda s, net=subnet: not s.strip() or gateway_error(s.strip(), net) or True).strip()
            dns = p.text("DNS servers (comma separated):", default=gw, field_name="batch.addresses.dns",
                         validate=lambda s: dns_error(_words(s)) or True)
            a = BatchAddresses(mode="static", range=rng, list=listed, prefix=prefix, gateway=gw or None,
                               dns=_words(dns))
            try:
                if a.range:
                    if problem := range_problem(a.range, count, prefix=a.prefix, gateway=a.gateway, dns=a.dns,
                                                what="The range"):
                        raise ConfigError(problem)
                else:
                    address_list("static", range_text=None, listed=a.addresses, prefix=a.prefix, gateway=a.gateway,
                                 count=count, what="The list")
                return a
            except ConfigError as e:
                if not p.interactive:
                    raise
                console.print(Text(f"  ! {e.message} Answer the addresses again.", style="yellow"), soft_wrap=True)
                for k in ("batch.addresses.range", "batch.addresses.prefix", "batch.addresses.gateway",
                          "batch.addresses.dns"):
                    p.replay.pop(k, None)  # a retry's saved answers are what did not fit: not offered again

    # ------------------------------------------------------------------------------------- the VMs
    def _make_slots(self, plan: Plan, pattern: str | None) -> list[Slot]:
        b, dc = self.b, plan.dc
        slots: list[Slot] = []
        for k, (ti, i) in enumerate(self.assignment):
            t = self.targets[ti]
            values = self._values(k)
            name = b.names[k] if b.names else safe_vm_name(expand(pattern, values, NAME_KEYS))
            slots.append(Slot(n=self.b.start + k, i=i, target=t, name=name, pattern_name=name))
        names = [s.name for s in slots]
        dups = sorted({n for n in names if names.count(n) > 1})
        if dups:
            raise ConfigError(f"The name pattern gives the same name to several VMs: {', '.join(dups[:5])}.",
                              hint="Put {n} in batch.name (e.g. web-{n:02}), or {host} and {i}.")
        self._ip_uses = None
        a = self.addresses if self.addresses and self.addresses.mode == "static" else None
        if a and a.range:  # a pool: handed out below, once the VMs to build are known
            if a.prefix is None:
                raise ConfigError("batch.addresses.prefix is needed with a range (e.g. 24).")
            if problem := range_problem(a.range, len(slots), prefix=a.prefix, gateway=a.gateway, dns=a.dns):
                raise ConfigError(problem, hint="Give a longer range, or fewer VMs.")
        elif a:  # a list: one address per VM of the whole batch, in VM order (a retry's VMs keep theirs)
            for s, addr in zip(slots, address_list("static", range_text=None, listed=a.addresses, prefix=a.prefix,
                                                   gateway=a.gateway, count=len(slots)), strict=True):
                s.address = addr
        if self.retry is not None:
            missing = sorted(self.retry - {s.name for s in slots})
            slots = [s for s in slots if s.name in self.retry]
            if not slots:
                raise ConfigError("None of the VMs to retry are in this batch.",
                                  hint="Use the same manifest as the batch that wrote the results file.")
            if missing:
                what = f"Not in this batch any more (check the manifest is the same): {', '.join(missing)}"
                if not self.p.interactive:  # else a run without them would end as if all were retried
                    raise ConfigError(what + ". Nothing was changed.",
                                      hint="Use the same manifest, or run it without --yes to go on without them.")
                self.batch_warnings.append(what + ".")
        taken = set(dc.vm_names)
        for s in slots:
            half = self.half_built.get(s.pattern_name)
            if half in dc.vm_names and self.name_conflict != "replace":  # never a second one beside it: _check_name
                s.name, s.clash = half, True
            elif s.name in taken:
                if self.name_conflict == "next-free":
                    s.name = next_free_vm_name(s.name, taken | {x.name for x in slots if x is not s})
                else:
                    s.clash = True
            taken.add(s.name)
        if a and a.range:
            self._renew_session()  # the questions so far may have been open for a long time
            self._give_pool_addresses(slots, plan)
        for s in slots:
            values = {**self._values(slots_index(self.assignment, s, self.b.start)), "name": s.name}
            if self.hostname_pattern:
                s.hostname = hostname_label(expand(self.hostname_pattern, values, HOSTNAME_KEYS)) or None
            s.plan = self._slot_plan(plan, s)
        return slots

    def _give_pool_addresses(self, slots: list[Slot], plan: Plan) -> None:
        """A range is a pool: each VM to build gets the next address that is free, as vCenter sees it (a running
        VM's reported address or a host's), so an address in use does not cost a VM. A retry's VMs keep the address
        they were planned with, and a VM that replaces another keeps that one's. The skipped addresses are said at
        the review; a VM left without one fails its check. Powered-off VMs, VMs without VMware Tools and other
        devices are not seen, except a retry's earlier runs' VMs: their addresses are in the results files.

        An address is only handed out when what is in use was read completely: otherwise no VM gets one, and each
        fails its check with the reason."""
        a = self.addresses
        unread: list[str] = []
        try:
            self._ip_uses = netcheck.ip_uses(self.conn, unread)  # read once: the checks use it too
            problem = netcheck.unread_note(unread)
        except DeploymentError as e:
            self._ip_uses, problem = [], e.message
        if problem:
            for s in slots:
                s.address_problem = (f"no address was taken from {a.range}, because one in use could be among them: "
                                     f"{problem}. Reconnect the host or give this account read access, then run this "
                                     "again, or use DHCP")
            return
        gone = self.retry_gone
        # a retry: what the batch's earlier runs gave, seen or not
        earlier = held_addresses([doc for _f, doc in self.retry_runs])
        in_use: dict[str, str] = {}
        for u in self._ip_uses:
            in_use.setdefault(u.ip, u.owner)
        for ip, vm in earlier:
            in_use.setdefault(ip, f"VM '{vm}', from an earlier run of this batch")
        planned = {(r.get("pattern_name") or r.get("name")): r.get("address")
                   for r in (self.retry_doc or {}).get("vms") or []}
        replacing = self.name_conflict == "replace"

        def own(s: Slot) -> set[str]:
            if not (replacing and s.clash) and (s.clash or s.pattern_name not in self.half_built):
                return set()  # else: it replaces that VM, or it was being built then and is not there
            return ({u.ip for u in self._ip_uses if u.owner == f"VM '{s.name}'"}
                    | {ip for ip, vm in earlier if vm == s.name})

        vms = [(s, own(s), planned.get(s.pattern_name)) for s in slots]
        given, skipped = pool_addresses(a.range, a.prefix, vms=vms, in_use=in_use,
                                        reserved={x for x in (a.gateway, *a.dns) if x})
        for s in slots:
            s.address = given.get(s)
            if s.address is None:
                s.address_problem = f"no free address left for it in {a.range} (see the addresses skipped above)"
            elif gone and s.address != planned.get(s.pattern_name) and s.address.split("/")[0] not in own(s):
                s.address = None
                s.address_problem = (f"no address was taken from {a.range}, because one in use could be among them: the "
                                     f"results file {gone} of an earlier run of this batch could not be read, and it "
                                     "says which addresses its VMs have. If you know free ones, give them as a list")
        if skipped:
            shown = ", ".join(skipped[:5]) + (f" and {len(skipped) - 5} more" if len(skipped) > 5 else "")
            plan.notes.append(f"Addresses from {a.range}: skipped {shown}.")

    def _slot_plan(self, shared: Plan, s: Slot) -> Plan:
        t = s.target
        pl = dataclasses.replace(
            shared, name=s.name, host=t.host, cluster=t.cluster, pool=t.pool, pool_path=t.pool_path,
            datastore=t.datastore, batch_hosts=None, warnings=[], blockers=[], notes=list(shared.notes),
            networks=list(shared.networks), extra_disks=list(shared.extra_disks),
            iso_rejected=set(shared.iso_rejected), replace_vm=None)
        if t.datastore and t.datastore.is_vsan:
            pl.provisioning = Provisioning.THIN
        values = {**self._values(slots_index(self.assignment, s, self.b.start)), "name": s.name,
                  "hostname": s.hostname or s.name, "address": (s.address or "").split("/")[0]}
        props = {**shared.ovf_properties, **t.ovf}
        known = {pr.key: pr for pr in self.pkg.info.properties} if self.pkg else {}
        register_passwords(filled := {k: expand(v, values) for k, v in props.items()}, known.values())
        # As vCenter accepts them, also what a target or a pattern gave (e.g. "true" for a yes/no setting).
        pl.ovf_properties = {k: ovflib.vcenter_value(known[k], v) if k in known else v for k, v in filled.items()}
        if shared.guest:
            g = shared.guest.model_copy(deep=True)
            g.hostname = s.hostname
            a = self.addresses
            g.network = None
            if a and s.address:
                g.network = GuestNetwork(mode="static", address=s.address, gateway=a.gateway, dns=a.dns, search=a.search)
            elif a and a.mode == "dhcp" and (a.dns or a.search):
                g.network = GuestNetwork(mode="dhcp", dns=a.dns, search=a.search)
            pl.guest = g
        return pl

    # ------------------------------------------------------------------------------------- checks
    def _preflight(self) -> None:
        plan, conn = self.plan, self.conn
        dc = plan.dc
        self.batch_warnings += [*self.image.warnings, *plan.warnings]
        errors, warns = check_parallel(self.n_vms, self.n_uploads, self.n_per_host,
                                       hosts=len({t.key for t in self.targets}), is_vcenter=conn.is_vcenter)
        if errors:
            raise ConfigError(" ".join(errors), hint="Change batch.parallel in the manifest, or --per-host.")
        self.batch_warnings += warns
        if plan.extra_disks and self.pkg:
            kinds = self.pkg.info.storage_controllers(plan.deployment_option)
            if kinds and not kinds & {"scsi", "nvme"}:
                raise ConfigError(f"The image's VM has only {', '.join(sorted(k.upper() for k in kinds))} disk "
                                  "controller(s); extra disks need a SCSI or NVMe controller.",
                                  hint="Remove resources.extra_disks (add the disks after deployment instead).")
        names = {s: self._left_names(s) for s in self.slots}
        clashing = {s.name for s in self.slots if s.clash} | (set().union(*names.values()) & dc.vm_names)
        existing = existing_vms(conn, dc, clashing) if clashing else {}
        vlans = self._portgroup_vlans()
        uses, not_checked = self._ip_uses or [], None
        if self._ip_uses is None and any(s.address for s in self.slots):
            unread: list[str] = []
            try:
                uses = netcheck.ip_uses(conn, unread)
                not_checked = netcheck.unread_note(unread)
            except DeploymentError as e:
                not_checked = e.message
        outdated = self._outdated_certificates()
        props = {pr.key: pr for pr in self.pkg.info.properties} if self.pkg else {}
        checked_rights: dict[tuple, dict | None] = {}
        for s in self.slots:
            s.blockers, s.warnings, s.replace_vm = [], [], None
            left = self._left_by_earlier_runs(names[s], existing)
            s.left, s.unresolved = list(dict.fromkeys(x.name for x, _what, _ask in left)), bool(left)
            t = s.target
            if t.problem:
                s.blockers.append(t.problem)
                continue
            if s.address_problem:
                s.blockers.append(s.address_problem)
                continue
            self._check_name(s, existing)
            self._check_left(s, left)
            self._check_networks(s, dc, vlans)
            self._check_slot_compat(s)
            s.blockers += ovf_value_problems(s.plan.ovf_properties, props)
            s.blockers += [why for host, why in outdated.items() if host in t.hosts(dc)]
            if s.address and s.plan.networks:
                net0 = s.plan.networks[0][1]
                blockers, warnings = netcheck.find_conflicts(uses, s.address, getattr(net0, "vc_name", "") or net0.name,
                                                             ignore_vm=s.replace_vm.moid if s.replace_vm else None)
                s.blockers += blockers
                s.warnings += warnings
            if s.address and not_checked:  # no VM gets an address on a guess
                s.blockers.append(netcheck.not_checked(s.address, not_checked))
            if s.plan.vtpm:
                self._with_slot(s, self._check_vtpm)
            key = (id(t.pool), id(t.datastore), id(s.plan.networks[0][1]) if s.plan.networks else None)
            targets = privilege_targets(s.plan)
            if key not in checked_rights:
                checked_rights[key] = check_privileges(conn, targets)
            for group, ids in (checked_rights[key] or {}).items():
                s.warnings.append(f"missing privileges on {group.replace('_', ' ')}: {', '.join(ids)}")
            if s.replace_vm is not None:
                s.blockers += [f"the existing VM is not replaced: {why}" for why in replace_problems(
                    conn, s.replace_vm.obj, targets, iso=self.image.is_iso, missing=checked_rights[key])]
        if None in checked_rights.values():
            if none_exposed(conn):
                plan.notes.append("Privilege check not available on this server; skipped.")
            else:
                self.batch_warnings.append(UNREAD)
        self._check_hostnames()
        self._check_space()
        self._check_host_load(dc)
        if self.image.is_iso:
            self._check_iso()

    def _with_slot(self, s: Slot, check) -> None:
        """Run a single-VM check on this VM's plan, quietly (its notes would flood the screen), keeping what it
        finds on the VM."""
        shared, view = self.plan, self.view
        self.plan, self.view = s.plan, DeploymentView("check", PLAN_STEPS, enabled=False)
        self.view._log_plain = lambda text: None  # noqa: SLF001 - silent
        try:
            check()
        finally:
            self.plan, self.view = shared, view
        s.blockers += s.plan.blockers
        s.warnings += s.plan.warnings
        s.plan.blockers, s.plan.warnings = [], []

    def _check_name(self, s: Slot, existing: dict[str, list[ExistingVM]]) -> None:
        if not s.clash:
            return
        named = existing.get(s.name, [])
        if self.name_conflict != "replace":
            at = "; ".join(x.where for x in named) or "deleted since the inventory was read: run this again"
            s.blockers.append(f"a VM named '{s.name}' already exists ({at})" + (
                "; the run that is retried was building it when it stopped, or could not delete it: look at it, and delete "
                "it first if it is not complete (vmdeploy destroy --batch with that run's results file)"
                if s.pattern_name in self.half_built else ""))
            return
        old, why = vm_to_replace(named, s.name, s.plan.folder, s.plan.folder_path)
        if why:
            s.blockers.append(why)
        elif old is not None and not old.marked:
            s.blockers.append(f"a VM named '{s.name}' already exists ({old.where}) and was not deployed by vmdeploy, "
                              "so it is never replaced")
        elif old is not None:  # None: deleted by someone since the inventory was read, so there is none to replace
            old.freed = freed_by_deleting(self.conn, old.obj)
            s.replace_vm = s.plan.replace_vm = old
            s.warnings.append(f"the existing VM '{s.name}' ({old.where}) will be DELETED and re-created")

    def _left_names(self, s: Slot) -> list[str]:
        """The names under which an earlier run may have left a VM for this one, its own last. Empty when the results files
        say what became of every one of them."""
        rows = [(next((r for r in run["vms"] if _pattern_name(r) == s.pattern_name),
                      {"name": s.pattern_name, "status": NOT_STARTED}), results.finished(run)) for run in self.known_runs]
        if not self.unknown_run and all(doubt(r, ended) is None for r, ended in rows):
            return []
        # `replace` would delete the VM of its own name; next-free builds beside one that is somebody else's, as the runs
        # before knew when they gave theirs another name
        names = {name for r, _ended in rows for name in (r["name"], *_left_alone(r))}
        if self.name_conflict == "replace":
            names.add(s.name)
        return sorted(names, key=lambda name: (name == s.pattern_name, name))

    def _left_open(self, x: ExistingVM) -> tuple[str, bool] | None:
        """What is not settled about a VM with one of those names, and whether only a person may replace it. Its Notes say
        which run made it, and that run's file what became of it, unless the run has no end, the file is missing, or the VM
        cannot be read. None: nothing, or it is not an earlier run's."""
        what = f"'{x.name}' ({x.where})"
        if x.uuid is None and not x.marked:
            return f"an earlier run may have made {what}, and it may be complete: it cannot be read", True
        runs = [run for run in self.known_runs if run.get("batch_id") == (x.batch or None)]
        found = {doubt(next((r for r in run["vms"] if r["name"] == x.name), {"status": NOT_STARTED}), results.finished(run))
                 for run in runs}
        if MAY_BE_COMPLETE in found:
            return f"an earlier run, which did not finish, made {what}: it may be complete", True
        if UNCONFIRMED in found:
            return f"an earlier run was interrupted while it created {what}: what became of that VM was never confirmed", True
        if INCOMPLETE in found:
            return f"an earlier run made {what}, and could not finish or delete it", False
        noted = any(x.name in _left_alone(r) for run in self.known_runs for r in run["vms"])
        why = self.unknown_run or (results.NOT_ALL_RUNS if noted else None)
        if why and x.batch and not runs:
            return f"an earlier run may have made {what}, and it may be complete: {why}", True
        return None

    def _left_by_earlier_runs(self, names: list[str], existing: dict[str, list[ExistingVM]]
                              ) -> list[tuple[ExistingVM, str, bool]]:
        """The VMs of these names that are not settled: each with what is known of it, and whether only a person may replace
        it."""
        return [(x, *why) for name in names for x in existing.get(name, []) if (why := self._left_open(x))]

    def _deployed_since(self, s: Slot) -> list[tuple[str, str]]:
        """VMs that other retries have deployed, and that the file that is retried does not know of: (name, what to tell). Such
        a retry's own file says so, if it has an end. It is the VM that `replace` would delete, or one for this VM, if that
        retry ended after the last try that the file leads back to: then the file is out of date here, whatever has the name now."""
        if (old := s.replace_vm) is None:
            return []
        tried = max((run.get("started") or "" for _f, run in self.retry_runs for r in run["vms"]
                     if _pattern_name(r) == s.pattern_name and r["status"] not in (SKIPPED, NOT_STARTED)), default="")
        found = []
        for f, run in self.other_retries:
            for r in run["vms"] if results.finished(run) else []:
                if r["status"] not in (DEPLOYED, PROBLEM):
                    continue
                if _is_vm(r, run, old):
                    name, at = old.name, old.where
                elif _pattern_name(r) == s.pattern_name and run["finished"] > tried:
                    name, at = r["name"], f"ID {r.get('moid') or '?'}"
                else:
                    continue
                found.append((name, f"another retry of this batch ({f.name}) has deployed '{name}' ({at})"))
        return found

    def _check_left(self, s: Slot, left: list[tuple[ExistingVM, str, bool]]) -> None:
        """A VM that an earlier run left stays as it is until somebody has looked at it, however many retries follow: there
        is never a second one beside it, also not when a person agrees to replace another one. One that may be complete, or
        whose creation was never confirmed, is only replaced by a person, who is told. The same goes for any VM when another
        retry has deployed this one since."""
        old, since = s.replace_vm, self._deployed_since(s)
        left = [v for v in left if v[2] or v[0] is not old]  # one that is known to be incomplete is settled when it is replaced
        s.left = list(dict.fromkeys([x.name for x, _what, _ask in left] + [name for name, _what in since]))
        s.unresolved = bool(left)
        told = [what for _x, what, _ask in left] + [what for _name, what in since]
        if old is not None and self.p.interactive and all(x is old for x, _what, _ask in left):
            s.warnings += told
        elif told:
            s.replace_vm = s.plan.replace_vm = None
            s.warnings.clear()  # nothing is deleted
            if not s.blockers or s.left != [s.name]:  # else _check_name has named it
                s.blockers.append("; ".join(told) + (
                    ". Retry with that file instead, or without --yes" if not left else
                    ". Look at that VM, and delete it first if it is not complete (vmdeploy destroy)" if len(told) == 1 else
                    ". Look at each of these VMs, and first delete those that are not complete (vmdeploy destroy)"))

    def _portgroup_vlans(self) -> dict[str, dict[str, int]]:
        """Host name -> {standard port group name: VLAN ID}, for the batch's hosts, in one read."""
        names = set().union(*(t.hosts(self.plan.dc) for t in self.targets))
        out: dict[str, dict[str, int]] = {}
        try:
            rows = collect(self.conn, vim.HostSystem, ["name", "config.network.portgroup"], strict=True)
        except Exception as e:  # noqa: BLE001 - never a blocker, but said below
            log.debug("port groups not readable: %s", e)
            rows = []
        for _obj, props in rows:
            if props.get("name") in names and props.get("config.network.portgroup") is not None:
                out[props["name"]] = {pg.spec.name: pg.spec.vlanId for pg in props["config.network.portgroup"]
                                      if getattr(pg, "spec", None)}
        single = {t.host.name for t in self.targets if t.host}
        unread = sorted(single - out.keys())
        if unread and len(single) > 1 and any(net.kind == "standard" for s in self.slots for _o, net, _a in
                                              s.plan.networks):
            self.batch_warnings.append(f"The port groups of {', '.join(unread[:3])}"
                                       + (f" and {len(unread) - 3} more" if len(unread) > 3 else "")
                                       + " could not be read, so whether they have the same VLAN on every host was not "
                                         "checked.")
        return out

    def _check_networks(self, s: Slot, dc, vlans: dict[str, dict[str, int]]) -> None:
        t = s.target
        hosts = t.hosts(dc)
        for _ovf, net, _adapter in s.plan.networks:
            if net.hosts and not hosts & net.hosts:
                s.blockers.append(f"network {net.vc_name} is not available on {t.where}")
                continue
            if net.hosts and not hosts <= net.hosts:
                s.warnings.append(f"network {net.vc_name} is only on some hosts of {t.where}; DRS uses only those")
            if net.kind != "standard" or not t.host:
                continue
            here = vlans.get(t.host.name, {}).get(net.vc_name)
            others: dict[int, list[str]] = {}
            for other in self.targets:
                if other.host and other.host.name != t.host.name:
                    v = vlans.get(other.host.name, {}).get(net.vc_name)
                    if v is not None and v != here:
                        others.setdefault(v, []).append(other.host.name)
            if here is not None and others:
                elsewhere = "; ".join(f"VLAN {v} on {', '.join(sorted(hs))}" for v, hs in sorted(others.items()))
                s.warnings.append(f"port group {net.vc_name} is VLAN {here} on {t.host.name}, but {elsewhere}")

    def _check_slot_compat(self, s: Slot) -> None:
        key = s.plan.hardware_version
        c = self.compats.get(s.target.compat_key or "")
        if key and c and c.supported and key not in c.supported:
            s.blockers.append(f"VM compatibility {compat.describe(key)} is not supported on {s.target.where} "
                              f"(newest there: {compat.describe(c.newest)})")

    def _check_hostnames(self) -> None:
        seen: dict[str, list[str]] = {}
        for s in self.slots:
            if s.hostname and not s.blockers:
                seen.setdefault(s.hostname.lower(), []).append(s.name)
        for hostname, names in seen.items():
            if len(names) > 1:
                self.batch_warnings.append(f"Hostname {hostname} is used by {len(names)} VMs ({', '.join(names[:5])}"
                                           f"{', ...' if len(names) > 5 else ''}); put {{n}} in batch.hostname to make "
                                           "them different.")

    def _check_space(self) -> None:
        uses = []
        iso = self.image.path.stat().st_size if self.image.is_iso and self.image.path else 0
        for s in self.slots:
            if s.blockers or not s.target.datastore:
                continue
            initial, full = self._space_needed(s.plan)
            initial, full = initial - iso, full - iso  # one copy of the ISO serves all the VMs on a datastore
            if s.replace_vm is not None and s.replace_vm.freed:
                # deleted right before the new one is created: both never have to fit at the same time
                freed = s.replace_vm.freed.get(getattr(s.target.datastore.obj, "_moId", None), 0)
                initial, full = max(0, initial - freed), max(0, full - freed)
            uses.append(SpaceUse(s, s.target.datastore.display_name, initial, full, shared=iso))
        free = {t.datastore.display_name: t.datastore.free for t in self.targets if t.datastore}
        refused, warnings = fit_datastores(uses, free, human_size)
        for s, why in refused.items():
            s.blockers.append(why)
        self.batch_warnings += [w[0].upper() + w[1:] + "." for w in warnings.values()]

    def _check_host_load(self, dc) -> None:
        mem: dict[str, int] = {}
        cpu: dict[str, int] = {}
        for s in self.slots:
            if s.blockers or not s.target.host:
                continue
            h = s.target.host.name
            mem[h] = mem.get(h, 0) + (s.plan.memory_mb or 0)
            cpu[h] = cpu.get(h, 0) + (s.plan.cpu or 0)
        unread = [name for name in mem if not dc.hosts[name].allocation_known]
        if unread:
            self.batch_warnings.append("How much CPU and memory the VMs on the hosts already have could not be read, so "
                                       "overcommitment was not checked.")
        for name, add_mb in mem.items():
            h = dc.hosts[name]
            if h.mem_bytes and (h.allocated_mem_mb + add_mb) / 1024 > h.mem_bytes / GiB:
                self.batch_warnings.append(f"{name} would have {(h.allocated_mem_mb + add_mb) / 1024:.0f} GB of VM "
                                           f"memory allocated on {h.mem_bytes / GiB:.0f} GB physical RAM.")
            if h.cpu_threads and (h.allocated_vcpus + cpu[name]) / h.cpu_threads > 4:
                self.batch_warnings.append(f"{name} would have {h.allocated_vcpus + cpu[name]} vCPU on "
                                           f"{h.cpu_threads} logical CPUs "
                                           f"({(h.allocated_vcpus + cpu[name]) / h.cpu_threads:.1f}:1 overcommit).")

    def _check_iso(self) -> None:
        """The ISO checks of one VM, for the first VM that can be deployed: where the ISO comes from and whether it
        is already on a datastore. The others get a copy of the same file when the ISO is placed (_stage_isos)."""
        rep = next((s for s in self.slots if not s.blockers), None)
        if rep is None:
            return
        shared = self.plan
        self.plan = rep.plan
        try:
            if self.image.source_kind == "datastore_iso":
                self._check_iso_on_datastore()
            elif self.image.path:
                self._find_same_iso_on_datastores()
        finally:
            self.plan = shared
        if rep.plan.blockers:  # the ISO cannot be used at all: no VM can be built
            for s in self.slots:
                s.blockers += [b for b in rep.plan.blockers if b not in s.blockers]
        self.batch_warnings += rep.plan.warnings
        rep.plan.blockers, rep.plan.warnings = [], []
        self.iso_rep = rep

    # ------------------------------------------------------------------------------------- review
    def _review_plan(self) -> bool:
        plan, p = self.plan, self.p
        ok = [s for s in self.slots if not s.blockers]
        blocked = [s for s in self.slots if s.blockers]
        head = Table(show_header=False, box=None, padding=(0, 2))
        head.add_row("[bold]Image", esc(f"{self.image.display}  [{self.image.format.upper()}]"))
        head.add_row("[bold]Each VM", esc(
            f"{plan.cpu} vCPU, {plan.memory_mb / 1024:g} GB RAM, {plan.disk_gb} GB disk ({plan.provisioning.value})"
            + "".join(f", +{size} GB" for size, _ in plan.extra_disks)
            + f"; {compat.describe(plan.hardware_version)}"))
        head.add_row("[bold]Networks", esc(", ".join(n.name for _, n, _ in plan.networks)))
        head.add_row("[bold]Folder", esc(plan.folder_path))
        if plan.guest:
            from .cloudinit import sets_dhcp_identifier

            g = plan.guest
            login = " + ".join(x for x, on in (("SSH key", g.ssh_authorized_keys), ("password", g.password_hash)) if on)
            static = self.addresses and self.addresses.mode == "static"
            head.add_row("[bold]First boot", esc(
                f"cloud-init: user {g.username}" + (f" ({login})" if login else "")
                + f"; hostnames {self.hostname_pattern or 'left to the image'}"
                + ("; static addresses" if static else
                   "; DHCP (identified by MAC address)" if sets_dhcp_identifier(g) else "; DHCP")))
        if plan.ovf_properties:
            head.add_row("[bold]Properties", f"{len(plan.ovf_properties)} OVF propert(ies) set")
        head.add_row("[bold]After", ", ".join(x for x in (
            "power on" if plan.power_on else "leave powered off", "wait for IP" if plan.wait_for_ip else "",
            "baseline snapshot" if plan.snapshot else "") if x))
        head.add_row("[bold]Parallel", f"{self.n_vms} VMs at a time, {self.n_uploads} upload(s), {self.n_per_host} "
                                       "per host")
        failing = "; on failure: stop starting new VMs" if self.stop_on_failure else ""
        head.add_row("[bold]Failures", ("a VM that fails half-way is kept for troubleshooting" if self.keep_failed
                                        else "a VM that fails half-way is deleted; the others carry on") + failing)
        with p.section("Review the batch (nothing has been changed yet)"):
            console.print(head)
            console.print(self._slot_table())
            for n in plan.notes:
                console.print(f"[dim]  i {esc(n)}")
            for w in self.batch_warnings:
                console.print(f"[yellow]  ! {esc(scrub(w))}")
            for text, names in _grouped((s.warnings, s.name) for s in self.slots if not s.blockers):
                console.print(f"[yellow]  ! {esc(names)}: {esc(scrub(text))}")
            for s in blocked:
                console.print(f"[bold red]  ✖ {esc(s.name)} ({esc(s.target.where)}): {esc('; '.join(s.blockers))}")
            if blocked:
                console.print(f"[red]{len(blocked)} of {len(self.slots)} VM(s) fail their checks and would be "
                              "skipped.[/]")
            replacing = [s for s in ok if s.replace_vm is not None]
            if not p.interactive:
                if blocked and self.b.on_check_failure == "cancel":
                    raise ConfigError(f"Cannot deploy: {len(blocked)} VM(s) fail their checks "
                                      "(batch.on_check_failure: cancel).",
                                      hint="Fix the problems above, or set on_check_failure: skip. Nothing was "
                                           "changed.")
                if not ok:
                    raise ConfigError("None of the batch's VMs can be deployed.",
                                      hint="Fix the problems above, then run again. Nothing was changed.")
                p.require_consent(f"Deploying these {len(ok)} VM(s)")
                self._skip(blocked)
                return True
            options = []
            if ok:
                options.append((f"Deploy the {len(ok)} VM(s)" + (f" (skip the {len(blocked)} that fail their checks)"
                                                                 if blocked else ""), "deploy"))
            options += [("Change my answers (your answers are pre-selected; the image is not downloaded again)",
                         "change"),
                        ("Cancel (nothing is changed)", "cancel")]
            choice = p.select("What next?", options, default="deploy" if ok else "change", auto_single=False)
            if choice == "cancel":
                raise UserAborted("Batch cancelled at the review step; nothing was changed.")
            if choice != "deploy":
                return False
            if replacing and not p.confirm(f"Delete and re-create the {len(replacing)} existing VM(s) "
                                           f"({', '.join(s.name for s in replacing[:5])}"
                                           f"{', ...' if len(replacing) > 5 else ''})?", default=False):
                self._decline_replacements(replacing)
                blocked = [s for s in self.slots if s.blockers]
            self._skip(blocked)
            if not any(s.status == "ready" for s in self.slots):
                raise UserAborted("Nothing left to deploy; nothing was changed.")
            return True

    def _decline_replacements(self, replacing: list[Slot]) -> None:
        """The existing VMs are kept, so these VMs are skipped. If the ISO was checked for one of them, it is checked
        again for a VM that is built: whether the ISO is used where it is, copied or uploaded depends on the VM's
        host, and staging needs that VM's plan to say which (still before anything is changed)."""
        for s in replacing:
            s.blockers.append("replacing the existing VM was declined")
        if self.image.is_iso and any(s is getattr(self, "iso_rep", None) for s in replacing):
            self._check_iso()

    def _skip(self, slots) -> None:
        for s in slots:
            s.status, s.step, s.error = SKIPPED, "checks", "; ".join(s.blockers)
            s.name = s.left[0] if s.left else s.name  # _row names all of them

    def _slot_table(self) -> Table:
        many = len(self.slots) > REVIEW_FULL_LIST
        t = Table(box=None, padding=(0, 2), header_style="bold")
        if many:  # one line per host; the problems are listed in full below the table
            for col in ("Host", "VMs", "Datastore", "Names", "Check"):
                t.add_column(col)
            groups: dict[str, list[Slot]] = {}
            for s in self.slots:
                groups.setdefault(s.target.where, []).append(s)
            for where, ss in groups.items():
                bad = sum(1 for s in ss if s.blockers)
                t.add_row(esc(where), str(len(ss)), esc(ss[0].target.datastore.display_name
                                                        if ss[0].target.datastore else "-"),
                          esc(f"{ss[0].name} .. {ss[-1].name}" if len(ss) > 1 else ss[0].name),
                          Text(f"✖ {bad} fail" if bad else "ok", style="red" if bad else "green"))
            return t
        for col in ("#", "VM", "Host", "Datastore", "Address", "Check"):
            t.add_column(col)
        for s in self.slots:
            check = Text("✖ fails", style="red") if s.blockers else (Text("! warning", style="yellow") if s.warnings
                                                                     else Text("ok", style="green"))
            t.add_row(str(s.n), esc(s.name), esc(s.target.where),
                      esc(s.target.datastore.display_name if s.target.datastore else "-"),
                      esc(s.address or ("DHCP" if self.addresses and self.addresses.mode == "dhcp" else "-")), check)
        return t

    # ------------------------------------------------------------------------------------- the ISO, once
    def _stage_isos(self, ready: list[Slot]) -> None:
        """Place the ISO once (as for one VM: used where it is, copied host to host, or uploaded once), then give
        every other VM a copy its host can reach: vCenter copies it host to host, so the ISO leaves this computer
        at most once."""
        rep = getattr(self, "iso_rep", None) or ready[0]
        if rep not in ready:
            rep = ready[0]
        view = DeploymentView(f"vsphere-vm-deployment {__version__}: placing the ISO", STAGE_STEPS)
        shared_view, shared_plan = self.view, self.plan
        self.view, self.plan, self.p.view = view, rep.plan, view
        dc = rep.plan.dc
        try:
            with view:
                try:
                    self._stage_iso()
                except VmDeployError as e:
                    for s in ready:
                        s.status, s.step, s.error, s.hint = FAILED, "Place the ISO", e.message, e.hint
                    return
                path = rep.plan.iso_datastore_path
                src_ds = dc.datastores.get(isolib.split(path)[0])
                copies: dict[str, str | VmDeployError] = {}
                pending = [s for s in ready if s is not rep and not (src_ds and s.target.hosts(dc) <= src_ds.hosts)]
                if not pending:
                    view.skip("copies", "every host can use it where it is")
                for s in ready:
                    if s is rep or s not in pending:
                        s.plan.iso_datastore_path = path
                for s in pending:
                    ds = s.target.datastore
                    if ds.name not in copies:
                        view.start("copies", f"{path} -> {ds.display_name} (server-side)")
                        try:
                            copies[ds.name], how = isolib.ensure_copied(
                                self.conn, dc.obj, path, ds.obj, isolib.copy_target(ds.name, path),
                                on_progress=lambda f: view.update("copies", fraction=f),
                                reuse_if=lambda full, src=path: self._same_iso(src, full))
                            view.note("copies", f"{copies[ds.name]} ({how})", style="dim")
                        except VmDeployError as e:
                            copies[ds.name] = e
                    got = copies[ds.name]
                    if isinstance(got, VmDeployError):
                        s.status, s.step, s.error, s.hint = FAILED, "Copy the ISO", got.message, got.hint
                    else:
                        s.plan.iso_datastore_path = got
                if pending:
                    bad = sum(1 for v in copies.values() if isinstance(v, VmDeployError))
                    view.done("copies", f"{len(copies) - bad} copy/copies ready" + (f", {bad} failed" if bad else ""),
                              status="warn" if bad else "done")
        finally:
            self.view, self.plan, self.p.view = shared_view, shared_plan, shared_view
        for s in ready:  # the builders find the ISO in place: nothing to upload or copy
            s.plan.iso_copy_from, s.plan.iso_copy_via_pc, s.plan.iso_found_on_datastore = None, False, False

    def _same_iso(self, source: str, full: str) -> bool:
        if self.image.sha256:
            return self._copy_is_genuine(full, "copies")
        return bool(self._same_remote(source, full))

    # ------------------------------------------------------------------------------------- building
    def _execute(self) -> None:
        ready = [s for s in self.slots if s.status == "ready"]
        if not ready:
            return
        dc = self.plan.dc
        host_limits = {}
        for s in ready:
            t = s.target
            # A DRS cluster gets the per-host limit for each of its usable hosts (DRS spreads the VMs over them).
            hosts = max(1, len(t.hosts(dc))) if t.drs else 1
            host_limits.setdefault(t.key, threading.Semaphore(self.n_per_host * hosts))
        uploads = threading.Semaphore(self.n_uploads)
        # --parallel limits the VMs being *built*. A VM waiting for its guest's address is not built any more, so it
        # gives its slot back (VmBuilder._wait_for_ip) and needs only a thread: more threads than build slots, so
        # the next VMs start while earlier ones wait for their address (up to several minutes each).
        builds = threading.Semaphore(self.n_vms)
        workers = min(len(ready), self.n_vms * WAITING_PER_BUILD)
        board = BatchView(self.slots, f"vsphere-vm-deployment {__version__}: building {len(ready)} VM(s)")
        for s in self.slots:
            s.row = RowView(s, self.cancel, plain=not board.enabled)
        with board, ThreadPoolExecutor(max_workers=workers, thread_name_prefix="vmdeploy") as pool:
            pending = {pool.submit(self._build_one, s, host_limits[s.target.key], builds, uploads)
                       for s in build_order(ready)}
            touched = time.monotonic()
            while pending:
                try:
                    _done, pending = wait(pending, timeout=0.25, return_when=FIRST_COMPLETED)
                    if pending and 0 < self.file.make_up_at <= time.monotonic():
                        self.save_progress()
                    # The builders work over sessions of their own. This one makes them, and is not used in between.
                    if time.monotonic() - touched > KEEP_ALIVE_S and self.clone_lock.acquire(blocking=False):
                        try:
                            keep_alive(self.conn)
                        finally:
                            self.clone_lock.release()
                        touched = time.monotonic()
                    if self.stop_on_failure and not self.stop_new.is_set() and \
                            any(s.status in (FAILED, PROBLEM) for s in ready):
                        self.stop_new.set()
                        log.warning("A VM failed and on_failure is stop: no new VMs are started")
                except KeyboardInterrupt:
                    self._interrupted(board)

    def _interrupted(self, board: BatchView) -> None:
        """Ctrl+C: stop starting new VMs; then let the running ones finish, or stop and clean them up. A second
        Ctrl+C stops and cleans up at once. (No new VMs may be started already, after a failure with on_failure: stop:
        that was not a Ctrl+C, so the first one still asks.)"""
        if self.interrupted:
            self.cancel.set()
            log.warning("Second Ctrl+C: stopping the running builds and cleaning up")
            return
        self.interrupted = True
        self.stop_new.set()
        log.warning("Ctrl+C: no new VMs are started")
        running = any(s.row and s.row.state == "running" for s in self.slots)
        choice = "stop"
        if running and self.p.interactive:
            try:
                with board.paused():
                    choice = self.p.select("Ctrl+C: no new VMs will be started. The VMs being built now:", [
                        ("Let them finish", "finish"), ("Stop them and clean up", "stop")], default="finish",
                        auto_single=False)
            except (UserAborted, KeyboardInterrupt):
                choice = "stop"
        if choice == "stop":
            self.cancel.set()

    def _build_one(self, s: Slot, host_limit: threading.Semaphore, builds: threading.Semaphore,
                   uploads: threading.Semaphore) -> None:
        """Take the host's slot, then a build slot (in that order, so a VM whose host is busy holds no build slot),
        build the VM, and give both back as soon as it only waits for its address."""
        row = s.row
        held: list[threading.Semaphore] = []

        def release() -> None:
            while held:
                held.pop().release()

        def take(limit: threading.Semaphore, reason: str) -> bool:
            row.set_waiting(reason)
            while not limit.acquire(timeout=0.5):
                if self.stop_new.is_set():
                    return False
            held.append(limit)
            return True

        try:
            ok = take(host_limit, f"waiting for its host (at most {self.n_per_host} at a time per host)") and \
                take(builds, f"waiting (at most {self.n_vms} VMs built at a time)")
            if not ok or self.stop_new.is_set():
                s.status, s.error = NOT_STARTED, "not started (the batch was stopped)"
                row.finish(NOT_STARTED)
                return
            s.status = BUILDING
            self.save_progress()
            VmBuilder(self, s, release, uploads).build()
            self.save_progress()
            if self.stop_on_failure and s.status in (FAILED, PROBLEM) and not self.stop_new.is_set():
                # Set here, before this worker can take the next VM (the main loop would notice it too late).
                self.stop_new.set()
                log.warning("%s failed and on_failure is stop: no new VMs are started", s.name)
        finally:
            release()

    # ------------------------------------------------------------------------------------- results
    def _results(self, finished: datetime | None = None) -> dict:
        """The results file's content: as it is now, or with the time the batch finished."""
        rows = [self._row(s) for s in self.slots]
        build_s = round(time.monotonic() - self.build_t0, 1) if self.build_t0 is not None else None
        return {
            "batch": True, "version": __version__, "batch_id": self.batch_id,
            "started": self.started.isoformat(timespec="seconds"),
            # null: the batch is running, or was stopped before its end; `saved` is when the file was last written
            "finished": finished.isoformat(timespec="seconds") if finished else None,
            "saved": datetime.now().isoformat(timespec="seconds"), "build_seconds": build_s,
            # which server the VMs' ids (moid) belong to: `destroy --batch` only deletes VMs on the same one
            "vcenter_uuid" if self.conn.is_vcenter else "esxi_uuid": self.server_id,
            "manifest": self.bo.manifest_path, "manifest_sha256": self.manifest_sha256,
            "image": self.image.display, "image_sha256": self.image.sha256, "datacenter": self.plan.dc.name,
            "totals": {k: sum(1 for r in rows if r["status"] == k) for k in (DEPLOYED, PROBLEM, FAILED, SKIPPED,
                                                                             NOT_STARTED, BUILDING)},
            "exit_code": exit_code([r["status"] for r in rows]) if finished else None,
            "warnings": [scrub(w) for w in self.batch_warnings], "vms": rows,
            # what was answered (never a password), so --retry-failed can ask nothing again
            "answers": saved_answers(self.p.answers),
            # the run this one retried (looked up by its name): `destroy --batch` on this file deletes that run's VMs too
            "retry_of": self.retry_runs[0][0].name if self.retry_runs else None,
            "retry_of_id": self.retry_doc.get("batch_id") if self.retry_doc else None,
            # how it was started, so `deploy --retry-failed FILE` needs nothing else
            "profile": self.o.profile.name, "source": self._source(),
            "options": {"parallel": self.bo.parallel, "parallel_uploads": self.bo.parallel_uploads,
                        "per_host": self.bo.per_host, "stop_on_failure": self.bo.stop_on_failure,
                        "keep_failed": self.bo.keep_failed},
        }

    def _finish(self) -> dict:
        for s in self.slots:
            if s.status == BUILDING:  # its worker ended without a result: never reported as not started
                s.status, s.error = FAILED, "its build ended unexpectedly (see the log)"
                s.kept, s.unconfirmed = s.vm_id is not None, True  # how far it came is not known: it may be complete
        doc = self._results(datetime.now())
        path = self.file.write(lambda: doc, last=True)
        if path:
            doc["results_file"] = str(path)
        earlier = self.retry_runs[0][0] if self.retry_runs else None
        print_summary(doc, doc["build_seconds"], path, self.bo.manifest_path, earlier)
        return doc

    def _source(self) -> dict | None:
        """The image as given on the command line (a local file by its full path, so a retry from another folder
        finds it). None when it was chosen in the questions: the saved answers cover that."""
        kind, value = self.o.image_kind, self.o.image_value
        if not kind:
            return None
        if kind == "local" and getattr(self.image, "path", None):
            value = str(Path(self.image.path).resolve())
        if kind == "url" and value and safe_url(value) != value:
            # a password or token in the URL (user:password@, a pre-signed query) is never saved, as in the logs:
            # a retry asks for --url again, and the saved SHA-256 checks it is the same image
            return {"kind": kind, "value": safe_url(value), "sha256": self.o.sha256, "redacted": True}
        return {"kind": kind, "value": value, "sha256": self.o.sha256}

    def _row(self, s: Slot) -> dict:
        r = s.result or {}
        # pattern_name: what --retry-failed matches (name_conflict: next-free may have made web-01 web-01-2)
        row = {"n": s.n, "name": s.name, "pattern_name": s.pattern_name, "host": s.target.where,
                "datastore": s.target.datastore.display_name if s.target.datastore else None,
                "address": s.address, "hostname": s.hostname,
                "status": s.status if s.status != "ready" else NOT_STARTED, "step": s.step,
                "error": scrub(s.error) if s.error else None, "hint": scrub(s.hint) if s.hint else None,
                "kept": s.kept, "created": s.created, "cleanup_failed": s.cleanup_failed,
                "unconfirmed": s.unconfirmed, "moid": s.vm_id or r.get("moid"),
                "instance_uuid": s.vm_uuid or r.get("instance_uuid"),
                # the VM it replaced: its ID and what became of it (null: none, or it was not touched)
                "replaced": {"moid": s.replace_vm.moid, "outcome": s.replaced} if s.replaced else None,
                # the folder that an import which broke off left on the datastore, or may have left (null: it did not)
                "datastore_folder": s.folder_left,
                "ip": r.get("ip"),
                "console_url": r.get("console_url"),
                "warnings": [scrub(w) for w in s.warnings + list(r.get("warnings") or [])],
                "timings_s": r.get("timings_s")}
        # every VM that other runs left and that is still there: the next retry looks for them, and may have no other file that
        # names them
        left = s.left if s.replaced != "deleted" and s.status not in (DEPLOYED, PROBLEM) else []
        return {**row, "left": left, "recovery": UNRESOLVED if left and s.unresolved else recovery(row)}


HIDDEN = "********"


def register_passwords(values: dict[str, str], props) -> None:
    """A VM's values of the image's password properties, as filled in for it, are never logged: a password set for
    one target, or through a pattern, is not the manifest value registered when the questions were asked."""
    for pr in props:
        if pr.password and values.get(pr.key):
            register_secret(str(values[pr.key]))


def ovf_value_problems(values: dict[str, str], props: dict) -> list[str]:
    """Why the image refuses each of a VM's OVF property values (a check failure for that VM). A password's value
    is never shown: the message reaches the screen, the results file and --json."""
    out = []
    for key, value in values.items():
        pr = props.get(key)
        if pr is not None and (why := ovflib.check_value(pr, value)):
            out.append(f"OVF property {key} = '{HIDDEN if pr.password else value}': {why}")
    return out


def _name_span(names: list[str], ends_only: bool = False) -> str:
    """'a, b, … z' (or 'a … z' with ends_only) for a preview of many names; all of them when there are few."""
    if len(names) <= 3:
        return ", ".join(names)
    return f"{names[0]} … {names[-1]}" if ends_only else f"{names[0]}, {names[1]}, … {names[-1]}"


def name_base(pkg, image) -> str:
    """The start of the suggested name pattern: the image's product name, or its file name without the extension
    (image_name_hint drops it, so nothing more is cut: 'rhel-9.4-x86_64-dvd', not 'rhel-9')."""
    return safe_vm_name(suggest_vm_name(image_name_hint(pkg, image), set()) or "vm")[:60]


def _words(text: str) -> list[str]:
    return [x for x in text.replace(",", " ").split() if x]


def split_addresses(text: str) -> tuple[str | None, list[str]]:
    """Typed addresses as (range, list): a range has a '-'; a list is separated by commas or spaces."""
    text = text.strip()
    return (text, []) if "-" in text else (None, _words(text))


def addresses_problem(text: str, count: int) -> str | None:
    """Why a typed range or list cannot give the batch's `count` VMs an address each, or None. A range is a pool
    (the addresses in use are skipped when the VMs get theirs); a list gives one address per VM, in order. The prefix
    is not known yet: a list entry without one is checked as a single address (all are checked again with it)."""
    if not text.strip():
        return "Type a range (192.0.2.50-192.0.2.69) or a list (192.0.2.50, 192.0.2.61)."
    rng, listed = split_addresses(text)
    if rng:
        return range_problem(rng, count, what="The range")
    try:
        address_list("static", range_text=None, listed=listed, prefix=32, gateway=None, count=count, what="The list")
    except ConfigError as e:
        return e.message
    return None


def _first_repeat(names: list[str]) -> str | None:
    seen: set[str] = set()
    for n in names:
        if n in seen:
            return n
        seen.add(n)
    return None


def build_order(ready: list[Slot]) -> list[Slot]:
    """The order the VMs are handed to the workers: round-robin over their targets (each target's first VM, then
    each one's second, ...; targets in batch order). A worker waits for its VM's host, so a queue that started with
    one host's VMs kept every worker on that host and the other hosts idle (simulated: 4 hosts x 50 VMs at
    --parallel 8 took 2.4 times as long, 3.4 VMs built at a time instead of 8)."""
    index: dict[int, int] = {}
    for s in ready:
        index.setdefault(id(s.target), len(index))
    return sorted(ready, key=lambda s: (s.i, index[id(s.target)]))


def slots_index(assignment, s: Slot, start: int) -> int:
    return s.n - start


def _grouped(items) -> list[tuple[str, str]]:
    """The same warning on many VMs is listed once, with the VMs' names."""
    by_text: dict[str, list[str]] = {}
    for texts, name in items:
        for text in texts:
            by_text.setdefault(text, []).append(name)
    return [(text, ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else ""))
            for text, names in by_text.items()]


def _host_folder(h: HostInfo) -> str:
    """'/Lab/Hosts' for a host inside host folders (the datacenter's own 'host' folder is the root)."""
    parts: list[str] = []
    obj = getattr(h.obj, "parent", None)
    while obj is not None and not isinstance(obj, vim.Datacenter):
        if isinstance(obj, vim.Folder):
            parts.append(obj.name)
        obj = getattr(obj, "parent", None)
    parts = parts[:-1]  # the datacenter's root host folder ("host")
    return "/" + "/".join(reversed(parts))


# ================================================================================================ one VM
class VmBuilder(Deployment):
    """Builds one VM of a confirmed batch: the single-VM steps, over its own session, without questions."""

    # Ctrl+C in a batch does not just stop the wait (BatchDeployment._interrupted asks what to do), so the
    # single-VM hint is left out.
    IP_WAIT_HINT = ""

    def __init__(self, parent: BatchDeployment, slot: Slot, release_slots, uploads: threading.Semaphore):
        super().__init__(parent.o)
        self.parent, self.slot = parent, slot
        self.view = slot.row
        self.p = Prompter(False, self.view)
        self.trust = copy.copy(parent.trust)  # shares the certificates already trusted in this run
        self.trust.prompter = self.p
        self.inv, self.image, self.appliance = parent.inv, parent.image, parent.appliance
        self.image_dc = parent.image_dc
        self.plan = slot.plan
        self.keep_partial = parent.keep_failed
        self.batch_spec, self.batch_id = parent.b, parent.batch_id
        self._release_slots = release_slots
        self._uploads = uploads

    def _say(self, markup: str) -> None:
        text = plain(markup)
        log.info("%s", text)
        self.view.note_line(text)

    def _status(self, text: str):
        text = _CTRL_C_SKIP.sub("", plain(text))
        log.info("%s", text)
        self.view.note_line(text)
        return contextlib.nullcontext()

    def _created(self, vm) -> None:
        super()._created(vm)
        self.slot.vm_id, self.slot.vm_uuid = self.vm_id, self.vm_uuid
        self.parent.save_progress()  # from here on the file can say which VM it is

    def _destroy(self, vm, what: str) -> None:
        if self.replaced == "unfinished":  # the VM this one replaces is deleted now: on record before it is
            self.slot.replaced = self.replaced
            self.parent.save_progress()
        super()._destroy(vm, what)

    def _wait_for_ip(self, vm, timeout: int):
        # Waiting for the guest is neither work on the host nor a build: let the next VMs start.
        self._release_slots()
        return super()._wait_for_ip(vm, timeout)

    def _sign_in(self) -> None:
        """This VM's own session, and everything of the plan as objects of that session."""
        with self.parent.clone_lock:
            ensure_session(self.parent.conn)  # a long batch can leave the main session idle too
            self.conn = clone_session(self.parent.conn)
        self.inv, self.plan = bound_to(self.conn, (self.parent.inv, self.slot.plan))

    def build(self) -> None:
        s, row = self.slot, self.view
        set_log_label(s.name)
        row.set_running()
        try:
            self.pkg = OvfPackage(self.parent.pkg.path) if self.parent.pkg else None  # its own file handle
            if self.image.is_iso:
                self._sign_in()
                self._deploy_iso()
            else:
                row.set_waiting("waiting for an upload slot")
                while not self._uploads.acquire(timeout=0.5):
                    row.check_cancel()
                row.set_running()
                try:
                    self._sign_in()  # only now: a session that waits for hours is ended as idle
                    self._deploy_ova()
                finally:
                    self._uploads.release()
            self._power_and_finish()
            s.result, s.status = self.summary, DEPLOYED
            row.finish(DEPLOYED, self.summary.get("ip") or "")
        except BaseException as e:  # noqa: BLE001 - a failure stays with this VM
            row.cleaning = True
            s.step = row.running_title() or s.step or ("" if self.conn else "open its own session")
            # a vSphere fault's text, not pyVmomi's dump of the whole fault object
            s.error = scrub(getattr(e, "message", None) or fault_message(e) or type(e).__name__)
            s.hint = getattr(e, "hint", None)
            if not isinstance(e, VmDeployError | KeyboardInterrupt):
                log.exception("Unexpected error while building %s", s.name)
            row.fail_running(s.error)
            if self.vm_ready:
                s.status, s.kept = PROBLEM, True
                s.result = self.summary or None
            else:
                s.status = FAILED
            try:
                self._clean_up(e)
            except BaseException as ce:  # noqa: BLE001 - never hide the build failure
                log.warning("clean-up of %s failed: %s", s.name, ce)
            s.created = self.vm_id is not None  # also when it is deleted again by now
            s.cleanup_failed = self.cleanup_failed  # it says so on the row, but the summary must not say "deleted"
            s.unconfirmed = self.unconfirmed
            s.folder_left = self.folder_left
            if s.status == FAILED and self.keep_partial and self.created and self.vm is not None:
                s.kept = True
            row.finish(s.status, s.error)
        finally:
            s.vm_id, s.vm_uuid, s.replaced = self.vm_id, self.vm_uuid, self.replaced
            if self.pkg:
                self.pkg.close()
            if self.conn:
                self.conn.close()
            set_log_label(None)


# ================================================================================================ the screen
class RowView(DeploymentView):
    """One VM's steps, shown as one row of the batch table (or as plain lines without a terminal). The builder
    calls it like the single-VM view; it also stops the build when the batch is cancelled (Ctrl+C)."""

    def __init__(self, slot: Slot, cancel: threading.Event, plain: bool):
        super().__init__(slot.name, STEPS, enabled=False)
        self.slot, self.cancel, self.plain = slot, cancel, plain
        self.cleaning = False
        self.state = "queued"  # queued | waiting | running | done states (deployed, failed, ...)
        self.wait_reason = ""
        self.moved, self.total, self.t0, self.t_end = 0, None, None, None
        self.last = ""
        self._speed_mark = (0.0, 0)
        self.speed = 0.0

    def check_cancel(self) -> None:
        if self.cancel.is_set() and not self.cleaning:
            raise UserAborted("Stopped (Ctrl+C).")

    def set_waiting(self, reason: str) -> None:
        self.state, self.wait_reason = "waiting", reason

    def set_running(self) -> None:
        self.state = "running"
        self.t0 = self.t0 or time.monotonic()

    def finish(self, status: str, detail: str = "") -> None:
        self.state, self.t_end = status, time.monotonic()
        self.last = detail or self.last
        if self.plain:
            console.print(f"{self.slot.name}: {status}" + (f" ({detail})" if detail else ""), markup=False)

    def running_title(self) -> str | None:
        return next((s.title for s in self.steps.values() if s.status == "running"), None)

    def start(self, key: str, detail: str = "") -> None:
        self.check_cancel()
        super().start(key, detail)

    def update(self, key: str, detail: str | None = None, fraction: float | None = None) -> None:
        self.check_cancel()
        super().update(key, detail, fraction)

    def note_line(self, text: str) -> None:
        self.last = text
        if self.plain:
            console.print(f"{self.slot.name}: {text}", markup=False)

    def note(self, key: str, text: str, style: str = "yellow") -> None:
        super().note(key, text, style)
        self.last = text

    def _log_plain(self, text: str) -> None:
        if self.plain:
            console.print(f"{self.slot.name}: {text.strip()}", markup=False)

    def begin_transfer(self, key: str, description: str, total: int | None):
        self.check_cancel()
        self._transfer_step = key  # done(key) ends the transfer, so the next step shows no stale percentage
        self.moved, self.total = 0, total
        self._speed_mark = (time.monotonic(), 0)
        last_log = [0.0]

        def advance(nbytes: int) -> None:
            self.check_cancel()
            self.moved += nbytes
            if total:
                self.steps[key].fraction = min(1.0, self.moved / total)
            now = time.monotonic()
            t0, m0 = self._speed_mark
            if now - t0 >= 2:
                self.speed = (self.moved - m0) / (now - t0)
                self._speed_mark = (now, self.moved)
            if self.plain and now - last_log[0] > 10:
                last_log[0] = now
                pct = f"{self.moved * 100 / total:.0f}%" if total else human_size(self.moved)
                console.print(f"{self.slot.name}: {description}: {pct}", markup=False)

        return advance

    def end_transfer(self) -> None:
        self.total, self._transfer_step = None, None

    @contextlib.contextmanager
    def paused(self, header: str | None = None):
        yield


_CTRL_C_SKIP = re.compile(r"\s*\(Ctrl\+C to skip[^)]*\)")

_STATE_STYLE = {DEPLOYED: ("✔", "green"), PROBLEM: ("!", "yellow"), FAILED: ("✖", "bold red"),
                SKIPPED: ("–", "dim"), NOT_STARTED: ("–", "dim")}


class BatchView:
    """The live table: one row per VM, the running ones first when they do not all fit on the screen."""

    def __init__(self, slots: list[Slot], title: str):
        self.slots, self.title = slots, title
        self.enabled = console.is_terminal
        self._live: Live | None = None
        self.t0 = time.monotonic()

    def _new_live(self) -> Live:
        return Live(get_renderable=self._render, console=console, refresh_per_second=4, transient=True,
                    redirect_stderr=False, redirect_stdout=False)

    def __enter__(self) -> BatchView:
        if self.enabled:
            self._live = self._new_live()
            self._live.start()
        return self

    def __exit__(self, *exc) -> None:
        if self._live:
            self._live.stop()
            self._live = None
        if self.enabled:
            console.print(self._render(final=True))

    @contextlib.contextmanager
    def paused(self):
        live = self._live
        if live:
            live.stop()
        try:
            yield
        finally:
            if live and self._live is live:
                self._live = self._new_live()  # not live.start(): see DeploymentView.paused
                self._live.start()

    def _render(self, final: bool = False):
        rows = [s for s in self.slots if s.row is not None and s.status != SKIPPED]
        counts: dict[str, int] = {}
        for s in self.slots:
            state = s.status if s.status != "ready" else (s.row.state if s.row else "queued")
            if s.row and s.row.cleaning and s.row.state == "running":
                state = "cleaning up"
            counts[state] = counts.get(state, 0) + 1
        room = max(5, console.height - 8) if not final else len(rows)
        if len(rows) > room:
            active = [s for s in rows if s.row.state in ("running", "waiting")]
            done = [s for s in rows if s.row.state not in ("running", "waiting", "queued")]
            rows = (active + done[-max(0, room - len(active)):])[:room]
        t = Table(box=None, padding=(0, 1), expand=True, show_header=False)
        t.add_column(width=2)
        t.add_column(no_wrap=True)
        t.add_column(no_wrap=True, style="dim")
        t.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        t.add_column(justify="right", no_wrap=True, style="dim")
        for s in rows:
            r = s.row
            if r.state in _STATE_STYLE:
                icon, style = _STATE_STYLE[r.state]
                text = Text(f"{r.state}" + (f": {r.last}" if r.last else ""), style=style)
                took = duration((r.t_end or time.monotonic()) - r.t0) if r.t0 else ""
            elif r.state == "running" and r.cleaning:
                icon = "⠿"
                text = Text("cleaning up", style="bold yellow")
                if r.last:
                    text.append(f"  {r.last}", style="dim")
                took = duration(time.monotonic() - r.t0) if r.t0 else ""
            elif r.state == "running":
                icon = "⠿"
                title = r.running_title() or "starting"
                step = next((x for x in r.steps.values() if x.status == "running"), None)
                detail = step.detail if step else ""
                text = Text(title, style="bold")
                if r.total:
                    pct = r.moved * 100 / r.total
                    text.append(f"  {pct:3.0f}%  {human_size(r.speed)}/s" if r.speed else f"  {pct:3.0f}%",
                                style="cyan")
                elif detail:
                    text.append(f"  {detail}", style="dim")
                took = duration(time.monotonic() - r.t0) if r.t0 else ""
            else:
                icon, text, took = "…", Text(r.wait_reason or "queued", style="dim"), ""
            t.add_row(icon, s.name, s.target.where, text, took)
        summary = ", ".join(f"{n} {k}" for k, n in counts.items())
        from rich.console import Group
        from rich.panel import Panel

        return Panel(Group(t, Text(summary + f"   {duration(time.monotonic() - self.t0)}", style="dim")),
                     title=f"[bold]{esc(self.title)}", title_align="left", border_style="cyan")


# ================================================================================================ summary
def save_results(doc: dict, stem: str) -> Path | None:
    """Write a batch's results file, without which it cannot be retried or deleted as a whole: in the log folder,
    or the standard one when that cannot be written now (a share gone offline during a long batch, also one named
    by VMDEPLOY_LOG_DIR). Never over another file: a batch started in the same second (another run, or another
    computer sharing the folder) gets <stem>-2.json. None when no folder can be written."""
    folders: list[Path] = []
    try:
        folders.append(log_dir())
    except OSError as e:
        log.warning("the log folder cannot be used now (%s): the results file goes to the standard folder", e)
    folders.append(default_log_dir())
    text = json.dumps(doc, indent=2)
    for folder in dict.fromkeys(folders):
        try:
            ensure(folder)
            for k in range(1, 100):
                path = folder / (f"{stem}.json" if k == 1 else f"{stem}-{k}.json")
                try:
                    f = localstate.create(path)
                except FileExistsError:
                    continue
                try:
                    with f:
                        _write_out(f, text)
                    return path
                except OSError:  # e.g. the disk is full: no half a file is left behind
                    path.unlink(missing_ok=True)
                    raise
        except OSError as e:
            log.warning("could not write the results file in %s: %s", folder, e)
    return None


def _write_out(f, text: str) -> None:
    f.write(text)
    f.flush()
    os.fsync(f.fileno())


def _replace_file(path: Path, text: str, tries: int = 5) -> None:
    """New content for a file, as a whole: whoever reads it, or a crash at any moment, finds the old or the new one.
    Windows refuses that while another program (e.g. a virus scanner) has one of the two open: tried for a moment."""
    fd, tmp = tempfile.mkstemp(prefix=".vmdeploy-results-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            _write_out(f, text)
        shutil.copymode(path, tmp)
        for left in reversed(range(tries)):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if not left:
                    raise
                time.sleep(0.2)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class ResultsFile:
    """The results file of a running batch: created before its first change, then saved again as it goes on, from any of
    its threads. A save that fails while it runs is tried again at a later one; the last one falls back to a new file.
    One that Windows refuses (_replace_file) is also made up for while VMs are built (_execute), not only when the next
    one starts, exists or ends. Once the end of the batch was saved, no other save follows."""
    PAUSE_S = 30  # after a failed save, so that a share that does not answer does not hold up every VM
    REFUSED_S = 2  # after a refused one: Windows refuses at once, and only while the other program has the file open

    def __init__(self, stem: str):
        self.stem, self.path, self.lock = stem, None, threading.Lock()
        self._again = 0.0
        self.make_up_at = 0.0  # when to make up for the last save, which was refused; 0: it was not
        self.ended = False

    def write(self, content: Callable[[], dict], last: bool = False) -> Path | None:
        """Save what `content()` gives now. Returns the file, or None when it could not be saved."""
        with self.lock:
            if not last and (self.ended or time.monotonic() < self._again):
                return None
            self.ended = last
            if self.path is None:
                self.path = save_results(content(), self.stem)
                self._again = 0.0 if self.path else time.monotonic() + self.PAUSE_S
                return self.path
            due = last or time.monotonic() >= self.make_up_at  # if not: refused just now, and nobody waits for it again
            for attempt in range(5 if last else 1):
                try:
                    _replace_file(self.path, json.dumps(content(), indent=2), tries=5 if due else 1)
                    self.make_up_at = 0.0
                    return self.path
                except OSError as e:  # Windows: also while another program has the file open
                    problem = e
                    if attempt < 4 and last:
                        time.sleep(0.2)
            refused = isinstance(problem, PermissionError)
            if last or not (refused and self.make_up_at):  # said once, not at every try
                log.warning("could not save the results file %s: %s", self.path, problem)
            if not refused:
                self._again, self.make_up_at = time.monotonic() + self.PAUSE_S, 0.0
            elif due:
                self.make_up_at = time.monotonic() + self.REFUSED_S
            if not last:
                return None
            log.warning("%s keeps an earlier state of this batch; its end goes to a new file", self.path)
            return save_results(content(), self.stem)


def confirm_ended(p: Prompter, f: Path, doc: dict) -> None:
    """A results file that has no end yet: its batch may still be running, and deleting or deploying its VMs now would
    get in its way. Only someone who can tell may go on, so not with --yes."""
    if results.finished(doc):
        return
    names = [r["name"] for r in doc["vms"] if r["status"] == BUILDING]
    text = (f"{f.name}: this batch did not finish, or is still running (last saved {doc.get('saved') or '?'}). The file "
            "has what was known then" + ("" if "finished" in doc else "; it has no entry for the batch's end, which vmdeploy "
                                         "always writes, so it may have been changed")
            + (f"; being built: {', '.join(names[:5])}"
                                         f"{f' and {len(names) - 5} more' if len(names) > 5 else ''}" if names else "")
            + ". It lacks any VM made after that: look at `vmdeploy list`")
    if not p.interactive:
        raise ConfigError(text + ". Nothing was changed.",
                          hint="Make sure that it is not running any more, then run this without --yes.")
    warn(text + ".")
    if not p.confirm("Has that run ended, and do you want to go on?", default=False, assume=False):
        raise UserAborted("Cancelled. Nothing was changed.")


def results_arg(path: Path) -> str:
    """A results file as a command names it: its name alone when it is in the log folder (looked up there), else
    its path, quoted when it has spaces (a folder such as "OneDrive - Company" would split the command). Also its
    path when the chosen folder could not be used and the file went to the standard one: once that folder (a share)
    is back, a name alone is looked up there."""
    try:
        folder = log_dir()
        if log_dir_problem() is None and Path(folder).resolve() == path.parent.resolve():
            return path.name
    except OSError:  # the log folder cannot be reached: the full path
        pass
    text = str(path)
    return f'"{text}"' if any(c.isspace() for c in text) else text


def _folder_left(r: dict) -> str:
    """What the summary says of the folder of a VM whose import broke off (markup). Nothing when it is gone."""
    left = r.get("datastore_folder") or {}
    folder = esc(left.get("path") or f"on {r.get('datastore') or 'its datastore'}")
    return {"left": f", but NOT its folder {folder}: check that no VM uses it, then delete it in the vSphere Client",
            "unknown": f"; its folder {folder} may still be there: look for it in the vSphere Client",
            }.get(left.get("outcome"), "")


def print_summary(doc: dict, seconds: float | None, path: Path | None, manifest_path: str | None,
                  earlier: Path | None = None) -> None:
    """`seconds`: from the confirmed review to the end (the time spent answering questions is not counted). `earlier`:
    the results file this run retried."""
    rows = doc["vms"]
    totals = doc["totals"]
    parts = [f"{totals[DEPLOYED] + totals[PROBLEM]} deployed"]
    parts += [f"{totals[k]} {label}" for k, label in ((FAILED, "failed"), (SKIPPED, "skipped"),
                                                      (NOT_STARTED, "not started")) if totals[k]]
    style = "bold green" if doc["exit_code"] == 0 else "bold yellow" if doc["exit_code"] == 4 else "bold red"
    took = f" in {duration(seconds)}" if seconds is not None else ""
    console.print(Text(f"\nBatch finished{took}: " + ", ".join(parts), style=style))

    hosts = tally_by_host(rows)
    t = Table(box=None, padding=(0, 2), header_style="bold")
    for col in ("Host", "Deployed", "Failed", "Skipped", "Not started"):
        t.add_column(col, justify="left" if col == "Host" else "right")
    for host, tally in hosts.items():
        bad = tally.failed or tally.skipped or tally.not_started
        t.add_row(Text(host, style="yellow" if bad else ""), str(tally.deployed), str(tally.failed or ""),
                  str(tally.skipped or ""), str(tally.not_started or ""))
    console.print(t)

    problems = [r for r in rows if r["status"] != DEPLOYED]
    if problems:
        console.print(Text("\nNot deployed, or deployed with a problem (where to look):", style="bold"))
        p = Table(box=None, padding=(0, 2), header_style="bold")
        for col in ("VM", "Host", "Result", "Step", "Why"):
            p.add_column(col, overflow="fold")
        for r in problems:
            result = {FAILED: "failed", SKIPPED: "skipped", NOT_STARTED: "not started", PROBLEM: "deployed, problem"}
            what = result.get(r["status"], r["status"])
            if r.get("kept"):
                what += " (VM kept)"
            elif r.get("cleanup_failed"):
                what += " (the partial VM could NOT be deleted: it is still there)"
            elif r.get("unconfirmed"):
                what += " (it could not be found out whether the VM was created: look for it)"
            elif r["status"] == FAILED and r.get("created", True):
                what += f" (partial VM deleted{_folder_left(r)})"
            if r["status"] == FAILED and r.get("replaced"):
                what += {"deleted": "; the existing VM it replaces WAS DELETED"}.get(
                    r["replaced"].get("outcome"), "; deleting the existing VM did NOT finish: check it")
            why = (r.get("error") or "") + (f"  hint: {r['hint']}" if r.get("hint") else "")
            p.add_row(esc(r["name"]), esc(r["host"] or "?"), what, esc(r.get("step") or ""), esc(why))
        console.print(p)
        left = [r["name"] for r in problems if recovery(r) == LEFT_BEHIND and r["status"] != PROBLEM]
        unknown = [name for r in problems if r.get("recovery", recovery(r)) == UNRESOLVED
                   for name in dict.fromkeys([r["name"], *(r.get("left") or [])])]
        if left:
            console.print(f"[yellow]Not undone by a retry: {esc(', '.join(left))}. A VM or its folder is still there, or "
                          "the VM it replaces is gone (vmdeploy cannot bring back a deleted VM).[/]")
        if unknown:
            console.print(f"[yellow]Not known what is on the server now: {esc(', '.join(unknown))}. Look for them in the "
                          "vSphere Client before you retry or delete anything.[/]")
    deployed = [r for r in rows if r["status"] in (DEPLOYED, PROBLEM)]
    if deployed and len(deployed) <= 30:
        console.print(Text("\nDeployed:", style="bold"))
        d = Table(box=None, padding=(0, 2), header_style="bold")
        for col in ("VM", "Host", "IP address"):
            d.add_column(col, overflow="fold")
        for r in deployed:
            d.add_row(esc(r["name"]), esc(r["host"] or "?"), esc(r.get("ip") or "-"))
        console.print(d)
        links = [r for r in deployed if r.get("console_url")]
        if links:
            # One line each, never broken by Rich (soft_wrap): a link folded inside a table cell cannot be clicked
            # or copied in one piece.
            console.print(Text("\nConsole links:", style="bold"))
            for r in links:
                console.print(Text(f"  {r['name']}  ", style="dim") + Text(r["console_url"]), soft_wrap=True)
    elif deployed:
        console.print(f"\n{len(deployed)} VMs deployed (each one's address and console link are in the results file).")
    for w in doc.get("warnings") or []:
        console.print(f"[yellow]! {esc(w)}[/]")
    if path:
        # Commands on one line each (soft_wrap: Rich broke one inside a folder name), with the file's name alone when
        # it is in the log folder (where a name is looked up): short, and nothing to quote.
        console.print(Text("\nResults saved: ") + Text(str(path)), soft_wrap=True)
        arg = results_arg(path)
        if any(holds_vm(r) for r in rows):
            also = " (and the run it retried)" if doc.get("retry_of") else ""
            both = ""
            if earlier is not None and earlier.absolute().parent.resolve() != path.absolute().parent.resolve():
                both = f"--batch {results_arg(earlier)} "  # looked up only beside this file: name it
            console.print(f"[dim]To delete this batch's VMs{also} later: vmdeploy destroy {esc(both)}--batch "
                          f"{esc(arg)}[/]", soft_wrap=True)
        if problems and any(r["status"] in (FAILED, SKIPPED, NOT_STARTED) for r in problems):
            # everything else (manifest, image, profile, answers) is in the results file
            console.print(f"Retry the ones that were not deployed: [bold]vmdeploy deploy --retry-failed "
                          f"{esc(arg)}[/]  (or --retry-failed latest)", soft_wrap=True)
    elif doc.get("vms"):
        console.print("[yellow]! The results file could not be saved (the log says why): delete or retry this "
                      "batch's VMs one by one.[/]")
    lf = current_log_file()
    if lf:
        console.print(f"[dim]Log: {esc(str(lf))}[/]")


# ================================================================================================ destroy --batch
_DESTROY_PROPS = [*IDENTITY_PROPS, "config.hardware.device", "runtime.powerState"]


@dataclass
class DoomedVM:
    """One VM of a batch's results, as found now."""
    name: str  # as the results file has it
    host: str | None  # where it is now; for a VM that is not there, the results file's
    datacenter: str
    vm: ExistingVM | None = None  # its name now may be another one (a VM found by its ID may have been renamed)
    power: str = ""
    isos: list[str] = field(default_factory=list)  # vmdeploy ISO copies it uses
    why: str | None = None  # not deleted: why
    gone: bool = False  # not there any more: nothing to do

    @property
    def label(self) -> str:
        return self.vm.name if self.vm else self.name


def with_retried_runs(files: list[Path]) -> list[Path]:
    """The results files, each preceded by the runs it retried (results.with_earlier), so one `destroy --batch` on a
    retry's file deletes the first run's VMs too. Each file once; a retried run's file that is not there any more is
    said and skipped."""
    out: list[Path] = []
    seen: set[str] = set()
    for f in files:
        runs, gone = results.with_earlier(Path(f))
        if gone:
            console.print(Text(f"! {runs[-1][0].name} retried {gone}, which is not in its folder or the log folder: only "
                               "the VMs of the files given are listed.", style="yellow"), soft_wrap=True)
        for path, _doc in reversed(runs):
            key = str(path.resolve()).lower()
            if key in seen:
                continue
            seen.add(key)
            if path != Path(f):
                console.print(Text("Also the run it retried: ", style="dim") + Text(str(path)), soft_wrap=True)
            out.append(path)
    return out


def holds_vm(r: dict) -> bool:
    """Whether a results row's VM is there (unless deleted since): deployed, deployed with a problem, a failed VM
    that was kept, one whose deletion failed, or one that may have been created (unconfirmed, or being built when the
    file was saved)."""
    return (r.get("status") in (DEPLOYED, PROBLEM, BUILDING) or bool(r.get("kept")) or bool(r.get("cleanup_failed"))
            or bool(r.get("unconfirmed")))


def _left_alone(r: dict) -> list[str]:
    """The names of the VMs that a results row's run found and left alone (_check_left)."""
    return r.get("left") or ([r["name"]] if r["status"] == SKIPPED and r.get("recovery") == UNRESOLVED else [])


def _pattern_name(r: dict) -> str:
    """The name that a results row's VM has in the batch: its own can be another one (name_conflict: next-free)."""
    return r.get("pattern_name") or r["name"]


def _is_vm(r: dict, run: dict, x: ExistingVM) -> bool:
    """Is this VM the one of a results row? By its instance UUID (its ID, in a file of 0.2.0), or by its name and the batch that
    its Notes name."""
    if r["instance_uuid"] == x.uuid if r.get("instance_uuid") else r.get("moid") == x.moid:
        return True
    return r["name"] == x.name and bool(x.batch) and x.batch == run.get("batch_id")


MAY_BE_COMPLETE, UNCONFIRMED, INCOMPLETE = "may be complete", "unconfirmed", "incomplete"


def doubt(r: dict, ended: bool) -> str | None:
    """What a results row leaves open about its VM, if that is there. MAY_BE_COMPLETE: its run has no end (`ended`), so the
    file can be older than the VM, or a retry left it alone. UNCONFIRMED: its run was interrupted while the server created
    it, and never learned what became of it. INCOMPLETE: its run could not delete it. None: nothing."""
    if r["status"] == BUILDING or _left_alone(r) or (not ended and r["status"] in (NOT_STARTED, DEPLOYED, PROBLEM)):
        return MAY_BE_COMPLETE
    return UNCONFIRMED if r.get("unconfirmed") else INCOMPLETE if r.get("cleanup_failed") else None


def held_addresses(docs: list[dict]) -> list[tuple[str, str]]:
    """(address, VM name) for each VM that these runs (results files' content) left with an address. vCenter does not see
    the address of a VM that is powered off (power_on: false) or has no VMware Tools, so without this a retry could give
    it to another VM."""
    return [(str(r["address"]).split("/")[0].strip(), str(r["name"]))
            for doc in docs for r in doc["vms"] if r.get("address") and holds_vm(r)]


def load_batch_vms(files: list[Path]) -> tuple[list[tuple[dict, str | None]], set[str]]:
    """(results row, the server its ID belongs to: inventory.server_uuid) for every VM the results files say exists
    (holds_vm), and the datacenters. A VM in several files (a retry) counts once, from the last file that lists
    it: by its ID, or its name when that file has none (files of older versions have no ID for a failed VM). Two
    batches cannot have made the same VM."""
    rows: dict[tuple, tuple[dict, str | None]] = {}
    dcs: set[str] = set()
    for f in files:
        doc = results.read(Path(f))
        dc = str(doc.get("datacenter") or "")
        dcs.add(dc)
        for r in doc["vms"]:
            if holds_vm(r):
                server = results.server_of(doc, r)
                row = {**r, "datacenter": dc, "file": Path(f).name, "profile": doc.get("profile"),
                       "batch_id": doc.get("batch_id")}
                by_name = (server, dc, None, r["name"])
                if r.get("moid"):
                    rows.pop(by_name, None)
                    key = (server, dc, r["moid"])
                    if key in rows and rows[key][0]["batch_id"] != row["batch_id"]:
                        raise ConfigError(f"{rows[key][0]['file']} and {row['file']} are different batches, but both list "
                                          f"the VM {r['moid']} as theirs. One of them was edited. Nothing was deleted.")
                    rows[key] = (row, server)
                else:
                    rows[by_name] = (row, server)
    return list(rows.values()), dcs


def _destroy_command(r: dict) -> str:
    """The command that deletes a results row's VM on its own (looked up by its name, and asked about). The file may
    have been edited by someone else, and this is meant to be copied into a shell: a name with characters that mean
    something there, or one that looks like an option, is left for the user to type."""
    def word(text: object, placeholder: str) -> str:
        if not isinstance(text, str) or not re.fullmatch(r"[\w.(][\w .()+,@-]*", text):
            return placeholder
        return text if re.fullmatch(r"[\w.-]+", text) else f'"{text}"'

    return f"vmdeploy destroy {word(r['name'], 'NAME')} --datacenter {word(r['datacenter'], 'DATACENTER')}"


def require_same_server(conn, rows: list[tuple[dict, str | None]]) -> None:
    """Stop unless every row's VM is known to be on the server signed in to. Another vCenter (a lab, a recovery site)
    can have VMs of the same names, with vmdeploy's marker too, so a name never stands in for the ID, and there is
    no option to go ahead anyway."""
    where = conn.profile.endpoint
    here = server_uuid(conn)
    if not here:
        raise ConfigError(f"Could not read which server {where} is, so the VMs of a results file cannot be told from "
                          "others with the same names. Nothing was deleted.",
                          hint="Delete them one by one with `vmdeploy destroy NAME`.")

    def files(some: list[dict]) -> str:
        return ", ".join(sorted({r["file"] for r in some}))

    others = [r for r, server in rows if server and str(server).lower() != here.lower()]
    if others:
        used = sorted({r["profile"] for r in others if isinstance(r["profile"], str) and r["profile"]})
        raise ConfigError(f"{files(others)}: this batch was deployed to another server than {where}. VMs of the same "
                          "names here are not the ones it deployed. Nothing was deleted.",
                          hint="Sign in to the server it was deployed to, with -p PROFILE"
                               + (f" (that run used the profile {' / '.join(used)})" if used else "") + ".")
    unknown = [r for r, server in rows if not server]
    if unknown:
        console.print(Text(f"{len(unknown)} VM(s) whose server the results file does not name. If they are on {where}, "
                           "these commands show and delete them one by one:"), soft_wrap=True)
        for r in unknown:
            console.print(Text(f"  {r['name']}: ", style="bold") + Text(_destroy_command(r)), soft_wrap=True)
        raise ConfigError(f"{files(unknown)}: this file does not say which server its VMs are on (an older version "
                          "wrote it, or the server could not be read). VMs are never deleted by their names alone. "
                          "Nothing was deleted.",
                          hint="Check with `vmdeploy list` that the VMs are on this server, then use the commands "
                               "above, without --yes.")


def find_batch_vms(conn, rows: list[tuple[dict, str | None]], dcs: set[str]) -> list[DoomedVM]:
    """Find each VM by its ID, in one read per datacenter (a VM renamed since is still found; IDs are not reused),
    on the server the batch deployed to and no other. Only VMs whose Notes carry the vmdeploy marker may be
    deleted. A VM the file has no ID for is listed, not deleted."""
    from .inventory import discover
    from .isocopies import copies_attached

    require_same_server(conn, rows)
    inv = discover(conn)
    by_id: dict[tuple[str, str], tuple] = {}
    names: set[tuple[str, str]] = set()
    for dc in dcs:
        if dc not in inv.datacenters:
            raise ConfigError(f"No datacenter named '{dc}' on this server. Nothing was deleted.",
                              hint="It was renamed since, or this account may not see it.")
        for vm, props in vm_properties(conn, _DESTROY_PROPS, root=inv.datacenters[dc].vm_folder):
            by_id[(dc, vm._moId)] = (vm, props)
            names.add((dc, str(props.get("name", ""))))
    out: list[DoomedVM] = []
    for r, _server in rows:
        d = DoomedVM(name=r["name"], host=r.get("host"), datacenter=r["datacenter"])
        out.append(d)
        hit = by_id.get((d.datacenter, r["moid"])) if r.get("moid") else None
        if hit is None and (r.get("moid") or (d.datacenter, d.name) not in names):
            d.gone = True
            d.why = "not found (already deleted" + ("" if r.get("moid") else ", or renamed") + ")"
            continue
        if hit is None:
            d.why = f"the results file has no ID for it; if it is this batch's VM: {_destroy_command(r)}"
            continue
        vm, props = hit
        d.vm = existing_vm(vm, props, inv.datacenters[d.datacenter])
        d.host = d.vm.host
        d.power = {"poweredOn": "on", "poweredOff": "off", "suspended": "suspended"}.get(
            str(props.get("runtime.powerState", "")), "")
        d.isos = [path for _dc, path in copies_attached(props.get("config.hardware.device"), None)]
        expected = r.get("instance_uuid")
        if expected and expected != d.vm.uuid:
            d.why = "not the VM this batch deployed: its instance UUID is another one, or cannot be read"
        elif not expected and not conn.is_vcenter:  # an ESXi host numbers its VMs itself and may use a number again
            d.why = f"the results file has no instance UUID for it; if it is this batch's VM: {_destroy_command(r)}"
        elif not d.vm.marked:
            d.why = "not deployed by vmdeploy (its Notes have no vmdeploy marker)"
        elif vmnotes.field(props.get("config.annotation"), "batch") != (r.get("batch_id") or ""):
            d.why = ("not known to be this batch's: its Notes name another batch, or none, than the results file; if it is "
                     f"one to delete: {_destroy_command({**r, 'name': d.vm.name})}")
    return out


def destroy_batch(conn, p: Prompter, files: list[Path]) -> tuple[int, list[tuple[str, str]]]:
    """`vmdeploy destroy --batch FILE...`: one list, one confirmation, then each VM in turn, read once more right before
    it is deleted (a failure does not stop the others). Returns (exit code, the ISO copies the deleted VMs used, as
    (datacenter, path))."""
    from .access import delete_vm

    given = with_retried_runs(files)
    rows, dcs = load_batch_vms(given)
    docs = [results.read(f) for f in given]
    followed = {doc["retry_of_id"] for doc in docs if doc.get("retry_of_id")}  # a retry asked about it already
    done = 0  # the exit code when nothing that the files list is left
    for f, doc in zip(given, docs, strict=True):
        if doc.get("batch_id") not in followed:
            confirm_ended(p, f, doc)
        elif not results.finished(doc):  # it is over, but that is all the retry asked
            done = PARTLY_EXIT_CODE  # some may be
            warn(f"{f.name}: this batch did not finish. The file lacks any VM made after it was last saved: look at "
                 "`vmdeploy list`.")
    if not rows:  # not before that: a file without an end can lack VMs
        console.print("The results file lists no deployed VMs: nothing was deleted.")
        return done, []
    vms = find_batch_vms(conn, rows, dcs)
    doomed = [d for d in vms if d.vm is not None and not d.why]
    t = Table(box=None, padding=(0, 2), header_style="bold")
    for col in ("VM", "Folder", "Host", "Power", "Action"):
        t.add_column(col, overflow="fold")
    for d in vms:
        label = Text(d.label) + (Text(f" (was {d.name})", style="dim") if d.label != d.name else Text(""))
        note = Text(d.why or "delete", style="dim" if d.gone else "yellow" if d.why else "red")
        t.add_row(label, esc(d.vm.folder if d.vm else "-"), esc(d.host or "?"), d.power, note)
    console.print(Text(f"On {conn.profile.endpoint}:"))
    console.print(t)
    if not doomed:
        console.print("Nothing to delete." if all(map(results.finished, docs)) else
                      "Nothing to delete among the VMs that are listed.")
        return (4 if any(d.why and not d.gone for d in vms) else done), []
    if not p.confirm(f"Permanently delete these {len(doomed)} VM(s) on {conn.profile.endpoint} and their disks? "
                     "This cannot be undone.",
                     default=False, assume=True):
        raise UserAborted("Nothing was deleted.")
    failed: list[DoomedVM] = []
    isos: list[tuple[str, str]] = []
    for k, d in enumerate(doomed):
        name = d.label
        try:
            if why := changed_since_read(conn, d.vm):  # the confirmation may have waited a long time
                raise DeploymentError(f"not deleted: {why}")
            delete_vm(d.vm.obj, name)
        except KeyboardInterrupt:
            left = doomed[k:]
            for x in left:
                x.why = "stopped (Ctrl+C) before it was deleted" if x is not d else \
                    "stopped (Ctrl+C) while it was being deleted: check it in vCenter"
            console.print(f"[yellow]Stopped (Ctrl+C): {len(left)} VM(s) not deleted or not finished.[/]")
            log.warning("destroy --batch stopped with Ctrl+C; not deleted: %s",
                        ", ".join(x.label for x in left))
            failed += left
            break
        except Exception as e:  # noqa: BLE001 - one VM's failure does not stop the others
            d.why = scrub(getattr(e, "message", None) or str(e) or type(e).__name__)
            failed.append(d)
            console.print(f"[red]✖ {esc(name)}: {esc(d.why)}[/]")
            continue
        console.print(f"[green]Deleted '{esc(name)}'.[/]")
        isos += [(d.datacenter, path) for path in d.isos]
    deleted = len(doomed) - len(failed)
    refused = [d for d in vms if d.why and not d.gone and d not in failed]
    style = "green" if not failed and not refused else "yellow" if deleted else "red"
    console.print(f"[{style}]Deleted {deleted} of {len(doomed)} VM(s).[/]")
    if deleted and conn.managed_by:
        # Seen on vCenter 8.0.3: a VM deleted on a managed host directly stays in vCenter as "(orphaned)".
        console.print(f"[yellow]This host is managed by vCenter Server {esc(conn.managed_by)}, which may still list "
                      "the deleted VMs as (orphaned). Remove them there: right-click > Remove from Inventory (their "
                      "files are already deleted). Deleting through vCenter avoids this.[/]")
    for d in failed + refused:
        console.print(f"[yellow]  Not deleted: {esc(d.label)} ({esc(d.why or 'stopped')})[/]")
    if not failed and not refused:
        return done, isos
    return (PARTLY_EXIT_CODE if deleted else 1), isos


def needs_batch(manifest, flags: dict[str, object]) -> bool:
    """Is this a batch run? (a `batch:` section, --batch, or any batch-only flag)"""
    return manifest.batch is not None or any(flags.values())
