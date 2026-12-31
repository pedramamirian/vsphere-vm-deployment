# vsphere-vm-deployment

*Part of **Peter's Projects** · by Peter Amirian · open source under the [Apache 2.0 licence](LICENSE)*

Deploy virtual machines to **VMware vCenter Server** or a **standalone ESXi host** from an **OVA, OVF or ISO**,
entirely from your terminal (VS Code, PowerShell, macOS Terminal, any shell). No vSphere Client clicking:
the tool signs in, reads your environment, asks only for what it cannot work out itself, shows you the
plan, and then deploys with live progress bars.

```
╭─ vsphere-vm-deployment 0.3.0 ─────────────────────────────────────────────────────────────╮
│ ✔  Connect and sign in        VMware vCenter Server 8.0.3 as svc-deploy@vsphere.local      │
│ ✔  Discover inventory          Lab: 3 host(s), 4 datastore(s), 6 network(s)                │
│ ✔  Acquire and verify image    Ubuntu 24.04 LTS (noble) build 20261001  [OVA]              │
│    ↳ Integrity: SHA-256 matches Canonical's published value (downloaded)                   │
│ ✔  Inspect image               Ubuntu Server: 2 vCPU, 1 GB RAM, 1 disk, 1 network          │
│ ✔  Choose placement and sizing web01 on cluster Lab-Cluster (DRS placement)                │
│ ✔  Pre-flight checks           all checks passed                                           │
│ ✔  Review plan                 confirmed                                                   │
│ ⠼  Upload disks                ubuntu-24.04-server-cloudimg-amd64.vmdk -> 192.0.2.12       │
│      Uploading disks  ━━━━━━━━━━━━━━━━━━━━━━━╸━━━━━━━  71%  412/580 MB  48 MB/s  0:00:03   │
│ ○  Configure CPU, memory and disks                                                         │
│ ○  Power on                                                                                │
│ ○  Wait for guest IP address                                                               │
│                                                                                            │
│ Overall ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━   64% │
╰────────────────────────────────────────────────────────────────────────────────────────────╯
```

> **Status: alpha, in active development. This is 0.3.0, which is not released yet.** It is stricter than 0.2.0 about what
> it deletes, replaces and trusts, so scripts may need a change: see
> [Behavior changes in 0.3.0](#behavior-changes-in-030). Every release is listed in the [changelog](CHANGELOG.md), and
> what is planned next in [Known limitations and roadmap](#known-limitations-and-roadmap).
>
> 0.2.0 was tested against real vCenter Server 8.0.3 and ESXi 8.0.3 environments (through vCenter and directly to a
> host). **0.3.0 has not been tested on a real server yet**: see its [testing status](docs/testing.md#status-of-030). The
> automated end-to-end tests use VMware's `vcsim` simulator. With earlier versions they also ran as vSphere 9.0; with 0.3.0
> they have run only as vSphere 8.0.3 so far. A few features are so far tested with the simulator only (see
> [Known limitations](#known-limitations-and-roadmap)). Please report anything that does not work in your environment
> ([Reporting problems](#reporting-problems)).

**New here?** Read the [requirements](#before-you-start-requirements-and-licensing) just below,
[install the tool](#install), then follow [Your first deployment, step by step](#your-first-deployment-step-by-step).

**Coming back after a while, or already know vSphere?** Start at the [Quick reference](#quick-reference): every
task and command on one page. Every command is explained with examples in the [Command reference](#command-reference).

**Contents**

1. [Before you start: requirements and licensing](#before-you-start-requirements-and-licensing), and
   [what is and isn't supported](#what-is-and-isnt-supported)
2. [What it does](#what-it-does)
3. [Install](#install), [update or uninstall](#update-or-uninstall), and
   [behavior changes in 0.3.0](#behavior-changes-in-030)
4. [Quick reference](#quick-reference)
5. [Your first deployment, step by step](#your-first-deployment-step-by-step)
6. [Command reference](#command-reference)
7. [Image sources and integrity](#image-sources-and-integrity)
8. [Manifests](#manifests-optional)
9. [Sign-in, certificates and secrets](#sign-in-certificates-and-secrets)
10. [Unattended / automation use](#unattended--automation-use)
11. [Troubleshooting](#troubleshooting)
12. [Where things are stored](#where-things-are-stored)
13. [Known limitations and roadmap](#known-limitations-and-roadmap)

---

## Before you start: requirements and licensing

**Read this first. The tool checks these and stops with an explanation if one is not met.**

| Requirement | Details |
|---|---|
| **A licensed vSphere: vCenter Server, or an ESXi host with a paid, VMUG Advantage or evaluation licence** | **Free ESXi is not supported.** The free "vSphere Hypervisor" licence, including Broadcom's free ESXi 8.0 Update 3e release (2025), makes the vSphere API read-only, so no API-based tool, including this one, can create VMs with it. The tool detects the free licence when connecting directly to ESXi and stops with an explanation (exit code 3). There is no free edition of ESXi 9. |
| **vSphere 8.x or 9.x** | vCenter Server and ESXi 8.0 and 9.x are supported; older versions are not. Tested in a real environment, with 0.2.0: vCenter Server 8.0.3 with ESXi 8.0.3 hosts, deploying through vCenter and directly to a host. vSphere 9 has not been tested in a real environment: earlier versions were tested against a simulator reporting the 9.0 API, 0.3.0 not yet ([testing status](docs/testing.md#status-of-030)). |
| **Python 3.11 or newer (64-bit)** | On Windows, macOS or Linux. Supported: 3.11 to 3.15; the CI workflow tests each version on all three systems. See [Software to install first](#software-to-install-first). |
| **Network access on TCP 443** | To vCenter **and to the ESXi hosts**: during an OVA import, disk data is uploaded straight to the ESXi host that will run the VM, not through vCenter. |
| **Free disk space on your computer for OVA/OVF images** | **Every OVA or OVF passes through your computer, even one already on a datastore** (a vSphere limitation, [explained below](#why-an-ova-on-a-datastore-passes-through-your-computer)). Allow the size of the `.ova` file (plus 1 GB) in the cache folder; the tool checks before it starts and stops with an explanation if there is not enough. ISOs on a datastore never pass through your computer. |
| **An account with the right privileges** | An administrator, or better a dedicated least-privilege account: `vmdeploy access setup` sets one up for you (see [docs/least-privilege.md](docs/least-privilege.md)). `vmdeploy doctor` checks your account. |
| **For Windows 11 (or any VM with a virtual TPM)** | vCenter with a key provider, and the VM's host in a vSphere cluster (one host and no DRS/HA is enough). An ESXi host without vCenter cannot run Windows 11 with a TPM. See [Virtual TPM: where it works](#virtual-tpm-where-it-works). |
| **For the `ubuntu-lts` presets** | Internet access to `cloud-images.ubuntu.com` (directly or through `HTTPS_PROXY`). |

### What is and isn't supported

| Area | Supported | Not supported (yet) |
|---|---|---|
| **vSphere** | vCenter Server and ESXi 8.0 and 9.x, deploying through vCenter or directly to a standalone host | vSphere 7.x and older |
| **Licences** | vSphere with a paid, VMUG Advantage or evaluation licence. Your own licences for Windows (your ISO, then a product key or KMS) and for vendor appliances (their licence agreement is shown and must be accepted). vmdeploy itself is free and open source (Apache 2.0) | Free ESXi (the "vSphere Hypervisor" licence makes the API read-only) |
| **Images** | OVA, OVF (with its disk files) and ISO: from your computer, a download link (OVA or ISO), the Ubuntu Server presets, or a datastore | Cloning existing VMs or templates; Content Library items (planned); multi-VM OVF packages (vApps) |
| **Several VMs at once** | A [batch](#deploying-several-vms-at-once-batch): one image with the same settings to many hosts, DRS clusters or resource pools and their datastores, built in parallel, through one vCenter or on one ESXi host | Several vCenters or standalone hosts in one batch (planned); deploying once and cloning the rest (to explore) |
| **Guests** | Any operating system installed from its ISO in the VM console; first-boot settings through cloud-init for images that support it (e.g. Ubuntu cloud images); Windows 10, 11 and Server 2016 to 2025 with the virtual hardware Windows Setup needs; vendor appliances with their sizes, settings and licence agreements | Unattended installs from an ISO (planned); Windows guest customisation (sysprep) |
| **Networks and storage** | Standard and distributed portgroups, NSX segments; local, shared (NFS, iSCSI, FC) and vSAN datastores | Choosing a vSAN storage policy (the datastore's default is used); first-boot network settings beyond the first network adapter |
| **Virtual TPM (Windows 11)** | Through vCenter, with a key provider, on a host in a cluster ([details](#virtual-tpm-where-it-works)) | An ESXi host without vCenter; a host outside a cluster |
| **Sign-in** | vCenter SSO, local ESXi and Active Directory accounts; federated SSO through OAuth (ADFS, Entra ID, Okta, PingFederate) | Browser-based (authorization code) sign-in; Windows integrated sign-in (SSPI) |
| **Your computer** | Windows 10 and 11, macOS 13 or newer, Linux; Python 3.11 to 3.15 ([details](#supported-platforms)) | |

Tested in a real environment, with 0.2.0, against vCenter Server 8.0.3 and ESXi 8.0.3. So far covered by automated tests
only: DRS clusters, distributed switches and vSphere 9 (with the simulator, vSphere 9 not yet with 0.3.0), and federated
sign-in (with a simulated identity provider).
[0.3.0 has not been tested in a real environment yet](docs/testing.md#status-of-030).
[Known limitations and roadmap](#known-limitations-and-roadmap) has the details.

---

## What it does

- **Interactive, step-by-step deployment.** One live view shows every step. Sign-in, certificate decisions,
  licence agreements, placement, sizing, networking and first-boot settings are all asked inside that view.
- **Reads your environment first.** Datacenters, clusters (DRS/HA), hosts (state, cores, free memory, vCPU
  allocation), datastores (type, free space, provisioning), standard / distributed / NSX networks, folders,
  resource pools and existing VM names. Distributed-switch uplink portgroups are hidden because VMs cannot use them.
- **Windows 10, 11 and Server 2016/2019/2022/2025** from your licensed ISO: UEFI + Secure Boot, an NVMe disk and
  e1000e network card that Windows Setup has drivers for, and a virtual TPM for Windows 11. Windows 11 needs a
  usable key provider in vCenter and a host in a cluster: if the key provider is missing, vmdeploy stops early and
  offers to set one up on the spot (or names the `vmdeploy keyprovider` command to run); if the host is not in a
  cluster, or there is no vCenter, it stops and explains why ([where it works](#virtual-tpm-where-it-works)).
  See [docs/windows.md](docs/windows.md).
- **Images from anywhere**
  - `--local <file>` or `--pick-local`: an `.ova`, `.ovf` or `.iso` in the `images/` folder
  - `--url <https://…>`: download an `.ova` or `.iso`, with a progress bar
  - `--preset ubuntu-lts`: the newest Ubuntu Server LTS cloud image, found and verified automatically
  - `--datastore-file "[datastore1] iso/x.iso"`: an ISO, OVA or OVF already on a datastore (or pick it from a
    list). ISOs are used in place, or copied once host to host if the target host cannot see them; OVAs and OVFs
    (with their disk files) are read once through your computer, because vCenter cannot import them straight
    from a datastore, and the VM can then go to any datastore
  - an ISO you upload once is **reused** by later deployments, and an ISO from your computer that is
    **already on a datastore** is offered for use from there instead of being uploaded. Either way the copy
    is used only after its **full SHA-256** matches your image (it is read once; nothing is stored). A name
    and size are never trusted, because another account with file rights on that datastore could have put
    a different file there; a copy that does not match is left alone and yours is uploaded under a new name
    (`name-2.iso`, ...). Nothing in `vmdeploy-iso/` is overwritten: until it is complete, an upload has a random name
- **Integrity checks everywhere.** SHA-256 checks on downloads (vendor-published or yours), verification of
  every file listed in an OVA's manifest before upload, and a second check of the bytes actually sent.
- **VM compatibility you control.** Keep the image's virtual hardware version, follow your administrator's
  cluster/datacenter "Default VM Compatibility" policy, or upgrade to the newest the host supports. Never
  below what the image needs.
- **Any ISO, OVA or OVF.** Ubuntu, Windows, vendor appliances (e.g. Cisco ISE) and network labs (e.g. EVE-NG)
  go through the same steps. Common installers are recognised from their file name (Windows, Ubuntu, Debian,
  RHEL/Rocky/Alma, SUSE, ESXi, Proxmox, EVE-NG, FreeBSD/pfSense), so the guest type is suggested.
- **Uses what the image already says.** CPU, memory, disks, networks, deployment sizes and appliance settings
  are read from the OVA/OVF; you are only asked about what is missing, with the image's values as defaults.
  An appliance with several sizes (e.g. Eval / Small / Medium) lists each one with its CPU and memory.
- **Nested virtualisation** ("Expose hardware assisted virtualization to the guest OS") is offered for ISO
  installs and suggested for hypervisors and network labs (EVE-NG, GNS3, ESXi, Proxmox).
- **Vendor guidance for EVE-NG 7 and Cisco ISE 3.3 to 3.5.** Their documented sizing and VM settings become the
  defaults (EVE: sizing, IOMMU, eager-zeroed disk, portgroup security check; ISE: no snapshots, nested
  virtualisation for 3.4 and later, no IP wait), with the source shown at the review. See
  [docs/vendor-guidance.md](docs/vendor-guidance.md).
- **If vCenter cannot copy an ISO host to host**, vmdeploy says why when it can tell (e.g. a running VM has it
  attached) and offers to read it through your computer and upload it instead (`image.fallback_via_pc`).
- **Licence agreements** embedded in an OVA are shown and must be accepted.
- **Safe placement.** Lets DRS choose, or you pin a host. Only datastores and networks the host can actually
  use are offered. Over-commitment of CPU, memory or storage produces **warnings that do not block you**, with two
  exceptions: `--replace` stops when the new VM would not fit even without the old one, and a batch leaves out a VM that
  does not fit on its datastore.
- **First-boot setup (cloud-init)** for images that support it: hostname, admin user, SSH key and/or
  password (hashed locally, never sent in clear text), static IP or DHCP, DNS, timezone, NTP.
- **Static IP checks.** Addresses, prefixes, gateways and DNS servers are validated as you type (and in
  manifests). Before anything is created, the address is checked against every running VM (as reported by
  VMware Tools) and every ESXi host: the same address on the same network stops the deployment and names the
  VM, network, host and address; the same address on another network, or an address in a different subnet
  than the other VMs on that network, is a warning. Devices without VMware Tools cannot be seen by this check.
- **Plan before change.** Nothing is created until you have reviewed the plan and confirmed it.
- **Clean failure.** A failed or cancelled deployment removes the half-built VM (you are asked first when
  interactive, unless its disks were still being uploaded) and an ISO that was only partly uploaded. It says what is
  still there, such as the folder of a VM whose upload broke off. Sessions are always logged out.
- **Certificates handled properly.** Choose *trust once*, *trust always*, *trust vCenter's root CA*, or
  *decline*. If a certificate you chose to remember changes, every command stops until you have replaced it yourself.
  Validation is never switched off.
- **Any sign-in method.** Local and `vsphere.local` accounts, Active Directory (LDAP/IWA identity sources),
  and federated SSO (ADFS, Entra ID, Okta, PingFederate). Passwords can live in the OS keychain
  (Windows Credential Manager, macOS Keychain, the Linux Secret Service) or be asked for every time.
- **Least-privilege accounts made easy.** `vmdeploy access setup` sets up a deploy-only account so
  day-to-day deployments never use administrator credentials.
- **Multiple vCenters / hosts** through named connection profiles.
- **Automation friendly.** Use `--yes` with a manifest for unattended runs, `--json` for machine-readable
  output, and meaningful exit codes. Every run writes a log file with secrets removed.

---

## Supported platforms

| OS | Versions | CPU | Notes |
|---|---|---|---|
| **Windows** | 10 and 11 | x64, ARM64 | PowerShell, Windows Terminal or cmd.exe. Windows Terminal shows the progress symbols best; the old console window works but may show some symbols as boxes. |
| **macOS** | 13 Ventura or newer | Apple Silicon, Intel | Terminal, iTerm2 or VS Code. Use a python.org or Homebrew Python, not the system `/usr/bin/python3` stub. |
| **Linux** | Any current distribution with glibc (Ubuntu 22.04+, Debian 12+, Fedora, RHEL/Rocky/Alma 9+) | x86-64, ARM64 | Works over SSH and on headless servers. Alpine (musl) works but may need to compile libraries. |

The same commands, manifests and profiles work on all three. The CI workflow tests every Python version from 3.11 to 3.15
on Windows, macOS and Linux; what has been run on 0.3.0 so far is in its [testing status](docs/testing.md#status-of-030).

## Install

### Software to install first

| Software | Why | Where to get it |
|---|---|---|
| **Python 3.11 or newer, 64-bit** | Runs the tool | [python.org/downloads](https://www.python.org/downloads/). **Windows:** tick *Add python.exe to PATH* in the installer, or use the `py` launcher. **Debian/Ubuntu:** `sudo apt install python3 python3-venv python3-pip`. **macOS:** the python.org installer or `brew install python`. |
| **pip 21.3 or newer** | Installs the tool and its libraries | Comes with Python. The commands of option B below upgrade it in the virtual environment |
| **Git** | Only for installing straight from GitHub (`pipx install git+…` or `git clone`) | [git-scm.com](https://git-scm.com/downloads). **macOS:** `xcode-select --install` |
| **pipx** (optional, recommended) | Installs the tool in its own isolated environment | [pipx.pypa.io](https://pipx.pypa.io/stable/installation/) |
| **An OS keychain** (optional) | Only if you want passwords remembered | Built into Windows (Credential Manager) and macOS (Keychain). **Linux** needs a Secret Service provider such as GNOME Keyring or KWallet running in your session. Headless servers usually have none. The tool then warns you and asks for the password on every run. |

You do **not** need a C compiler, Rust or Visual Studio on a mainstream platform (64-bit Windows, macOS,
or glibc-based Linux on x86-64 / ARM64) with a Python release that has been out for a few months. All
libraries then install as prebuilt "wheels". See [If pip tries to compile something](#if-pip-tries-to-compile-something)
for the exceptions.

**Opening a terminal:** on Windows, open *PowerShell* from the Start menu (or *Terminal → New Terminal* in
VS Code). On macOS, open *Terminal* from Applications → Utilities. On Linux, open your distribution's
terminal app. Every command in this README is typed there and run with Enter.

### Install the tool

Pick **one** of the two ways.

> **0.3.0 is not released yet: the commands below install 0.2.0**, while this README describes 0.3.0. To try 0.3.0 before
> its release, add `@version-0.3.0` to the end of the address (option A), or run `git switch version-0.3.0` right after
> `cd vsphere-vm-deployment` (option B). It has [not been tested on a real server yet](docs/testing.md#status-of-030). If
> vmdeploy is installed already, see [Update or uninstall](#update-or-uninstall).

**A. With pipx (recommended for most people).** pipx keeps the tool separate from everything else on your
computer and makes `vmdeploy` available in every terminal:

```bash
pipx install git+https://github.com/pedramamirian/vsphere-vm-deployment
vmdeploy --version
```

**B. From a copy of the source (for contributors, or to try changes):**

```bash
git clone https://github.com/pedramamirian/vsphere-vm-deployment
cd vsphere-vm-deployment
python -m venv .venv            # macOS/Linux: python3 -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
vmdeploy --version
```

You should see `vsphere-vm-deployment 0.2.0`, or `0.3.0` if you chose that. This installs the `vmdeploy` command
(also available as `vsphere-vm-deploy`).

With option B, the `vmdeploy` command only exists while the virtual environment is **activated** (your prompt
starts with `(.venv)`). In a new terminal, `cd` into the folder and activate it again first.

> **Windows PowerShell says "running scripts is disabled on this system"** when you activate the venv:
> skip activation and call the venv's programs directly, e.g. `.venv\Scripts\python.exe -m pip install -e .`
> and `.venv\Scripts\vmdeploy.exe --version`. Or allow local scripts for your account only:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### If pip tries to compile something

pip falls back to building a library from source when no prebuilt wheel matches your Python version or
platform. This usually happens with a **Python release from the last few months** (library maintainers have
not published wheels for it yet) or an **uncommon platform** (32-bit Windows, Alpine/musl Linux, 32-bit ARM).

**PyYAML** is the most common case. The error looks like this:

```text
error: Microsoft Visual C++ 14.0 or greater is required. Get it with "Microsoft C++ Build Tools"
ERROR: Failed building wheel for pyyaml
```

On Linux/macOS it may instead say `gcc: command not found` or `xcrun: error: invalid active developer path`.
You have two options:

1. **Use PyYAML's pure-Python build (simplest, no extra software).** PyYAML's C extension only speeds up
   parsing. vmdeploy reads small files with PyYAML's safe loader and works the same without it. Set
   `PYYAML_FORCE_LIBYAML=0` and run the install command again:

   ```powershell
   # Windows PowerShell
   $env:PYYAML_FORCE_LIBYAML = "0"
   pip install -e .            # or: pipx install git+https://github.com/pedramamirian/vsphere-vm-deployment
   ```

   ```bat
   :: Windows cmd.exe
   set PYYAML_FORCE_LIBYAML=0
   pip install -e .
   ```

   ```bash
   # macOS / Linux
   PYYAML_FORCE_LIBYAML=0 pip install -e .
   ```

   The variable only matters during the install; you do not need to keep it set afterwards.

2. **Install a compiler** so pip can build the C extension:
   - **Windows:** [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/),
     with the *Desktop development with C++* workload (several GB).
   - **macOS:** `xcode-select --install`
   - **Debian/Ubuntu:** `sudo apt install build-essential python3-dev`. **Fedora/RHEL:** `sudo dnf install gcc python3-devel`

**cryptography** and **pydantic-core** are written partly in Rust. They publish wheels for every mainstream
platform, including new Python releases. If pip still tries to build them, you are on an uncommon platform.
Either use a 64-bit Python from python.org, or install the [Rust toolchain](https://rustup.rs) plus the
compiler for your OS listed above.

If nothing works, install the newest Python release that is **at least a few months old** alongside your
current one (on Windows, `py -3.13 -m venv .venv` picks a specific version) and use that for the venv.

### Update or uninstall

| | Installed with pipx (option A) | Installed from the source (option B) |
|---|---|---|
| **Update** | `pipx reinstall vsphere-vm-deployment` (fetches the latest version from GitHub) | `cd` into the folder, `git pull`, activate the venv, then `pip install -e .` |
| **Check the version** | `vmdeploy --version` | `vmdeploy --version` |
| **Uninstall** | `pipx uninstall vsphere-vm-deployment` | Delete the folder (the venv is inside it) |

Updating or uninstalling keeps your profiles, remembered certificates and keychain entries (see
[Where things are stored](#where-things-are-stored) to remove them too). After an update, the
[CHANGELOG](CHANGELOG.md) lists what changed.

**Switching to 0.3.0 before its release, and back.** An update stays on what you installed: the released version, or the
branch `version-0.3.0`, also after the release of 0.3.0. With option A, this switches:

```bash
pipx install --force git+https://github.com/pedramamirian/vsphere-vm-deployment@version-0.3.0   # to 0.3.0
pipx install --force git+https://github.com/pedramamirian/vsphere-vm-deployment                 # to the released version
```

With option B, run `git fetch`, then `git switch version-0.3.0` or `git switch main` in the folder, and update as above.

Both versions use the same profiles, remembered certificates and logs. Going back to 0.2.0 after using 0.3.0 has not been
tested. Its less strict rules apply again then, and its `access setup` and `access remove` delete the record of the roles and
permissions that 0.3.0 set, so 0.3.0 may [not recognise them](#when-a-role-is-not-recognised) afterwards.

### Behavior changes in 0.3.0

**0.3.0 is not released yet and has not been tested on a real vCenter or ESXi host** ([status](docs/testing.md#status-of-030)).

**What stays the same.** Every command, image source, preset and manifest setting of 0.1.0 and 0.2.0 is still there, and so is
every option but one (`access remove --delete-user`). Your profiles, saved passwords, remembered certificates and downloaded
images are kept. An account that 0.2.0 set up can still deploy, and `vmdeploy destroy NAME` still deletes the VMs of earlier
versions.

**What is different.** Where vmdeploy could not be sure, it used to go on, or to delete. Now it stops, or leaves things where they
are, and says why. *Restricted* means that something still works, but only under stricter conditions. The
[changelog](CHANGELOG.md) has every change in detail.

| Kind | What changed | Why | What it means for you |
|---|---|---|---|
| **Restricted** | **Scripts need `--yes` to change anything.** Without it, and without a terminal, they stop with exit code 2 before signing in | They went ahead unasked, even with "no" piped into them | Add `--yes` to scripts that deploy or delete, or that change access or key providers |
| **Restricted** | **`deploy --replace`** replaces only a VM in the folder the new one goes to, and deletes it as late as possible. With an OVA/OVF, every ESXi host that may get the new VM must first answer on port 443 with the certificate vCenter reports for it | A failure after the deletion leaves you without either VM | One host that does not answer or cannot be read stops the replacement. Choose another host, or delete the old VM yourself: [Replacing a VM](#replacing-a-vm) |
| **Restricted** | **`destroy --batch`** deletes VMs only by their ID, on the server the batch was deployed to. **`--retry-failed`** stops on another server and, with `--yes`, when the manifest has changed since | Another server can have VMs of the same names | Results files of batches that 0.2.0 deployed straight to an ESXi host are refused. [Delete those VMs one by one](#when-destroy---batch-refuses-a-results-file) |
| **Restricted** | **`--retry-failed` with `--replace --yes`** does not replace a VM that may be complete, because its run was killed or its creation was never confirmed. Nor does it replace any VM for one that a later retry has deployed, if that retry's file is in the log folder | It deleted them without a question, and vmdeploy cannot bring back a deleted VM | Look at the VMs that the summary names, or retry without `--yes`. Give a retry [the file of the last one](#deploying-several-vms-at-once-batch) |
| **Restricted** | **`access setup`** uses an existing role only when it is on record as setup's, and never changes the privileges of one | It used to take any role of its name, and the change applied to everyone who had the role | Where 0.2.0 or earlier set up an account, setup stops, because it does not recognise that role. Give another name with `--role-name`, or [remove the old role](#when-a-role-is-not-recognised) first. If its own role lacks a privilege, setup stops and names it, and [you decide](#when-setup-needs-other-privileges) |
| **Restricted** | **`access remove`** takes away only roles and permissions that are on record as setup's, and `--delete-vms` deletes only VMs that the account deployed itself | It could take away or delete what someone else had made | Access set up by 0.2.0 or earlier is not recognised: [remove its roles by hand](#when-a-role-is-not-recognised). VMs deployed with those versions are kept: delete them with `vmdeploy destroy NAME` |
| **Restricted** | **Certificates.** A remembered certificate and `--trust-fingerprint` must match, whoever signed the certificate presented. A saved vCenter root CA counts only for that vCenter and the ESXi hosts it sends uploads to. A host that gets an upload must present the certificate vCenter reports for it | Any other certificate that your system or a saved CA trusted was accepted in its place | If a remembered certificate was renewed, replace it with [`vmdeploy trust add`](#certificates). If uploads to an ESXi host stop because its certificate was replaced, reconnect the host in the vSphere Client. Run `trust add` once for each other server that you reached on a saved root CA's word |
| **Restricted** | **Key providers.** `keyprovider add` makes the new one the default only once its backup file is saved. `keyprovider remove` needs an account that can read the whole vCenter, and a separate yes if an ESXi host or a cluster uses it or may use it | VMs with a virtual TPM cannot start again without the key | `--default` with `--no-backup` is refused. With `--yes`, a removal may need `--accept-other-use` |
| **Restricted** | **A check that cannot read its data no longer passes**: static addresses in use, VMs that use an ISO copy, privileges for a replacement | A gap in what the account may see looked like "nothing found" | Use an account with read access at the top of the inventory. For addresses, DHCP is not affected |
| **Restricted** | **Downloads** are not redirected from `https://` to an address without encryption. An image downloaded earlier without a checksum is compared with the server's file before it is used again | The connection was no longer protected, and a changed image went unnoticed | Use a link that stays on `https://`. With `--sha256`, the copy on your computer is used without asking the server |
| **Restricted** | **Settings that used to be ignored are refused**, e.g. an `address` without `mode: static`, two entries for one `ovf_network`, or an empty `sha256` | You got another VM than the one you described, without a word | Correct or remove the setting that the message names |
| **Restricted** | **A manifest cannot come from a pipe** (`-f <(command)`) | Files are read with a size limit, and only an ordinary file is sure to have an end | Save it to a file first |
| **Changed** | Removing the default profile leaves no default | The next profile became the default, so commands without `-p` went to another server | Choose one with `vmdeploy profile default NAME`. Scripts without `-p` stop until then |
| **Changed** | An ISO that is still being uploaded is not offered as an image. If the upload fails, vmdeploy looks at the file before it deletes it. The `vmdeploy-iso/` folder stays when it is empty | Another deployment may be using that name or folder | Nothing to do. `vmdeploy images prune` lists what is left |
| **Changed** | Ctrl+D and closed input cancel with exit code 130. The results file of a batch says more about what is left (`recovery`, `left`, `datastore_folder`) | They ended as "Unexpected error" with exit code 1, and the file did not mention a folder that was left | Only scripts that look at these need a change |
| **Removed** | **Automatic deletion of the datastore folder that a broken-off OVA upload leaves, and of an ISO copy that vCenter could not finish** | Both can only be deleted by their path, and another VM or deployment can have that path by then | The message names them. Delete the folder in the vSphere Client after checking that no VM uses it, and the ISO copy with `vmdeploy images prune` |
| **Removed** | **Automatic deletion of the account's VM folder, the `vmdeploy` attribute and the ESXi user**, by `access remove` and after a failed `access setup`; and with it `access remove --delete-user` | vSphere does not say whether something that your account cannot see still uses them | The report names what is left and [how to delete it](#vmdeploy-access-remove). Scripts that pass `--delete-user` stop with exit code 2 |

New options: [`trust add --trust-fingerprint`](#certificates) and
[`keyprovider remove --accept-other-use`](#key-providers-virtual-tpm-windows-11) answer the stricter questions in scripts, and
[`images pull --refresh`](#when-a-downloaded-image-is-used-again) downloads an image again.

---

## Quick reference

Everything you need when you come back to vmdeploy after a while. Each command is explained in the
[Command reference](#command-reference), and `vmdeploy <command> --help` lists all of its options.

**Getting started again**

1. Open a terminal. If you installed from the source (option B), `cd` into the project folder and activate
   the virtual environment: `.venv\Scripts\activate` (Windows) or `source .venv/bin/activate` (macOS/Linux).
2. Optionally [update](#update-or-uninstall) the tool.
3. `vmdeploy profile list` shows your saved connections (`*` marks the default). `vmdeploy doctor` checks that
   the default one still signs in and has the privileges it needs (`-p NAME` for another one).

| I want to… | Command |
|---|---|
| Save a connection to a vCenter or ESXi host | `vmdeploy profile add` |
| See my saved connections, or change the default | `vmdeploy profile list`, `vmdeploy profile default NAME` |
| Check a connection, its licence and the account's privileges | `vmdeploy doctor` |
| See datacenters, clusters, hosts, datastores and networks | `vmdeploy inventory` |
| Deploy the newest Ubuntu Server LTS | `vmdeploy deploy --preset ubuntu-lts` |
| Deploy an OVA, OVF or ISO from this computer | Put it in `images/`, then `vmdeploy deploy --local FILE` (or `--pick-local`) |
| Deploy from a download link | `vmdeploy deploy --url URL --sha256 HASH` |
| Deploy an ISO or OVA that is already on a datastore | `vmdeploy deploy --datastore-file "[datastore] folder/file.iso"` |
| Repeat a deployment from saved answers | `vmdeploy deploy -f my-vm.yaml` (add `--yes` for no questions at all) |
| Deploy the same image to several hosts at once | `vmdeploy deploy --batch` (or `-f batch.yaml` with a `batch:` section) |
| Deploy again the VMs of a batch that did not deploy | `vmdeploy deploy --retry-failed latest` |
| Delete every VM a batch deployed | `vmdeploy destroy --batch latest` (or the results file's name) |
| Find logs and batch results files, or keep them somewhere else | `vmdeploy logs`, `vmdeploy logs --folder PATH` |
| List, or delete, the VMs this tool deployed | `vmdeploy list`, `vmdeploy destroy NAME` |
| Set up a restricted, deploy-only account | `vmdeploy access setup` (as an administrator) |
| Check what vmdeploy left in vCenter or ESXi | `vmdeploy access audit` |
| Take away a deploy account's access (and optionally delete its VMs) | `vmdeploy access remove` |
| Prepare vCenter for Windows 11 (virtual TPM) | `vmdeploy keyprovider list`, then `vmdeploy keyprovider add` |
| Delete ISO copies on datastores that no VM uses | `vmdeploy images prune` |
| Free disk space on this computer | `vmdeploy images clear-cache` |
| Review or forget remembered certificates | `vmdeploy trust list`, `vmdeploy trust remove ENDPOINT` |
| Forget a saved password | `vmdeploy forget-secret PROFILE` |
| See more detail when something fails | `vmdeploy -v COMMAND …`, then open the log file printed at the end |

**Good to remember**

- Nothing changes in vCenter or ESXi until you confirm. Ctrl+C cancels at any time before that.
- Commands use your default profile; `-p NAME` picks another one. vmdeploy never changes the default by itself.
- `--yes` never asks anything: give the answers in a manifest or as options (for scripts). It also stands for the
  confirmation, so without a terminal (a script, a pipe) a command that changes something needs it.
- Profiles, remembered certificates, logs and downloaded images are kept in your user folder
  ([Where things are stored](#where-things-are-stored)). Passwords are only saved if you chose to.

---

## Your first deployment, step by step

This walkthrough takes you from a fresh install to a running Ubuntu VM. It takes about 15 minutes, most of
it waiting for the download and upload. You need:

- the address of your vCenter Server or ESXi host (for example `vcsa.example.com` or `192.0.2.10`);
- a username and password for it (for example `administrator@vsphere.local`, or `root` on ESXi);
- for the Ubuntu example, an SSH key pair on your computer, or you can choose a password instead (see
  [SSH keys](#ssh-keys) below).

#### SSH keys

An SSH key pair has two halves: a **private key** that never leaves your computer, and a **public key**
(`.pub`) that you hand to servers. vmdeploy only ever reads the **public** key and puts it in the new VM.

```bash
ssh-keygen -t ed25519            # built into Windows 10/11, macOS and Linux; accept the default location
```

- **Keep keys in the default folder**, `~/.ssh` (`C:\Users\<you>\.ssh` on Windows). That is where `ssh`
  looks for them, and it is readable only by your account.
- **Never copy a private key into a project folder or a git repository**, and never paste it anywhere. If
  vmdeploy is given a private key by mistake it refuses it.
- **Protect the private key with a passphrase** when `ssh-keygen` asks for one, and let an agent remember it
  so you type it once per session: on Windows, start the *OpenSSH Authentication Agent* service and run
  `ssh-add`; on macOS, `ssh-add --apple-use-keychain`; on Linux, your desktop's agent or `ssh-add`.
- **For the strongest protection**, a hardware security key (FIDO2/YubiKey) can hold the key:
  `ssh-keygen -t ed25519-sk`. vmdeploy accepts these public keys too.

**How the questions work:** use the **arrow keys** and **Enter** to pick from a list, type answers and press
Enter, and press **Enter alone to accept the default** shown. **Ctrl+C** cancels at any time. Before your
final "yes", nothing has been changed in vSphere.

### Step 1: Save your connection details (a "profile")

A profile remembers *where* to connect and *how* to sign in, so you do not have to type it every time.
It never contains your password.

```bash
vmdeploy profile add
```

```text
── New connection profile
? vCenter Server or ESXi host (FQDN or IP): vcsa.example.com
? Profile name: vcsa
? Sign-in method: Username + password (vsphere.local, ESXi local, Active Directory over LDAP or IWA)
? Username (leave empty to be asked every time): administrator@vsphere.local
? Save the password / client secret in the OS keychain after the first successful sign-in? No
  ✔ Profile saved: vcsa -> vcsa.example.com:443 (password)
```

Answer **No** to the keychain question if you prefer to type the password each time (nothing secret is
then saved anywhere). Your first profile becomes the default, so later commands use it automatically.

### Step 2: Check the connection

```bash
vmdeploy doctor
```

The first time, the tool shows the server's certificate and asks whether to trust it:

```text
── Certificate check: vcsa.example.com:443
This server certificate is not yet trusted.
Subject: "C=US,CN=vcsa.example.com"
...
SHA-256 fingerprint: 4C:3D:58:…
1) Trust for this session   2) Trust and remember   3) Trust this vCenter's root CA (…)   4) Cancel [default]
Certificate trust choice:
```

- **What is this?** vCenter and ESXi use their own certificates, which your computer does not know yet.
  You can compare the fingerprint with the one in the vSphere Client (or your browser's certificate viewer
  for `https://vcsa.example.com`) to be sure you are talking to the right server.
- **Which to choose?** `1` if you do not want anything saved (you will be asked again next time). `3` for
  vCenter if you want it remembered: it also covers certificate renewals and the ESXi hosts behind it. `2`
  remembers this exact certificate: after a renewal, connections stop until you replace it.

Then type your password. A healthy result looks like this:

```text
  Server                 VMware vCenter Server 8.0.3 build-xxxxxxxx
  Signed in as           administrator@vsphere.local
  Certificate            pinned, this session only (vcsa.example.com)
  Datacenter Lab         1 cluster(s), 3 host(s), 4 datastore(s), 6 VM network(s)
All required privileges are granted at the top of the inventory.
Doctor finished.
```

If something is wrong (licence, version, missing privileges), doctor says what and how to fix it.

### Step 3: Look at what is there (optional)

```bash
vmdeploy inventory
```

This lists your datacenters, clusters, hosts, datastores and networks, so you know the names you will be
offered during deployment.

### Step 4: Use a restricted account for deployments (optional, recommended)

You can keep using your administrator account. If you would rather not, let the tool prepare an account that
can only deploy VMs, only where you allow it.

**On vCenter, create the user first** (the vSphere API cannot create vCenter users, so this one step is yours):
in the vSphere Client, *Administration → Single Sign On → Users and Groups → Users*, choose the domain (for
example `vsphere.local`), **Add**, enter a user name such as `deployer` and a password, then **Add**. Leave it
out of every group: vmdeploy grants exactly the rights it needs. An Active Directory user works too, if vCenter
is joined to the domain. On a standalone ESXi host there is nothing to prepare: the tool creates a local user.
If you name a vCenter user that does not exist, `access setup` says so and how to create it, before changing
anything.

**Bring your own account?** Fine, as long as it is **dedicated** to deployments. vSphere lets a permission set on
an object replace what an account would otherwise get there from its groups or from higher up, so giving an
administrator (or any account with other rights) the deploy role would quietly *reduce* what it can do. `access
setup` asks vCenter for the account's effective rights first and stops, changing nothing, if it already has more
than setup would grant.

Then run:

```bash
vmdeploy access setup
```

It asks which user (on vCenter: an existing user such as `deployer@vsphere.local`; on a standalone ESXi
host it creates a new local user for you), where the account may work (a new folder of its own, a cluster or
host, datastores and networks), shows the plan, and creates nothing until you confirm. It also creates a second profile, for example
`vcsa-deployer`, that you then use with `-p vcsa-deployer`. See [access setup](#vmdeploy-access-setup) for
details.

### Step 5: Deploy your first VM

The easiest first VM is the newest Ubuntu Server LTS, which the tool downloads and verifies for you:

```bash
vmdeploy deploy --preset ubuntu-lts
# or, with the restricted account from step 4:
vmdeploy deploy --preset ubuntu-lts -p vcsa-deployer
```

A live step-by-step view opens. You will be asked, roughly in this order (press Enter to accept a default):

| Question | What to answer |
|---|---|
| Datacenter, VM folder | Where the VM appears in vCenter |
| VM name | For example `ubuntu01` |
| Deploy to | A cluster ("Let DRS choose" picks the best host) or a specific host |
| CPU, memory, disk size | Pre-filled: an OVA's own values, or for an ISO install VMware's recommendation for the guest type you picked (never below Microsoft's minimum for Windows). The question shows both, e.g. `Memory (GB) (VMware recommends 4 GB; Microsoft minimum for Windows Server 2022 Desktop Experience: 2 GB) [4]`. Press Enter, or raise them |
| Datastore | Where the VM's disk is stored; free space is shown |
| Network | The portgroup the VM connects to |
| VM compatibility | Which ESXi versions the VM can run on (its "virtual hardware version"). Newer versions add features and security fixes; older ones let the VM move to older hosts. The suggestion is your administrator's cluster/datacenter policy if one is set, otherwise the newest the host supports for Ubuntu and ISO installs, and the image's own version for vendor appliances |
| Configure hostname, login and network for the first boot? | **Yes** for Ubuntu |
| Admin username to create | Your login name inside the VM, for example `alex` |
| How will you log in? | SSH key (point it at your `~/.ssh/id_ed25519.pub`) and/or a password |
| Guest IP addressing | DHCP (automatic) or a static address. For a static address, type it with its prefix (`192.0.2.50/24`); typos such as `192.0.2.300` or `192.0.02.5` are caught as you type, the gateway is suggested and must be in the same subnet, and before the plan the tool checks that no running VM or ESXi host on that network already uses the address |
| Take a 'clean baseline' snapshot? | Optional restore point after the first boot |

Then the **plan** is shown: name, placement, sizes, network, image and any warnings (for example a nearly
full datastore). Read it, then choose:

- **Deploy now**: only now are changes made in vSphere.
- **Change my answers**: made a mistake (say, Static instead of DHCP)? The questions are asked again with
  everything you answered **pre-selected**, so you press Enter through the right ones and fix the wrong one.
  The image is not downloaded again.
- **Cancel**: nothing is changed.

The tool downloads the image (once: later deployments reuse the download and only re-check its checksum,
which takes seconds), uploads it, applies your settings and powers the VM on. It then waits until the VM's
IP address has stayed the same for 30 seconds before reporting it, because a fresh VM often changes address
once during its first boot. At the end you get a summary like this:

```text
  VM          ubuntu01 (vm-1234)
  Where       Lab, cluster Lab-Cluster (DRS placement), datastore nvme-ds01
  IP address  192.0.2.50

Deployment complete. The VM is ready. Its console:
  https://vcsa.example.com/ui/app/vm;nav=v/urn:vmomi:VirtualMachine:vm-1234:…
  (In the vSphere Client choose 'Launch Web Console' on that page. If the link does not open the VM directly, search
  for 'ubuntu01'.)
  Or connect with SSH: ssh alex@192.0.2.50
Log: …/vmdeploy-20260301-091500.log
```

### Step 6: Use your VM

Run the `ssh` command that was printed: it has the admin username you chose. (Without first-boot settings it says `<user>`:
put a user there that the image already has.) If no IP address was reported, open the printed link and choose *Launch Web
Console*. For **ISO** deployments the operating system installer is waiting in that console.

### Step 7: See and remove what you created

```bash
vmdeploy list                 # VMs deployed by this tool
vmdeploy destroy ubuntu01     # power off and permanently delete it (asks first)
```

`destroy` only deletes VMs this tool created, unless you add `--force`.

**What was saved on your computer?** Only the profile (server address and username), any certificate you
chose to remember, the downloaded image (to save time next time), and a log file. See
[Where things are stored](#where-things-are-stored) to remove them.

---

## Command reference

Every command has built-in help: `vmdeploy --help`, `vmdeploy deploy --help`, `vmdeploy profile add --help`.

**All commands at a glance.** Every command works with vCenter and with a standalone ESXi host unless it says
*vCenter only*. Read-only commands never change anything; the others change vSphere only after showing you what
they will do.

| Command | What it does | What it changes |
|---|---|---|
| [`profile add`](#vmdeploy-profile-add), [`profile list`, `default`, `remove`](#vmdeploy-profile-list--profile-default--profile-remove) | Save, list, choose and delete connection profiles | This computer only |
| [`forget-secret`](#vmdeploy-forget-secret) | Delete a password saved in the OS keychain | This computer only |
| [`doctor`](#vmdeploy-doctor) | Check the connection, licence, vSphere version and the account's privileges | Nothing (read-only) |
| [`inventory`](#vmdeploy-inventory) | Show datacenters, clusters, hosts, datastores and networks | Nothing (read-only) |
| [`list`](#vmdeploy-list) | List the VMs vmdeploy deployed | Nothing (read-only) |
| [`deploy`](#vmdeploy-deploy) | Deploy a VM from an OVA, OVF or ISO | vSphere, after you confirm the plan |
| [`destroy`](#vmdeploy-destroy) | Power off and delete a VM vmdeploy deployed, or every VM of a batch | vSphere, after you confirm |
| [`logs`](#vmdeploy-logs) | Show the log folder and recent batches and logs, or choose the folder | This computer only |
| [`images list`, `pull`, `clear-cache`](#images) | Show local images and presets, download one in advance, empty the download cache | This computer only |
| [`images prune`](#vmdeploy-images-prune) | Delete the ISO copies on datastores that no VM uses | vSphere: only the copies you choose |
| [`trust list`, `add`, `remove`](#certificates) | Review, add or forget remembered certificates and vCenter root CAs | This computer only |
| [`keyprovider list`](#key-providers-virtual-tpm-windows-11) | Key providers, which VMs use them, which hosts can use them (vCenter only) | Nothing (read-only) |
| [`keyprovider add`, `backup`, `default`, `remove`](#key-providers-virtual-tpm-windows-11) | Set up and manage key providers for virtual TPMs (vCenter only) | vCenter's key providers |
| [`access setup`, `remove`](#least-privilege-deploy-account) | Give an account deploy-only access, or take that access away | vSphere, after you confirm |
| [`access audit`](#vmdeploy-access-audit) | Report what vmdeploy left in vCenter or ESXi | Nothing (read-only) |

### Options that work on most commands

| Option | What it does | Example |
|---|---|---|
| `-p NAME`, `--profile NAME` | Use this connection profile instead of the default | `vmdeploy doctor -p lab-esxi` |
| `-y`, `--yes` | Never ask anything: confirm in advance, take answers from flags/manifest and stop with a clear message if one is missing. For scripts, where a command that changes vCenter or ESXi stops without it. | `vmdeploy deploy -f vm.yaml --yes` |
| `--trust-fingerprint SHA256` | Accept the server's certificate without asking (for `--yes`), for this run, and only a certificate with this fingerprint; compare it first | `vmdeploy doctor --yes --trust-fingerprint 4C:3D:58:…` |
| `-v`, `-vv` | Show more detail (put it **before** the command) | `vmdeploy -v deploy --preset ubuntu-lts` |
| `--version` | Show the installed version | `vmdeploy --version` |
| `--help` | Show the command's options | `vmdeploy deploy --help` |

### Connection profiles

A profile stores where to connect and how to sign in. You can have one per vCenter or ESXi host, and more than
one for the same server when you sign in with different accounts.

**Accounts and profiles are different things.** An *account* (for example `administrator@vsphere.local`, or
a restricted `deployer@vsphere.local`) lives in vCenter or ESXi and has a password and permissions. A
*profile* lives only on your computer and is a shortcut that says "connect to this server as this account".
It never holds the password. For example, after `vmdeploy access setup`:

| Profile (on your computer) | Connects to | As account (in vCenter) | Use it for |
|---|---|---|---|
| `vcsa` (your default) | `vcsa.example.com` | `administrator@vsphere.local` | `access setup` / `access remove`, anything needing an administrator |
| `vcsa-deployer` | `vcsa.example.com` | `deployer@vsphere.local` | Day-to-day `deploy`, `list`, `destroy` |

Commands use the default profile unless you pass `-p NAME`. `vmdeploy doctor -p vcsa-deployer` shows what
that account can do and where.

#### `vmdeploy profile add`

Create a profile. Run it with no options to be asked each question, or give the answers as options.

```bash
vmdeploy profile add                                   # guided, asks each question
vmdeploy profile add --host vcsa.example.com --name vcsa --auth password --username administrator@vsphere.local --no-remember
vmdeploy profile add --host 192.0.2.20 --name esxi01 --username root --default   # standalone ESXi host, make it the default
```

| Option | Meaning |
|---|---|
| `--host` | vCenter or ESXi address (name or IP). `host:port` also works |
| `--name` | A short name you choose, used with `-p` |
| `--auth` | `password` (most people), or `oauth-password`, `oauth-client-credentials`, `oauth-token` for federated sign-in ([docs/authentication.md](docs/authentication.md)) |
| `--username` | Optional; leave it out to be asked every time (the password is then never saved, because a saved password belongs to one account) |
| `--remember` / `--no-remember` | Save the password in the OS keychain after the first successful sign-in, or never. Saving needs `--username` |
| `--default` | Make this the profile used when `-p` is not given |
| `--port`, `--token-url`, `--client-id` | Non-standard HTTPS port; federated sign-in settings |

#### `vmdeploy profile list` / `profile default` / `profile remove`

```bash
vmdeploy profile list              # all profiles; * marks the default
vmdeploy profile default esxi01    # use esxi01 when no -p is given
vmdeploy profile remove esxi01     # delete the profile and any password saved for it
```

The first profile you create is the default. After that it changes only when you say so (`profile default`, or `profile
add --default`). If you remove the default profile, there is none: no other server takes its place. Commands without
`-p` then ask which profile to use, or stop with exit code 2 when they cannot ask (`--yes`, or no terminal).

#### `vmdeploy forget-secret`

```bash
vmdeploy forget-secret vcsa        # delete the saved password for profile "vcsa"; the profile stays
```

### Checking your environment

#### `vmdeploy doctor`

Signs in and checks the connection, certificate, licence, vSphere version and your account's privileges.
For a restricted account it lists exactly where it can deploy (folders, hosts or clusters, datastores and
networks). Run it first whenever something does not work. Changes nothing.

```bash
vmdeploy doctor
vmdeploy doctor -p vcsa-deployer          # check the restricted account
```

#### `vmdeploy inventory`

Lists datacenters, clusters, hosts, datastores and networks. Changes nothing.

```bash
vmdeploy inventory
vmdeploy inventory -p esxi01
```

#### `vmdeploy list`

Lists the VMs this tool has deployed (it marks them in the VM's notes). Changes nothing.

```bash
vmdeploy list
```

### Deploying

#### `vmdeploy deploy`

Creates a VM. Choose **one** image source; without one, you are asked where the image is.

```bash
# Newest Ubuntu Server LTS, downloaded and verified automatically
vmdeploy deploy --preset ubuntu-lts

# An image you put in the images/ folder (see `vmdeploy images list` for the folder)
vmdeploy deploy --local my-appliance.ova
vmdeploy deploy --pick-local                           # choose from a list of what is in images/

# Download from a website, optionally checking the vendor's published SHA-256
vmdeploy deploy --url https://example.com/appliance.ova --sha256 3f5a…e91c

# An ISO or OVA already on a datastore (quotes are required because of the brackets and spaces).
# Without --datastore-file, choose "A file already on a datastore" to pick one from a list.
vmdeploy deploy --datastore-file "[datastore1] iso/ubuntu-24.04-live-server-amd64.iso"
vmdeploy deploy --datastore-file "[nas-ds] library/vendor-appliance.ova"

# Windows Server 2022 from your licensed ISO on a datastore (see docs/windows.md)
vmdeploy deploy --datastore-file "[datastore1] ISO/en-us_windows_server_2022_x64_dvd.iso"

# Answers from a file (a "manifest"); anything it leaves out is asked
vmdeploy deploy -f examples/ubuntu-server.yaml

# Re-create a VM with the same name (deletes the old one after asking; with --yes only VMs this tool created)
vmdeploy deploy -f examples/minimal.yaml --replace

# Fully unattended, with a machine-readable summary
vmdeploy deploy -f examples/unattended.yaml --yes --json > result.json
```

| Option | Meaning |
|---|---|
| `--preset NAME` | `ubuntu-lts`, `ubuntu-24.04`, `ubuntu-22.04` (`vmdeploy images list` shows all) |
| `--local FILE` / `--pick-local` | A file in the images folder (a full path also works) / pick from a list |
| `--url URL` | Download an `.ova` or `.iso` |
| `--datastore-file "[ds] path"` | Use an ISO or OVA that is already on a datastore (`--datastore-iso` still works) |
| `--sha256 HASH` | The expected checksum of the image, whatever its source; the deployment stops if it does not match, or if the value is empty |
| `-f FILE`, `--file FILE` | A YAML manifest with your answers ([docs/manifest.md](docs/manifest.md), [examples/](examples/)) |
| `--replace` | Delete and re-create the VM with the same name **in the folder the new one goes to** (a VM of that name in another folder is never touched). You are asked first; with `--yes` only VMs this tool created are replaced. See [Replacing a VM](#replacing-a-vm) |
| `--json` | Print a JSON summary when done (for scripts) |
| `-p`, `--yes`, `--trust-fingerprint` | See [Options that work on most commands](#options-that-work-on-most-commands) |
| `--batch` and the batch options | See [Deploying several VMs at once](#deploying-several-vms-at-once-batch) |

##### Replacing a VM

`--replace` **deletes the old VM and its disks for good**: vmdeploy keeps no copy and cannot bring it back, so back
up what you need first. The old VM is deleted as late as possible, so most problems are found while it still exists:

1. Before the review: the account's privileges (to delete the old VM and create the new one), the free space (counting
   what the old VM frees; both never have to fit at the same time), the network, the address and the virtual TPM. If one
   of them would stop the new VM, or cannot be checked, the old VM is not replaced.
2. After you confirm: the ISO is uploaded or copied, or vCenter checks the OVA/OVF and its settings.
3. Right before the deletion of the old VM:
   - With an OVA/OVF, whose disks go to the ESXi host itself, every host that may get the new VM is tried: the one you chose,
     or with DRS each host that is connected and not in maintenance mode. The cluster's hosts are read again for this, because
     some may have been added or removed since the plan. A host must answer this computer on port 443, and present a valid
     certificate that is the one vCenter reports for it. If a host, its state or the cluster's list of hosts cannot be read, a
     host does not answer or has no reported certificate, or another host has the same name, that counts as a no. An ISO needs
     none of this.
   - The host you chose must still belong to the cluster or resource pool in the plan (also with an ISO): it could have been
     moved since.
   - The VM is read again. It must still have the same ID, name, folder and vmdeploy marker, and the account its privileges.

   Otherwise nothing is deleted, and vmdeploy says why. If one host of a cluster is the problem, choose another one
   (`placement.host`). If the check can never pass where you are, delete the old VM yourself (`vmdeploy destroy`) and deploy
   without `--replace`. What changes after the check is not noticed, e.g. a host that is added to the cluster in that moment:
   the upload can still fail then, with the old VM gone.
4. The old VM is deleted, then the new one is created and its disks are uploaded.

If step 4 fails after the deletion (a lost connection during the upload, a full datastore, a host whose certificate was
replaced after step 3, or an upload that vCenter sends to another address than the host's name), the old VM is gone
for good: vmdeploy cannot bring it back. It says so at the end, and in a batch's results file (`replaced`). Run the command again to create the new one.

#### Deploying several VMs at once (batch)

A batch deploys one image, with the same VM settings, to many targets in one run: pick the hosts (or DRS
clusters, or resource pools) and a datastore on each, review one plan for the whole batch, and the VMs are built
in parallel. Each VM is built on its own, so a failure stays with that VM and the others carry on.

```bash
# Interactive: choose the hosts from a checklist, then the same questions as for one VM, asked once
vmdeploy deploy --batch --preset ubuntu-lts

# From a manifest with a `batch:` section (see examples/batch.yaml and docs/manifest.md)
vmdeploy deploy -f examples/batch.yaml
vmdeploy deploy -f examples/batch.yaml --yes --json > results.json

# Deploy again only the VMs that failed, were skipped or were not started. The batch prints the path of its
# results file (batch-<date>-<time>.json, in the log folder); `latest` is the newest one there.
# Nothing else is needed: the manifest, image, profile, batch options and answers are that run's.
vmdeploy deploy --retry-failed latest
vmdeploy deploy --retry-failed batch-20260301-091500.json   # an older one, by name

# Delete every VM the batch deployed (one sign-in, one confirmation)
vmdeploy destroy --batch latest
```

What you choose:

- **Targets**: hosts from a checklist (hosts that cannot take VMs are shown greyed out with the reason), every
  host of a cluster, a DRS cluster that places the VMs itself, or in a manifest also a host folder, hosts whose
  name matches a pattern (`esx-east-*`), or a resource pool (for hosted VMware clouds, where hosts are hidden).
- **How many**: the same number on every target, or a number in total spread by free memory.
- **Names** from a pattern: `web-{n:02}` gives web-01, web-02, ...; `app-{host}-{i}` numbers the VMs per host.
  **VM names must be unique in their VM folder**, not just on their host, and every VM of a batch goes into the
  same folder (with a restricted deploy account, the account's own folder), so two hosts cannot both have a
  `web-01` there. To number the VMs on each host separately, put the host in the name: `web-{host}-{i:02}` gives
  web-esx-a-01, web-esx-a-02, web-esx-b-01, ... (a host added to vCenter by its address becomes `192-0-2-11`). A
  pattern that gives two VMs the same name is refused before the review. Plan any naming scheme the pattern
  cannot express as a step after the deployment: you can rename the VMs in the vSphere Client later, and
  `vmdeploy list` and `destroy` still recognise them (by a marker in the VM's Notes, not by name). Renaming
  changes neither the guest's hostname, which cloud-init set at first boot, nor the names of the VM's files on
  its datastore.
- **Per-VM settings can be skipped.** Hostnames: the same as the VM name, a pattern, or left to the image.
  Addresses: DHCP, or static from a range (a pool: addresses already in use are skipped) or a list (one per VM). Turn guest settings off to just create the VMs and set them
  up yourself. OVF properties (appliance settings) can use `{name}`, `{address}` and the other placeholders.

Before anything changes, every VM is checked: free space added up per datastore across the whole batch, the
network on each host (and the same VLAN on each), a VM compatibility every host supports, names that already
exist (with the folder and host where they are), static addresses already in use, and the account's privileges.
If the server does not give the data for one of these checks, the review says what was not checked; for addresses, see
[Static addresses that could not be checked](#static-addresses-that-could-not-be-checked).
The review lists every VM that fails a check and why; deploy the others, change your answers, or cancel. With
`--yes` they are skipped (or, with `batch.on_check_failure: cancel`, nothing is deployed).

##### Static addresses that could not be checked

vmdeploy looks for a static address among those that running VMs (through VMware Tools) and ESXi hosts report. If the
server does not give that list, or leaves out some VMs or hosts:

- **An address you typed or listed** is not used: the review shows `… was not checked, so it is not used`, and the VM is
  not deployed (in a batch, the VMs on DHCP still are). `--yes` changes nothing about that.
- **A range** gives out no address, so those VMs fail their check: one in use could be handed out. A retry also needs the
  results files of the batch's earlier runs, which say which addresses their VMs have; without them it gives out no new
  address (addresses you know to be free can be given as a list).

The message names what could not be read. A host that is disconnected is the usual reason: reconnect it, or remove it from
the inventory if it is gone. Otherwise give the account read access to it, or use DHCP.

A check that passes does not prove that an address is free. A running VM without VMware Tools reports no address, a
powered-off one is not looked at, and vCenter knows nothing of other devices on the network or of VMs that this account
may not see. Check those yourself.

While the batch runs, a table shows each VM's step and progress. A VM that fails half-way is deleted (keep it with
`--keep-failed`); if that is not possible, it stays, and the summary says so. `--stop-on-failure` starts no new VMs after
a failure. Ctrl+C stops starting new VMs and asks whether to let the running ones finish or to stop and clean them up:
then a VM that is complete and only waits for its address is kept, and a half-built one is treated like one that failed.

When the upload of a VM's disks breaks off, the VM is not meant to stay, also not with `--keep-failed`: vCenter is asked
to remove it, and if it does not, vmdeploy tries to. vCenter can leave the VM's folder on the datastore (8.0.3 does), with
what was uploaded so far, which can be a lot. vmdeploy names that folder but does not delete it: a folder can only be
deleted by its name, and once this one is gone, another VM can have one of that name. Check that no VM uses it, then delete
it in the vSphere Client. The summary says so too, also when vmdeploy could not look for the folder. When the VM itself is
still there, it says only that: delete the VM with `vmdeploy destroy NAME`, which deletes its disks too.

At the end, a summary per host and a list of every VM that did not deploy, with the step and the reason, and a results
file for `--retry-failed`. The summary names the VMs for which a retry is not enough: those that left a VM or its folder
behind or replaced a VM that is now deleted, and those for which it is not known what is on the server. In the results
file, each VM's `recovery` is `completed`, `recoverable` (run it again), `failed` (something is left or lost that a retry
does not undo) or `unresolved` (somebody has to look). `left` names the VMs that other runs of the batch made for it and that
this run left alone, and `datastore_folder` names a folder that is, or may be, left.

The results file is there from the moment you confirm the review, and is saved again whenever a VM starts, exists or ends.
If the run is killed (a crash, a closed window, a power cut), it says which VMs were done and which were `building`, as
far as the run knew. It is a record, not an undo: nothing is cleaned up or finished by itself. It has limits:

- **It can lack a VM, or call a complete one `building` or `not-started`**: what happened in the last moments, or while
  the file could not be saved, is not in it. So also look at `vmdeploy list`. A save fails when the disk is full or the share
  is offline, and on Windows while another program has the file open, e.g. a virus scanner or a sync client. vmdeploy
  tries again while it builds VMs.
- **Give a retry the file of the last retry.** With an older one, VMs that a later retry deployed are on its list again.
  vmdeploy looks for that retry's file in the log folder, and nowhere else. If it is there, was not renamed and can be read,
  `--replace` says so and asks before it deletes a VM for one of these, and with `--yes` it deletes none. What a killed retry
  made is left alone then too. Without that file, `--replace --yes` deletes without a question. When no VM has to be deleted
  (the name is free, or `name_conflict: next-free`), a VM that a later retry deployed is built a second time, with or without
  that file.
- **The file of an earlier run can be missing.** A VM made by a batch that the other files do not name then counts as that
  run's: it is replaced only when you agree, not with `--yes`.
- **It knows an earlier run's VM by its name and its Notes** (`batch: …`). One that was renamed, or whose Notes were changed,
  may not be recognised: a retry can build another one, or replace it like any other VM of that name.
- **Only a retry looks for such VMs.** A new batch, or a single VM, with `--replace --yes` replaces them like any other VM that
  vmdeploy deployed.

| Option | Meaning |
|---|---|
| `--batch` | Deploy a batch (a manifest with `batch:` implies it) |
| `--parallel N` | VMs built at the same time (default 4). A VM that is built and only waits for its guest's address does not count |
| `--parallel-uploads N` | Uploads from this computer at the same time (default 2): OVA/OVF disks are uploaded once per VM |
| `--per-host N` | VMs built on one host at the same time (default 2). vCenter runs at most 8 deployments per host at once and queues the rest, so more than 8 is refused |
| `--stop-on-failure` | Start no new VMs after one fails (for troubleshooting) |
| `--keep-failed` | Keep a VM that failed half-way instead of deleting it. Not one whose disks were still being uploaded: vCenter, or else vmdeploy, tries to remove it all the same, and the summary says so if it is still there |
| `--retry-failed FILE` | Deploy only the VMs that the results file lists as failed, skipped or not started, the way that run did: its manifest, image source, profile and batch options (`--batch` is implied; anything given again on the command line wins), and the same answers: each question is answered as before (shown with "as in the first run") while the answer still fits, so only the password is asked (and nothing with `--yes`); "Change my answers" at the review changes any. Licences and passwords are never reused, nor a URL holding a password or token (it is asked again; with `--yes`, give `--url`). If that run's manifest is gone, what it set is asked again (`--yes` stops). If the image is not the one that run deployed (e.g. a newer `ubuntu-lts` build), the review says so (`--yes` stops). The same goes for a manifest that changed since; to use it as it is now with `--yes`, give it with `-f`. On Windows, a manifest or image that the results file names on another computer (`\\server\share`) is not opened, unless the file is in the same share: give it with `-f` or `--local`. With a total number of VMs, each goes to the host the first run put it on. The retry must go to the same server as that run. VMs that were being built when that run was killed, that it could not delete, or that may exist without it knowing are retried only when no VM of that name is there, or to replace it (`--replace`). The same goes for a VM that a killed run made but could no longer note in its file. A killed run's VM, or one whose creation was never confirmed, may be complete: the review says so before it is replaced, and with `--yes` it is not replaced. `--replace` replaces only the VM that has the name itself: if an earlier run left one under another name (e.g. `web-01-2`), nothing is replaced or built until you have deleted that one. All this goes for every later retry too, until those VMs are deleted. `latest` is the newest results file in the [log folder](#vmdeploy-logs); a file name alone is looked up there too |
| `--replace` | VM names that already exist in the target folder: delete and re-create those VMs (only VMs this tool deployed). Each is deleted right before its new VM is created ([Replacing a VM](#replacing-a-vm)) |

An ISO is placed once and copied by vCenter to the other datastores that need it, so it leaves your computer at
most once. An OVA/OVF is uploaded once per VM.

### Removing VMs

#### `vmdeploy destroy`

Powers off and permanently deletes a VM and its disks, after asking you to confirm. With `--batch`, every VM a
batch deployed: one sign-in, one list, one confirmation.

```bash
vmdeploy destroy ubuntu01
vmdeploy destroy ubuntu01 --datacenter Lab     # when several datacenters have a VM with that name
vmdeploy destroy old-vm --force                # also allow VMs this tool did not create
vmdeploy destroy win01 --delete-iso            # also delete the ISO copy it used (if no other VM uses it)
vmdeploy destroy --batch latest                # every VM the newest batch deployed (see below)
vmdeploy destroy --batch RESULTS.json          # every VM a batch deployed, from its results file
vmdeploy destroy --batch RESULTS.json --batch RETRY.json   # a batch and its --retry-failed run
```

| Option | Meaning |
|---|---|
| `NAME` | The VM's name, as `vmdeploy list` shows it |
| `--batch RESULTS.json` | The VMs a batch deployed (and a VM that failed half-way and could not be deleted then), from its results file (repeat for its retries). `latest` is the newest results file in the [log folder](#vmdeploy-logs) (the command says which file it took, and the list is shown before anything is deleted); a file name alone is looked up there too. A retry's file includes the run it retried when that file is in the same folder or the log folder, so one command deletes both. VMs are found by their ID, so one renamed since is still found, and only on the server the batch was deployed to; VMs already deleted are skipped; only VMs vmdeploy deployed are deleted (`--force` and `--datacenter` do not apply). See [When `destroy --batch` refuses a results file](#when-destroy---batch-refuses-a-results-file). One VM's failure does not stop the others; exit code 4 when some were not deleted |
| `--datacenter NAME` | Which datacenter, when several have a VM with that name |
| `--force` | Also allow deleting a VM that vmdeploy did not deploy |
| `--delete-iso` / `--keep-iso` | Delete or keep the VM's `vmdeploy-iso/` copy without being asked (default: ask; kept with `--yes`) |
| `-p`, `--yes`, `--trust-fingerprint` | See [Options that work on most commands](#options-that-work-on-most-commands) |

If the VM was installed from an ISO that vmdeploy put in a `vmdeploy-iso/` folder (uploaded from your computer
or copied from another host), `destroy` then asks **separately** whether to delete that copy too, but only if no
other VM uses it. The default is to keep it: the next deployment to that datastore reuses it (after checking
it) instead of uploading or copying again. `--delete-iso` / `--keep-iso` answer the question in scripts. The copy is also
kept, with the reason, when it [cannot be found out](#vmdeploy-images-prune) whether another VM uses it.

##### When `destroy --batch` refuses a results file

A name does not say which VM is meant: a lab and a production vCenter can both have a `web-01` that vmdeploy
deployed. `destroy --batch` therefore deletes a VM only by its ID, on the server the file names, and only when the VM's
Notes name the same batch as the file (`batch: …`). No option changes that.

- **The batch was deployed to another server.** Sign in to that one: `vmdeploy destroy --batch FILE -p PROFILE`. The
  message names the profile that run used.
- **The file does not say which server its VMs are on, or has no ID for a VM.** Files written by version 0.2.0 or older
  can be like that: batches deployed straight to an ESXi host, and VMs that failed half-way and were kept. Nothing is
  deleted for them. To remove such VMs:
  1. Sign in to the server you believe they are on, and check with `vmdeploy list -p PROFILE` that they are there and
     were deployed when that batch ran (`vmdeploy logs` lists the batches with their time).
  2. Delete them one at a time with the commands `destroy --batch` prints (`vmdeploy destroy NAME --datacenter NAME`),
     with the same `-p PROFILE` and without `--yes`. Each asks with the VM's server, folder, host and ID: compare the
     host with the one in the results file before you confirm.
  3. Delete a VM in the vSphere Client (or the ESXi Host Client) instead when `destroy` stops because several VMs in the
     datacenter have that name, or when `list` does not show it: with 0.2.0, a VM whose OVA upload failed had no
     vmdeploy marker yet.

- **A VM is "not known to be this batch's".** Its Notes name another batch, or none (someone edited them). If it is one to
  delete, use the command that is printed for it.
- **The file cannot be used.** It is damaged, was edited, or does not belong together with the file of the run it retried.
  It is refused as a whole. Use an intact copy, or delete the VMs one by one.
- **The batch did not finish, or is still running.** Make sure that it is not running any more, then run the command
  without `--yes` and confirm it. It deletes only the VMs that the file lists: look for others with `vmdeploy list`. With
  the file of a retry, it says when a run before it did not finish. It then ends with exit code 4, even if it deleted every
  VM that is listed.

  Do not add an ID or a server to a results file by hand: it would point the deletion at whatever VM has that ID.

### Logs and results files

#### `vmdeploy logs`

Every run writes a log file (secrets removed), and every batch writes a results file
(`batch-<date>-<time>.json`) that `destroy --batch` and `--retry-failed` read. `vmdeploy logs` shows the
folder they are in and lists the recent ones, newest first: for each batch, when it started, the datacenter,
the image, how many VMs deployed, and whether it is running or was stopped before its end.

```bash
vmdeploy logs                                  # the folder, recent batches and log files
vmdeploy logs -n 30                            # more of each
vmdeploy logs --folder "D:\Ops\vmdeploy-logs"   # keep them here from now on
vmdeploy logs --folder default                 # back to the standard folder
```

By default they are kept in your user profile ([Where things are stored](#where-things-are-stored)), which
every user can write to without administrator rights. Choose another folder when they should outlast a
logoff or be reachable from other computers:

- **Several computers:** a synced folder (OneDrive, SharePoint) or a network share. A results file works from
  any computer: `destroy --batch` connects to the server it names and finds the VMs by their ID (renamed ones too).
- **Non-persistent virtual desktops** (VMware Horizon instant clones, Citrix): the user profile may be emptied
  at logoff, so use a home drive or synced folder. If the whole profile is reset, this setting goes with it:
  set `VMDEPLOY_LOG_DIR` in a logon script instead (and `VMDEPLOY_CONFIG_DIR` to keep profiles and
  certificates).
- **Not inside a Git repository or a public share.** Logs and results files name your vCenter, hosts, VMs
  and addresses (never passwords). vmdeploy warns when the folder is inside a Git repository.
- **Only you can write to it**, not a folder shared with a team: a results file in it decides what
  `deploy --retry-failed` deploys (image, manifest, answers) and which VMs `destroy --batch` deletes, and
  `latest` takes whichever file there has the newest name.

The setting is kept per user on each computer, so set it once on each computer. `VMDEPLOY_LOG_DIR`, when set,
comes first. If the chosen folder cannot be reached (a disconnected share or drive), vmdeploy says so and uses
the standard folder for that run; it never creates the missing share or drive's folders on this computer.
Files already in the old folder stay there.

### Images

#### `vmdeploy images list`

Shows the images folder and what is in it, previously downloaded images, and the available presets.

```bash
vmdeploy images list
```

#### `vmdeploy images pull`

Downloads an image in advance (for example before travelling to a site with a slow link). Deployments
then reuse it.

```bash
vmdeploy images pull --preset ubuntu-lts
vmdeploy images pull --url https://example.com/appliance.ova --sha256 3f5a…e91c
```

| Option | Meaning |
|---|---|
| `--preset NAME` | A preset (`vmdeploy images list` shows them) |
| `--url URL` | An `.ova` or `.iso` to download |
| `--sha256 HASH` | The expected checksum. A download that does not match is refused; a preset whose published checksum differs is not downloaded |
| `--refresh` | Download it again, even if a copy is already on this computer |

#### `vmdeploy images prune`

Lists every ISO copy vmdeploy left in `vmdeploy-iso/` folders on your datastores (host first, with size and
**which VMs use it**), and lets you tick which unused copies to delete. Copies a VM still uses are never offered.
Your original images elsewhere are not touched.

Do not delete copies on a datastore while somebody deploys an ISO to it: a copy that is still being written, or that a VM is
about to be created with, is not used by any VM yet.

A name with `.vmdeploy-upload-` in it is an ISO that is being uploaded right now, whose upload broke off, or that is complete
but could not be given its own name (a VM may use that one). When an upload fails or is cancelled, vmdeploy deletes that file
itself, and tries again for up to a minute, because the host can still hold it. If that does not work, it names the file, and you
delete it here a little later. It also names one that does not fit what was uploaded: somebody else may have put it there, so
find out whose it is first.

A `vmdeploy-iso/` folder stays when its last copy is deleted, and is harmless when it is empty. `images prune` asks whether to
delete an empty one (with `--yes --delete-unused` it does so without asking). A copy that gets there at that moment is deleted
with the folder.

```bash
vmdeploy images prune                          # list, then choose what to delete
vmdeploy images prune --yes                    # list only
vmdeploy images prune --yes --delete-unused    # delete every copy no VM uses
```

A copy that a VM's snapshot refers to counts as used too: reverting to the snapshot would need it.

A copy is deleted only when every VM could be checked, right before the deletion. It is marked **not found out** and kept
when:

- a VM's configuration, or that of its snapshots, cannot be read (e.g. its storage is down): make the VM accessible, or
  remove it from the inventory;
- your account has no read access at the top of the inventory, so it may not see every VM;
- you are signed in to an ESXi host directly and the datastore is not on that host's own disks: other hosts' VMs may use
  the copy. Connect to vCenter instead.

When nothing can be deleted for one of these reasons, `--delete-unused` ends with exit code 1. What vmdeploy cannot see:
VMs of another vCenter Server that shares the datastore, VMs that are not in the inventory (only their files are left), and
VMs hidden from your account further down in the inventory. Check those yourself.

#### `vmdeploy images clear-cache`

Deletes downloaded images, and OVA/OVF copies read from datastores, from this computer's cache, and reports
the space freed. Files you put in the images folder are not touched. Nothing on vCenter is changed.

```bash
vmdeploy images clear-cache
```

### Certificates

You normally never need these: the tool asks about certificates when it connects. They are for reviewing or
changing what you chose to remember.

```bash
vmdeploy trust list                              # remembered certificates and trusted vCenter root CAs
vmdeploy trust add vcsa.example.com                # trust a server now, or replace its changed certificate (asks)
vmdeploy trust add vcsa.example.com --trust-fingerprint 4C:3D:58:…   # the same without asking: only this certificate
vmdeploy trust add vcsa.example.com --vcenter-ca   # trust vCenter's root CA, for it and its ESXi hosts
vmdeploy trust remove vcsa.example.com:443         # forget both; you will be asked again next time
```

`trust add` takes `--port N` for a server that does not use HTTPS port 443. `trust remove` takes the endpoint
exactly as `trust list` shows it. With `--vcenter-ca`, a server certificate that is not trusted yet is trusted
only for the download (you are asked, and it is not remembered; the CA covers it from then on), and the command
stops before asking anything if the certificate does not list the name you gave.

**When a remembered certificate was renewed**, every command stops with "has CHANGED" and sends nothing, whoever signed the
new one. To replace it:

1. Get the new certificate's SHA-256 fingerprint from somewhere you already trust: the vSphere Client (for an ESXi host:
   *Configure > Certificate*), the server's console, or the person who renewed it. Not from the message itself: that is
   what the server, or something in between, presented.
2. Run `vmdeploy trust add <host>`. It shows the remembered fingerprint and the new certificate, and asks before it replaces
   the one with the other. With `--trust-fingerprint` and the fingerprint from step 1 it compares them for you.

If you did not expect a renewal, do not replace it: find out first why the certificate is another one.

**A vCenter root CA counts for that vCenter, under the name you gave, and for ESXi hosts that this vCenter lists and sends
uploads to.** Any other server is asked about on its own, also one with a certificate of the same CA: another vCenter, an
ESXi host you sign in to directly, or the same vCenter by another name. That is a rule of vmdeploy, to keep one CA from
opening every connection. Root CAs saved with 0.2.0 or earlier, where they counted for every server, are narrowed in the
same way; nothing has to be done for their vCenter. If you connected to other servers on such a CA's word, run
`vmdeploy trust add` for each of them (scripts with `--yes` stop until then).

### Key providers (virtual TPM, Windows 11)

A virtual TPM needs a key provider in vCenter, and vCenter only uses a Native Key Provider (free, built into
vCenter) after it has been backed up. vmdeploy can do all of it, as an administrator
([details](docs/windows.md#virtual-tpm-and-the-key-provider)):

```powershell
vmdeploy keyprovider list                                # key providers, which VMs use them, which hosts can
vmdeploy keyprovider add                                 # add a Native Key Provider, back it up, make it the default
vmdeploy keyprovider backup                              # back up an existing one (asks for a file password)
vmdeploy keyprovider backup --provider NKP-01 --out D:\Keys\nkp-01.p12
vmdeploy keyprovider default --provider NKP-01           # make an existing one the default
vmdeploy keyprovider remove --provider NKP-Old           # refused while a VM uses it, or might; asks you to type the name
```

| Command | Options and what it does |
|---|---|
| `keyprovider list` | Each key provider's type, whether it is the default and backed up, which VMs use its keys (and any VM whose configuration cannot be read), and which hosts can use a Native Key Provider (in a cluster, with a TPM 2.0 if required). Changes nothing |
| `keyprovider add` | `--name` (default `vmdeploy-nkp`), `--tpm-required` (only hosts with a physical TPM 2.0), `--default` / `--no-default` (default: yes when vCenter has none), `--backup` / `--no-backup`, `--out FILE`, `--no-password`. Shows its plan and asks before changing anything. It becomes the default only after its backup file is saved, so never with `--no-backup` |
| `keyprovider backup` | `--provider NAME` (default: the only one, or asked), `--out FILE` (default `<provider>-<date>.p12` in the current folder; an existing file is never overwritten), `--no-password` (not recommended) |
| `keyprovider default` | `--provider NAME`: new virtual TPMs get their keys from it. Refused for a Native Key Provider that vCenter lists as not backed up |
| `keyprovider remove` | `--provider NAME`. Refused while any VM uses its keys (those VMs could not start again), or while a VM's configuration cannot be read (it might use them). That is checked again right before the removal. If an ESXi host or a cluster uses it, or may, you are asked separately; with `--yes` it is refused unless you add `--accept-other-use`. See [below](#what-keyprovider-remove-cannot-see) |

These need vCenter, an administrator (or an account with the `Cryptographer.ManageKeyServers` privilege), and
a profile that signs in with a password. For scripts, the backup password can come from the
`VMDEPLOY_BACKUP_PASSWORD` environment variable. If it is set but empty (e.g. a secret missing in a CI job), nothing
is added or exported. Only `--no-password` makes a backup without a password, and the output says so: whoever can read
that file can restore the key provider. With a password, vCenter is asked to protect the file with it; vmdeploy does not
open the file, so it cannot confirm that. Try a restore (e.g. on a test vCenter) before you depend on a backup. **Keep the `.p12` file outside vCenter, and its password
separately** (for example in a password manager), never in a project folder or git repository: without both,
VMs with a virtual TPM cannot be recovered if vCenter is lost, and whoever has both can restore the key provider.
`backup` also works when the vSphere Client's **Back up** fails because vCenter is named by its IP address.

**If a backup stops with `NO backup file of … was saved`**, vCenter was asked for it but the file did not arrive. vCenter may
list the key provider as backed up from then on, and use it, although nobody has the file. Run `keyprovider backup` again until
it says that the file was saved, and make no VMs with this key provider before that. With `keyprovider add`, the new key
provider then stays in vCenter, and the default is the one it was. Once the file is saved, `keyprovider default` makes the new
one the default.

##### What `keyprovider remove` cannot see

vCenter removes a key provider even while VMs need its keys. So vmdeploy looks at each VM's own files (also a
virtual TPM's), its disks and its snapshots, and stops when one of them uses it or cannot be read. The account must be able to
read the whole vCenter: it also stops when an ESXi host has a VM that the account was not shown, when the list of a host's VMs
or of the hosts of a cluster (or of a standalone host's entry) cannot be read, or when a host itself is not shown. No option
changes that.

These are named, and need your explicit yes, because they may be left over or may not matter to you: ESXi hosts that have their
host key from it, clusters or hosts that have it as a default of their own, clusters with vSAN (whether vSAN encrypts its data
with it is not shown to vmdeploy), hosts whose key and clusters whose configuration could not be read, and clusters for which
vCenter does not say whether they use vSAN.

Some uses it cannot find out about at all:

- VMs that are not in this vCenter's inventory: unregistered ones whose files are on a datastore, backups, replicas, and
  templates in a content library. They cannot be started later without the key provider.
- VMs in a part of the inventory that is denied to the account, when their ESXi host does not list them either, or when that
  host, its cluster and all its VMs are denied too.
- That a cluster or host has it as a default of its own, if vCenter does not list that: its answer looks the same as "none".
- Other products that use its keys.
- A VM made in the moment between the last check and the removal. vmdeploy looks once more afterwards and names it. Restore the
  key provider from its backup file then, before that VM is powered off.

Make sure that you have its backup file and password before you remove a key provider: nothing else brings it back.

#### Virtual TPM: where it works

Windows 11 requires a TPM 2.0, so its VM needs a **virtual TPM**. vSphere encrypts a virtual TPM with a key that
only vCenter hands out, from a **key provider**, and only to hosts in a **vSphere cluster**. vmdeploy follows
what Broadcom supports and does not work around it:

| Your environment | Windows 11 / virtual TPM | What vmdeploy does |
|---|---|---|
| **vCenter, host in a cluster**, Native Key Provider | ✅ Supported | Deploys. Missing, not backed up or no default key provider: offers to fix it (`vmdeploy keyprovider`). |
| **vCenter, host in a cluster**, External KMS (Standard Key Provider) | ✅ Supported | Deploys with vCenter's default key provider. Setting up the KMS itself is done in the vSphere Client. |
| **vCenter, host not in a cluster** | ❌ Not supported with a Native Key Provider ([KB 369538](https://knowledge.broadcom.com/external/article/369538/cannot-add-vtpm-on-virtual-machine-resid.html)) | Stops before anything is created, names the hosts that are in a cluster, and explains the fix. |
| **ESXi host without vCenter** (or a host reached directly instead of through its vCenter) | ❌ Not supported by Broadcom ([KB 414781](https://knowledge.broadcom.com/external/article/414781/cannot-boot-windows-11-virtual-machine-w.html)) | Stops and explains. Other guests deploy normally. |
| **Free ESXi** | ❌ Not supported at all (read-only API) | Stops at sign-in. |

**New to vCenter?** A *cluster* is a folder-like container for hosts in the vCenter inventory. It can hold a single
host, and its extra features (DRS, HA, vSAN) can all stay off. Putting a host in a cluster changes your vCenter
inventory, so vmdeploy leaves that decision and that change to you. Plan for it: the vSphere Client puts the
host in maintenance mode while moving it, so its running VMs must be powered off or migrated first (take care
if the host runs vCenter, your firewall or your DNS), and you take it out of maintenance mode afterwards.
Broadcom's guides:
[Create a Cluster](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-resource-management/creating-a-drs-cluster/create-a-cluster.html),
[Relocate a host](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vcenter-and-host-management/managing-hosts-in-the-vsphere-client/relocate-a-host.html)
and the [Native Key Provider requirements](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-security/configuring-and-managing-vsphere-native-key-provider/vsphere-native-key-provider-overview.html).

**Experienced?** The Native Key Provider needs vSphere 7.0 U2 or later and a cluster object; DRS, HA and a host
TPM are not required (a host TPM is required only when the key provider has "Use key provider only with TPM
protected ESXi hosts" set). One key provider serves every cluster in the vCenter: there is no per-host key provider.
vmdeploy does not create, restore or move anything outside the `keyprovider` commands, and those only change key
providers.

### Least-privilege deploy account

#### `vmdeploy access setup`

Run by an **administrator** once. Sets up an account that can only deploy VMs, only where you allow it, so
day-to-day deployments never use administrator credentials. You see the full plan before anything is created.

```bash
vmdeploy access setup                     # guided: asks who and where, shows the plan, asks to confirm
```

What you will be asked on **vCenter**: the datacenter, the **existing** user who will deploy (for example
`deployer@vsphere.local`; create it first in the vSphere Client under *Administration → Single Sign On →
Users and Groups*, because vCenter users cannot be created through the vSphere API), the VM folder, the
cluster or host, and the datastores and networks (space bar to tick several, Enter to continue).

**Why the folder matters.** The folder is the boundary of what the account can change. Its deploy rights
(create, change, power on/off and delete VMs) apply only to VMs **inside the folder you choose, including its
subfolders**. Everywhere else it can only *look* (it needs to see the inventory to offer you hosts, datastores
and networks), and VMs elsewhere on the same host or cluster stay out of its reach. So:

- **Choose "Create a new folder for this account (recommended)"**, the default. A folder of its own holds only
  the VMs this account deploys. The tool suggests a name (e.g. `vmdeploy-deployer`), lets you put it at the top
  of the datacenter or inside an existing folder (e.g. `/Lab/vmdeploy-deployer`), creates it after you
  confirm, and labels it in the vSphere Client (*Custom Attributes*: `vmdeploy` = "Created by vmdeploy access
  setup for …") so anyone can see where it came from.
- **Or pick an existing folder**, if your vCenter already has a place for these VMs. The rights then cover
  every VM already in it and in its subfolders; setup tells you how many there are.
- **Finding images on every datastore.** So the account can deploy from any ISO or OVA in vCenter, setup
  scans all datastores and asks "Which datastores may the account find images on?". The default, **All
  datastores**, gives it:
  - *Browse datastore* on every datastore (role `vmdeploy-deployer-browse`): it can list and read files there,
    so every image shows up in its picker. It cannot change anything there;
  - *Browse* + *Low level file operations* where images were found (role `vmdeploy-deployer-images`), so
    those ISOs are copied server-side, host to host. Low level file operations also allows renaming or
    deleting files there, which the plan points out.

  An image added later on another datastore is still visible; it is then copied through the deploying
  computer (slower; the plan says so). Choose **Choose datastores** or **None** to limit this, e.g. in
  environments where the account should not read other VMs' files (`--image-datastore NAME…` / `none`). A
  library on a **shared** datastore (NFS, iSCSI, vSAN) is used in place by every host. The lists show the
  host first (`192.0.2.10 › datastore1 …`, or `shared (4 hosts) › …`).
- **You can rename or move the folder later** in the vSphere Client: the rights belong to the folder and move
  with it, and `access remove` still names a folder it created. VMs you move *out* of the folder are no longer
  managed by the account.

On a **standalone ESXi host** you are only asked for a name for the new local user. The tool creates it with
a strong random password, which it shows **once** or saves in your OS keychain if you choose. ESXi has no VM
folders, so the account can also manage the VMs already on that host; setup tells you how many there are.

Either way, it creates a profile for the new account (default `<your profile>-deployer`):

```bash
vmdeploy deploy --preset ubuntu-lts -p vcsa-deployer
```

All answers can be given as options, for scripts:

```bash
vmdeploy access setup -p vcsa --yes --user deployer@vsphere.local --new-folder vmdeploy-deployer --compute Lab-Cluster \
  --datastore nvme-ds01 --datastore nas-ds02 --network "VLAN20-Servers"
vmdeploy access setup -p esxi01 --yes --user vmdeploy --no-remember     # standalone ESXi
```

| Option | Meaning |
|---|---|
| `--user` | vCenter: existing user (`user@domain`). ESXi: name of the local user to create (default `vmdeploy`) |
| `--new-folder NAME` | vCenter: create a folder just for this account (recommended), at the top (`vmdeploy-ops`) or inside an existing folder (`Lab/vmdeploy-ops`). It stays when the access is removed |
| `--datacenter`, `--folder`, `--compute` | vCenter: where VMs may be created. `--folder` picks an existing folder (`/` is the datacenter's top VM folder); `--compute` is a cluster or host name (repeat it for several, e.g. for batches) |
| `--datastore`, `--network` | vCenter: which datastores and networks may be used (repeat the option for more than one) |
| `--image-datastore` | vCenter: where the account may find images. `all` (default): see every datastore, copy rights where images are; `none`; or datastore names (repeatable) for copy rights only there |
| `--new-profile NAME` | Name of the profile to create for the account |
| `--remember` / `--no-remember` | ESXi: save the generated password in the OS keychain / show it once |
| `--role-name` | Name of the role to create (default `vmdeploy-deployer`) |

You can run setup again, for the same account or another one. It uses the roles it created before as they are, and **never
changes the privileges of an existing role**: if it needs others than a role has, it stops before changing anything. See
[When setup needs other privileges](#when-setup-needs-other-privileges), and for a role of that name that it is not known to
have created, [When a role is not recognised](#when-a-role-is-not-recognised).

If setup fails or you cancel it, it takes away the access it had given so far. A folder, the custom attribute or an ESXi user
that it had created by then stays, for the reason given under [`access remove`](#vmdeploy-access-remove), and is named.

Details and safety rules: [docs/least-privilege.md](docs/least-privilege.md).

#### `vmdeploy access remove`

Run by an administrator. Takes away the access that `access setup` gave: its permissions and roles, the local profile and the
saved password. It lists them and asks you to confirm. Permissions that setup did not set are never touched, even with the role
setup created and for the same account: that role then stays, and only setup's permissions go. See
[When a permission is kept](#when-a-permission-is-kept).

```bash
vmdeploy access remove                         # asks what to do with the account's VMs
vmdeploy access remove --yes                   # unattended: take the access away, keep the VMs
vmdeploy access remove --yes --delete-vms      # also delete the VMs that this account deployed
```

**What stays, and how to delete it.** The folder, the custom attribute and the ESXi user are never deleted, also when they
look unused. vSphere does not say that something is hidden from your account, not even from an administrator with read access at
the top: a VM in the folder, another folder with a value for the attribute, or a permission of the user. None of them gives
access by itself. The plan and the report at the end name each one with what your account sees of it, and so does every later
`access remove` as long as it is there. There are two exceptions:

- If `access remove` refuses because of a role that it does not know, it names them, but does not say how to delete them: the
  access may still be in use.
- If it stops before its plan because something cannot be read, such as the VMs in the folder, it says only that. It has taken no
  access away then, and changed nothing in vSphere: solve the problem and run it again. (A certificate that you chose to
  remember while connecting stays saved on your computer.)

Check each one with an account that sees everything, and delete it by hand if nobody uses it:

| What stays | Check first | Delete it |
|---|---|---|
| VM folder made by setup | That it holds no VM and no folder, and that nobody else has a permission on it | vSphere Client: right-click the folder, **Remove from Inventory**. Not **Delete from Disk**, which also deletes the files of every VM in it |
| Custom attribute `vmdeploy` | That nothing else has a value for it. As long as your account sees another object with one, such as a folder that setup made for another account, the report names it and says "Do not delete it". An empty value counts too and is named as one: someone may have cleared it, or may still use the attribute there | vSphere Client: **Tags & Custom Attributes > Custom Attributes**. This deletes its value on every object |
| Local ESXi user | That it has no other permission | ESXi Host Client: **Host > Manage > Security & users > Users**. This also ends every other permission it has |
| vCenter user | That it is not used for anything else | vSphere Client: **Administration > Single Sign On > Users and Groups** (the vSphere API cannot delete it), or the directory it is from |

An ESXi user is named in a later run only on the computer that `access setup` was run on: its record there says that setup made
the user. (`access audit` also lists users whose name starts with `vmdeploy`.) The record is matched to the host by the host's
ID. If that ID is not known, only the host's address is left to go by, and another host may have that address by now. The host's
ID says nothing about its users either: someone may have deleted the user and made another one. So the report says that it may be
another user of the same name if only the address matched, if the host does not describe the user as made by setup, or if the
user cannot be read. Then make sure that it is the one that setup made before you delete it.

The report also lists the **permissions that the account still has**. It cannot list one on an object that is hidden from your
account, a global permission of vCenter, or one that the account has through a group. So "none that your account sees" does not
mean that the account has no access.

**VMs in the account's folder.** `access remove` lists them and asks what to do: **keep them**, **delete** those it lists with
"yes" (it powers them off and deletes them in the same administrator session), or cancel. With `--yes` the VMs are kept unless
you add `--delete-vms`. It deletes a VM only when all of this holds, in the plan and again right before the deletion:

- **The VM's Notes say that this very account deployed it**, through this server, and name the VM's own ID (its instance UUID).
  vmdeploy writes that into the Notes of each VM it deploys (`account:`, `server:`, `instance-uuid:`), so whoever can see the VM
  can read the account's name there. Notes can be edited: this guards against mistakes, it is not proof.
- **This run takes setup's deploy permission on the folder away from that very account.** The permission must be on record as
  set by setup, and unchanged. No other permission of the account counts, nor does the fact that setup made the folder for it.
- Neither the VM, nor the account's folder or a folder in between, has a permission that setup did not set.
- The VM is still in the account's folder.

If any of this cannot be read, the VM is kept.

Every other VM stays, and the list says why: one that was **deployed with an earlier version** (its Notes do not name the
account), one that another account deployed, such as an administrator, and a copy (it has the Notes of the original and an ID of
its own). An account of a domain counts only under the name that the server used when the VM was deployed: `CORP\deployer` and
`corp.example.com\deployer` are taken for two accounts. Delete such a VM on its own with
[`vmdeploy destroy NAME`](#vmdeploy-destroy), which shows it and asks.

**Decide about the VMs when you take the access away.** If you run `access remove` again later, it still names the VMs in a folder
that setup made, but deletes none, also with `--delete-vms`: setup's permission on the folder is gone by then, and that no other
one is seen does not show that the account has no access any more. The same goes when someone took that permission away or changed
it by hand, whatever else the account still has. Delete them one by one with `vmdeploy destroy NAME`.

| Option | Meaning |
|---|---|
| `--delete-vms` | Also delete the VMs that this account deployed into its folder, in the run that takes its access away. Default: keep them |
| `--delete-iso` / `--keep-iso` | With deleted VMs: delete or keep the ISO copies they used, if nothing else uses them |
| `--role-name NAME` | The role name setup used, if it was not the default `vmdeploy-deployer` |

`--delete-user` is no longer available. A script that passes it stops before anything is changed.

##### When setup needs other privileges

A newer version of vmdeploy may need privileges that setup's role does not have. Changing a role changes what **every** account
that has it may do, and vSphere does not show a permission on an object that is hidden from your account. So `access setup`
never does it: it stops with `Setup needs other privileges than its existing role has`, names the privileges, and changes
nothing. (A role with privileges that setup never gives is [not recognised](#when-a-role-is-not-recognised) at all.) Accounts that are set up keep what they have; `vmdeploy doctor -p <their profile>` shows
whether a deployment lacks something. Decide how to go on:

1. **Change the role yourself.** In the vSphere Client under **Administration > Access Control > Roles** (ESXi Host Client:
   **Host > Manage > Security & users > Roles**), look at **Usage**: everyone listed there gets the change. Make the change that the
   message names, and run `access setup` again.
2. **Set the access up again.** Run `vmdeploy access remove`, then `vmdeploy access setup` with `--folder` and the account's
   folder. The roles are made anew and the VMs stay. If the role stays because others have it, use 1 or 3. On ESXi the user stays
   as well: delete it by hand first, or choose another name with `--user`.
3. **Use other roles for another account**: `vmdeploy access setup --role-name NAME`.

##### When a role is not recognised

vSphere does not record who created a role, and its name, its privileges or the account that has it prove nothing.
`access setup` and `access remove` treat a role as setup's own only when its **ID** is on record: on this computer (setup
notes the server and the ID that it returns for each new role) or in the label of the folder setup created. The record is checked
against the server: a role with privileges setup does not give, a role that was deleted and made again, or a deploy role
without the read-only role that belongs to it is not setup's. It is a safeguard against mistakes, not proof: both places can
be edited by whoever can write your user profile, or rename folders in vCenter. Any other role is left alone, and there is no option to
delete it anyway. That can include a role setup did create:

- **Access set up by 0.2.0 or earlier.** Those versions kept no role IDs, and could take over an existing role.
- **Another computer than the one used for the setup**, when setup used an existing folder (only a folder that setup
  creates is labelled) or on an ESXi host (which has no folders).

`access setup` then stops with `Role … already exists on this server`, and `access remove` with `Nothing was changed`; both
say why. Use the computer the setup was run on, or manage the role yourself:

1. In the vSphere Client, open **Administration > Access Control > Roles**, select `vmdeploy-deployer` and look at
   **Usage**: which accounts have it, and where. On an ESXi host, use the Host Client: **Host > Manage > Security & users
   > Roles**.
2. If only the deploy account has it, delete it there, and `vmdeploy-deployer-read` (and `-images`, `-browse`) too. This
   takes the role away from **everyone** who has it. If others have it, take away only the deploy account's permissions.
3. Run `vmdeploy access remove` once more if setup had created a folder: with the roles gone, it names the folder, its label
   and the VMs that are left, and how to delete them.

For new access in the meantime, `access setup --role-name NAME` uses other roles.

##### When a permission is kept

vSphere does not record who set a permission either. The same account may have setup's role on another object because an
administrator gave it, or a permission that setup set may have been changed since. So setup notes each permission it sets on
this computer: the object, the account, the role's ID and whether it applies to objects inside. `access remove` takes away
only permissions that still match. Any other one stays, with its role, and is named with the account and the object. That can
include permissions setup did set:

- **Access set up with a version that did not note them yet**, or **on another computer**. There only the read-only
  permission at the top of the inventory and, if setup created the folder, the one on that folder are recognised. If the
  setup was run on another computer, cancel and run `access remove` there: it knows all of them.
- **A permission someone changed**, e.g. so that it applies to objects inside.

`access setup` does not replace such a permission (it stops before changing anything), nor take it over when it is just the
one setup would set: it says so, and `access remove` keeps it.
There is no automatic migration of access that was set up earlier: whose a permission is, is for you to decide.

To remove what is left, open the object that is named in the vSphere Client, take away the account's permission on its
**Permissions** tab if nobody needs it, and run `vmdeploy access remove` again: the role goes once nothing uses it.

#### `vmdeploy access audit`

A **read-only** check of what vmdeploy has left in your vCenter or ESXi host: roles, permissions (including
any pointing at roles that no longer exist), the `vmdeploy` custom attribute, labelled or `vmdeploy…` folders,
VMs deployed by vmdeploy, open sessions of `vmdeploy` accounts, and **VM files on datastores that no VM in the
inventory uses** (for example after a VM was removed with *Remove from Inventory* instead of *Delete from
Disk*), and ISO copies in `vmdeploy-iso/` that no VM uses. Each area says "nothing found" or lists what it found
and how to remove it. Nothing is changed.

It reports what your account can see. Without read access at the top of the inventory it says that there may be more
permissions, folders and VMs, and that files listed as unused may belong to a VM it does not see. If your account is only
denied an object further down, vSphere does not tell, and "nothing found" does not cover that object.

It also **reminds you about the user accounts** used with `access setup` (remembered on this computer, without
passwords) and any account whose name starts with `vmdeploy`, and says whether each still exists. That is not
a leftover, since accounts are yours to manage, but it helps you delete one created only for vmdeploy.

```bash
vmdeploy access audit            # sign in as an administrator to see everything
```

What `access remove` leaves, and how to delete it by hand, is listed under [`vmdeploy access remove`](#vmdeploy-access-remove).

---

## Image sources and integrity

| Source | How to use it | Integrity check |
|---|---|---|
| Local file | Put it in `images/` (ignored by git) and use `--local name.ova`, or `--pick-local` to choose. A full path also works. | SHA-256 against `--sha256` / `image.sha256` if given; otherwise the hash is computed and shown. For an `.ovf`, the SHA-256 is that of the descriptor (the `.ovf` file) only. |
| URL | `--url https://…/file.ova` or `.iso`. Cached in your user cache folder and reused on later runs ([when](#when-a-downloaded-image-is-used-again)). | Against `--sha256` if given. Otherwise the hash is shown and remembered, and you are warned if the file at that URL has changed. |
| Preset | `--preset ubuntu-lts`, `ubuntu-24.04`, `ubuntu-22.04` (`vmdeploy images list` shows all). | SHA-256 published in Canonical's image metadata, and against `--sha256` / `image.sha256` if given. A preset always gives the newest build: for an earlier one, use its download link with `--url`. |
| File on a datastore | `--datastore-file "[datastore1] path/file.iso"` (ISO, OVA or OVF), or choose **"A file already on a datastore"** to pick from a list | ISO: confirmed present; with `--sha256` it is read once and checked. OVA/OVF: read once into your cache (needs that much free space on your computer, see below), then its manifest is verified like any OVA. |

For **OVA/OVF** packages, every file listed in the package's `.mf` manifest is verified **before** anything
is uploaded, and the bytes sent to the host are hashed again during upload. The manifest shows that the package is
complete and undamaged, not who made it: whoever changes a disk can change the manifest too. Only a SHA-256 from the
publisher tells you that.

Files that nothing vouches for are named before the review, and again in it: `Not integrity-checked: disk2.vmdk (its .mf
manifest does not list them)`. A SHA-256 that matches covers a whole `.ova`, but not the disks next to an `.ovf`. A
package with a file missing is refused before anything is created.

### When a downloaded image is used again

- **With a checksum** (`--sha256`, `image.sha256`, or a preset's published one): when the copy on this computer still has
  that SHA-256. It is then the right file, whatever the server has by now.
- **Without one**: the server is asked whether the file has changed since the download. If it has, it is downloaded
  again and the change is said, also in the review. If the server says it has not, the copy is used. If that cannot be
  found out (you are offline, or the server gives neither a version nor a date), the copy is used and the output and the
  review say that it was **not** compared, and how old it is.
- **When a batch is retried**: the copy its first run deployed, as long as it is on this computer, so all its VMs get the
  same image.
- `vmdeploy images pull --url … --refresh` downloads it again in any case.

The server's word that nothing changed is not an integrity check; only a checksum is.

Downloads follow redirects, but never from `https://` to an address without encryption. When the URL has no checksum and
leads to another server, the output names that server.

### Why an OVA on a datastore passes through your computer

**ISOs and OVAs on a datastore are handled differently**, because vSphere treats them differently:

| | ISO on a datastore | OVA/OVF on a datastore |
|---|---|---|
| How the VM uses it | The VM boots the ISO **where it is**. | The OVA is a package: its disks must be **unpacked into a new VM**. |
| If the target host cannot see that datastore | vCenter **copies it host to host** into `vmdeploy-iso/` on the VM's datastore (nothing passes through your computer). Later deployments reuse that copy once it is checked: in full against `--sha256` if you give one, otherwise by comparing samples of it with the original ISO. A copy that does not match is left alone and a fresh one is made under a new name. | Not applicable: the VM can go to **any** datastore. |
| Does it pass through your computer? | **No.** | **Yes, always**, even if the OVA is on the same host you deploy to. |
| Free space needed on your computer | None. | About the size of the `.ova` file, plus 1 GB. |

**Why:** vCenter's OVA import (the same one the vSphere Client's *Deploy OVF Template* uses) cannot open a
file that is already on a datastore. vCenter creates an empty VM from the package's description, and the
*client* must then send the disk contents to the ESXi host. In the vSphere Client your browser does this; with
vmdeploy, your computer does. So vmdeploy:

1. reads the `.ova` (or the `.ovf` and its disk files) from the datastore **once** into your cache folder
   (see [Where things are stored](#where-things-are-stored)), checking first that there is room;
2. verifies the package's manifest;
3. uploads the disk data **straight to the ESXi host** that will run the VM (not through vCenter).

**What it costs:**

- The data is about the size of the `.ova` file, not the VM's disk size. A Cisco ISE OVA with a 300 GB disk is
  much smaller as a file, and its thin disk only stores what is written.
- The copy stays in your cache, so the next deployment of the same file skips step 1. `vmdeploy images
  clear-cache` deletes it (and reports the space freed). To use a bigger drive, set `VMDEPLOY_CACHE_DIR`.
- A slow link between your computer and the hosts (VPN, Wi-Fi) makes OVA deployments slow. Running vmdeploy
  on a machine close to the hosts helps.

A fully server-side alternative (importing the OVA into a vCenter Content Library and deploying from there)
is on the [roadmap](#known-limitations-and-roadmap).

**ISO deployments** create the VM (empty disk, ISO attached, chosen firmware/guest OS), power it on, and
hand over to you in the VM console to install the OS.

**OVA/OVF deployments** produce a ready VM. For cloud-init capable images (such as the Ubuntu presets)
the first-boot settings are applied automatically.

---

## Manifests (optional)

A manifest is a small text file (YAML) holding your answers, so you can repeat a deployment or run it
unattended. Anything the manifest leaves out is read from the image or asked. Unknown keys are rejected,
so typos are caught early.

```yaml
vm: {name: web01}
image: {preset: ubuntu-lts}
placement: {cluster: Lab-Cluster, datastore: nvme-ds01}
resources: {cpu: 4, memory_gb: 8, disk_gb: 60}
networks: [{portgroup: VLAN20-Servers}]
guest:
  username: alex
  ssh_authorized_keys: ["ssh-ed25519 AAAA… alex@workstation"]
  network: {mode: static, address: 192.0.2.50/24, gateway: 192.0.2.1, dns: [192.0.2.1]}
```

Use it with `vmdeploy deploy -f my-vm.yaml`. Full reference: [docs/manifest.md](docs/manifest.md).
Ready-made examples in [examples/](examples/): `minimal.yaml`, `ubuntu-server.yaml`, `appliance-ova.yaml`,
`iso-install.yaml`, `batch.yaml`, `unattended.yaml`. pipx does not install them: open the one you want on GitHub and save it.

---

## Sign-in, certificates and secrets

- **Methods**: `password` (local, `vsphere.local`, AD over LDAP, IWA identity sources), `oauth-password`,
  `oauth-client-credentials` and `oauth-token` (federated SSO). Details and identity-provider setup are in
  [docs/authentication.md](docs/authentication.md).
- **Secrets** are never written to profiles. Choose per profile between the OS keychain and asking every
  time; a saved secret is only ever used for the server, account and sign-in method it was saved for.
  Automation can use the `VMDEPLOY_PASSWORD`, `VMDEPLOY_CLIENT_SECRET` and `VMDEPLOY_ACCESS_TOKEN`
  environment variables, and `VMDEPLOY_BACKUP_PASSWORD` for key provider backups. All of them are removed
  from logs, and from the errors and warnings on screen, in results files and in `--json`. The one secret that is shown on
  purpose is the password of a new ESXi user made by `access setup`, once.
- **Certificates**: nothing to set up beforehand. The first time the tool connects to a server whose
  certificate your OS does not already trust, it shows the certificate and offers these choices:
  - *Trust for this session*: nothing is saved; you are asked again next time.
  - *Trust and remember*: pins that exact certificate; if it ever changes, connections stop until you replace it
    ([how](#certificates)), even if your OS or a saved root CA would accept the new one.
  - *Trust this vCenter's root CA* (vCenter only; not for one that does not list the name you connected by, which no CA
    could make valid):
    downloads the CA bundle vCenter publishes, over a connection pinned to the certificate you are looking
    at, and saves it only if it actually validates that certificate. Best when vCenter uses its own CA
    (VMCA, the default), because it also covers certificate renewals and its ESXi hosts. It counts for this vCenter
    only, not for other servers with a certificate of the same CA, nor in place of a certificate you chose to remember.
  - *Cancel* (the default): disconnects before any credentials are sent.

  If the certificate does not list the name you connected by (common when vCenter was installed with its IP
  address as its name and you use a host name), the prompt says so. If you know one of the names or addresses
  it lists to be this server, use that one instead (in the profile too): for that name, *Trust this vCenter's
  root CA* works, and once you have chosen it, later connections need no question.

  `vmdeploy doctor` shows which kind of trust is in use: *validated* (the certificate chain and the name were checked
  against your OS or this vCenter's root CA) or *pinned* (this exact certificate was accepted; no CA vouches for it). ESXi
  hosts that receive disk uploads must present the certificate whose thumbprint vCenter reports for them, whatever else
  accepts it, and need no question then. Every choice is written to the log with the certificate's fingerprint.

## Unattended / automation use

```bash
# macOS / Linux
VMDEPLOY_PASSWORD='…' vmdeploy deploy -f examples/unattended.yaml --yes --json > result.json
```

```powershell
# Windows PowerShell
$env:VMDEPLOY_PASSWORD = '…'
vmdeploy deploy -f examples/unattended.yaml --yes --json > result.json
Remove-Item Env:VMDEPLOY_PASSWORD
```

Manifest paths may use `/` on every OS, including Windows.

- `--yes` never prompts. A missing answer stops the run before anything changes and names the manifest
  field to set (exit code 2).
- Without a terminal, a command that changes vCenter or ESXi stops before signing in unless you add `--yes` (exit code
  2). Input piped into it (`echo yes | vmdeploy …`) is not read as an answer. Commands that only read (`list`,
  `inventory`, `doctor`, `access audit`) work without it.
- Untrusted certificates are refused in `--yes` mode. Trust them once interactively (`vmdeploy trust add`),
  or pass `--trust-fingerprint <SHA-256>` after verifying the fingerprint out-of-band. With that option, any other
  certificate is refused, also one that your OS trusts.
- Exit codes: `0` success, `1` error, `2` configuration / missing input, `3` licence restriction,
  `4` a batch deployed some VMs but not all, or `destroy --batch` left some of its VMs, or may have, `130` cancelled or
  declined. A batch where no VM deployed exits with `1`, and so does `destroy --batch` when every deletion failed.

## Troubleshooting

**`Nothing was changed`** in a message is about what you asked the command to do: it did none of it, so no VM and no access was
changed. What you confirmed separately before that stays: a key provider that you set up in vCenter while `deploy` asked its
questions, and a profile, password or certificate that you chose to save. So do downloaded images and the log
([Where things are stored](#where-things-are-stored)).

| You see | What to do |
|---|---|
| `vmdeploy: command not found` / `The term 'vmdeploy' is not recognized` | With option B, activate the virtual environment first (`.venv\Scripts\activate` or `source .venv/bin/activate`), or run `.venv\Scripts\vmdeploy.exe`. With pipx, run `pipx ensurepath` and open a new terminal. |
| `running scripts is disabled on this system` | See the note under [Install the tool](#install-the-tool). |
| `Failed building wheel for pyyaml` | See [If pip tries to compile something](#if-pip-tries-to-compile-something). |
| `The certificate presented by … is not trusted` | You used `--yes`, which never asks. Run the same command without `--yes` once, or pass `--trust-fingerprint`. |
| `The certificate of … has CHANGED since you chose to remember it` | It was renewed, or the connection is being intercepted. Compare the new fingerprint with the one in the vSphere Client, then replace the remembered one with `vmdeploy trust add`: see [Certificates](#certificates). |
| `vCenter reports another certificate for this host than the one it presents` | Nothing was sent to the ESXi host. Its certificate was replaced and vCenter still has the old thumbprint, or the connection is being intercepted. Compare the certificate with the host's own; if it is right, reconnect the host in the vSphere Client. See [docs/authentication.md](docs/authentication.md#certificates). |
| `… does not present the certificate given with --trust-fingerprint` | As above: verify the new fingerprint, then use that one. |
| `--trust-fingerprint is not a SHA-256 certificate fingerprint` | It is empty (a script's unset variable?), cut off, or a SHA-1 thumbprint. Nothing was sent. |
| `The root CA saved from … counts only for that vCenter …` | This is another server, or the same one by another name. Trust it on its own: see [Certificates](#certificates). |
| `… is damaged: …` (`trusted_hosts.json`, `profiles.yaml`) | A file vmdeploy keeps was cut off or edited. It is not guessed at: restore it, or delete it and set it up again. |
| `… is not trusted (Hostname mismatch …)` or `(IP address mismatch …)`, or the prompt says the certificate does not list the name | The certificate does not list the name you used (see *Names/IPs* at the prompt), e.g. a vCenter installed with its IP address as its name. If you know one of the names or addresses it lists to be this server, use that one in the profile (`vmdeploy profile add`). Otherwise check the fingerprint before choosing *Trust and remember*. |
| `A value is needed for: …` | You used `--yes` and an answer is missing. The message names the manifest field or option to add. |
| `… needs your confirmation, and there is no terminal to ask in` | The command runs in a script or gets its input from a pipe. Run it in a terminal, or add `--yes` if it should go ahead without asking. |
| `… this batch was deployed to another server` or `… does not say which server its VMs are on` | See [When `destroy --batch` refuses a results file](#when-destroy---batch-refuses-a-results-file). Nothing was deleted. |
| `The existing VM … was not replaced: the disks could not be uploaded to the ESXi host …` | The old VM is untouched. The message says what is wrong with that host: it does not answer on port 443, its certificate is not the one vCenter reports, or none is reported. See step 3 of [Replacing a VM](#replacing-a-vm). |
| `The existing VM … was already deleted` | A `--replace` failed after the old VM was deleted. Fix the cause shown and run it again; the old VM can only come back from a backup. See [Replacing a VM](#replacing-a-vm). |
| `Whether … was created could not be found out` | The connection was lost, or you pressed Ctrl+C twice, while the VM was being created. Look for it with `vmdeploy list` and delete it with `vmdeploy destroy NAME` before you try again. |
| `… its folder … is still on the datastore`, `whether its folder … is still there could not be found out` or `Whether vCenter removed … could not be found out` | The upload of the VM's disks broke off. What was uploaded so far, which can be a lot, is, or may be, still in that folder on the datastore. vmdeploy does not delete the folder, because another VM can have one of that name by now. If `vmdeploy list` still shows the VM, delete it with `vmdeploy destroy NAME`, which deletes its disks too. Then look for the folder in the vSphere Client (the datastore's *Files* tab) before you try again, and delete it if no VM uses it (a VM's *Edit Settings* shows the folder of its disks). If that is refused, the ESXi host may still hold the files: try again after a few minutes. |
| `… may be the unfinished copy` or `Whether an unfinished copy is left … could not be found out` | vCenter could not copy an ISO to another datastore, and a file is, or may be, at the place of that copy. vmdeploy does not delete it, because another deployment can have put it there meanwhile. Make sure that nobody deploys an ISO to that datastore at the moment, then delete the file with `vmdeploy images prune`. |
| `What was uploaded is left at …` or `Whether an unfinished upload is left at … could not be found out` | The upload of an ISO broke off, or the file on your computer was changed after it was checked. vmdeploy tried to delete what was uploaded, which can be several GB, but it is, or may be, still on the datastore under a temporary name. Delete it with `vmdeploy images prune`; if space is short there, before you try again. If that fails, the host may still hold the file: try again a little later. |
| `The file at … does not fit what was uploaded, so it was not deleted` | The upload of an ISO failed, and the file at its temporary name is larger than what was uploaded, or has become smaller since. Somebody else may have put it there. Find out whose it is before you delete it with `vmdeploy images prune`. |
| `… was not checked, so it is not used` or `no address was taken from …` | See [Static addresses that could not be checked](#static-addresses-that-could-not-be-checked). |
| `Role … already exists on this server` in `access setup`, or `it is not known to be setup's` in `access remove` | Nothing was changed. See [When a role is not recognised](#when-a-role-is-not-recognised). |
| `the server did not say which role it made …`, `the server lists no role with the ID that it gave …` or `role … was renamed by someone else right after it was made` in `access setup` | Setup knows a new role only by the ID that the server returns. Nothing showed which role that is, or someone changed it at that moment, so setup stopped and took the access away again. The message names a role that may be left: see who uses it before you delete it, then run setup again. |
| `Setup needs other privileges than its existing role has` in `access setup` | Nothing was changed. See [When setup needs other privileges](#when-setup-needs-other-privileges). |
| `--delete-user is no longer available` in `access remove` | Nothing was changed. Run it without that option, and delete the user in the ESXi Host Client if nobody uses it. See [`access remove`](#vmdeploy-access-remove). |
| `… deployed it, and this run takes no deploy permission on the folder away from that account` in `access remove` | Another account deployed the VM, such as an administrator. Or the account's permission on the folder was taken away or changed before, so nothing shows whether it still uses the VM. Delete the VM with `vmdeploy destroy NAME` if nobody needs it. |
| `Kept VM …: its Notes do not say which account deployed it` in `access remove` | An earlier version deployed the VM. Delete it with `vmdeploy destroy NAME` if it is no longer needed. |
| `The SHA-256 you supplied is not that of preset …` | The preset has a newer build than the one you expect. Use that build's download link with `--url` (or its file with `--local`) and the same `--sha256`, or check the new build's checksum and use that. |
| `… already has role 'vmdeploy-deployer', set or changed by someone else …` in `access setup` | Nothing was changed. The account has a permission there that setup has no record of. See [When a permission is kept](#when-a-permission-is-kept). |
| `NO backup file of … was saved` | vCenter made the backup, or may have, but the file did not arrive. Run `vmdeploy keyprovider backup` again until it says that the file was saved, and do not use the key provider for VMs before that. |
| `VMDEPLOY_BACKUP_PASSWORD is set but empty` | Nothing was exported. Set it to the password for the backup file, or unset it to be asked. |
| Exit code 3, licence explanation | The host has the free ESXi licence, which does not allow creating VMs through the API. |
| Privileges missing in `doctor` | Use an administrator account, or ask one to run `vmdeploy access setup` for you. |
| `Datastore '…' was not found` | Datastore names are case-sensitive and must match exactly; `vmdeploy inventory` lists them. |
| `Datastore '…' exists in several datacenters` | Datastore names repeat across datacenters (e.g. `vsanDatastore`). Name the datacenter in a manifest: `placement: {datacenter: NAME}`. |
| `The certificate of … expired` (or `is not valid before`) | TLS refuses a certificate outside its dates even when you trust it. Renew the server's certificate (vSphere Client: the host's *Configure > Certificate*; vCenter: *Administration > Certificate Management*), or check this computer's date and time. |
| Windows 11 stops: the host is not in a cluster, or there is no vCenter | See [Virtual TPM: where it works](#virtual-tpm-where-it-works). |
| `already has rights across this vCenter` in `access setup` | Use a dedicated account that is in no group (see [Step 4](#step-4-use-a-restricted-account-for-deployments-optional-recommended)). |
| No IP address reported for an appliance | Many appliances (routers, firewalls) do not report their address to vCenter; check in the VM console. |
| `The session is not authenticated` | vCenter and ESXi end sessions that are idle for a while (30 minutes by default). When a download or a review took that long, vmdeploy asks for the password again before it checks or changes anything (`--yes` runs sign in again by themselves); with a federated (SSO) sign-in, run the command again. |
| Anything else | Run the command again with `-v` (`vmdeploy -v deploy …`) and look at the log file printed at the end. |

## Where things are stored

Everything is kept in your own user profile, in the standard place for your operating system. Nothing is
written to the install folder, and no administrator / root rights are needed. Logs and batch results files can
be kept in another folder instead, e.g. one that outlasts a logoff or is shared between your computers: see
[`vmdeploy logs`](#vmdeploy-logs).

| What | Windows | macOS | Linux | Override |
|---|---|---|---|---|
| Profiles, trusted certificates, accounts used with `access setup`, settings (`settings.json`) | `%LOCALAPPDATA%\vsphere-vm-deployment` | `~/Library/Application Support/vsphere-vm-deployment` | `~/.config/vsphere-vm-deployment` | `VMDEPLOY_CONFIG_DIR` |
| Downloaded images | `%LOCALAPPDATA%\vsphere-vm-deployment\Cache\images` | `~/Library/Caches/vsphere-vm-deployment/images` | `~/.cache/vsphere-vm-deployment/images` | `VMDEPLOY_CACHE_DIR` |
| Logs (secrets removed), batch results files, and long licence texts (`licences/`) | `%LOCALAPPDATA%\vsphere-vm-deployment\Logs` | `~/Library/Logs/vsphere-vm-deployment` | `~/.local/state/vsphere-vm-deployment/log` | [`vmdeploy logs --folder`](#vmdeploy-logs), or `VMDEPLOY_LOG_DIR` |
| Local images for `--local` | `.\images` in the current folder | `./images` in the current folder | `./images` in the current folder | `VMDEPLOY_IMAGES_DIR` |
| Passwords / client secrets | Credential Manager | Keychain | Secret Service (GNOME Keyring, KWallet) | Only stored if you enable it for the profile |

On Linux the standard `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` and `XDG_STATE_HOME` variables are respected.
The override variables accept `~` on every OS (e.g. `VMDEPLOY_CACHE_DIR=~/vm-images`). The path of a run's log is printed
after a deployment and with most errors; `vmdeploy logs` lists the logs. Downloaded image files get names that are valid on
all three systems.

### Using vmdeploy without saving any credentials or certificates

Nothing secret is saved unless you ask for it:

- **Passwords:** answer **No** to "Save the password … in the OS keychain" in `vmdeploy profile add` (or pass
  `--no-remember`). You are then asked for the password on every run, and it only exists in memory.
- **Certificates:** choose **1) Trust for this session** at the certificate prompt. The decision lasts until
  the command finishes, and you are asked again next time.
- **Profiles** hold only the server address, port, sign-in method and (optionally) username, never a password.

Uninstalling the tool, or deleting its virtual environment (`.venv`) or install folder, does **not** remove
saved certificates, keychain entries or profiles: they are kept in your user profile (see the table above).
To remove them:

```bash
vmdeploy trust list                       # then: vmdeploy trust remove <endpoint>
vmdeploy forget-secret <profile>          # delete a saved password from the OS keychain
vmdeploy profile remove <profile>         # delete the profile and its saved secrets
```

To remove everything after uninstalling, also delete the folders listed in the table above.

## Known limitations and roadmap

- **Application/service installation inside the VM** (e.g. Docker containers) is the
  next planned feature.
- **vSAN**: VMs get the datastore's default storage policy; choosing other SPBM policies is planned.
- **ISO installs** stop at the OS installer in the console. Keystroke-driven unattended installs are planned.
- **Windows guest customisation** (sysprep / customization specs) is not implemented yet.
- **Windows** is installed from its ISO in the VM console (with the right virtual hardware set up for you);
  an unattended install with an answer file is planned. See [docs/windows.md](docs/windows.md).
- **Multi-VM OVF packages** (vApps / VirtualSystemCollection) are not supported.
- **Batches** use one connection: one vCenter (any of its hosts) or one ESXi host. Several vCenters or standalone
  hosts in one batch is planned. Each VM of an OVA/OVF batch is uploaded from your computer; deploying once and
  cloning the rest (and templates, Content Library, choosing targets by vSphere tag) is to be explored.
  Datastore clusters (Storage DRS) cannot be chosen as a target; choose their datastores.
- **An upload of a VM's disks that breaks off** can leave the VM's folder on the datastore, with what was uploaded so far.
  vmdeploy names it, and you delete it in the vSphere Client. A copy of an ISO that vCenter could not finish can stay too, and
  so can an ISO whose upload broke off, if it could not be deleted: those you delete with `vmdeploy images prune`.
- **First-boot network settings** (`guest.network`) configure the first network adapter only; configure any
  others inside the guest.
- **OVAs/OVFs always pass through your computer**, even when already on a datastore (vSphere's import works
  that way; [details](#why-an-ova-on-a-datastore-passes-through-your-computer)). Planned: an optional vCenter
  Content Library route, so vCenter imports the OVA itself and keeps it for later deployments (vCenter only;
  standalone ESXi keeps the current method).
- **Free ESXi** (vSphere Hypervisor licence) is out of scope: its API is read-only. Revisit only if Broadcom
  changes that.
- **Virtual TPM (Windows 11)** works only through vCenter, on a host in a cluster ([details](#virtual-tpm-where-it-works)).
  vmdeploy does not create clusters, and does not offer host-local TPM keys on ESXi without vCenter (Broadcom
  does not support it). An External KMS (Standard Key Provider) on hosts outside a cluster is under review:
  Broadcom's product documentation does not state whether it needs a cluster, so vmdeploy does not block it.
- **Not yet tested in a real environment**: 0.3.0, and with it everything that [changed in it](#behavior-changes-in-030)
  ([status](docs/testing.md#status-of-030)). Of what 0.2.0 already had, these were tested with the simulator only: DRS
  clusters ("Let DRS choose the host"), distributed switches (VDS portgroups) and vSphere 9. Federated sign-in was tested only
  with a simulated identity provider. Reports welcome.
- **Federated sign-in** follows Broadcom's documented token-exchange flow but has not yet been tested against
  a real identity provider (reports welcome); the browser-based authorization-code flow and Windows SSPI are not implemented.
- **Ubuntu preset metadata** is fetched over HTTPS and image hashes are verified, but the GPG signature of
  Canonical's metadata is not checked yet.
- **vCenter users for `access setup`** must already exist: the vSphere API cannot create vCenter Single
  Sign-On users.

## Reporting problems

Open an issue with the command you ran, what you expected, and that run's log file (`vmdeploy logs` lists them, newest first).
Passwords, tokens, session cookies and cloud-init user-data are removed from logs automatically, but please
look the log over before attaching it.

## Contributing / testing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/testing.md](docs/testing.md).

## License and trademarks

Licensed under the [Apache License 2.0](LICENSE).

VMware, vSphere, vCenter and ESXi are trademarks of Broadcom Inc. and/or its subsidiaries. Ubuntu is a
trademark of Canonical Ltd. This is an independent project, not affiliated with or endorsed by Broadcom or
Canonical; the names are used only to describe compatibility. See [NOTICE](NOTICE).
