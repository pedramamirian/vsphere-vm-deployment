# Testing

## Status of 0.3.0

0.3.0 is not released yet. What had been run on it by 28 December 2026:

| Tests | State |
|---|---|
| Unit tests that need no network | Pass, on macOS with Python 3.14 |
| Unit tests that need a local test server, and the end-to-end tests against the simulator (as vSphere 8.0.3) | Passed on an earlier state of 0.3.0, except for one that was skipped. The program and some of these tests have changed since, so they have to be run again |
| The end-to-end tests with the simulator as vSphere 9.0 | Not run yet |
| Windows, Linux and the other Python versions | Not run yet |
| The [checklist](#real-environment-checklist) below, on a real vCenter Server and ESXi host | Not run yet. The [results](#results) are those of 0.2.0 and the versions before it |

What is different in 0.3.0 is in the README: [Behavior changes in 0.3.0](../README.md#behavior-changes-in-030).

## Automated tests

```bash
pip install -e ".[dev]"
pytest -m "not vcsim"                         # unit tests, no network needed
VCSIM_BIN=/path/to/vcsim pytest               # everything, incl. end-to-end tests against vcsim
ruff check src tests                          # lint
```

On Windows (PowerShell), call the venv's Python directly so the execution policy does not matter:

```powershell
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest -m "not vcsim"
$env:VCSIM_BIN = "C:\tools\vcsim.exe"; .venv\Scripts\python.exe -m pytest
.venv\Scripts\ruff.exe check src tests
```

`vcsim` is VMware's open-source vCenter / ESXi API simulator from
[govmomi](https://github.com/vmware/govmomi/tree/main/vcsim). Download the `vcsim_<OS>_<arch>` archive of
govmomi v0.54.0 (the release the tests were written against, and the one CI uses) from the govmomi releases
page (`vcsim_Windows_x86_64.zip`, `vcsim_Darwin_arm64.tar.gz` / `vcsim_Darwin_x86_64.tar.gz`,
`vcsim_Linux_x86_64.tar.gz` / `vcsim_Linux_arm64.tar.gz`). On macOS, clear the download quarantine flag before
first use: `xattr -d com.apple.quarantine vcsim`. The end-to-end tests start it automatically, in vCenter mode
and in standalone ESXi mode, emulating API 8.0.3, or API 9.0 when `VCSIM_API_VERSION` is set to `9.0.0.0` (CI does not set
it). They cover:

- certificate pinning, sign-in, discovery, `doctor`, `inventory`
- OVA import through an NFC lease, with real HTTP disk uploads and manifest verification
- resizing, adding disks, cloud-init via OVF properties, power-on, snapshots
- ISO upload to a datastore and VM creation with the ISO attached
- duplicate names, `--replace`, licence agreements, corrupted images, missing answers in `--yes` mode
- `list` and `destroy` (refusing to delete VMs the tool did not create)
- batches: several hosts, a DRS cluster and a standalone ESXi host as targets; name, hostname and address
  patterns; parallel builds over cloned sessions; an ISO placed once; a failure in one VM (the others deploy,
  exit code 4, `--retry-failed`); `--stop-on-failure` and `--keep-failed`; a name that already exists (listed
  with its folder and host); the parallel limits; the interactive questions (with scripted answers);
  `destroy --batch` with a batch and its retry (a renamed VM found by its id, a VM without the vmdeploy marker
  refused; `latest` for the newest results file)
- the DHCP client identifier: a `network-config` OVF property bound to NIC 1's MAC address, added before the
  first boot (and none with `dhcp_identifier: image`)

**What the simulator cannot prove**: it does not boot guests (no cloud-init, no IP address), does not model
privileges or distributed-switch uplinks, and gives some answers that a real server does not give. Three of them are corrected in
`tests/vcsim_compat.py` (test code only; the program has no exception for them): enum values that are empty, a reference that is not
set, and `0` as the ID of every new role. It has one user, so a VM that a deploy account made is only imitated there (the test
edits its Notes). So testing against a real environment is still needed.

## Real-environment checklist

Run these against a real vCenter (and, if available, a licensed standalone ESXi host). Use `-v` and keep the
log files.

| # | Scenario | Expected |
|---|---|---|
| 1 | `vmdeploy profile add`, then `vmdeploy doctor` | Certificate prompt on first connect. Choose "Trust this vCenter's root CA". Doctor shows the server, datacenters and a privilege report. |
| 2 | `vmdeploy access setup` (vCenter, existing SSO test user), then `vmdeploy doctor -p <admin>-deployer` | Plan shown before any change; role, read role and permissions created; doctor as the deploy account shows no unknown privilege IDs and mentions the setup. |
| 3 | `vmdeploy deploy --preset ubuntu-lts` (fully interactive) | Download progress bar, SHA-256 matches Canonical's value, all questions inside the step view, review plan, upload bar, VM boots, IP reported, SSH with your key works, static IP applied if chosen. |
| 4 | Same with DRS "Let DRS choose" | VM lands on a host chosen by DRS. |
| 5 | OVA on a distributed portgroup | NIC connected to the right portgroup. Uplink portgroups are not offered. |
| 6 | `--local` vendor appliance OVA with a EULA and OVF properties | Licence shown and must be accepted. Properties prompted with defaults. Passwords masked. |
| 7 | `--pick-local` ISO | ISO upload bar, VM created with the ISO attached, installer visible in the console. |
| 8 | `--datastore-file "[ds] path.iso"` (and an OVA on a datastore) | ISO: no upload, VM boots it (copied host to host if needed). OVA: read once, manifest verified, deployed. |
| 9 | Interrupt (Ctrl-C) during the disk upload | Upload aborted, vCenter removes the partial VM (or you are asked), a folder that it leaves on the datastore is named, session logged out. |
| 10 | Deploy the same name twice | Second run asks for another name (interactive) or stops (`--yes`). `--replace` works on VMs the tool created. |
| 11 | Datastore too small for the requested disk | Warning in pre-flight and in the plan; the deployment is still allowed if you confirm. |
| 12 | `--yes` with `examples/unattended.yaml` and `VMDEPLOY_PASSWORD` | No prompts; `--json` output parses. |
| 13 | Standalone licensed ESXi host | Works end to end. ESXi Host Client link printed. |
| 14 | Free-licence ESXi host | Stops at sign-in with the licence explanation (exit code 3). |
| 15 | Federated sign-in (if available) | Token exchange succeeds; `doctor` shows the federated user. |
| 16 | `vmdeploy access remove` (vCenter) | Lists the permissions, roles and local profile, then removes them; no permission for the test user remains (vSphere Client → the user's permissions). Your own permissions are untouched. The report names the folder, the `vmdeploy` attribute and the account, which are all still there. |
| 17 | `vmdeploy access setup` and `remove` on a standalone ESXi host | Local user created with a generated password (shown once or saved to the keychain only if chosen); `remove` takes its permission and the role away and names the user, which stays. Run again, it still names the user, until you delete it. If the role is kept because nothing shows that the user is setup's, note what the host reports as the user's description. `--delete-user`: stops with exit code 2, nothing is changed. |
| 18 | Item 3 (deploy) using the `-deployer` profile | Deployment succeeds without administrator privileges. |
| 19 | Vendor OVA on a datastore with deployment sizes (e.g. Cisco ISE) | Read once through this computer, manifest verified; every size listed with its CPU and memory; the chosen size's sizing is pre-filled; deployed to another host's datastore. |
| 20 | Non-Windows ISO on another host's local datastore (e.g. EVE-NG) | Guest type suggested from the name; nested virtualisation suggested; ISO copied host to host (or reused). |
| 21 | Ubuntu ISO from a URL, a local file and a datastore | Same reuse and host-to-host copy as Windows ISOs. |
| 22 | `vmdeploy deploy --batch --preset ubuntu-lts` (interactive), one VM on each of several hosts, `vmdeploy-test-{n:02}` | Hosts from a checklist (hosts in maintenance mode greyed out with the reason); one review for all VMs; the table shows each VM's step and upload; every VM boots with its own hostname and address; summary per host. |
| 23 | Batch with several datastores on one host, and a port group that is missing on one host | Datastore asked once ("most free space" or per host); the VM on the host without the port group is listed in the review with the reason and skipped; the others deploy; exit code 4. |
| 24 | Batch with static addresses, one of them already in use | That VM is listed in the review with what holds the address, and skipped; the summary lists it again. |
| 25 | Batch with an ISO on one host's local datastore, VMs on several hosts | The ISO is copied once per datastore by vCenter (not uploaded again); every VM boots the installer. |
| 26 | Ctrl+C during a batch | No new VMs start; asked whether to let the running ones finish or stop and clean up; summary lists "not started". Then `--retry-failed` with the results file deploys the rest. |
| 27 | Batch through the `-deployer` profile (restricted account) | Deploys without administrator privileges (cloning the session for each VM needs no extra privilege). |
| 28 | `vmdeploy destroy --batch RESULTS.json` after a batch (rename one VM first) | One sign-in, one list (the renamed VM shown with its old name), one confirmation; every VM deleted; `access audit` finds nothing. |
| 29 | DHCP with the default `dhcp_identifier: mac` (Ubuntu preset), then a DHCP reservation for one VM's MAC address | The address reported does not change during the first boot (no second lease on the DHCP server); after a reboot the reserved VM gets its reserved address. |
| 30 | `vmdeploy logs --folder` to a synced or network folder, a batch, then `vmdeploy logs` and `destroy --batch latest` (and from a second computer with the same folder chosen) | The results file is written there and listed; `latest` names the file it took; the second computer finds and deletes the VMs. With the folder unreachable (share disconnected), a run warns and uses the standard folder. |
| 31 | Leave a batch's review open for more than 30 minutes (vCenter's default idle timeout), then deploy | Interactive: the password is asked again (nothing changed before it; Ctrl+C cancels), then every VM deploys. `--yes`: signs in again by itself. No `NotAuthenticated` failures. |
| 32 | A batch with one VM stopped or failed, then `--retry-failed latest` without a manifest, then `destroy --batch latest` | Every answer is taken from the first run ("as in the first run"), only the password is asked; the review lists only the VMs to retry, on the same hosts; `destroy --batch latest` lists the VMs of both runs. |
| 33 | After the code review fixes: `destroy --batch` with a mistyped file name; a batch on 2 hosts with "Choose for each host" (one datastore not the default), a hostname pattern and static addresses (Enter alone, too few, one in use), "Change my answers", Ctrl+C with "Let them finish"; `--retry-failed latest --parallel 4`; `vmdeploy logs`; `destroy --batch latest`; `access audit` | The mistyped file is refused before signing in; each address answer is explained and asked again; "Change my answers" pre-selects each host's own datastore; the retry replays every answer (each host's datastore, the hostname pattern, the addresses) and deploys the rest on their planned addresses; destroy takes both runs; audit clean. |
| 34 | A static range with more addresses than VMs that includes one in use; at the review, Cancel | The address in use is skipped and listed ("skipped … (used by VM …)"); every VM gets a free address and passes its checks. Nothing is deployed. |

Not run on a real vCenter yet (added in 0.3.0; unit tests cover the logic with an in-memory server):

| # | Test | Expected |
|---|---|---|
| 35 | `echo no \| vmdeploy destroy NAME`, and `deploy --replace` from a script without `--yes` | Both stop with exit code 2 before signing in; nothing changes. |
| 36 | `--replace` with an OVA, and with an ISO that is not on the datastore yet, while the old VM is powered on | The old VM keeps running until the image is checked or the ISO is placed; then it is deleted and the new one created. |
| 37 | `--replace` when another folder has a VM of the same name | Only the VM in the target folder is replaced; without one there, the plan is refused. |
| 38 | Ctrl+C while a VM is created (ISO), and while an import is set up (OVA) | No VM is left, or the run says that it could not find out. |
| 39 | `destroy --batch` with a results file of another vCenter that has VMs of the same names; a batch deployed straight to an ESXi host | The first is refused. The second is deleted by ID (the host's hardware UUID is readable). |
| 40 | `deploy --preset ubuntu-lts --sha256` with the checksum of an older build, then of the current one | The first stops before the download and names both values; the second deploys. |
| 41 | `access setup` when a role `vmdeploy-deployer` was made by hand and given to a group; then `access remove`, also with `--yes` | Nothing is changed by any of them; each says why and names the vSphere Client's Roles page. |
| 42 | `access setup` twice, give its role to another group in the vSphere Client, `access remove`; after another setup, delete its role by hand and make one of the same name and privileges, `access remove` (vCenter and ESXi) | The second setup reuses the roles. The removal keeps the role and the group's permission, and deletes setup's own (each on the object vCenter names). The role made by hand has another ID, so it is not recognised. |
| 43 | `access remove` for access set up with 0.2.0, with a new folder and with an existing one; an Active Directory account | Not recognised: nothing is changed. After its roles are deleted in the vSphere Client, `access remove` names the labelled folder and its VMs, and deletes none of them, also with `--delete-vms`. |
| 44 | `keyprovider add` and `backup` with `VMDEPLOY_BACKUP_PASSWORD` empty, with `--no-password`, and with a password; restore the last two | Empty: nothing is added or exported. The files restore without and with the password. |
| 45 | A static range, and a single VM with a typed static address, while one host is disconnected, and with an account that may not read some VMs | No address is given out or used if the server withholds any, and the message names the host or VM. |
| 46 | `access setup` with a new folder, then `access remove` from another computer; the same on an ESXi host | vCenter: the roles are recognised by the folder's label (`ids …`); the permissions at the top and on that folder are removed, the others are named and kept with the role. `access remove` on the first computer then removes the rest. ESXi: not recognised, nothing is changed. |
| 47 | Ctrl+C at different moments of `access setup` (vCenter with a new folder; ESXi) | The account has no access left. The message names every folder, attribute and user that is still there; before the step "creating custom attribute" there is none on vCenter. `access audit` finds nothing else. |
| 48 | Kill a batch (close the window) while a VM is created and another uploads; `vmdeploy logs`, `destroy --batch latest --yes`, then without `--yes` | The batch is listed without an end; `--yes` is refused; after confirming, the VMs with an ID are deleted, and the others are named. |
| 49 | `--retry-failed` on another vCenter, and `destroy --batch` for a VM whose Notes name another batch | Both are refused, and nothing changes. |
| 50 | Remember vCenter's certificate, save its root CA (`trust add --vcenter-ca`), renew the certificate; `doctor`, `doctor --yes`, `doctor --yes --trust-fingerprint` with the old and the new fingerprint | Stopped with "has CHANGED"; the same; refused; accepted. `trust add` shows both and replaces it. An OVA upload to a host whose certificate vCenter renewed works, and the plan says so if the old one was remembered for that host. |
| 51 | `images pull --url` of a file on a web server you control, twice; replace the file and pull again; stop the server and pull again | Second: "the server says has not changed", no download. Third: downloaded, "DIFFERENT". Fourth: the copy is used, "NOT compared". |
| 52 | `deploy --url https://…` for a URL that redirects to `http://` | Refused before anything is downloaded; both addresses are named. |
| 53 | Deploy a vendor OVA, then the same package without its `.mf`, and with one disk's line removed from the `.mf` | Verified; "could not be integrity-checked"; the disk is named at the inspection and in the review. |
| 54 | `images prune` and `destroy --delete-iso` while a VM is inaccessible (its datastore disconnected), with an account that has rights on one folder only, and signed in to an ESXi host with a shared datastore | Each time the copies are "not found out" and kept, with the reason; `--delete-unused --yes` ends with exit code 1. |
| 55 | `images prune` on an ESXi host whose datastore is on its own disks | Unused copies can be deleted (the host reports the VMFS volume as local). |
| 56 | Federated sign-in with a saved secret: a wrong one, a provider that asks for MFA, a provider that is offline | The saved secret stays; asked for a new one in the first two cases only; a new one is saved after vCenter accepted the sign-in. |
| 57 | Remove the default profile with two others left; `vmdeploy list`, then `vmdeploy list --yes` | No new default; asked which server; exit code 2 with the profiles' names. |
| 58 | A VM named with `[brackets]`; make its clean-up fail (e.g. take away the delete privilege during a deployment) | The name and vCenter's reason are shown in full, also `[datastore] paths`. |
| 59 | A batch of 4 OVAs with 2 uploads at a time, watched in **Monitor > Sessions** and the tasks' initiators; the same with an ISO, on vCenter and straight on an ESXi host | Each VM's import, upload and configuration run in that builder's own session; all sessions are gone at the end. |
| 60 | A batch whose builds last longer than the server's idle timeout, with a password and with a federated sign-in | Later VMs still start (the shared session is kept alive). |
| 61 | Take a snapshot of a VM with a `vmdeploy-iso/` copy attached, remove the ISO from the VM, `images prune` | The copy is kept, "in a snapshot"; with the snapshot deleted it can be deleted. |
| 62 | A batch with DHCP and `addresses: {dns: […], search: […]}`, with `dhcp_identifier` `mac` and `image` (Ubuntu preset) | The guest uses these DNS servers as well as those of the DHCP server. |
| 63 | Two terminals downloading the same `--url` at the same moment; stop one with Ctrl+C | The other's image is complete and verified; no `.part` file stays. |
| 64 | A batch with `distribution: total`; free up memory on another host, then `--retry-failed latest` | The VMs go to the hosts the first run chose. |
| 65 | `keyprovider backup` with a password, then restore the file with a wrong and with the right password (test vCenter) | Refused, then restored: the file is protected as asked. |
| 66 | Windows: `--retry-failed` with a results file whose `manifest` is `\\server\share\x.yaml`, watching the network | Refused; no connection to that server. |
| 67 | `--datastore-file` with an `.ovf` package that has an `.mf`; again after deleting the `.mf` from the datastore; again with an `.mf` whose content cannot be read | Verified; "could not be integrity-checked"; stopped with the server's reason, not treated as a package without checksums. |
| 68 | Replace a host's certificate on the host itself, signed by a CA this computer trusts; deploy an OVA there, also with `--replace`; reconnect the host in the vSphere Client and deploy again | Stopped, "vCenter reports another certificate"; the existing VM is still there. After reconnecting: works. |
| 69 | An OVA upload with a certificate this computer trusts, with one of vCenter's own CA, to several hosts in one batch, on vCenter 7, 8 and 9 | Each works. The thumbprint in the upload's lease is that of the host's present certificate (`vmdeploy -v`, the log). |
| 70 | After `access setup`: give the same account the role `vmdeploy-deployer` on another folder, and set "Propagate to children" on the permission setup set on the cluster; `access remove`, then again after deleting both by hand (vCenter; similar on ESXi) | First: both are named and kept with the role, everything else goes. Second: the role goes. |
| 71 | `keyprovider backup` on a test vCenter while the connection is cut after the export (or Ctrl+C at that moment); look at the key provider in the vSphere Client; `keyprovider backup` again, and restore that file | "NO backup file … was saved" with what vCenter lists now, and no file. The second backup is saved and restores. |
| 72 | `keyprovider remove` on a test vCenter, with a VM that has a virtual TPM, one with only an encrypted disk, one that needs the key only in a snapshot, and with a host key, vSAN data encryption, a cluster default or a single host's default from it; deploy a VM with a virtual TPM while the question is open | Each VM is named and it is refused. The host, the cluster and each default are named, and need a yes of their own or `--accept-other-use`. Note a default that is not named: vCenter then does not list it, and `GetDefaultKmsCluster` for that object with `defaultsToParent` off may show whether it could be asked for. |
| 73 | `keyprovider remove` with an account that has `Cryptographer.ManageKeyServers` and no read access at the top, and with an administrator who is denied one VM folder | First: refused. Second: refused if the host's list still shows the hidden VMs ("ESXi hosts have VMs that this account was not shown"); note whether it does. With an ESXi host that has no VMs (e.g. in maintenance mode) in the vCenter: goes on; note if it is refused with "which VMs these ESXi hosts have could not be read". The same with a cluster that has no hosts ("which ESXi hosts belong to these clusters or standalone hosts"). With a cluster that never had vSAN, on vCenter 7, 8 and 9: note whether it is named with "whether cluster … uses vSAN could not be read". vCenter then leaves the setting out, and a yes is needed each time. |
| 74 | On a test vCenter, remove a key provider that a VM with a virtual TPM uses (vSphere Client), then restore it from its backup | vCenter removes it without refusing. After the restore the VM starts. |
| 75 | `keyprovider add` with another default in place and `--default`: with the backup working, and with the connection cut during it; the same as the first key provider of a vCenter | Default only after the file is saved. After the failure: the new one is there, the old default is unchanged. Note whether vCenter makes the first key provider the default by itself. |
| 76 | OVA to an ESXi host signed in to directly (7, 8 and 9), with its default certificate, with one from a CA, and right after its certificate was replaced | Works: the lease's thumbprint is that of the presented certificate, or none. After the replacement: works, or stops with "the ESXi host you are signed in to reports another certificate" until its management agents are restarted. |
| 77 | Take one privilege out of setup's role in the vSphere Client, then `access setup` again for the same and for another account; again with one privilege added that setup does not give; then each way out in the README | Stops before the plan and names the privilege; the role, its other accounts and the history are as before. The added privilege: "not known to be from" setup. Then: changed by hand, setup goes on; removed and set up again with `--folder`, the VMs are still there and the account can deploy; `--role-name` for another account works. |
| 78 | ESXi host: `access setup`, then give its user another role on one VM in the Host Client; `access remove --yes`; then `access setup` with the same `--user`, and again after the user was deleted by hand | The user and that permission are still there and named, setup's permission and role are gone. The setup stops: the user exists. After the deletion: works; note what became of the other permission. |
| 79 | `--replace` with an OVA: on a host and on a DRS cluster, on vCenter 7, 8 and 9 and on an ESXi host signed in to directly; then with port 443 of one host blocked for this computer, and with one host of the cluster disconnected; and, with DRS, with a host added to the cluster while the review is shown (one whose port 443 is blocked) | Replaced where every connected host passes: vCenter, and ESXi itself, report a thumbprint for each. With the blocked host: "was not replaced", the old VM is still there. The disconnected host does not matter, nor does one in maintenance mode. With the added host: "was not replaced", and it is named. Note whether the upload goes to the host's name as vCenter lists it. |
| 80 | `access setup` again for an account with access, stopped with Ctrl+C right after "Granted role" in the log (`vmdeploy -v`); the same with the account's permission at the top taken away just before | First: the account has its earlier permissions, and the roles are as before. Second: the permission is not put back, and is named. |
| 81 | `--replace` on a standalone ESXi host, with an OVA and with an ISO; move the host into a cluster while the review is shown. Without moving anything: into a nested resource pool, on an ESXi host signed in to directly, with the account from `access setup`, and in a batch | Moved: "was not replaced", with the host or its resource pool named; the old VM is still there. Note which of the checks says so. The others: replaced. "Which ESXi hosts belong to … could not be read" there means that this account or server does not give that answer. |
| 82 | vCenter, `access setup` with a new folder, stopped with Ctrl+C right after "Created VM folder" in the log; the same after someone renamed the new folder or a new role in the vSphere Client. Then cut the connection right after "creating folder"; and the same with an administrator who is denied the new folder, but sees the others | Permissions and roles are gone, but for the renamed role, which is named. The folder and the attribute are there and named, the folder with its new name. After the cut: "a folder … is there now, and whether setup or someone else made it is not known"; the denied one: "whether folder … was made is not known". `access setup --folder` with that folder then works. |
| 83 | `access remove` with a folder from setup: empty, with a VM, with a VM that is denied to the administrator, and with `vmdeploy` set on another folder. Then delete the folder and the attribute by hand as the README says | The folder and the attribute are still there each time, and nothing in the folder changed. The report says what the administrator sees of them. With another setup's folder: "Do not delete it" for the attribute. Note the names of the menu items in your vSphere Client (**Remove from Inventory**, **Delete from Disk**; **Tags & Custom Attributes**), and whether the VMs' files stay with the first. Note too whether an empty folder and a folder without custom attributes give an empty list or none (`childEntity`, `customValue`). |
| 84 | `access remove --delete-vms` with a folder that holds VMs deployed: by the account, from an ISO and from an OVA; by an administrator with vmdeploy; by another account with a permission there; with 0.2.0; a clone of the first; one that was registered again after it was removed from the inventory; one in a vApp inside another vApp, with a permission for someone else on the inner vApp | Only the VMs that the account deployed go. For each other one the list says why it stays. Note whether the VM that was registered again kept its instance UUID, and `parentFolder` and `parentVApp` of the inner vApp. |
| 85 | Notes of a VM deployed as the account from `access setup` (vCenter with an SSO and an Active Directory user; ESXi), from an ISO, from an OVA and in a batch | `account:` is the name that the server also shows for the account's permission (Active Directory: note both forms), `server:` the vCenter's instance UUID, `instance-uuid:` the VM's own. A missing one is in the log. |
| 86 | `access remove` for an account that also has another role on an object, a global permission, and a role through a group | The report lists the first only, and says that the other two are not listed. |
| 87 | `access remove --yes` with VMs that the account deployed in its folder; then `access remove --delete-vms` for an account without other access, with a permission on an object that is denied to the administrator, with a global permission, and with access through a group | No VM is deleted by the second command, and the report never says that the account has no access. Note which of these permissions the administrator is shown. |
| 88 | Two accounts from `access setup`, each with a new folder and with VMs that it deployed there. Take the first one's permission on its folder away in the vSphere Client, but not its others; `access remove --delete-vms`. The same again, taking it away while the question is open | Only the second account's VMs go. The first one's are named and kept, and the rest of its access is taken away. |
| 89 | `access remove` with `vmdeploy` set on a folder that has nothing to do with setup; and with a role `vmdeploy-deployer` that someone made by hand after setup's was deleted, on vCenter and on an ESXi host | First: the report names that folder and says "Do not delete it". Second: nothing is changed, and the message names the folder and the attribute, or the ESXi user. |
| 90 | `access remove` after `vmdeploy` was set on another folder and cleared again in the vSphere Client; on an ESXi host: `access remove`, then delete the user and make another one of the same name by hand, and `access remove` again | First: note whether the server still lists an empty value for that folder (`customValue`). If so, the report names the folder with "(empty value)" and says "Do not delete it". Second: the report says that it may be another user of the same name. |
| 91 | Break off the upload of an OVA's disks (cut this computer off from the ESXi host), for one VM and in a batch with `--keep-failed`, on a VMFS, an NFS and a vSAN datastore; again with an account that loses "Browse datastore" on that datastore meanwhile; and Ctrl+C twice during the upload for one VM | The VM goes, or the run says that it is or may be still there. No folder is deleted. "Nothing is left behind" is said only when the datastore's *Files* tab shows no folder of that VM. Otherwise the folder is named; in the batch also in the summary, and in the results file (`datastore_folder`). Note whether vCenter leaves the folder, what is in it, whether `access audit` lists it, how long the host holds its files, so that deleting them is refused, and whether vmdeploy finds it on vSAN, where a folder's path has an ID in place of the VM's name. |
| 92 | Make vCenter's copy of an ISO to another datastore fail, for one VM and in a batch: with the ISO attached to a running VM on the other host, on a datastore that fills up meanwhile, and by cancelling the task in the vSphere Client | Nothing is deleted. If a file is at the place of the copy, the message names it, in the batch for every VM that needed it, and `images prune` lists it. Note whether vCenter leaves a file, and of what size. |
| 93 | Break off the upload of an ISO, for one VM and in a batch: with Ctrl+C, with Ctrl+C twice, by cutting this computer off from the server, and on a datastore that fills up meanwhile; once with an ISO whose name has more than 64 characters. Then deploy it again, and look at the list of files under "A file already on a datastore" | What was uploaded is deleted, and nothing else: finished copies and the `vmdeploy-iso/` folder stay. If the file is left, it is named: after Ctrl+C on the screen, otherwise in the error, which a batch has for every VM and in the results file. `images prune` then lists and deletes it. Nothing is said only when the datastore's *Files* tab shows no such file. The list of files does not offer it. The second deployment uploads the ISO under another temporary name and then gives it its own. Note how long the host holds the file, whether it removes the file itself, and the sizes in the log if the run says that the file "does not fit what was uploaded": nobody else had put one there, so the check is too strict for that server. |

vcsim limitations found while writing the access tests (not bugs in vmdeploy): it returns `0` from
`AddAuthorizationRole` (corrected for the tests, see above), does not report permission entities, does not drop a deleted role's
permissions, and returns the user name instead of the description for local ESXi users. Items 2, 16 and 17 check the real
behaviour: `access setup` goes by the ID that the server returns for a new role, and stops if that is not the role's ID.

## Results

These are the results of 0.2.0 and the versions before it. Nothing in this section was run with 0.3.0, which behaves differently in
places: see [Still to re-test](#still-to-re-test-in-a-real-environment).

Tested against vCenter Server 8.0.3 with ESXi 8.0.3 hosts (standalone hosts and a single-host cluster, local
VMFS datastores, standard portgroups), and directly against an ESXi 8.0.3 host. Client: Windows, Python 3.15,
mostly used as a first-time user who saves nothing (no keychain, session-only certificate trust); saving a
password in the OS keychain was tested separately. vSphere 9 is covered by the simulator only. Bugs found during
these runs were fixed and retested before release.

| # | Result | Summary |
|---|---|---|
| 1 | Pass | Certificate prompt (trust once, remember, or trust the vCenter root CA); `doctor` with server, datacenters and privilege report. `trust add --vcenter-ca` saves the CA only after it validates vCenter's certificate; a second run validates without a prompt. |
| 2 | Pass | `access setup` on vCenter: roles, scoped permissions, labelled folder, profile; rollback when a step fails. Refuses, before any change, a user that does not exist and an account that already has rights (directly, through a group or from higher up). |
| 3 | Pass | Interactive Ubuntu preset: download verified against Canonical's checksum, deploy, IP reported, SSH with the key. |
| 4, 5 | Simulator only | No DRS cluster or distributed switch was available; covered by the end-to-end simulator tests. |
| 6 | Pass | Cisco Catalyst 8000V (24 settings incl. on/off ones, 16 sizes; hostname and DHCP applied in the router), the VMware vCenter Server Appliance OVA (2 licence agreements, one about 94,000 characters; 18 sizes; 22 settings) and a test OVA with a licence (declined: nothing deployed; accepted: continues). |
| 7 | Pass | Local ISO uploaded; Ctrl+C during the upload removes the partial copy (since then vmdeploy looks at the file before each try to delete it: item 93, not tested yet). The upload goes to a temporary name (`<name>.vmdeploy-upload-<id>.iso`) and is then moved to its own name. When a different file already had that name, the upload became `<name>-2.iso` and the other file was left untouched; the next deployment reused `<name>-2.iso` after a full SHA-256 check. |
| 8 | Pass | ISO on a datastore used in place, or copied host to host by vCenter; the next deployment reused that copy after a sampled comparison (no second copy). OVA on a datastore read once with its manifest verified, reused while unchanged ("unchanged since"), and read again after it was replaced on the datastore. |
| 9 | Pass | Ctrl+C during the disk upload: vCenter removes the partial VM, vmdeploy deletes the folder left behind (retrying while the host still holds the disk). Since then vmdeploy names that folder and does not delete it (item 91, not tested yet). |
| 10 | Pass | Existing name: another name offered interactively; `--replace` only for VMs the tool created. |
| 11 | Pass | Datastore too small: warned in pre-flight and the plan; vCenter's refusal reported, nothing left behind. |
| 12 | Pass | `--yes --json` with `VMDEPLOY_PASSWORD`: no prompts, JSON parses. |
| 13 | Pass | Directly to an ESXi host that a vCenter manages: size set at import, first-boot settings through guestinfo, ESXi Host Client link, orphaned-entry warning on `destroy`. |
| 14 | Out of scope | Free ESXi has a read-only API (README, requirements). |
| 15 | Not tested | No identity provider available; reports welcome. |
| 16 | Pass | `access remove` (vCenter): permissions, roles, folder and local profile removed; `access audit` confirms. With `--delete-vms --delete-iso`, the account's VMs, its emptied folder and the ISO copy they used were deleted too. With a mistyped `--role-name`, nothing was removed and the existing setup's folder was listed as not touched. A datastore folder created by hand with a `vmdeploy-` name was never deleted, only flagged by `access audit`. |
| 17 | Pass | `access setup` and `remove` on an ESXi host: local user created and deleted. |
| 18 | Pass | Deploy with the restricted account, including an Ubuntu cloud OVA with a static address on NIC 1 and SSH with the key (one network; NIC 1 among several networks is covered by unit tests), and a local ISO whose earlier copy on the VM's datastore was used after a full SHA-256 check. |
| 19 | Pass | Cisco ISE 3.4 OVA from a datastore: read through this computer, manifest verified, sizes listed, vendor rules applied. |
| 20 | Pass | EVE-NG ISO on another host's datastore: guest type and nested virtualisation suggested, copied host to host. |
| 21 | Pass | Ubuntu Server ISO from a URL with `--sha256`: verified, uploaded, booted. The reuse and copy paths are the same for every OS (items 8 and Windows 11). |
| 22 | Pass | Ubuntu preset, three hosts with two VMs each (`vmdeploy-test-{host}-{i:02}`, a datastore per host), DHCP, hostnames left to the image: one review, at most two uploads at once, one session per VM (all logged out), summary per host, results file, exit code 0. Every VM's DHCP address changed once during the 30-second check (a fresh Ubuntu image asks for a second lease under another client ID), and the final address was reported. Hostnames from a pattern are still to be confirmed. A second run confirmed the fixes from the first: the review stays on screen, and the next VMs start while earlier ones wait for their addresses (the same six VMs in 2m 43s instead of 3m 28s). With first-boot settings off (nothing written to the guest), four of six VMs still changed address once: the second lease is the image's own behaviour. |
| 23 | Pass | Three hosts, one VM each, "choose for each host": asked only for the hosts with several datastores (a non-default one picked on the host with five). A port group on one host only: the two VMs on the other hosts were listed in the review with the reason, skipped, and listed again in the summary; the third deployed; exit code 4. Since then the network list marks a port group that is on only some of the chosen hosts, and a cloud image that gets no address is told to check DHCP (not the appliance note). |
| 24 | Pass | Three hosts, static range: the first address belonged to a running VM, so that VM was listed in the review with the VM and host that hold the address, skipped, and listed again in the summary. The holder's name, which contains `/`, was first shown as vCenter escapes it (`%2f`); fixed. Two earlier runs found more: a review left open past vCenter's idle timeout made every VM fail with `NotAuthenticated` (fixed: the session is renewed after the review, item 31), and the deploy was cancelled with Ctrl+C (item 26). |
| 25 | Pass | ISO found on one host's local datastore (in its top folder) and used where it was after a full SHA-256 check, nothing uploaded; vCenter copied it host to host to the two other hosts' datastores; three VMs created and powered on. Found: the copies were named `vmdeploy-iso/[datastore] name.iso` and the VM name suggestion was the local file's whole path (both fixed); a yes/no question was answered by stray typing (now only yes/y/no/n are accepted). |
| 26 | Pass | Ctrl+C during the uploads, then "Stop them and clean up": the uploads stopped within 2 s, vCenter removed both partial VMs and their folders were deleted once the hosts released the disks; nothing was left (the rows now say "cleaning up" and what they wait for; the folders are now named and stay, item 91). Ctrl+C with "Let them finish": the two running VMs finished, four were listed as not started (exit code 4), and `--retry-failed latest` deployed exactly those four. That retry asked every question again (now it reuses the first run's answers, item 32). |
| 27 | Pass | `access setup` for a vCenter SSO user with a new folder, three standalone hosts (it allowed only one host until then: now a checklist, and a host left without a chosen datastore or network is pointed out), their datastores and a network; `doctor` with the account listed exactly those places. A batch as that account: three VMs, one per host, DHCP with first-boot settings (including the `network-config` property), all deployed without administrator rights; `destroy --batch latest` as that account deleted them; `access remove` removed every permission (one per host), the roles, folder, attribute and profile; `access audit` clean. |
| 28 | Pass | `destroy --batch` with that run's results file: one sign-in, one list, one confirmation, six VMs deleted; `access audit` found nothing left. A second run with one VM renamed before the clean-up: listed as "(was …)", found by its id and deleted. |
| 29 | Pass (part) | Six Ubuntu VMs on DHCP with guest settings on (user, SSH key, hostnames `{name}`): the `network-config` property was set on each before its first boot, and **no VM changed address** (four and six of six had, in the runs without it); the address came about 25 s sooner. Hostnames from a pattern are configured the same way as for one VM. Still to try: a DHCP reservation for a VM's MAC address. |
| 30 | Pass (part) | `destroy --batch latest` named the file it took and found its VM already deleted ("Nothing to delete"); `access audit` clean. `logs --folder` to a synced folder outside the repository: no Git warning, the note that older files stay behind; after copying them over, `vmdeploy logs` listed the four batches (with how many VMs each deployed) and the log files. Still to try: a batch written there, a second computer, and an unreachable folder. |
| 31 | Pass | Batch reviews left open past vCenter's idle timeout (about 32 minutes), then deployed. First version: the session was renewed silently and both VMs deployed with static addresses (the third skipped, address in use); `destroy --batch latest` and `access audit` clean. Then, as decided for stricter organisations: the run said nothing had been changed and asked for the password again before going on. That run was stopped with Ctrl+C during the uploads: the rows showed "cleaning up" and what they waited for (the host releasing the disk). |
| 32 | Pass | Six VMs, Ctrl+C with "Let them finish" (two deployed, four not started), then `--retry-failed latest`: only the password was asked, every answer shown "as in the first run", and exactly the four VMs were deployed on the same hosts; `destroy --batch latest` included the run it retried (six VMs, one confirmation); `access audit` clean. A yes/no question refused "nos". The retry still needed `--batch --preset`: now the results file also keeps the manifest, image source, profile and batch options, so `deploy --retry-failed latest` is enough. Confirmed: `vmdeploy deploy --retry-failed latest` alone took the image (`--preset ubuntu-lts`), the profile and `--parallel 2` from the results file and deployed the four VMs; `destroy --batch latest` deleted all six; `access audit` clean. |
| 33 | Pass | 2 hosts x 2 VMs. The mistyped results file was refused before the sign-in. Enter alone at "Addresses" and a single address for four VMs were explained and asked again. The range's first address was in use by another VM, so its VM failed its check while the range's fifth address went unused: ranges are now a pool (item 34). "Change my answers" pre-selected each host's datastore (one not the default). Ctrl+C with "Let them finish": one deployed, three not started. `--retry-failed latest --parallel 4`: every answer "as in the first run", including each host's datastore and the hostname pattern; the three VMs deployed on their planned addresses. `vmdeploy logs` listed both runs; `destroy --batch latest` took both (four VMs, one confirmation); `access audit` clean. Seen and fixed: the summary's destroy command was broken across two lines inside a folder name and held an unquoted path with spaces (the commands now name the file alone); an ISO batch's full image path made the `vmdeploy logs` table too wide (now its file name). |
| 34 | Pass | A range of six addresses for four VMs on two hosts, the first in use by another VM: the review said it was skipped ("skipped … (used by VM …)") and gave the four VMs the next four addresses, all passing their checks. The review was not confirmed: nothing was deployed. |

Also tested in a real environment: VM compatibility choice, the labelled account folder, "Change my answers",
static IP checks and conflict detection, `access audit` including the account reminder, ISO copy management
(`destroy` and `images prune`), Windows Server 2022 and Windows 11 (virtual TPM with a Native Key Provider on a
host in a cluster; stopped with an explanation on a host outside a cluster and on an ESXi host without vCenter),
and `keyprovider list`, `add`, `backup` (also where the vSphere Client's backup fails because vCenter is named by
its IP address) and `remove`. After the last code changes: a host name typed in other letters (the same profile
and saved certificate), a password saved in the OS keychain (used without asking, then removed with
`forget-secret`), the VM's Notes for a local image (its file name with "(local file)", no folder path, then
`image-sha256:`), the `access remove` plan listing the `vmdeploy` custom attribute before removing it with the
account's last folder, `access audit` not reporting an ISO copy a VM still uses, the log file recording what
`destroy` deleted (the VM, its ISO copy and the emptied `vmdeploy-iso` folder, which now stays), and connecting by a host name the
certificate does not list (the prompt says so and offers no root CA; `trust add --vcenter-ca` stops before asking
anything).

### Still to re-test in a real environment

In the runs above, `access remove` still deleted the folder, the custom attribute and the ESXi user, and `--delete-vms` every VM
that vmdeploy had deployed into the folder. What it does now is in items 16, 17, 43, 47 and 77 to 90 of the checklist, which have
not been run yet. `access setup` looked for a new role by its name then: run item 2 again too.

These changed after the runs above, or could not be run in the test environment. With 0.2.0 they passed the unit tests, and the
simulator tests as far as the simulator can show them; confirm them in a real environment and move each line into the table above.

| Area | How to check | Expected |
|---|---|---|
| Restricted account, several networks (item 18) | `access setup`, then deploy an Ubuntu cloud OVA with two networks and a static address | Deploys; the static address is bound to NIC 1 (the role includes `VApp.ApplicationConfig`). Tested with one network so far. |
| `keyprovider backup` | Back up to a folder you cannot write to, then to a normal folder | First: refused before anything is exported. Second: file saved; vCenter shows the provider as backed up. (The test environment had no key provider.) |
| ISO copy reuse with `--sha256` (items 8 and 20) | Deploy a datastore ISO to a host that cannot see it twice, with `--sha256` | The second run reuses the earlier copy after a full SHA-256 check. |
| "Could not be compared" | Deploy a local ISO while a file with the same name and size is on a datastore the account may not read | The log names the reason (e.g. `HTTP 403 Forbidden`); that file is not offered (only with `reuse_datastore_copy: true`). |
| "No" to an offered ISO copy | Answer No when a copy on another datastore is offered while an earlier upload is in `vmdeploy-iso/` | The question says the earlier upload is used if its full SHA-256 matches; it is, and nothing is uploaded. |
| VM name suggestion (item 10) | Deploy with a name that exists, and whose `-2` exists too | The name offered is `-3`. |
| Other files in `vmdeploy-iso/` | Put a file that is not an ISO in a `vmdeploy-iso` folder, then run `vmdeploy access audit` | Listed as another file, not as an ISO copy; an ISO copy a VM uses is not listed at all. |
| Other Windows versions | Deploy Windows 10, Server 2016, 2019 and 2025 from their ISOs | Same as Windows Server 2022 and Windows 11 (tested): Setup sees the NVMe disk and the e1000e network adapter. |
