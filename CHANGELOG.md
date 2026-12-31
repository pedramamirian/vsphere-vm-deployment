# Changelog

vsphere-vm-deployment is in active development (alpha). Each release below lists what changed; what is planned
next is in the README's [Known limitations and roadmap](README.md#known-limitations-and-roadmap).

## 0.3.0 (2026-12-31)

Safer deletion: what may delete a VM, which VM, and what an interruption leaves behind. And checks that fail closed: a
checksum, a role's owner, a backup password or a read that is missing or does not match is never taken as fine.

**Read [Behavior changes in 0.3.0](README.md#behavior-changes-in-030) before you update.** It says in short what stays the
same, what is stricter, different or gone, why, and what that means for you. The full list is below. This version has not been
tested on a real vCenter or ESXi host yet: [testing status](docs/testing.md#status-of-030).

### Added

- `trust add --trust-fingerprint` remembers exactly the certificate with that fingerprint, without asking.
- `keyprovider remove --accept-other-use` answers the new question about ESXi hosts and clusters that use the key provider, or may.
- `images pull --refresh` downloads an image again, also when a copy is in the cache.

### Removed

- **The automatic deletion of the folder that a broken-off upload leaves on the datastore.** vCenter removes the VM but can leave
  its folder, with what was uploaded so far. vmdeploy used to delete that folder, and tried for five minutes while the host held
  its files. A folder can only be deleted by its path, and once it is gone, another VM can have that path: that VM's files would
  have been deleted. Now the folder is named, and you delete it in the vSphere Client after checking that no VM uses it.
- **The automatic deletion of an ISO copy that vCenter could not finish.** When vCenter cannot copy an ISO to another datastore, a
  file that is at the place of that copy is named and stays. vmdeploy used to delete it when its size was not the ISO's, or when
  the ISO's size could not be read, but another deployment can have put it there meanwhile. `vmdeploy images prune` deletes it.
- **The automatic deletion of the VM folder, the `vmdeploy` custom attribute and the ESXi user**, by `access remove` and by an
  `access setup` that failed. They used to be deleted when they looked unused. vSphere does not say that something is hidden from
  the administrator's account, so that was never certain. Both commands name what is left and how to check and delete it by hand,
  and `access remove` lists the permissions that the account still has:
  [`vmdeploy access remove`](README.md#vmdeploy-access-remove). An ESXi user that is left is in the way of a new setup with the
  same user name: delete it first, or use another `--user`.
- **`access remove --delete-user`.** A script that passes it stops with exit code 2 before anything is changed.

### Changed

- **Scripts need `--yes`.** Without a terminal, a command that changes vCenter or ESXi (`deploy`, `destroy`, `access
  setup` and `remove`, `keyprovider` changes, `images prune --delete-unused`) now stops with exit code 2 before signing
  in, unless `--yes` is given. It used to go ahead as if confirmed, even with "no" piped into it. Commands that only
  read work as before, and so does `--yes`.
- `deploy --replace` (and `name_conflict: replace`) replaces only a VM in the folder the new one goes to. A VM of the
  same name in another folder is refused with its folder, host and ID.
- `deploy --replace` deletes the old VM right before the new one is created, not first: the ISO is in place, or vCenter
  has accepted the image, by then. Missing or unreadable privileges, too little space even without the old VM, and an
  unknown key provider now stop a replacement; they were warnings.
- `destroy --batch` deletes VMs only by ID, on the server the batch was deployed to. A results file of another server is
  refused, as is one that does not name its server (e.g. a batch deployed straight to an ESXi host with 0.2.0); there
  is no override. The README explains how to delete those VMs one by one.
- The `vmdeploy-iso/` folder stays when its last ISO copy is deleted, because another run may be about to put one there. `images
  prune` still offers to delete an empty one.
- The temporary name of an ISO upload has 32 random digits now (it had 8) and is not one that the folder already has: an upload
  replaces a file of its name, which could have been another deployment's. A file with such a name is no longer offered as an
  image, because it may be incomplete.
- When an ISO upload fails or is cancelled, vmdeploy still deletes what was uploaded, and tries for up to a minute while the host
  holds the file. It now looks before each try, and does not delete a file that is larger than what was uploaded or has become
  smaller, because another deployment can have put it there. It names that one, and one that it could not delete or look for: in
  the error, so that a batch's summary and results file have it too, or on the screen after Ctrl+C.
- **`access setup` never changes the privileges of an existing role any more**, also not of the roles it created. When it needs
  others (e.g. after an update of vmdeploy), it stops before changing anything and names them, and an administrator decides:
  [When setup needs other privileges](README.md#when-setup-needs-other-privileges). It used to replace the privileges of any role
  with its name, for everyone who had it.
- `access setup` uses an existing role, and `access remove` deletes one, only when its ID is on record as created by
  setup (on this computer, or in the label of the folder setup created) and the server bears that out. The name alone used
  to be enough, so a role made by hand could be deleted with everyone's permissions. There is no
  option to delete another role: that is done in the vSphere Client. **Access set up by 0.2.0 has no such record**; the
  README explains how to remove it: [When a role is not recognised](README.md#when-a-role-is-not-recognised).
- **`access remove --delete-vms` deletes only VMs that the account itself deployed.** It deleted every VM in the account's folder
  that vmdeploy had deployed, for whichever account. New VMs name the account, the server and their own ID (instance UUID) in
  their Notes, where whoever sees the VM can read them. **VMs that earlier versions deployed do not, so they are kept**: delete
  them with `vmdeploy destroy NAME`. A copy of a VM is kept too, and so is a VM that someone else may use, because the VM or a
  folder it is in has a permission that setup did not set, and one that was moved out of the folder.
- **`access remove --delete-vms` deletes VMs only in the run that takes the account's deploy permission on their folder away.** It
  used to delete them also when only some other permission of the account was left, or, run again later, when it saw none. The
  account may still have access that is hidden, global or through a group, so they are named and kept: delete them with
  `vmdeploy destroy NAME`.
- `access remove` names what is left each time it is run, also when it refuses because of a role that it does not know: the
  folder, the `vmdeploy` attribute, and the ESXi user (on the computer that made it). Only a run that stops before its plan, because
  something cannot be read, does not. While anything else is seen to have a value for the attribute, even an empty one, it names
  that and says not to delete the attribute. An ESXi user that may be another one of the same name is named as uncertain.
- An `access setup` that failed no longer gives the account a permission again that someone took away or changed while it was
  running, and names a role that was renamed in the meantime, also when the server's answer was lost. The new folder is made
  last, so that few failures leave one.
- `access audit` says so when the server gave no list of permissions, or when the account may not see all permissions, folders
  and VMs. It said "nothing found", called the `vmdeploy` attribute orphaned, and listed files of a VM it did not see as unused
  without a word.
- `access remove` takes away only the permissions `access setup` is on record to have set. It used to take every permission of
  setup's account with setup's roles, so also one an administrator had set for the same account on another object, and with
  `--delete-vms` the VMs in that folder. Setup now notes each permission on the computer it runs on, and does not replace one it
  has not set. **On another computer, and for access set up before this, some of setup's own permissions are kept and named**:
  [When a permission is kept](README.md#when-a-permission-is-kept).
- **An ESXi host that receives an upload must present the certificate whose thumbprint vCenter reports for it**, also when the
  operating system trusts another one, and for every upload of a run. It used to be compared only when nothing else accepted the
  certificate, and a difference could be confirmed. If vCenter still has the thumbprint of a certificate that was replaced,
  uploads to that host stop until it is reconnected in the vSphere Client:
  [docs/authentication.md](docs/authentication.md#certificates). An
  ESXi host signed in to directly needs no vCenter's word, but a thumbprint in its own upload request must fit its certificate.
- **`--replace` with an OVA/OVF deletes the old VM only after every ESXi host that may get the new one was tried**: the one you
  chose, or with DRS each host that is in the cluster by then, connected and not in maintenance mode. It must answer this
  computer on port 443 with the certificate that vCenter reports for it. **A host that cannot be read (its state included) or
  does not answer, or for which no thumbprint is reported, now stops the replacement** before anything is deleted. So do a
  cluster whose hosts cannot be read and two hosts of the same name, and, also with an ISO, a chosen host that was moved out of
  its cluster or resource pool since the plan: [Replacing a VM](README.md#replacing-a-vm).
- **`keyprovider add` makes the new key provider the default only after its backup file is saved.** It was made the default first.
  If the backup fails, the default stays as it was and the new key provider is kept. **`--no-backup` no longer makes it the
  default**, and with `--default` it is refused. `keyprovider default` refuses a Native Key Provider that is not backed up.
- `keyprovider remove` also looks at the keys of disks and snapshots, needs an account that can read the whole vCenter, and looks
  once more after the removal. An ESXi host that has VMs the account was not shown, and a host or
  cluster whose VMs or hosts cannot be read, stop it. ESXi hosts and clusters that use the key provider, or may (e.g. with vSAN,
  or when vCenter does not say whether they use vSAN), are named and need a yes of their own. **With `--yes` it stops there
  unless `--accept-other-use` is given.** What it cannot see is listed in the README: [What `keyprovider remove` cannot see](README.md#what-keyprovider-remove-cannot-see).
- `access remove` keeps setup's own role when other accounts or groups were given it too, with their permissions.
- A batch's results file is refused as a whole when it is damaged or was edited so that it does not make sense, before
  signing in. `destroy --batch` deletes only VMs whose Notes name the file's batch (new batches write their ID into
  both). The run a retry names is looked for only beside its file and in the log folder, whatever path is in it.
- `--retry-failed` stops on another server than that run's; with `--yes`, also when the file does not name its server (a
  batch deployed straight to an ESXi host with 0.2.0).
- `latest` always means the newest `batch-<date>-<time>.json` in the log folder, not a file named `latest` or a copy.
- `--trust-fingerprint` is a requirement: the server you sign in to must present a certificate with that fingerprint. It
  used to be looked at only when nothing else accepted the certificate. **Scripts that pass an old fingerprint next to a
  certificate that the system trusts now stop.**
- A server whose certificate you chose to remember must keep presenting that one: with a changed certificate every command
  stops, also when the system, a saved vCenter root CA or (for an upload) vCenter's thumbprint would accept it. `trust add`
  shows both and asks before it replaces the remembered one, or takes the new one's `--trust-fingerprint`. If vCenter
  reports another certificate for the host an OVA goes to, the plan says so before anything is changed.
- **A saved vCenter root CA counts only for that vCenter and the ESXi hosts it sends uploads to.** It used to vouch for
  every server with a certificate it had signed. Root CAs saved earlier are narrowed in the same way. Other servers that
  were trusted that way (another vCenter, an ESXi host signed in to directly, the same vCenter by another name) are asked
  about now, and **scripts with `--yes` stop for them** until `vmdeploy trust add` was run once. The CA counts for an upload
  host only if vCenter reports no thumbprint for it and lists the host; a thumbprint that differs is not accepted.
- An empty or malformed `--trust-fingerprint` is refused before any connection.
- An empty `--sha256` or `image.sha256` is refused. It used to mean "no check".
- An image downloaded earlier from a `--url` without a checksum is compared with the server's file before it is used again
  (its ETag or date), and downloaded again if that has changed. It used to be used for ever without asking, so the
  promised warning never came. When it cannot be compared, the output and the review say so. `images pull --refresh`
  downloads it again.
- ISO copies are deleted (`images prune`, `destroy` and `access remove` with `--delete-iso`) only when every VM could be
  checked. A VM whose configuration cannot be read counted as using none; now nothing is deleted then, nor with an account
  without read access at the top of the inventory, nor on a datastore that other hosts may use when signed in to one ESXi
  host. `--delete-unused` ends with exit code 1 when that kept everything.
- An ISO copy that a VM's snapshot refers to counts as used, and is not deleted when the snapshots cannot be read.
- **`--retry-failed` with `--yes` stops when that run's manifest has changed since**, or its results file does not say what it
  was. Give the manifest with `-f` to use it as it is now. It also stops when VMs to retry are not in the batch any more; it
  used to go on without them. On Windows, a manifest or image on another computer (`\\server\share`) that a results file
  names is not opened unless you give it yourself.
- A retry of a batch with a total number of VMs puts each VM on the host the first run chose. They were spread again by the
  hosts' free memory at that moment, which could also change names with `{host}` in them.
- `guest.network` with an `address` or `gateway` but without `mode: static` is refused; the VM used to get its address from
  DHCP without a word. So are two `networks` entries for the same `ovf_network` (one was dropped), a target's
  `ovf.properties` that the image does not have, and `dns` or `search` in `batch.addresses` with DHCP when the VMs get no
  guest settings.
- **A manifest is read only from an ordinary file of at most 4 MB.** It could come from a pipe before (`-f <(command)`), which
  may have no end. Save the output of the command to a file and give that. The file of an SSH public key has the same limit of
  4 MB. It always had to be an ordinary file.
- Removing the default profile leaves no default. The next profile used to become the default without a word, so commands
  without `-p` went to another server. **Scripts without `-p` stop then**, until one is chosen with `profile default`.
- A download that is redirected from HTTPS to an address without it is refused, and so is any redirect of an identity
  provider's token URL.
- A saved password or client secret that an identity provider rejects is kept until a new one has signed in. It is saved
  only once vCenter has accepted the sign-in too, not as soon as the provider has.
- A static address is not used when it could not be checked: when the server does not say, or not completely, which
  addresses are in use, the VM is not deployed, whether the address was typed, listed or in the manifest, also with
  `--yes`. DHCP is not affected.
- A static `range` gives out no address when the server does not say, or not completely, which addresses are in use, or
  when a retry cannot read an earlier run's results file. Those VMs fail their check.

### Fixed

- Each VM of a batch is built over its own session throughout. The import, and the calls that create and change the VM, went
  over the shared one.
- The DNS servers and search domains of a batch with DHCP reach the guests; they were accepted and never written. A yes/no
  OVF property of a target is converted as the shared ones are (vCenter rejects `true`).
- The first Ctrl+C asks what to do with the VMs being built, also after a failure with `--stop-on-failure`. It used to stop
  and delete them.
- An ISO that a batch's VMs share is counted once per datastore, not once per VM, when free space is checked.
- Two runs that download the same file at the same time no longer write into one partial file, which could leave a damaged
  image in the cache. An uploaded ISO is compared with its verified checksum, in case the file was changed meanwhile.
- After a batch, the summary and the results file (`recovery`) tell apart what a retry is enough for, what it does not undo
  (a VM left there, or a replaced VM that is deleted for good), and what somebody has to look at. A retry never builds a
  second VM beside one that an earlier run may have left.
- When the upload of a VM's disks breaks off, "Nothing is left behind" is said only when the VM's folder on the datastore is
  known to be gone too. It was also said when the folder could not be looked for. After a batch, the summary and the results
  file (`datastore_folder`) name a folder that is, or may be, still there, and such a VM no longer counts as one for which a
  retry is enough; they used to say only that the VM was deleted. A VM that vCenter removes just when vmdeploy tries to is no
  longer said to be still there. A second Ctrl+C while the run for a single VM waits for vCenter to remove it says what may
  still be there; the run used to end without a word about it.
- A damaged or malformed OVA/OVF (a size that is no number, text that is not UTF-8) is said to be that, not a probable bug. A
  manifest file (`.mf`) that a datastore package no longer has is not used from the cache.
- `images list` and `images clear-cache` report problems like the other commands, and say what could not be deleted.
- Two VMs of the same name in one datacenter: `destroy` no longer suggests `--datacenter`, which cannot tell them apart.
- Logs, results files and licence texts are created readable by your account only, and never written into an existing file or
  through a link. Files and answers that vmdeploy itself reads into memory have a size limit. The headers inside an OVA archive
  do not have one yet.
- `profiles.yaml`, `trusted_hosts.json`, `settings.json` and the account history are readable by your account only, and two
  runs that save something at the same time no longer lose one of the changes. A damaged one is named and kept: a damaged
  `trusted_hosts.json` stops the command instead of ending in an unexpected error, and a damaged account history is set aside
  instead of being overwritten.
- Errors and warnings on screen, in results files and in `--json` hide secrets as the log does, e.g. a password in an
  image's URL. The ID token of an `oauth-token` sign-in is not shown while it is pasted.
- Files of an OVA/OVF that its manifest does not list are named before the review, not while they are uploaded. A
  checksum given for an `.ovf` is said to be that of the descriptor only. A package with a file missing is refused before
  anything is created.
- Names and server messages with `[brackets]` in clean-up messages are shown as they are; part of them could vanish, or an
  error in showing them could hide the failure. Control characters in them are shown, not sent to the terminal.
- An OVA read from a datastore earlier is read again when the datastore does not say when the file was changed.
- Ctrl+C during `access setup` takes the access away again, as a failure does; it used to leave everything without a word.
  What could not be undone, or not be told apart from someone else's change, is named. The password of a new ESXi user is
  shown even when the last step (saving the profile) is interrupted.
- `access setup` knows a role that it has just made only by the ID that the server returns, and stops without one. It looked for
  the role's name, so a role that someone else made in its place at that moment would have been given to the account.
- `--replace` and `destroy` (also with `--batch`) read each VM again right before deleting it, and keep one that was
  renamed, moved, or lost vmdeploy's marker since the confirmation. `destroy NAME` asks with the VM's server, folder, host
  and ID, not only its name.
- Ctrl+C or a lost connection while a VM is being created no longer leaves a VM nobody is told about: it is looked up
  and cleaned up, or reported when the server cannot say whether it exists. An import interrupted before its upload
  started is given up at once.
- A failure after `--replace` deleted the old VM says that it is gone; it is in the results file too (`replaced`).
- The results file has the ID of every VM that was created, also of one that failed and was kept or could not be
  deleted, so `destroy --batch` can delete it. It also has each VM's instance UUID, and the host's for ESXi.
- A batch saves its results file while it runs, not only at its end: one that is killed leaves a record of the VMs it
  made and of those it was building. `vmdeploy logs` shows which batches have no end. Deleting or retrying one asks
  whether it is over (and is refused with `--yes`). A results file without an entry for the end is treated the same way.
  When Windows refuses a save because another program has the file open, vmdeploy tries again while it builds VMs.
  `destroy --batch` with a retry's file ends with exit code 4 when a run before it did not finish. The README says what the
  file cannot tell.
- A retry builds no second VM beside one that a killed run made, or whose creation was never confirmed, and replaces it only
  when a person agrees, not with `--yes`. The same goes for every later retry, also when that run's file is missing, when the
  same command is given again after a retry was killed, or when there are several such VMs under different names: the results
  file names all of them (`left`). With an older results file, `--replace` asks before it deletes a VM for one that a later
  retry has deployed, and with `--yes` it does not, as long as that retry's file is in the log folder.
- A static address counts as free only when the VM being replaced has it, not another VM of the same name.
- A VM imported from an OVA carries vmdeploy's marker from the start, not only once its disks are uploaded.
- `--sha256` and `image.sha256` are checked for presets too. They were ignored; now a preset whose published checksum
  differs stops before the download.
- An empty `VMDEPLOY_BACKUP_PASSWORD` no longer exports a key provider without a password: nothing is exported, and
  `keyprovider add` creates nothing. The output says when a backup has no password, and otherwise that vCenter was asked to
  protect it with yours (vmdeploy does not check the file).
- A key provider backup that vCenter made, but whose file did not arrive (a failed or empty download, an answer that could not
  be read, Ctrl+C), says that no file was saved, that vCenter may count it as the backup all the same, and how to repeat it. It
  used to end like a backup that was never made.
- `keyprovider remove` looks for VMs that use the key provider again right before it removes it, not only before the question. A
  removal whose answer was lost is looked up.
- `keyprovider add` stops before it adds anything when the backup file is there already.
- At a question that is answered by typing, Ctrl+D on an empty line cancels as Ctrl+C does (exit code 130). So does the end of the
  input at any question. Most questions ended with "Unexpected error" and exit code 1 instead, as if it were a bug, also after
  `keyprovider add` had added the key provider.
- Checks that could not read their data say so instead of passing: addresses in use, privileges, the hosts' load, VLANs
  and port group security, and each part of `access audit`.
- The server's idle timeout during a long download no longer leaves the checks with an ended session: vmdeploy signs in
  again before them.
- An OVF package on a datastore whose `.mf` checksum file is there but cannot be read stops the deployment. It was treated
  as a package without checksums.
- A pyVmomi version without a function vmdeploy needs, and image metadata in an unknown form, are named instead of ending
  as "a bug in vmdeploy".

## 0.2.0 (2026-11-22)

Deploying several VMs at once: one image to many hosts, clusters or resource pools in one run, with one review,
parallel builds, retries of the VMs that failed, and deleting a whole batch again.

### Deploying several VMs at once (batch)

- `vmdeploy deploy --batch` (or a manifest with a `batch:` section) deploys one image, with the same settings, to
  many targets in one run: hosts picked from a checklist, every host of a cluster, a DRS cluster, a host folder,
  hosts matching a name pattern, or a resource pool (for hosted VMware clouds, where hosts are hidden), each with
  its own datastore. The same number of VMs on every target, or a number in total spread by free memory.
- VM names, hostnames and OVF property values from patterns (`web-{n:02}`, `app-{host}-{i}`, `{address}`);
  addresses from a range (a pool: an address already in use is skipped, so it does not cost a VM) or a list (one
  per VM, in order), each answer checked as it is typed, or DHCP. Every per-VM setting can be left to the image.
- One review for the whole batch, after checks for every VM: free space added up per datastore across the batch,
  the network on each host (and the same VLAN on each), a VM compatibility every host supports, names that
  already exist (with the folder and host where they are), static addresses already in use, and privileges.
  The VMs that fail a check are listed with the reason; the others can be deployed. Nothing changes before the
  review is confirmed.
- VMs are built in parallel, each over its own session (cloned from the sign-in, so no password is passed
  around and the pinned certificate still applies), with limits for VMs at once, uploads at once and VMs per
  host (`--parallel`, `--parallel-uploads`, `--per-host`; at most 8 per host on vCenter). A VM that is built and
  only waits for its guest's address no longer counts, so the next VMs start meanwhile. VMs are started
  round-robin over the hosts, so every host is busy from the start. An ISO is placed once and copied by vCenter
  to the other datastores that need it.
- A failure stays with its VM: it is deleted (`--keep-failed` keeps it; one that cannot be deleted is reported
  as still there, and `destroy --batch` lists it), the others carry on, and
  `--stop-on-failure` starts no new VMs after one fails. Ctrl+C stops starting new VMs and asks whether to let
  the running ones finish.
- A summary per host and a list of every VM that did not deploy, with the step and the reason; a results file
  for `--retry-failed`, which deploys only the VMs that failed, were skipped or were not started. The commands
  the summary prints name the results file by its name (looked up in the log folder), so they paste as shown. Exit code 4
  means some VMs deployed and some did not.
- `vmdeploy destroy --batch RESULTS.json` deletes every VM a batch (and its retries) deployed: one sign-in, one
  list, one confirmation. VMs renamed since are still found, VMs already deleted are skipped, and only VMs
  vmdeploy deployed are deleted.
- `vmdeploy deploy --retry-failed latest` is the whole command: the manifest, image source, profile and batch
  options of the run it retries are in its results file (anything given again wins). A URL holding a password
  or token is never saved, whether given with `--url` or typed: it is asked again (with `--yes`, give `--url`).
  If that run's manifest is gone, `--yes` stops. A VM that `name_conflict: next-free` renamed is retried by the
  name its pattern gives.
- `--retry-failed` uses the answers of the run it retries (saved in its results file, never a password or a
  licence acceptance): only the password is asked, or nothing with `--yes`, and the review shows the VMs to
  retry. An answer that no longer fits (a host that is gone) is asked again. A different image (e.g. a newer
  `ubuntu-lts` build) is pointed out in the review, and refused with `--yes`. `destroy --batch` on a retry's
  results file also deletes the VMs of the run it retried.
- `latest` stands for the newest results file (`destroy --batch latest`, `--retry-failed latest`), and a
  results file's name alone is looked up in the log folder.
- Design: [docs/design/batch-deployment.md](docs/design/batch-deployment.md). Planned next: several vCenters or
  standalone hosts in one batch.

### Logs and results files

- `vmdeploy logs` shows the folder that holds logs and batch results files, and lists the recent batches (when,
  where, what image, how many VMs deployed) and log files.
- `vmdeploy logs --folder PATH` keeps them in another folder from now on, e.g. a synced or network folder that
  outlasts a logoff on a non-persistent virtual desktop and is reachable from other computers (`--folder default`
  goes back). It should be a folder only you can write to: a results file there decides what a retry deploys and
  what `destroy --batch` deletes. It warns when the folder is inside a Git repository. When the folder cannot be
  reached, a run says so and uses the standard folder; a batch's results file is saved there too rather than lost
  (also when the folder is set by `VMDEPLOY_LOG_DIR`), and never over another batch's file.

### Changed

- `access setup` grants several clusters or hosts (a checklist, or `--compute` repeated), so a restricted
  account can run batches across hosts; it allowed one.
- `access setup` warns when a chosen host would have none of the chosen datastores (or networks), so the account
  could not deploy there, and offers to choose again.
- Checklists say how to pick many at once (a selects all listed, i inverts). A list of more than 12 entries (large
  vCenters) first asks for a name pattern, e.g. `esx-east-*`, and lists only the matches, so select-all takes
  only what is listed.
- cloud-init: a VM can be deployed without a hostname, leaving the image's own.
- DHCP: the guest identifies itself to the DHCP server by NIC 1's MAC address from its first request
  (`guest.dhcp_identifier: mac`, the default; `image` keeps the image's behaviour). DHCP reservations by MAC
  address now match Ubuntu VMs, which by default send an identifier derived from the machine instead. For
  Ubuntu's cloud OVA this is set through a `network-config` OVF property added to the VM before its first boot.

### Fixed

- Yes/no questions take only a typed yes, y, no or n (then Enter); anything else, including Enter alone, asks
  again. They answered on the first y or n anywhere in stray typing, and Enter took the default.
- An ISO in a datastore's top folder was copied to other datastores as `vmdeploy-iso/[datastore] name.iso`; the
  copy is now `vmdeploy-iso/name.iso`. Batch VM names are suggested from the image's file name, not its path.

- A review left open longer than the server's idle timeout (30 minutes by default) no longer makes every VM fail
  with "The session is not authenticated": the session is checked when the review is confirmed. Interactive runs
  then ask for the password again (never the one kept from the start), so a terminal left open cannot deploy on
  its own; `--yes` runs, and a batch between its VMs, sign in again by themselves. Federated sign-ins are asked
  to run the command again. vSphere faults are shown as one line instead of pyVmomi's dump of the fault object,
  and a failed VM is only reported as "partial VM deleted" when one had been created.
- Batch: a VM being cleaned up after Ctrl+C or a failure shows "cleaning up" and what it waits for (vCenter
  removing the VM, the host releasing the disk) instead of "starting", and is counted apart until it is done.

- VM names with `/`, `\` or `%` are shown as typed (vCenter's API escapes them: `App/DB` was shown as
  `App%2fDB` when its address was in use), and match names typed for `destroy`, `--replace` and name checks.

- The step panel no longer draws over the last lines printed while it was paused (the end of a section's
  answers, or most of the review screen) when it comes back.

## 0.1.0 (2026-11-16)

First public release.

### Deploying

- Interactive, step-by-step deployment to vCenter Server or a licensed standalone ESXi host (vSphere 8 and 9),
  in one live view with progress bars. Nothing changes in vSphere until you confirm the plan (Deploy now /
  Change my answers / Cancel); the one exception, setting up a key provider for Windows 11, has its own plan and
  confirmation. A failed or cancelled deployment removes the half-built VM (asking first when interactive), and
  sessions are always logged out.
- Images from this computer (`--local`, `--pick-local`: OVA, OVF or ISO), a download link (`--url`: OVA or
  ISO), Ubuntu Server presets (`--preset ubuntu-lts`, `ubuntu-24.04`, `ubuntu-22.04`) or a datastore
  (`--datastore-file`: OVA, OVF or ISO).
- Integrity checks: SHA-256 for downloads and local images (vendor-published or your own), every file of an
  OVA's manifest verified before upload, and the bytes sent checked again. A local or downloaded ISO that is
  already on a datastore is used from there only after its full SHA-256 matches; files in `vmdeploy-iso/` are
  never overwritten.
- ISOs on another host's local datastore are copied once host to host by vCenter (into `vmdeploy-iso/`) and
  reused by later deployments after a check: the full SHA-256 with `--sha256`, otherwise a comparison of
  samples with the original. OVAs and OVFs on a datastore are read once through this computer, because
  vSphere's import needs the client to send the disks.
- OVA/OVF: CPU, memory, disks, networks, deployment sizes (each listed with its CPU and memory), appliance
  settings and licence agreements are read from the image; you are only asked for what is missing.
- Placement: let DRS choose or pick a host; only datastores and networks the host can use are offered;
  over-commitment gives warnings, never a block. VM compatibility (virtual hardware version): keep the image's,
  follow your cluster or datacenter policy, or use the newest the host supports.
- First boot through cloud-init: hostname, user, SSH key and/or a password hashed on your computer, static IP
  or DHCP, DNS, time zone and NTP. A static address is checked as you type and against the running VMs and
  ESXi hosts vCenter can see.
- Windows 10, 11 and Server 2016 to 2025 from your licensed ISO: UEFI with Secure Boot, NVMe, e1000e and a
  virtual TPM for Windows 11, sized with VMware's recommendations and never below Microsoft's minimums.
  Windows 11 checks the key provider first and can set one up.
- Vendor guidance for EVE-NG 7 and Cisco ISE 3.3 to 3.5, and nested virtualisation for hypervisors and
  network labs ([docs/vendor-guidance.md](docs/vendor-guidance.md)).

### Managing

- `vmdeploy list` and `destroy` (only VMs vmdeploy deployed, unless `--force`), with optional clean-up of the
  ISO copies they used; `images list`, `pull`, `prune` and `clear-cache`.
- `vmdeploy access setup`, `remove` and `audit`: a least-privilege deploy account limited to the VM folder
  (on vCenter, a new folder of its own by default), compute, datastores and networks you choose, removed again
  in one step, and a read-only report of anything vmdeploy left in vCenter or ESXi
  ([docs/least-privilege.md](docs/least-privilege.md)). On a standalone ESXi host, which has no VM folders, the
  account can manage every VM on the host.
- `vmdeploy keyprovider list`, `add`, `backup`, `default` and `remove`: Native Key Providers for virtual TPMs,
  including a backup that works where the vSphere Client's fails because vCenter is named by its IP address.
- `vmdeploy doctor` and `inventory`: connection, licence, version and privilege checks, and a read-only view
  of datacenters, clusters, hosts, datastores and networks.

### Sign-in, certificates and secrets

- Password sign-in (vsphere.local and other SSO users, local ESXi users, Active Directory) and federated SSO
  through OAuth (ADFS, Entra ID, Okta, PingFederate) ([docs/authentication.md](docs/authentication.md)).
- Certificates: trust for one run, remember (pinned and checked on every connection), or trust vCenter's root
  CA. A changed certificate is flagged, and TLS validation is never switched off.
- Passwords and client secrets are kept in the OS keychain only if you choose, and only ever used for the
  server and account they were saved for. Every run writes a log file with secrets removed.

### Automation and platforms

- `--yes` with a YAML manifest for unattended runs ([docs/manifest.md](docs/manifest.md)), `--json` output and
  meaningful exit codes.
- Windows, macOS and Linux, Python 3.11 to 3.15.

Tested against vCenter Server 8.0.3 and ESXi 8.0.3, and end to end against VMware's `vcsim` simulator
(including the vSphere 9.0 API). [docs/testing.md](docs/testing.md) lists what was tested in a real
environment and what is still to be confirmed.
