# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability") on this repository. You can expect an acknowledgement within a
week.

## Design notes

- Nothing is ever sent to a vCenter Server or ESXi host over an unverified connection: every one of them is validated
  (chain and name) or pinned to one exact certificate. One kind of connection is not verified: the one that only reads the
  certificate a server presents, to compare it with a pin or a given fingerprint, or to show it to you. It carries no
  request and no credentials, and what it shows is no proof of who the server is.
- Untrusted certificates require an explicit decision (trust once / always / vCenter root CA) or a fingerprint passed with
  `--trust-fingerprint`. A fingerprint given for a run, and a remembered certificate, come before any CA: a certificate that
  differs from them is refused before credentials are sent, even if a trusted CA has signed it, and only `trust add`
  replaces a remembered one. Pinned certificates are checked again on every connection, including uploads to ESXi hosts.
- When vCenter, over its verified connection, reports the certificate thumbprint of an ESXi host that disks are uploaded to,
  the host must present that certificate on every connection of the upload. This comes before everything else that would
  accept it (the operating system, a remembered certificate, an earlier upload of the same run), and there is no question
  and no option to go on without it. An ESXi host signed in to directly is accepted as at the sign-in (validated, remembered
  or confirmed), without a vCenter to vouch for it. A thumbprint it reports for itself must fit the certificate it presents,
  as a check that it is consistent, not as proof of who it is.
- `--replace` with an OVA/OVF deletes the old VM only after every ESXi host that may get the new one accepted the connection
  an upload makes. With DRS those are the hosts that are in the cluster by then, not the ones in the plan. A list of hosts or a
  host that cannot be read (its state included), a host that does not answer or has no reported thumbprint, and two hosts of
  the same name stop it. So does a chosen host that was moved out of its cluster or resource pool since the plan, also with an
  ISO. A change after that check can still stop the upload, and the old VM is gone then.
- A vCenter root CA you choose to trust counts for that vCenter only, and for an ESXi host when that vCenter, over its
  verified connection, names it as an upload destination, lists it in its inventory and reports no thumbprint for it. A
  certificate of the same CA does not by itself make a server one of its hosts. This scope is vmdeploy's own rule: VMware
  does not require it.
- Passwords and client secrets are never written to disk by the tool. They are kept in the OS keychain only
  when you opt in, and a saved secret is used only for the server, account and sign-in method it was saved for:
  never for whichever account is typed at the prompt, nor for another server that reuses the profile's name.
- Guest passwords are hashed (SHA-512 crypt) locally; only the hash is sent to the VM.
- cloud-init data placed in `guestinfo` is cleared by cloud-init after first boot (`redact`).
- Log files are scrubbed of passwords, tokens, session cookies, SAML assertions and user-data. Errors and warnings are
  scrubbed as well wherever they are shown or saved (screen, batch results files, `--json`), of every secret the run knows
  and of what is recognisable as one. A secret that a server repeats in some other form cannot be recognised: read a file
  before you share it.
- Names, notes and messages from servers are shown as text: they cannot add formatting, hide lines or send control
  sequences to your terminal.
- Downloads and token requests are never redirected from HTTPS to an address without it, and credentials are never sent on
  to another address.
- `access remove` takes away only permissions that are on record as set by `access setup`: the object, the account, the role's
  ID and whether it applies to objects inside must all match what the server has. The record guards against mistakes. It is no
  proof: whoever can write your user profile can edit it.
- `access setup` never changes the privileges of an existing role. Neither `access remove` nor a setup that failed deletes a VM
  folder, the custom attribute or a local ESXi user: vSphere does not say that something is hidden from the administrator's
  account, so nothing shows that nobody uses them. They are named, with how to delete them by hand.
- `access remove --delete-vms` deletes a VM only when its Notes name this account, this server and the VM's own ID, and nobody
  else has a permission on it or its folders, and only while it takes setup's deploy permission on that folder away from that
  account. If this permission is missing, was changed or cannot be read, the VM is kept, whatever other permissions the account has:
  that none is seen does not show that the account has no access either. The Notes can be edited by whoever may do that in vCenter,
  and show the account's name to whoever can see the VM.
- A key provider backup that vCenter was asked for, and whose file did not arrive, is reported as that. It is never called
  "not exported", because vCenter may count it as the backup. A new key provider becomes the default only after its backup file
  is saved; if that fails, the default stays as it was and the new key provider is not deleted.
- vCenter removes a key provider even while something needs its keys. `keyprovider remove` therefore looks for itself: at every
  VM's files, disks and snapshots, at ESXi hosts, clusters and defaults, right before the removal again, and once more after it.
  A VM that cannot be read or that only its host lists, and a host or cluster whose VMs or hosts cannot be read, stop it. Other
  uses, and what vCenter does not say about them (e.g. about vSAN), need a yes of their own. It cannot see everything: see the
  README, "What `keyprovider remove` cannot see".
- OVF descriptors containing DTD/ENTITY declarations are rejected.
- Certificate details at the trust prompt (subject, issuer, alternative names) are shown as plain text, each
  on one line: markup, control characters, invisible Unicode formatting characters and space padding cannot
  add or hide lines, so the fingerprint you compare is always the presented certificate's own.
- A vCenter root CA bundle (`/certs/download.zip`) is downloaded only over a connection that is validated
  (chain and hostname) or pinned to the certificate you accepted, never over one checked against a certificate
  read without validation, and it is saved only if it validates that vCenter's own certificate by itself; a
  bundle that does not apply never reaches the trust store.
- An ISO already on a datastore (an earlier upload or copy in `vmdeploy-iso/`, or the same file elsewhere) is
  used instead of an upload or copy only after its full SHA-256 matches the image. Files are never trusted by
  name and size (another account with file rights on that datastore could have replaced them) and are never
  overwritten: an upload goes to a name of its own and is then moved to a free name, a move that never replaces
  a file, so two deployments of the same ISO at once cannot replace each other's copy. One exception, where no
  checksum exists: for a datastore ISO deployed without `--sha256`, the copy vmdeploy made earlier on the VM's
  own datastore is compared with the original by samples (an account that can write the VM's datastore could
  change the VM's files anyway). Give `--sha256` for a full check.
- When an ISO upload fails or is cancelled, vmdeploy deletes the file at its temporary name, and nothing else. A server deletes
  whatever has that name at that moment. The name has 128 random bits, so nobody has it by accident, but that does not prove
  whose file it is: whoever may write to that datastore can put another one there. vmdeploy looks before each try, and stops when
  the file is larger than what was uploaded, has become smaller, or cannot be looked for. Another file that passes this, or that
  is put there right after the look, would be deleted. This risk is accepted.
- Files of an OVA/OVF package that neither its manifest nor a given SHA-256 covers are named before the review, and an
  image from the download cache that could not be compared with the server's file is said to be so.
- Datastore paths are always resolved in the VM's datacenter; a datastore name used in several datacenters
  stops the run instead of reading (and checking) another datacenter's file.
- Reusing a profile name for a different server, account, sign-in method or OAuth token endpoint deletes the
  secret saved for the old one.
- Profiles, remembered certificates, settings, the account history, logs and results files are readable only by your user
  account when vmdeploy creates them (macOS and Linux; on Windows, and in a folder you choose on a share, the folder's own
  permissions apply). A damaged one is refused or set aside, never half used.
- Files and answers that vmdeploy itself reads into memory have a size limit. The headers inside an OVA archive do not have
  one yet, and the answers of the vSphere API are read by the pyVmomi library, which sets none. A descriptor, manifest or
  answer that is cut off or is not what it should be is refused. The bytes of an uploaded ISO are compared with the checksum
  that was verified before.
- A batch's results file decides what `--retry-failed` deploys and which VMs `destroy --batch` may delete. It is not
  signed: keep it where only you can write. With `--yes`, a retry stops when the manifest or image is not the one that was
  confirmed. On Windows, a path in it to another computer is not opened by itself.
- What vmdeploy records about VMs, roles and ISO copies (Notes, folder labels, the local history, names) can be edited by
  others with the rights to do so. It guards against mistakes; it does not prove who made something.
- The tool has no telemetry and contacts only the servers you configure, plus `cloud-images.ubuntu.com`
  for the Ubuntu presets.
