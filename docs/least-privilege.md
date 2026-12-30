# Least-privilege account

Run the tool with a dedicated account that only has the privileges it needs, granted only where it needs
them. The full list lives in
[`src/vsphere_vm_deployment/data/privileges.yaml`](../src/vsphere_vm_deployment/data/privileges.yaml), and
`vmdeploy doctor` checks it against your vCenter:

- it reports any privilege ID that your vCenter version does not know (please open an issue if you see one);
- it reports which privileges your account is missing at the top of the inventory.

During `vmdeploy deploy` the pre-flight step checks the exact folder, resource pool, datastore and network
you chose. Missing privileges are shown as warnings before anything is changed. With `--replace`, those that the new VM or the
deletion of the old one needs stop the run instead, and so do privileges that cannot be read: otherwise the old VM could be gone
without a new one.

## Automatic setup (recommended)

An administrator runs this once. Day-to-day deployments then never use administrator credentials:

```bash
vmdeploy access setup -p <admin-profile>     # asks who and where, shows the plan, changes nothing until you confirm
vmdeploy deploy -p <admin-profile>-deployer  # deploy as the restricted account
vmdeploy access remove -p <admin-profile>    # take the access away again
```

What setup creates:

| | vCenter Server | Standalone ESXi host |
|---|---|---|
| Role `vmdeploy-deployer` | Exactly the deploy privileges below | Same |
| Role `vmdeploy-deployer-read` | Read-only, granted at the top of the inventory so the account can discover it | Not needed |
| Roles `vmdeploy-deployer-images`, `vmdeploy-deployer-browse` | For images on other datastores: *Browse* and *Low level file operations* where images are found, *Browse* on every other datastore (the default, "All datastores"; see the last rows of [Privileges](#privileges)) | Not needed |
| VM folder | Recommended: a **new folder** for the account (`--new-folder`, at the top or inside an existing folder), labelled with the custom attribute `vmdeploy`. It stays when the access is removed. Or an existing folder (`--folder`) | Not applicable (ESXi has no VM folders) |
| Permissions | Deploy role on the VM folder you choose (also applies to VMs inside it), on the chosen cluster or host (placement only: *not* inherited by the VMs already running there), and on each datastore and network you choose | Deploy role on the host. ESXi has no VM folders, so the account can also manage the VMs already on that host; setup warns you about them |
| The account | **An existing user you name** (`user@domain`): an SSO user or an Active Directory user. vCenter Single Sign-On users cannot be created through the public vSphere API, so create one first in the vSphere Client (*Administration → Single Sign On → Users and Groups*) if needed. | **A new local user** (default `vmdeploy`) with a generated 24-character password |
| Local connection profile | `<admin-profile>-deployer` for that user; no password is saved | `<admin-profile>-deployer`. The password is shown once, or saved in the OS keychain only if you choose to |

Safety rules:

- **Nothing is created before you confirm the plan.** If any step fails, the access given so far is taken away again.
- **The folder is the boundary.** The account can create, change, power off and delete VMs only in the folder
  you choose and its subfolders (it needs that for the VMs it creates); everywhere else it can only look. The
  default answer creates a new folder for it; if you pick an existing folder, setup warns you when it already
  holds VMs. The folder can be renamed or moved later: the permission is attached to the folder and moves with
  it.
- **Use a dedicated account.** Setup refuses to continue if the account already has a permission on any
  object it would change, because vSphere keeps one permission per account per object and setting ours would
  replace it (for example, demote an administrator). It also refuses an account that already holds more
  privileges on those objects than setup would grant, through a group (such as vCenter's Administrators) or a
  permission higher up: a permission set on an object overrides propagated ones, and a user's own permission
  overrides its groups', so setup would reduce those rights. It reads the account's effective privileges from
  vCenter before the plan; if vCenter cannot report them, it warns and continues.
- **A role of the same name is not taken for setup's own.** Setup records the ID that the server returns for each role it
  creates (on your computer, with the server's ID, and in the label of the folder it creates), and checks that record
  against the server. Without that ID, or when another role has the new one's name by then, setup stops. A role that is
  not on record is never changed by `access setup` nor deleted by `access remove`: you manage it in the vSphere Client
  or the ESXi Host Client. Access set up by 0.2.0 or earlier has no such record. See the README:
  [When a role is not recognised](../README.md#when-a-role-is-not-recognised).
- **A permission that setup did not set is neither replaced nor removed**, also when it is for the same account and with
  setup's own role. Setup records each permission it sets (on your computer: the object, the account, the role's ID and
  whether it applies to objects inside). One that is not on record, or was changed since, stays and is named. On another
  computer only the permission at the top of the inventory and the one on the labelled folder are recognised. See the README:
  [When a permission is kept](../README.md#when-a-permission-is-kept).
- **The privileges of an existing role are never changed**, also not of one that setup created. When a later `access setup` needs
  others, it stops before changing anything and names them: a change would apply to every account that has the role, and vSphere
  does not show a permission on an object that is hidden from the administrator's account. An administrator changes the role, or
  sets the access up again: [When setup needs other privileges](../README.md#when-setup-needs-other-privileges).
- **The VM folder, the custom attribute and a local ESXi user are never deleted**, neither by `access remove` nor after a setup
  that failed, also when they look unused. vSphere does not say that something is hidden from the administrator's account: a VM in
  the folder, another folder with a value for the attribute, a permission of the user. They give no access by themselves. They are
  named, also when `access remove` is run again (unless it stops before its plan because something cannot be read), with how to
  check and delete them by hand: [`vmdeploy access remove`](../README.md#vmdeploy-access-remove). The attribute is not offered for
  deletion while anything else is seen to have a value for it, even an empty one. An ESXi user is known in a later run only on the
  computer that made it. It is named as uncertain if only the host's address says that it is the same host, if the host does not
  describe it as made by setup, or if it cannot be read.
- **That no permission of an account is seen is never taken as proof that it has no access.** One on an object that is hidden
  from the administrator's account, a global one and one through a group are not listed. Read access at the top does not rule them
  out. So a folder whose setup is gone is named with what is seen of its account, and none of its VMs is deleted.
- **A setup that fails or is cancelled takes away the access it gave**: new permissions and roles are removed, and a permission
  that it replaced gets its earlier value. A permission that someone took away or changed in the meantime is not put back, and a
  role that someone renamed, or that someone else has by then, is left and named. The folder is made last, after the permissions
  on everything that is there already, so that few failures leave one. If the server's answer was lost, setup does not know who
  made what is there now: it leaves it and names it. `vmdeploy access remove` then takes away what is known to be setup's; check
  the rest yourself.
- **`access remove` deletes only permissions and roles that setup created.** If you gave setup's role to other accounts or groups
  too, or to the same account on other objects, the role and those permissions stay, and only setup's go. The report lists what
  the account still has, as far as the administrator's account sees it.
- **`--delete-vms` deletes only VMs that the account itself deployed.** vmdeploy writes the account, the server and the VM's own
  ID into the Notes of each VM it deploys. All three must match, in the plan and right before the deletion, and nobody else may
  have a permission on the VM or its folders. A VM of an earlier version, of another account, and a copy stay, to be deleted one
  by one with `vmdeploy destroy`.
- **`--delete-vms` works only together with the account's permission on the folder.** The same run must take away the deploy
  permission that setup gave that very account on that very folder: on record, unchanged, and still there right before the
  deletion. The folder's label, and any other permission of the account, are not enough. If it is missing, changed or cannot be
  read, the VM is kept.
- `vmdeploy doctor` mentions any access setup that is still in place.

The administrator's account needs `Authorization.ModifyRoles` and `Authorization.ModifyPermissions` (and on
ESXi `Host.Local.ManageUserGroups`; for a new folder `Folder.Create`,
`Global.ManageCustomFields` and `Global.SetCustomField`). The deploy account never gets these.
`vmdeploy keyprovider backup` (back up a Native Key Provider) needs `Cryptographer.ManageKeyServers`, also an
administrator privilege that the deploy account never gets.

For unattended use, pass every answer on the command line, e.g.
`vmdeploy access setup -p vc-admin --yes --user svc-deploy@vsphere.local --new-folder vmdeploy-svc-deploy --compute Cluster01
--datastore ds01 --network "VM Network"`.
For batches across several hosts or clusters, choose them all (a checklist), or repeat `--compute`: each gets its
placement grant (not propagated, so existing VMs there stay out of reach).

## Privileges

| Granted on | Privileges | Why |
|---|---|---|
| Any object (read) | `System.Anonymous`, `System.View`, `System.Read` | Discover the inventory |
| Target **VM folder** | `VirtualMachine.Inventory.Create`, `VirtualMachine.Inventory.Delete`, `VApp.Import` | Create VMs, deploy OVA/OVF, clean up failed deployments, `vmdeploy destroy` |
| Target **cluster(s) / host(s) / resource pool** | `Resource.AssignVMToPool`, `VApp.Import` | Place the VM |
| Target **datastore(s)** | `Datastore.AllocateSpace`, `Datastore.Browse`, `Datastore.FileManagement` | Create disks, find ISOs, upload ISOs (an upload is then moved to its name, which never replaces an existing file) |
| Target **network(s)** | `Network.Assign` | Connect the VM's NICs |
| The VM folder (applies to new VMs) | `VirtualMachine.Config.CPUCount`, `.Memory`, `.DiskExtend`, `.AddNewDisk`, `.AddRemoveDevice`, `.EditDevice`, `.AdvancedConfig`, `.Annotation`, `.Settings`, `.Resource`; `VirtualMachine.Interact.PowerOn`, `.PowerOff`, `.ConsoleInteract`, `.DeviceConnection`, `.SetCDMedia`; `VirtualMachine.State.CreateSnapshot`; `VApp.ApplicationConfig` | Size, customise, power and snapshot the VM. `.Resource` lowers an appliance's memory reservation when its memory is reduced; `VApp.ApplicationConfig` edits an imported OVA's properties (a static address bound to NIC 1) |
| The VM folder | `VirtualMachine.Config.UpgradeVirtualHardware` | Only when a deployment upgrades the image's VM compatibility |
| The VM folder | `Cryptographer.Clone`, `.Encrypt`, `.EncryptNew`, `.Migrate`, `.RegisterVM`, `.RegisterHost`, `.Access` | Only for VMs with a virtual TPM (Windows 11); `.Access` ("Direct Access") opens their console |
| The datastore holding an ISO that must be copied | `Datastore.Browse`, `Datastore.FileManagement` | Only when the ISO is on a datastore the target host cannot see (it is copied once). `access setup` grants these as **image datastores** (role `vmdeploy-deployer-images`) where images are found |
| Every other datastore (default "All datastores") | `Datastore.Browse` | See image files everywhere (role `vmdeploy-deployer-browse`); an image there is copied through the deploying computer |

## Creating the role by hand

If you prefer to manage roles yourself, use a name of your own: `access setup` stops when a role with its name
(`vmdeploy-deployer` unless you use `--role-name`) exists that it did not create.

**With govc** (GUI-free; [govc](https://github.com/vmware/govmomi/tree/main/govc) is VMware's open-source CLI):

```bash
govc role.create vm-deployer \
  System.Anonymous System.View System.Read \
  VirtualMachine.Inventory.Create VirtualMachine.Inventory.Delete VApp.Import Resource.AssignVMToPool \
  Datastore.AllocateSpace Datastore.Browse Datastore.FileManagement Network.Assign \
  VirtualMachine.Config.CPUCount VirtualMachine.Config.Memory VirtualMachine.Config.DiskExtend \
  VirtualMachine.Config.AddNewDisk VirtualMachine.Config.AddRemoveDevice VirtualMachine.Config.EditDevice \
  VirtualMachine.Config.AdvancedConfig VirtualMachine.Config.Annotation VirtualMachine.Config.Settings \
  VirtualMachine.Config.Resource VApp.ApplicationConfig \
  VirtualMachine.Interact.PowerOn VirtualMachine.Interact.PowerOff VirtualMachine.Interact.ConsoleInteract \
  VirtualMachine.Interact.DeviceConnection VirtualMachine.Interact.SetCDMedia VirtualMachine.State.CreateSnapshot \
  VirtualMachine.Config.UpgradeVirtualHardware

# Grant it to the deployment account on the folder, cluster, datastore and portgroup it may use, e.g.:
govc permissions.set -principal svc-deploy@vsphere.local -role vm-deployer -propagate=true /Lab/vm/Servers
```

**With the vSphere Client**: Administration → Access Control → Roles → New, tick the privileges above, then
add permissions for the account on the objects in the table.

Keep the scope narrow: grant on the specific VM folder, cluster/resource pool, datastores and portgroups the
account should deploy to, not on the vCenter root.
