"""Test-only shim for the vcsim simulator.

vcsim (govmomi's vCenter simulator) gives some answers that a real vCenter or ESXi does not give. During tests only, this shim
corrects three of them, so that the tests run the same code as a real server. Production code never imports this module, and
has no exception of its own for these answers:

* Enum values. Several enum properties that are always set on a real server (e.g. VirtualMachine.runtime.faultToleranceState)
  are an empty string. pyVmomi 9 rejects that, so reading `vm.runtime` raises AttributeError. An empty enum value is read as the
  enum's first defined value.
* References that are not set. Asked for one (e.g. VirtualMachine.parentVApp), vcsim answers with the response of another
  method, on which pyVmomi raises KeyError. A real server's answer is empty, which is None.
* New roles. AddAuthorizationRole returns 0 for every role. A real server returns the new role's ID, and `access setup` goes by
  nothing else to know which role is its own.
"""

from __future__ import annotations

import builtins

from pyVmomi import SoapAdapter, VmomiSupport, vim
from pyVmomi.StubAdapterAccessorImpl import StubAdapterAccessorMixin

_real_getattr = builtins.getattr
_real_fetch = StubAdapterAccessorMixin.InvokeAccessor
_real_add_role = vim.AuthorizationManager.AddAuthorizationRole


def _lenient_getattr(obj, name, *default):
    try:
        return _real_getattr(obj, name, *default)
    except AttributeError:
        if name == "" and isinstance(obj, type) and issubclass(obj, VmomiSupport.Enum):
            values = _real_getattr(obj, "values", None) or []
            if values:
                return _real_getattr(obj, values[0])
        raise


def _fetch(self, mo, info):
    may_be_unset = info.flags & VmomiSupport.F_OPTIONAL and issubclass(info.type, VmomiSupport.ManagedObject)
    try:
        return _real_fetch(self, mo, info)
    except KeyError as e:
        if may_be_unset and e.args == ("type",):  # the attribute that every reference has, and another response has not
            return None
        raise


def _add_role(self, name, privIds):  # noqa: N803 - the names of the vSphere API
    earlier = {r.roleId for r in self.roleList}
    answer = _real_add_role.__get__(self, type(self))(name=name, privIds=privIds)
    new = {r.roleId: r.name for r in self.roleList if r.roleId not in earlier}
    return answer if answer in new else next(i for i, n in new.items() if n == name)


def install() -> None:
    # SoapAdapter looks up `getattr` in its module globals before builtins, so this only affects
    # pyVmomi's deserializer.
    SoapAdapter.getattr = _lenient_getattr
    StubAdapterAccessorMixin.InvokeAccessor = _fetch
    vim.AuthorizationManager.AddAuthorizationRole = _add_role
