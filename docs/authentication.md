# Signing in

Each connection profile has a sign-in method. Create profiles with `vmdeploy profile add`; the wizard asks
for everything below.

| Method | Use it for | What you provide |
|---|---|---|
| `password` | `administrator@vsphere.local` and other vCenter SSO users, ESXi local users (`root`), **Active Directory** users through an *AD over LDAP(S)* or *Integrated Windows Authentication* identity source | Username (`user@domain` UPN recommended) and password |
| `oauth-password` | vCenter federated with **ADFS, Microsoft Entra ID, Okta or PingFederate**, using the OAuth *password* grant | IdP token URL, client ID, username (UPN) and password |
| `oauth-client-credentials` | Federated vCenter, with a **service principal / app registration** instead of a user | IdP token URL, client ID, client secret |
| `oauth-token` | Federated vCenter where **MFA** is required: get an access token yourself (e.g. through your IdP's browser flow) and paste it | Access token (and optionally the ID token) |

## How federated sign-in works

1. The tool requests an OAuth 2.0 access token (and, with the `openid` scope, an ID token) from your
   identity provider's token endpoint. Alternatively, you paste one with `oauth-token`.
2. It exchanges that token at vCenter for a SAML token:
   `POST https://<vcenter>/api/vcenter/authentication/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` and
   `requested_token_type=urn:ietf:params:oauth:token-type:saml2`.
   This follows Broadcom's *vSphere Automation SDKs Programming Guide 8.0*, "Exchange JWT Tokens for a SAML
   Token and Obtain a Session Identifier".
3. It signs in to the vSphere Web Services API with that SAML token (`SessionManager.LoginByToken`).

### Identity-provider prerequisites

- The OAuth client used by vCenter must allow the grant you choose. Broadcom documents the **password grant**
  as single-factor and incompatible with MFA, and recommends it only for low-privilege service accounts,
  because the password passes through the client. Prefer `oauth-client-credentials` or `oauth-token` where
  possible.
- Use the **UPN** (`user@domain`) for federated users. Broadcom KB 427150 notes that `DOMAIN\user` does not
  work for non-browser federated sign-in.
- Since vCenter 8.0 U3h, API logins honour the identity provider's policies (MFA, geofencing), per Broadcom
  KB 430844. If MFA applies to the account, the password grant will fail: use `oauth-token`.
- If your IdP uses a certificate from a private CA, set `VMDEPLOY_IDP_CA_BUNDLE=/path/to/ca.pem`.

> Federated sign-in is implemented from the documentation above and covered by automated tests against a
> simulated identity provider and token-exchange endpoint. It has **not yet been tested against a real identity
> provider**. If you use it, please report your results, working or not: open an issue with your provider (ADFS,
> Entra ID, Okta, PingFederate), the `--auth` method, your vCenter version, and the log of a run with `-v`
> (secrets are redacted from logs).

## Secrets

- Profiles **never** contain passwords or client secrets.
- With *"Save … in the OS keychain"* enabled, the secret is stored after the first **successful** sign-in in
  Windows Credential Manager, macOS Keychain, or the Linux Secret Service. For federated sign-in that means that both
  the identity provider and vCenter have accepted it. Remove one manually with `vmdeploy forget-secret <profile>`.
- When a stored secret is refused:
  - `password` sign-in: a password that vCenter or ESXi rejects as wrong is removed from the keychain.
  - Federated sign-in: it is **kept**, because identity providers give the same answer for other reasons too (MFA, a
    locked account, a policy). You are asked for a new one, which replaces it after a successful sign-in. With `--yes` the
    run stops and says how to replace it. Any other failure (no connection, a provider error) never asks for another one.
- Credentials are sent only to the token URL in the profile: a redirect to any other address is refused.
- A saved secret is only ever used for the server, port, account, sign-in method, token endpoint and client ID
  it was saved for: change any of them in the profile and you are asked again.
- For automation, the environment variables `VMDEPLOY_PASSWORD`, `VMDEPLOY_CLIENT_SECRET`,
  `VMDEPLOY_ACCESS_TOKEN` and `VMDEPLOY_ID_TOKEN` take precedence over the keychain. Use your CI system's
  secret store to set them.

## Certificates

There is nothing to configure beforehand. On the first connection to a server whose certificate is not trusted
by your operating system, the tool shows the certificate's subject, issuer, names/IPs, validity and SHA-256
fingerprint, reminds you that first-use trust does not prove identity, and asks:

`1) Trust for this session   2) Trust and remember   3) Trust this vCenter's root CA (…)   4) Cancel [default]`

- **Trust for this session**: used for this run only; saved trust is not changed.
- **Trust and remember**: the exact certificate is pinned. If the server later presents a *different* certificate, every
  command stops with both fingerprints and sends nothing. That is so even when your operating system or a saved root CA
  would accept the new one: the certificate you chose is the more specific rule. `vmdeploy trust add <host>` replaces it.
- **Trust this vCenter's root CA** (vCenter only): downloads the CA bundle vCenter publishes, over a connection
  pinned to the certificate shown, and saves it only if it validates that certificate on its own. It counts for this
  vCenter, also after a renewal, and for the ESXi hosts it sends uploads to (below), and for no other server. Not offered
  for a certificate that does not list the name you connected by: no CA can make a certificate valid for a name it does not
  list.
- **Cancel** (default, also on Enter): disconnect before any credentials are sent.

If the certificate does not list the name you connected by (common when vCenter was installed with its IP
address as its name), the prompt says so. If you know one of the names or addresses it lists to be this
server, use that one instead, in the profile too; if you do not, be careful: it may not be the server you meant.

Pinned certificates are enforced by the TLS layer on every connection, not just the first.

Three things are easily taken for one another:

| | What was checked | What it says |
|---|---|---|
| *validated* (`doctor`) | The certificate's chain, up to a CA that your OS or this vCenter's saved root CA vouches for, and the name you connected by | The server is who it says, as far as that CA is right |
| *pinned* (`doctor`) | It is exactly the certificate you accepted, gave the fingerprint of, or vCenter reported | It is the same server as then. No CA vouches for it, and its name is not checked |
| The certificate shown at the prompt, or in an error | Nothing | Only what was presented: compare the fingerprint elsewhere |

**ESXi hosts that receive an upload.** During an OVA import, vCenter names the host the disks go to, over its verified
connection, and reports the thumbprint of that host's certificate.

- **If vCenter reports a thumbprint, the host's certificate must have it**, on every connection of the upload. That is so
  too when you remembered another certificate for the host, when your operating system trusts the one it presents, and when
  the host was accepted earlier in the same run. If it differs, the upload is stopped and nothing is sent to the host. You
  are not asked, and no option changes that. A certificate that matches is accepted for this run, unless you remembered
  another one: then `vmdeploy trust add <host>` is needed first, and the plan already says so.
- **If vCenter reports none**, in this order: a certificate you remembered for the host must match; one that your operating
  system trusts for that name is accepted; vCenter's saved root CA counts for the host if vCenter lists the host in its
  inventory (by name or management address) and the certificate is valid for the name; otherwise you are asked (refused with
  `--yes`).

Having a certificate of the same CA is never enough. An ESXi host you sign in to directly, also one that vCenter manages, is
accepted as at the sign-in: by its certificate, the one you remembered, or its fingerprint. No vCenter vouches for it then. If
the upload it asks for names a thumbprint, the certificate must fit that too. This only shows that the host does not
contradict itself; it is no second opinion on who the host is.

**When vCenter still has the thumbprint of an old certificate**, e.g. after a host's certificate was replaced on the host
itself, uploads to that host stop with `vCenter reports another certificate for this host than the one it presents`. (Up to
0.2.0 they went ahead when the operating system trusted the new one.) Compare the certificate with the host's own, on its
console or in the Host Client. If it is right, reconnect the host in the vSphere Client, so that vCenter takes over the new
one. With `--replace`, the hosts are tried before the existing VM is deleted, and what cannot be checked stops the
replacement: see [Replacing a VM](../README.md#replacing-a-vm).

Optional: `vmdeploy trust add <vcenter> --vcenter-ca` downloads vCenter's root CA bundle from
`https://<vcenter>/certs/download.zip` (Broadcom KB 330833). If the server's own certificate is not trusted yet, you are
asked to trust it for that download only (it is not remembered), or it must match `--trust-fingerprint`. The command stops
before asking anything if the certificate does not list the name you gave.
`vmdeploy trust list` shows what is saved and what each root CA counts for; `vmdeploy trust remove <host:port>` forgets it.

In `--yes` (unattended) mode untrusted certificates are refused: answer the prompt once interactively with
"Trust and remember", or pass `--trust-fingerprint <SHA-256>` after verifying it out-of-band. The option is a requirement
for the server you sign in to: a certificate with another fingerprint is refused, whoever signed it. The ESXi hosts that
receive an upload are checked as described above.

An empty or malformed fingerprint stops the command before it connects.

The rules in order: `--trust-fingerprint`, then a remembered certificate, then normal validation (operating system, and for
a vCenter its own saved root CA), then the question. If you save a vCenter's root CA while its certificate is remembered
too, the remembered certificate still counts: `vmdeploy trust remove <host:port>` forgets both, then
`trust add --vcenter-ca` adds the CA alone.

**Root CAs saved with 0.2.0 or earlier** counted for every server. They now count as described above; the entries say which
vCenter they came from, so nothing has to be saved again. An entry that does not is shown by `trust list` and not used.
