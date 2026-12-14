# taildef

Declarative tailnet management without state files.

> **Status: pre-release.** The test suite runs against an in-memory fake of the Tailscale API. The behavior described here has not yet been confirmed against the real API. Try it on a tailnet you can afford to break, and read every plan before applying it.

taildef keeps the tailnet-wide configuration of a [Tailscale](https://tailscale.com) network in Git. The desired state lives in a YAML file and a policy file. The current state lives in Tailscale. `plan` and `apply` compare the two directly on every run, so there is no state file, no lock database, and no daemon.

```console
$ taildef plan
Tailnet: example.com

~ settings
    httpsEnabled: false -> true
~ dns.nameservers
    ["1.1.1.1"] -> ["1.1.1.1","9.9.9.9"]

2 change(s) to apply.
```

## Scope

taildef manages objects that have a natural key: there is one of them per tailnet, or they are identified by a name you choose. For those objects, the configuration and the API are enough to compute a diff, and nothing has to be remembered between runs.

| Section | Managed |
|---|---|
| `policy` | The whole policy file, as HuJSON with its comments: grants, ACLs, tag owners, SSH rules, auto approvers, node attributes, tests |
| `settings` | Tailnet settings |
| `dns` | MagicDNS, global nameservers, search paths, split DNS |
| `contacts` | Account, support and security email addresses |
| `services` | Tailscale Service definitions: ports, tags, comment |

taildef does not manage objects that the server identifies with an ID it assigns:

- Devices: approval, tags, key expiry, routes, names
- Auth keys, OAuth clients, API tokens
- Users and invites
- Webhooks, log streaming, posture integrations
- Which hosts serve a Service, and what a host forwards its traffic to

Devices are the main reason for this line. They join and leave on their own, outside any repository. A tool that tracks them needs the repository to be edited every time one appears, only to record what already happened. Express what devices may do in the policy file instead, in terms of tags, groups and auto approvers. A new device then needs no configuration change at all.

## Install

Requires Go 1.26 or newer.

```sh
go install github.com/toqoz/taildef/cmd/taildef@latest
```

## Quick start

Import the current state of a tailnet into an empty directory:

```sh
export TAILSCALE_API_KEY=tskey-api-...
taildef import --tailnet example.com --out .
```

This writes `tailnet.yaml` and `policy.hujson`. The import reads every section and writes nothing if one of them cannot be read. If your credentials do not cover everything, start smaller, for example with `--sections policy,dns`.

A plan right after an import is expected to be empty:

```sh
taildef plan
```

Edit the files, review the plan, and apply:

```sh
taildef plan    # exit code 2 when there are changes
taildef apply   # shows the plan and asks before writing
```

## Configuration

```yaml
version: 1
tailnet: example.com
policy: policy.hujson
settings:
  devicesApprovalOn: false
  devicesKeyDurationDays: 180
  httpsEnabled: true
dns:
  magicDNS: true
  nameservers:
    - 1.1.1.1
  searchPaths: []
  splitDNS:
    corp.example.com:
      - 10.0.0.53
contacts:
  account: ops@example.com
  support: support@example.com
  security: security@example.com
services:
  svc:web:
    ports:
      - tcp:443
    tags:
      - tag:web
```

`tailnet` is required. Requests name the tailnet explicitly, so credentials that belong to a different tailnet are rejected by the API instead of being applied to it.

### Omitted keys are not managed

A key that is absent from the file is left alone: it is not part of the diff and taildef does not change it. A key that is present is managed, including explicit `false`, `[]` and `{}`.

```yaml
dns:
  searchPaths: []   # managed: search paths are removed
  # nameservers is absent: whatever is set stays
```

Lists and maps are managed as a whole. Declaring `splitDNS` removes the domains that are not listed in it.

Settings can depend on each other on the server. Changing `nameservers`, for example, may change MagicDNS. `apply` reads the result back at the end: if a managed key ended up different it fails, and the next `apply` plans the remaining difference. A key you do not manage is not watched.

Unknown keys, duplicate keys, keys that are not plain strings, aliases and explicit `null` values are errors. The file must contain a single YAML document.

### Policy

`policy` is the path of the policy file. A relative path is resolved against the directory of the configuration file. The whole file is managed and is sent as written, comments included. It is compared byte for byte, so a change in formatting or in a comment is a change like any other.

Before a changed policy is written, the API validates it and runs its `tests` and `sshTests`. If validation fails, nothing is applied, including changes to other sections.

### Settings

`aclsExternallyManagedOn`, `aclsExternalLink`, `devicesApprovalOn`, `devicesAutoUpdatesOn`, `devicesKeyDurationDays`, `usersApprovalOn`, `usersRoleAllowedToJoinExternalTailnets`, `networkFlowLoggingOn`, `postureIdentityCollectionOn`, `httpsEnabled`, `routeSelection`.

Setting `aclsExternallyManagedOn: true` marks the policy file as externally managed in the admin console, which discourages edits that would drift from the repository.

### Services

A service is identified by its `svc:<name>`. taildef manages `ports`, `tags` and `comment`. An update writes the service back as it was read, with the managed fields replaced. That keeps the name, display name, assigned addresses and annotations. A field the API might add that this version does not know is not carried over. If any part of a service changes while `apply` waits for confirmation, the apply stops instead of writing back a stale copy.

Since nothing is stored between runs, ownership is recorded on the service itself. Every service taildef creates or updates gets the annotation `taildef/managed: "true"`.

When the configuration has a `services` section:

- A declared service that differs is created or updated, and marked. The plan shows when a service gets the mark.
- A declared service that already matches is left untouched. It keeps the mark if it has one and is not given one if it has none.
- An undeclared service with the mark is deleted.
- An undeclared service without the mark is reported in the plan and left alone.

Without a `services` section, services are neither changed nor reported. To delete the last owned service, keep the section as `services: {}`.

`import` does not add the mark. A service that had no mark is therefore not deleted just because it was imported and later removed from the file. Delete it by hand once, or change it through taildef first.

Renaming is not supported: a new name is a new service.

## Commands

| Command | Behavior |
|---|---|
| `taildef import --tailnet NAME --out DIR` | Write the current state as `tailnet.yaml` and `policy.hujson`. Only writes new files: it fails if either file exists. Settings and contacts that the API does not return are left out. `--sections` limits what is imported. A section that cannot be read fails the import instead of being written as empty. |
| `taildef validate [-f FILE]` | Check the configuration and the policy file syntax offline. `--remote` also validates the policy through the API. |
| `taildef plan [-f FILE]` | Show the difference between the configuration and the tailnet. Changes nothing. |
| `taildef apply [-f FILE]` | Show the plan. If there are changes: ask for confirmation, apply them, and read the result back. `--yes` skips the prompt. There is no implicit non-interactive mode. |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success. For `plan`: the tailnet matches the configuration. |
| 1 | Failure. |
| 2 | `plan` only: there are changes to apply. |

## Authentication

Set one of:

| Variables | Method |
|---|---|
| `TAILSCALE_API_KEY` | API access token |
| `TAILSCALE_OAUTH_CLIENT_ID`, `TAILSCALE_OAUTH_CLIENT_SECRET` | OAuth client |
| `TAILSCALE_OAUTH_CLIENT_ID`, `TAILSCALE_ID_TOKEN` | Workload identity federation, with an OIDC token from your CI provider |

taildef only reads what the configuration manages: whole sections, and within `dns` the individual keys. Credentials need access to that and nothing else. It never needs access to devices.

In CI, give write credentials only to the job that applies the default branch, and never to code from an untrusted pull request. Two things to know before running `plan` on pull requests: a plan with a changed policy asks the API to validate it, which the credentials must allow, and the plan prints the policy diff and other tailnet settings into the job log, which is public on a public repository.

## Concurrency and failures

There is no lock. taildef limits the damage of concurrent changes instead:

- The policy file is written only if it is still the version the plan was computed from. Otherwise the apply fails and nothing is overwritten.
- After the confirmation prompt is answered, the state is read again. If the plan would be different now, nothing is applied. With `--yes` there is no prompt and the plan is applied right after it is computed.
- The other sections have no conditional write, so two applies that run at the same time can still interleave. Serialize applies per tailnet in CI.

The API has no transactions. Operations run in order and stop at the first failure. taildef reports which ones were applied, which one failed and which were skipped, and it never retries a write. Run `apply` again to apply what is left: it is computed from the state the tailnet actually has.

## Not supported

- More than one tailnet per configuration file
- Splitting or templating the policy file
- `dns.overrideLocalDNS` and per-resolver options, which the API only exposes through an endpoint that is still in alpha

## Development

```sh
nix develop   # or any Go toolchain matching go.mod
go test ./...
```

The tests run the real CLI and API client against an in-memory fake of the Tailscale API. No test contacts a real tailnet.

## License

[BSD 3-Clause](LICENSE)
