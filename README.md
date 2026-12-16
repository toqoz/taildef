# taildef

Declarative tailnet management without state files.

> **Status: pre-release.** taildef has run against the real Tailscale API with an API access token and with OAuth clients. Workload identity federation is untested against the real API. Use a test tailnet first, and read every plan before you apply it.

taildef keeps the tailnet-wide configuration of a [Tailscale](https://tailscale.com) network in Git. You write the desired state in a YAML file and a policy file. Tailscale holds the current state. `taildef plan` and `taildef apply` read the current state on every run and compare it with the files. taildef therefore needs no state file, no lock database, and no daemon.

```console
$ taildef plan
Tailnet: example.com

~ settings
    devicesKeyDurationDays: 180 -> 90
    httpsEnabled: false -> true
~ dns.nameservers
    ["1.1.1.1"] -> ["1.1.1.1","9.9.9.9"]

3 change(s) to apply.
```

## What taildef manages

taildef manages an object only if the object has a natural key. Either a tailnet has exactly one such object, or you choose the name that identifies it. For these objects, the configuration file and the API are enough to compute a diff, so taildef stores nothing between runs.

| Section | What taildef manages |
|---|---|
| `policy` | The whole policy file as HuJSON, comments included. The policy file holds grants, ACLs, tag owners, SSH rules, auto approvers, node attributes, and tests. |
| `settings` | Tailnet settings |
| `dns` | MagicDNS, global nameservers, search paths, and split DNS |
| `contacts` | The account, support, and security email addresses |
| `services` | The ports, tags, and comment of each Tailscale Service |

taildef does not manage objects that the server identifies with an ID that the server assigns:

- Devices, including their approval, tags, key expiry, routes, and names
- Auth keys, OAuth clients, and API access tokens
- Users and invites
- Webhooks and posture integrations
- The hosts that serve a service, and the address each host forwards the traffic to

taildef also does not manage log streaming. A log streaming configuration has a natural key, but the API does not return its secrets, such as the token, so taildef cannot compare the configuration with the file.

Devices are the main reason for the rule about IDs. Devices join and leave a tailnet on their own, outside any repository. A tool that tracks devices makes you edit the repository each time a device appears, only to record what already happened. Describe what devices may do in the policy file instead, with tags, groups, and auto approvers. A new device then needs no change to the configuration file.

## Install

Install with Go 1.26 or later. taildef is tested on Linux and macOS. It is not tested on Windows.

```sh
go install github.com/toqoz/taildef/cmd/taildef@latest
```

With Nix, run taildef from the flake or install it into a profile. Nix builds taildef itself, so you need no Go toolchain.

```sh
nix run github:toqoz/taildef -- version
nix profile install github:toqoz/taildef
```

## Get started

1. Export an API access token for the tailnet. You create one on the Keys page of the admin console. The token can do what your user can do, and it expires.

   ```sh
   export TAILSCALE_API_KEY=tskey-api-...
   ```

2. Import the current state of the tailnet into an empty directory.

   ```sh
   taildef import --tailnet example.com --out .
   ```

   `example.com` stands for the name of your tailnet. A tailnet without a custom domain has a name such as `tail1234.ts.net`, which the DNS page of the admin console shows.

   `taildef import` writes `tailnet.yaml` and `policy.hujson`. It reads every section, and it writes no file if it cannot read one of them. If your credentials cannot read every section, limit the import, for example with `--sections policy,dns`.

3. Run a plan. Until you edit the files, the plan reports no changes.

   ```sh
   taildef plan
   ```

4. Edit the files. Then review the plan and apply it.

   ```sh
   taildef plan    # exits with code 2 when the plan has changes
   taildef apply   # shows the plan and asks before it writes
   ```

## Run taildef in CI

These rules apply when taildef runs in a CI job.

- To detect drift, run `taildef plan` on a schedule. Exit code 2 means that the tailnet differs from the configuration file.
- To apply without a prompt, run `taildef apply --yes`. Without `--yes`, an apply that has changes always waits for an answer.
- Give write credentials only to the job that applies the default branch. Do not give credentials to code from an untrusted pull request.
- Run one apply at a time for each tailnet. taildef has no lock. In GitHub Actions, a concurrency group on the job that applies does this:

  ```yaml
  concurrency:
    group: taildef-apply
    cancel-in-progress: false
  ```
- Before you run `taildef plan` on pull requests, note that the plan prints the policy diff and other tailnet values into the job log. The job log of a public repository is public. Read scopes are enough for a plan, including a plan that changes the policy file.

## Configuration file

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

A configuration file needs `version`, `tailnet`, and at least one section. `version` is `1`. Every request names the tailnet from `tailnet`, so the API rejects credentials that belong to a different tailnet.

A `settings`, `dns`, or `contacts` section that has no keys does not count as a section. `prune` is optional.

The file must contain one YAML document. taildef rejects unknown keys, duplicate keys, keys that are not plain strings, aliases, explicit tags such as `!!binary`, and `null` values. Where a key takes a whole number, write it in decimal: taildef rejects `90.5`, `030`, and `0x5A`. Where a key takes a truth value, write `true` or `false`: taildef rejects `yes` and `on`. Where a key takes text, taildef reads an unquoted number or `true` as the text you wrote, so `comment: 3.10` is the text `3.10`.

### Omitted keys are not managed

taildef leaves a key alone if the key is absent from the configuration file. The key is not part of the diff, and taildef does not change it. taildef manages every key that is present, including a key set to `false` or `[]`.

```yaml
dns:
  searchPaths: []   # managed: taildef removes all search paths
  # nameservers is absent: taildef keeps the current nameservers
```

taildef replaces a list as a whole. The lists are `nameservers`, `searchPaths`, the nameservers of a split DNS domain, and the `ports` and `tags` of a service. After an apply, the tailnet has exactly the entries that the file lists.

The server can change one value when taildef writes another. For example, a change to `nameservers` can change MagicDNS. At the end of an apply, taildef reads the tailnet again. If a managed key differs from the file, the apply fails, and the next `taildef apply` plans the remaining difference. taildef does not check keys that you do not manage.

### `prune`

`services` and `dns.splitDNS` are maps from a name to an entry. taildef creates and updates the entries that the file declares. By default, taildef leaves alone a service or a split DNS domain that the file does not declare. If you remove an entry from the file, the entry stays in the tailnet. The plan then reports no change for it, and prints a note with the number of entries that the file does not declare.

To make the file the complete set of entries, list the map under `prune`:

```yaml
prune: [services, splitDNS]
```

For each map in `prune`, taildef deletes every entry that the file does not declare. The plan marks each of these deletions with `(not declared)` and adds a note that says they are deletions. taildef cannot tell who created an entry, so `prune` also deletes entries that another tool or another configuration file created. Do not prune a map that another tool or another configuration file also writes.

taildef creates and updates services before it deletes any. Before a deletion, it checks that the services it wrote in the same apply are in effect. If one is not, taildef deletes nothing.

taildef rejects a name in `prune` if the file does not contain that map. To delete every service, write `services: {}` and prune `services`.

### `policy`

`policy` is the path of the policy file. taildef resolves a relative path against the directory of the configuration file.

taildef manages the whole policy file and sends it as written, comments included. Tailscale stores the file in the standard HuJSON format, so taildef compares both sides in that format. taildef ignores a difference in whitespace, in line breaks, or in a trailing comma. A difference in a comment is a change, except for what the standard format drops, such as spaces at the end of a comment line. The plan shows the diff in the standard format.

taildef does not plan a change to a stored policy file that it cannot read. If the API returns an empty or incomplete policy file, the command fails.

If the policy file differs from the stored one, `taildef plan` and `taildef apply` ask the API to validate it. The API checks the file and runs its `tests` and `sshTests`. If validation fails, the command stops before it shows a plan, and taildef applies nothing, including changes to other sections.

### `settings`

| Key | Value | Changed on a real tailnet |
|---|---|---|
| `aclsExternallyManagedOn` | `true` or `false` | Yes |
| `aclsExternalLink` | A URL | Yes |
| `devicesApprovalOn` | `true` or `false` | Yes |
| `devicesAutoUpdatesOn` | `true` or `false` | Yes |
| `devicesKeyDurationDays` | A number of days | Yes |
| `usersApprovalOn` | `true` or `false` | Yes |
| `usersRoleAllowedToJoinExternalTailnets` | `none`, `admin`, or `member` | Yes |
| `httpsEnabled` | `true` or `false` | Yes |
| `adminConsoleSessionTimeoutMinutes` | A number of minutes, 5 or more. `0` turns the timeout off. | Yes |
| `networkFlowLoggingOn` | `true` or `false` | No |
| `postureIdentityCollectionOn` | `true` or `false` | No |
| `routeSelection` | A route selection mode, for example `active-passive-failover` | No |

Runs against a real tailnet read and compared every key in this table. For the three keys marked No, nobody has seen taildef change the value. The Tailscale pricing plan of the test tailnet does not include those features, and the API refused the change with `feature not available on current billing plan`. If a write of one of these keys behaves differently from the others, `taildef apply` reports the failure, or its final read of the tailnet reports the difference.

taildef sends the changed settings in one request. If the API refuses one of them, for example because the pricing plan of the tailnet lacks the feature, `taildef apply` fails at `settings` every time. Remove that key from the file to get past it.

`aclsExternallyManagedOn: true` makes the admin console show the policy file as externally managed.

### `dns`

| Key | Value |
|---|---|
| `magicDNS` | `true` or `false` |
| `nameservers` | The global nameservers, in order |
| `searchPaths` | The search paths, in order |
| `splitDNS` | A map from a domain to the nameservers for that domain, in order. taildef removes an undeclared domain only if `prune` lists `splitDNS`. |

### `contacts`

The keys are `account`, `support`, and `security`. Each value is an email address. When taildef changes a contact, Tailscale sends a verification email to the new address. Until someone confirms it, Tailscale keeps using the previous address, and the plan prints a note for that contact.

### `services`

`services` is a map from a service name of the form `svc:<name>` to the keys `ports`, `tags`, and `comment`. taildef does not manage a key that a service leaves out. taildef compares `ports` and `tags` without regard to order.

An entry of `ports` has the form `tcp:443`. taildef sends the entries to the API as written. `taildef validate` does not check them, so the API can still refuse an entry during `taildef apply`.

To update a service, taildef writes back the service as it read it, with the managed keys replaced. The update keeps every other field that the API returned, such as the assigned addresses and the annotations. taildef also keeps a field that this version of taildef does not know. If any part of the service changes while `taildef apply` waits for confirmation, the apply stops and writes nothing.

taildef deletes a service only if `prune` lists `services` and the file does not declare the service. See [`prune`](#prune).

taildef cannot rename a service. A new name is a new service.

## Commands

| Command | Behavior |
|---|---|
| `taildef import --tailnet NAME --out DIR` | Writes the current state as `tailnet.yaml` and `policy.hujson` in `DIR`, and creates `DIR` if it does not exist. Fails if either file exists. Fails without writing if it cannot read a section. `--sections` limits the sections that it imports, and the file then contains only those sections. If the API returns no value for a setting or a contact, the import leaves that key out and prints a note. |
| `taildef validate [-f FILE]` | Checks the structure of the configuration file and the syntax of the policy file without a request to the API. It does not check whether the API accepts each value. `--remote` also validates the policy file through the API, and nothing else. |
| `taildef plan [-f FILE]` | Prints the difference between the configuration file and the tailnet. Validates a changed policy file through the API. Changes nothing. |
| `taildef apply [-f FILE]` | Prints the plan. If the plan has changes, asks for confirmation, applies the changes, and reads the tailnet again to verify them. Only the answer `yes` confirms. `--yes` skips the confirmation. |
| `taildef version` | Prints the version. |

`FILE` defaults to `tailnet.yaml` in the current directory.

No command prints the current state of the tailnet on its own. To look at it, import into a scratch directory.

| Exit code | Meaning |
|---|---|
| 0 | Success. For `taildef plan`, the tailnet matches everything that the configuration file manages. A key that the file omits, and an entry that `prune` does not cover, can still differ. |
| 1 | Failure. An apply that you do not confirm also exits with code 1. |
| 2 | `taildef plan` only. The plan has changes. |

## Authentication

Set the variables of exactly one method.

| Variables | Method |
|---|---|
| `TAILSCALE_API_KEY` | API access token |
| `TAILSCALE_OAUTH_CLIENT_ID` and `TAILSCALE_OAUTH_CLIENT_SECRET` | OAuth client |
| `TAILSCALE_OAUTH_CLIENT_ID` and `TAILSCALE_ID_TOKEN` | Workload identity federation, with an OIDC token from your CI provider |

taildef requests only the sections that the configuration file manages. Within `dns`, it requests only the keys that the file manages. taildef never requests devices.

### OAuth scopes

An OAuth client needs the scopes of the keys that the configuration file manages. `taildef plan`, `taildef import`, and `taildef validate --remote` need the read scope. `taildef apply` needs the write scope, which includes the read scope.

| Configuration key | Read scope | Write scope |
|---|---|---|
| `policy` | `policy_file:read` | `policy_file` |
| `settings.aclsExternallyManagedOn`, `settings.aclsExternalLink` | `policy_file:read` | `policy_file` |
| `settings.httpsEnabled` | `networking_settings:read` | `networking_settings` |
| `settings.networkFlowLoggingOn` | `logs:network:read` | `logs:network` |
| Every other key in `settings` | `feature_settings:read` | `feature_settings` |
| `dns` | `dns:read` | `dns` |
| `contacts` | `account_settings:read` | `account_settings` |
| `services` | `services:read` | `services` |

`all:read` and `all` cover every row.

Runs against a real tailnet confirmed every read scope in this table. They confirmed the write scope for `policy`, `dns`, `contacts`, `services`, and these settings: `aclsExternallyManagedOn`, `httpsEnabled`, `devicesKeyDurationDays`, and `usersApprovalOn`. The write scope of the other settings follows from their read scope and is not confirmed.

The Tailscale documentation states that `policy_file` can also need `devices:core:read` and `devices:posture_attributes`. The test tailnet did not need them.

A missing scope shows in one of two ways:

- The API answers a request for a whole section with `not found (404)`, for example `read dns.magicDNS: not found (404)`. A wrong tailnet name gives a different message, `tailnet "NAME" not found (404)`.
- The API leaves a setting that the credentials cannot read out of its answer. `taildef plan` then fails with `current value is unknown` for that setting, and `taildef import` leaves the setting out and prints a note.

### Other variables

`TAILSCALE_BASE_URL` replaces the address of the API server. The tests use it.

## Concurrent changes and failures

taildef has no lock. Three checks limit what a concurrent change can overwrite:

- taildef writes the policy file only if the stored policy file is still the version that the plan used. Otherwise the apply fails and overwrites nothing.
- After you confirm, taildef reads the tailnet again. If the plan would now differ, taildef applies nothing. With `--yes`, taildef applies the plan directly after it computes the plan and does not read the tailnet a second time.
- taildef writes a service as a whole. Just before the write, it reads the service again. If the service is no longer what the plan read, taildef does not write it, and the apply fails.

The sections other than the policy file have no conditional write. The checks above shorten the time in which a concurrent change can be lost, but they do not remove it. Two applies that run at the same time can therefore interleave their writes.

The API has no transactions. taildef runs the operations in a fixed order and stops at the first failure. The order is the policy file, settings, DNS, contacts, and then services. The policy file goes first because a service can use a tag that the policy file defines. taildef reports the operations that it applied, the operation that failed, and the operations that it skipped. taildef never retries a write. taildef sends a read up to three times in total when the API answers that it is busy or briefly unavailable (429, 502, 503, or 504). If you interrupt an apply, taildef finishes the write that it has started and starts no other one, so each operation is either applied or not sent. The next `taildef apply` computes the remaining changes from the current state of the tailnet.

## Not supported

- More than one tailnet in a configuration file
- A policy file that is split into several files or generated from a template
- `dns.overrideLocalDNS` and options for individual resolvers. The API offers them only through an endpoint that is still in alpha. taildef does not set them, and its writes to `dns` keep the values that the tailnet already has.

## Development

```sh
nix develop   # or use any Go toolchain that satisfies go.mod
go tool gopwt test ./...
```

To get the same assertion diagnostics with `go test`, use the compiler wrapper pinned in `go.mod`:

```sh
go test -toolexec="$(go tool -n gopwt)" ./...
```

For an editor that invokes `go test`, set its project test flags to `-toolexec=gopwt` if the pinned wrapper is on the editor's PATH. Otherwise, run `go tool -n gopwt` in the module directory and use the printed path as the flag value. Refresh that path after a toolchain or gopwt update.

The tests run the real CLI and the real API client against an in-memory fake of the Tailscale API. `go test ./...` contacts no real tailnet.

The smoke test runs taildef as a separate process against a real tailnet. It changes the policy file, settings, DNS, and services of that tailnet, and then restores them. Run it only against a tailnet that exists for testing and that nothing else changes during the run. The test prunes services and split DNS domains, so it also deletes one that another person or tool adds while it runs. The test stops before it changes anything if the tailnet already has a service named `svc:taildef-smoke`.

```sh
TAILDEF_SMOKE_TAILNET=example.ts.net TAILSCALE_API_KEY=tskey-api-... \
	go test -tags smoke -run TestSmoke -count=1 -v ./cmd/taildef
```

To also change the three contacts, set `TAILDEF_SMOKE_CONTACT` to an email address. Tailscale then sends verification mail to that address.

## License

[BSD 3-Clause](LICENSE)
