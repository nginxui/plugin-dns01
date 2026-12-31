# DNS-01 Challenge

The official [NGINX UI](https://github.com/0xJacky/nginx-ui) plugin for the
ACME DNS-01 challenge. It publishes the `_acme-challenge` TXT record through
any of the 222 DNS providers [lego](https://github.com/go-acme/lego) supports,
waits for the record to propagate and cleans it up afterwards.

* Plugin id: `com.nginxui.dns01`
* Requires NGINX UI 3.0.0 or newer
* Plugin API version 1

## Features

* 222 DNS providers, taken straight from the lego provider catalog, with their
  credential fields, help text and vendor documentation links.
* Credential validation without issuing a certificate: the plugin builds the
  provider from the values you entered and reports the first field that is
  missing.
* Propagation check against the zone's authoritative nameservers, with CNAME
  delegation support, and on request against your recursive resolvers.
* Per-certificate switches to disable CNAME following or the authoritative
  check, and to turn on the recursive check.
* Propagation timings reported per provider, so NGINX UI waits as long as the
  vendor actually needs instead of using one global timeout.
* Runs on demand: the host starts the process when a certificate needs it and
  stops it again after five idle minutes.

## Capabilities

| Capability | Methods |
| --- | --- |
| `dns01` | `dns01.present`, `dns01.cleanup`, `dns01.validate`, `dns01.options`, `dns01.check` |

The plugin declares no other capability. It serves no HTTP route and registers
no cron entry.

## Permissions and why

| Permission | Why it is needed |
| --- | --- |
| `network` | The provider code talks to your DNS vendor's API, and the propagation check sends DNS queries to your resolvers and to the zone's authoritative nameservers. Nothing else in the plugin opens a connection. |

The plugin does not request `kv`, `cron`, `notify`, `metrics.read`,
`core_api` or any `credentials.read:*` permission. Credentials arrive as part
of the request the host sends; the plugin never reads them from storage on its
own.

## Settings

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `recursive_nameservers` | list | empty | `host:port` entries used for the propagation check and the zone lookup. An entry without a port gets `:53`. Empty means the system resolvers from `/etc/resolv.conf`, falling back to `1.1.1.1` and `1.0.0.1`. Set public resolvers when the system resolver serves an internal (split-horizon) zone for the domain: the providers take the zone name from the SOA record the resolver returns, and the DNS vendor does not know the internal zone. When set, the propagation check also resolves the names of the zone's authoritative nameservers through them; the system resolver is asked when they do not answer, return no address, or return none that can be reached. A comma separated string from older hosts is still accepted. |
| `default_propagation_timeout_seconds` | number | 120 | Applied to providers that do not report a propagation timeout of their own. Providers that do report one always win. lego's own default is 60 seconds. |

Per-certificate options travel with the request rather than the settings:

| Option | Effect |
| --- | --- |
| `disable_cname` | Do not follow the challenge record's CNAME. Also exported as `LEGO_DISABLE_CNAME_SUPPORT` for the duration of the call. |
| `disable_authoritative_ns_propagation` | Skip the authoritative nameserver check. When the recursive check is off too, `dns01.check` reports itself unsupported and NGINX UI waits a fixed 60 seconds instead. |
| `check_recursive_ns_propagation` | Also wait for the recursive nameservers. Off by default: the check stays on the authoritative nameservers, as NGINX UI did before the providers moved into this plugin, because local resolvers such as systemd-resolved often do not return a fresh TXT record in time. The older `disable_recursive_ns_propagation` option is no longer read. |

## Troubleshooting

### The record exists, but the check says it has not propagated

This happens on a network that intercepts DNS: a proxy in fake-ip mode, or a
router or internet provider that redirects port 53 to its own resolver (DNS
hijacking). The propagation check asks the zone's authoritative nameservers
directly. On such a network something else answers in their place, usually a
forwarding resolver that still holds the answer from before the record was
published, so the check keeps failing although the record is there.

The plugin cannot see the interception, but it can see one sign of it. An
authoritative nameserver sets the AA flag on what it answers from its own zone,
and a resolver that took over the query does not. When an answer to an
authoritative query lacks the flag, the detail of the check says so (a query
that was refused or failed is left out: such an answer rarely carries the
flag, so its absence says nothing there). While the record is not visible, NGINX UI writes that detail to the
issuance log:

```text
authoritative nameservers: NS ns1.example.com:53 did not return the expected TXT record for _acme-challenge.example.com. (ns1.example.com:53 answered without AA; a forwarding resolver may have intercepted the query)
```

The note is a hint only. The check passes or fails on the record alone, with or
without the flag: an intercepting resolver can return the right record too.

What to do, best first:

1. Let the DNS queries of the NGINX UI host (UDP and TCP port 53) reach the
   internet untouched, by taking the host or that port out of the proxy or the
   redirect. The check then works as intended.
2. If the network cannot be changed, turn both nameserver checks off for the
   certificate, because neither kind of answer can be trusted there:
   * set `disable_authoritative_ns_propagation` (the switch "Check
     authoritative servers" off). It skips the queries to the authoritative
     nameservers.
   * leave `check_recursive_ns_propagation` off (the switch "Check public
     resolvers", off by default). When on, the check also waits for the
     recursive nameservers, which answer through the same network.

   With both off NGINX UI waits a fixed 60 seconds and then asks for
   validation. The certificate authority looks the record up from its own
   network, which the interception does not affect.

To reach the authoritative nameservers the check resolves their names through
`recursive_nameservers` when the setting is filled, and through the system
resolver otherwise. It asks a nameserver's addresses in the order the system
resolver gives them, which on a host with a global IPv6 address usually is
IPv6 first. Addresses that came from `recursive_nameservers` are put in the
order the system resolver would give (RFC 6724): IPv6 first when the host
reaches them from a global IPv6 address, IPv4 first when its IPv6 address is a
unique local (ULA), link-local, 6to4 or Teredo one. An address the host has no
route to, or whose port is unreachable, costs no time: the next one is asked.

The first query of a check that gets no answer within the query timeout of 10
seconds is sent once more, to an address of the other family when the
nameserver has one that can be reached, otherwise to another or the same
address. When the other family answered, the rest of that check asks over it
first. A query that times out is retried this way; it is not handed to the
system resolver. A host on which the family asked first is routed but leads
nowhere so usually passes each check 10 seconds late instead of failing it; it
still fails when a nameserver has addresses of that family only, when the
retry was already used in that check, or when slow resolvers leave the first
timeout at or shortly before the check's first 20 seconds. A second query that
gets no answer fails the check until NGINX UI asks again. The check takes
these extra steps, the lookups on `recursive_nameservers` and the retry, in
its first 20 seconds only. Once the retry was taken, or those lookups timed
out or took 10 seconds in all, the check ends 25 seconds after it started at
the latest, within the 30 seconds NGINX UI gives one check; lookups that took
less add less than 10 seconds.

Whatever comes back from a nameserver is final, whichever address it came
from: the check does not ask another address to get around an answer, nor
around a reply it cannot use (a truncated answer whose TCP query fails, or one
it cannot parse).
`recursive_nameservers` does not get around a redirect of port 53, which
catches the queries to those resolvers as well.

## Credential fields

Each provider declares its own environment variables. They are listed in
`plugin.json` under `dns01.providers[].form` and rendered by NGINX UI as a
form, so there is nothing to memorise. For example, Cloudflare accepts
either `CF_API_EMAIL` plus `CF_API_KEY`, or `CF_DNS_API_TOKEN` (optionally with
`CF_ZONE_API_TOKEN`).

Values are exported into the process environment only for the duration of one
call and the previous environment is restored afterwards, so two certificates
using different accounts of the same vendor never see each other's values. A
value wrapped in matching single or double quotes is unquoted first, which
makes a pasted `"token"` behave like a bare token.

Error messages and log lines of the plugin do not contain the credentials of
the configuration. A file the configuration names is not covered. The text of
an error comes from the provider code or the vendor's API, so before it leaves
the plugin every value of a secret field, and the login in an address, is
replaced with `***`, also where it is URL encoded, escaped or in base64. The
login and the query of any URL are dropped.

Provider, reason, status code and host stay. A message that repeats a value in
a way that cannot be cut out, such as a password of two letters, is reduced to
these. When a provider cannot be built, the plugin also reports the name of the
offending field, not its value.

The output of a program that a provider runs, such as the one of the `exec`
provider, is neither logged nor a part of an error. Its exit code is.

A field counts as a credential when the form marks it as secret. The plugin
derives that from its name and label, and `catalog/overrides.json` corrects it.
A test fails when a field that reads like a credential is neither secret nor
explained there.

## Supported platforms

| OS | Architectures |
| --- | --- |
| Linux | amd64, arm64, 386, arm, riscv64, loong64, mips, mipsle, mips64, mips64le |
| macOS | amd64, arm64 |
| Windows | amd64, arm64, 386 |

These are the platforms Nginx UI is released for. One `linux-arm` package
serves ARMv5 to ARMv7, it is built for ARMv5. The binaries are statically
linked (`CGO_ENABLED=0`) and built with `-trimpath -ldflags "-s -w"`. Each platform ships as its own package, see
[Packaging](#packaging).

## What data leaves the machine

* **To your DNS vendor.** The credentials you entered, the challenge record
  name and its TXT value, through the vendor's own API endpoint. The endpoint
  is the one lego's provider uses, or the one you configured through that
  provider's base URL variable.
* **To your DNS resolvers and the zone's authoritative nameservers.** Plain
  DNS queries for the challenge record's SOA, NS, CNAME and TXT records, and
  for the addresses of the zone's nameservers.
* **Nothing else.** The plugin contacts no telemetry endpoint, reports no
  usage, and its provider catalog is embedded in the binary, so listing the
  providers needs no network access at all.

Refreshing the catalog with `go run ./cmd/lego_config` is the one operation
that downloads anything, and it is a maintainer tool, not part of running the
plugin.

## Web bundle

`webapp/` is a small Vue 3 + TypeScript project, built with
[@nginxui/plugin-sdk](https://github.com/nginxui/plugin-sdk-web),
that replaces the host's built-in DNS-01 challenge form
(`certificate.challenge.form:dns01`) with one that also exposes the plugin's
own per-certificate options: disabling CNAME following, skipping the
authoritative nameserver check and turning on the recursive one.

```bash
cd webapp
bun install
bun run build     # writes webapp/dist/{main.js,style.css,manifest.webapp.json}
```

`webapp/dist/manifest.webapp.json` is not part of the package; it only tells
`go run ./cmd/manifest` which semver ranges the bundle was built against, so
`plugin.json`'s `webapp.shared` always matches the versions of vue,
vue-router, pinia, antdv-next and @vueuse/core the bundle actually used.
Build the webapp **before** regenerating the manifest:

```bash
(cd webapp && bun install && bun run build)
go run ./cmd/manifest
```

### Credential form

Every provider in `plugin.json` carries a `form`, the
only description of the values it accepts: plain labels instead of variable
names, the ways to sign in, defaults, units and which fields are secret or
optional. `cmd/manifest` derives it from the catalog descriptions and the
examples in `catalog/data`. What the rules cannot work out lives in
`catalog/overrides.json`: `phrases` maps a cleaned upstream description to a
better label and help for every provider, `providers` corrects single fields
(label, group, optional, hidden), adds the ones the upstream description
misses, names the sign-in methods with the fixed values that select them on
the provider side, and hides providers the plugin does not offer (`s3`,
which serves HTTP-01, and `stackpath`, which has shut down). The overrides
come from reading the provider code of the pinned lego release, so check
them again when bumping it. A test fails when a catalog provider is missing
from lego's registry.

Labels, help texts and method names are English source strings. Their
translations are in `catalog/i18n/<locale>.json`, which the webapp registers
with the host. The tests fail when a phrase has no translation or a
translation is no longer used; `go run ./cmd/manifest -report` lists long or
uncleaned labels and the coverage per language, which is where to look after
refreshing the catalog.

`build.sh` copies `webapp/dist` into the package automatically when the
directory exists, so a plugin built without Bun still works, minus the custom
DNS-01 form (the host falls back to its own generic DNS challenge UI).

## Packaging

One binary is 54 to 61 MiB. An archive with all fifteen would unpack to more
than 800 MiB, far more than the 256 MiB a host accepts, and every node
would download fourteen binaries it never runs. The release is therefore split
into one package per platform:

```text
dist/com.nginxui.dns01-<version>-linux-amd64.tar.gz
dist/com.nginxui.dns01-<version>-linux-amd64.tar.gz.sha256
dist/com.nginxui.dns01-<version>-linux-arm64.tar.gz
...
dist/com.nginxui.dns01-<version>-windows-arm64.tar.gz
```

Every package holds one binary under `server/dist/`, the web bundle, the
documentation and a `plugin.json` whose `server.executables` names only that
platform, as a per-platform package must. The
committed `plugin.json` keeps every platform; it is what the catalog
publishes as the release manifest snapshot. `go run ./cmd/manifest -platform
<goos>-<goarch> -out <file>` writes the narrowed copy, which is what
`build.sh` puts into each archive.

`build.sh` makes unsigned packages, which a host installs only in developer
mode. The release workflow signs them with the official plugin key through
[nginxui/plugin-release](https://github.com/nginxui/plugin-release), which
adds two files at the root of each package, right after `plugin.json`:

* `plugin.sums` lists the sha256 of every file of the package except itself
  and the signature, one `<sha256>  <path>` line each, sorted by path. Running
  `sha256sum -c plugin.sums` inside an extracted package checks it.
* `plugin.sums.minisig` is the minisign signature over `plugin.sums`. NGINX UI
  derives the trust level of the package from the key that made it.

A local build is signed with `nginx-ui plugin sign <package> --key <key>`. The
signature lives inside the archive, so a release publishes no `.minisig`
files.

The `.sha256` file next to each archive is in `sha256sum` format and feeds the
`downloads` map of the catalog release, where it serves as a download
integrity check:

```json
{
  "downloads": {
    "linux-amd64": {
      "url": "<release asset base url>/com.nginxui.dns01-1.0.0-linux-amd64.tar.gz",
      "sha256": "<digest from the .sha256 file>"
    }
  }
}
```

NGINX UI picks the package of the platform it runs on; cluster sync fetches
the package of each child node's platform when that node cannot reach the
catalog itself. For an offline node, `nginx-ui plugin fetch com.nginxui.dns01
--platform <goos>-<goarch>` (or `--platform all`) downloads the packages to
carry over, and dropping them into the node's `plugins/packages/` directory
installs the one matching that node.

## Releasing

Set the version in `cmd/manifest`, regenerate `plugin.json`, then push a tag
`v<version>` that matches `plugin.json`. `.github/workflows/release.yml`
runs the tests while it compiles every platform in a job of its own, then
rebuilds the webapp, packages the executables with `build.sh --prebuilt`,
signs the packages with the key kept in the `release` environment and
publishes them as a GitHub Release.
The notes list the features and fixes since the previous tag, generated from
the commit messages by git-cliff (`cliff.toml`). The catalog polls this
repository's releases and opens a pull request for the new version on its own.

## Development

```bash
go run ./cmd/lego_config          # refresh catalog/data from the latest lego release
(cd webapp && bun install && bun run build)  # optional: build the webapp bundle first
go run ./cmd/manifest             # regenerate plugin.json
go run ./cmd/manifest -report     # form texts to review, translation coverage
go test -race -count=1 ./...      # run the tests
./build.sh --host-only            # build and package the current platform only
./build.sh                        # cross compile, one package per platform
./build.sh --prebuilt DIR         # package the executables in DIR instead
```

The plugin depends on the
[plugin-sdk-go](https://github.com/nginxui/plugin-sdk-go) module and the
webapp on `@nginxui/plugin-sdk` from npm
([plugin-sdk-web](https://github.com/nginxui/plugin-sdk-web)). Until they are
published, and to work against local checkouts, point at the checkouts next to
this repository; `go.work` is ignored by git and `bun link` leaves
`package.json` as it is:

```bash
go work init . ../plugin-sdk-go
go work edit -replace=github.com/nginxui/plugin-sdk-go@v0.1.0=../plugin-sdk-go
(cd ../plugin-sdk-web && bun install && bun run build && bun link)
(cd webapp && bun link @nginxui/plugin-sdk)
```

## Support

Report problems at
<https://github.com/0xJacky/nginx-ui/issues>. Include the provider code, the
NGINX UI version and the plugin log lines from stderr. Never paste credential
values into an issue.

## License

AGPL-3.0. See [LICENSE](LICENSE).
