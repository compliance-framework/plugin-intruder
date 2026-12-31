# Intruder API emulator

A small server that answers the calls this plugin makes to the Intruder API, from made-up targets and issues. It is meant for
testing the plugin without an Intruder account or a real token.

It is written with the kit of the CCF plugin harness
([ccf-plugin-harness](https://github.com/compliance-framework/ccf-plugin-harness)), at the version in `go.mod`. It is a Go
module of its own, so the plugin's build and tests do not include it.

## Running and checking it

At the root of the repo:

```shell
make emulator-run          # start it on a port of this machine
make emulator-conformance  # check its answers against the description of the API
make integration-test      # run the plugin against it
```

The CI job `ci / emulator` runs all of this. `ci / policies` runs the plugin and this emulator with the scenarios of
[plugin-intruder-policies](https://github.com/compliance-framework/plugin-intruder-policies). To do the same with a checkout of
that repo beside this one:

```shell
go -C emulator tool harness policy test --repo "$PWD/../plugin-intruder-policies" --plugin "$PWD"
```

## The description of the API

Intruder publishes a reference on web pages, and no specification with a version or a licence. So `spec/rest.json` was written
for this plugin from [the reference](https://developers.intruder.io/reference) and the guides beside it, as they were on
2026-12-31. It is not a publication of Intruder. It is under
AGPL-3.0, as this repo is: see `spec/NOTICE`. It has the four lists that the plugin reads, and only the filters that the
plugin uses or could need next: `snoozed` on the occurrences is one that it does not send today. A call with another filter fails
the tests, although Intruder may have it. Add it to the description and to the handler then.

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation |
| `harness.yaml` | Addresses, the form of errors, the pages, and which objects the emulator stores |
| `scenarios/` | The data and faults that the emulator can start with. The others extend `baseline.yaml` |
| `conformance/` | Checks of the answers, with the calls that the plugin makes |
| `scope.json`, `spec/`, `spec.lock` | **Generated, do not edit.** The operations to cover, the description of the API with its licence, and checksums |
| `../integration/` | Tests that run the built plugin against the emulator |
| `../e2e/` | The plugin's configuration for the harness, and `check.sh collect OUT`, which says whether the plugin reads every list to its end |

## Scenarios

| Scenario | What it plays |
|---|---|
| `baseline` | `www.example.com` has only what was fixed or snoozed, `app.example.com` has an issue, and two targets are not live |
| `many` | Every list has more than one page |
| `odd-address` | The address of a target has characters that mean something in a query |
| `occurrences-fail` | The occurrences of one issue are refused |
| `issues-fail`, `fixed-fail` | The issues, or what was fixed, are refused for one target |
| `token-revoked`, `rate-limited`, `server-error` | The token is refused, there were too many calls, or Intruder fails |

## Known differences from Intruder

- **The status 400.** It is not in the description. Its errors have another form than all others, and the harness has one form
  for a specification.
- **429.** It comes without the header `Retry-After` that Intruder documents.
- **403 and 429** are in Intruder's guide on response codes, and not on the reference pages of the four lists. The emulator
  gives them the form of the other errors.
- **Filters together.** With `target_addresses` and `snoozed` the emulator lists an issue when one and the same occurrence fits
  both. Intruder does not say so.
- **`target_addresses` of what was fixed** is compared with `affected_host`. Intruder does not say with which field.
- **The size of a page** has no upper limit. Intruder asks for 100 or less, and does not say what happens above that.
