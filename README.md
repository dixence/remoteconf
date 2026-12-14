# remoteconf

Typed configuration that programs read straight from an S3 bucket, written by several teams at once.

Access rules, rate limits and feature switches are settings a program should pick up without a redeploy. They often end up as JSON files on a bucket that every service polls. remoteconf keeps the bucket and takes over what tends to break there. A [KCL](https://www.kcl-lang.io) schema types the configuration, each team writes only the part it owns, and a reader switches to a new configuration once it has read all of it and checked it. Readers run on servers, in browsers and in mobile apps, from the same Rust code.

There is no server to run. The bucket is the only infrastructure, and any S3 store with versioning and conditional writes will do.

remoteconf is at 0.0.1: the storage format and the API may still change.

## Why

Most teams pick one of these today:

| Option | What you run | Where it falls short |
|---|---|---|
| JSON files on a bucket | Nothing | Each service writes its own client, polling and checks. A change across several files can be read half old, half new. |
| Kubernetes ConfigMaps | A cluster | Readers outside the cluster, a browser among them, cannot follow them. Values are strings no schema checks. |
| etcd or Consul | A cluster of their own | No schema checks the values, and every reader needs a way into the cluster. |
| Unleash or Flagsmith, self-hosted | Their server and its PostgreSQL | Built around feature flags, not a configuration of your own types. |
| LaunchDarkly, ConfigCat, Firebase Remote Config | Nothing, they host it | Your configuration lives with a vendor, as their flags or key-value parameters. |
| AWS AppConfig | Nothing, on AWS only | Tied to one cloud; readers go through AWS credentials or its agent. |

remoteconf sits next to the first row: it keeps the bucket and fixes what goes wrong with it. A bucket of files fails in a few known ways. A change that spans several files is written one object at a time, so a reader that lists the bucket halfway through runs part of the old configuration with part of the new one. A file in a shape the running readers do not expect takes all of them down at the same moment. Two teams that edit the same file overwrite each other.

What remoteconf guarantees instead:

- The configuration is split into parts, and each part has one writer, so two teams never write the same value.
- Before its first write, a writer validates its parts and runs the schema's checks on the whole configuration as readers will see it. A part that fails is never stored.
- A reader only runs a configuration it read whole and validated: from the bucket, from its local copy, or from a seed shipped with the program. A part that does not validate is read from an earlier version the bucket kept. With nothing valid to run, the reader fails at start instead of running on defaults nobody declared.
- When the store is unreachable, a reader keeps the configuration it last confirmed, for as long as its program allows.

remoteconf does no per-user targeting or percentage rollouts. If that is what you need, a feature flag service is the better tool.

## Example

The smallest schema is plain KCL types:

```kcl
# schema/main.k
schema Limits:
    region: str
    requests_per_minute: int

schema Config:
    limits: Limits
    features: {str:bool}
```

The values, as JSON:

```json
{
  "limits": {
    "region": "eu",
    "requests_per_minute": 600
  },
  "features": {
    "new-checkout": true
  }
}
```

The `remoteconf` command pushes the schema once, then applies the values. The store's credentials come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.

```sh
export REMOTECONF_LOCATION=s3://acme-config/prod
export REMOTECONF_ENDPOINT=https://s3.example.com
export REMOTECONF_REGION=eu-central-1

remoteconf schema-push --kcl schema
remoteconf apply --writer default --kcl schema --config config.json --lease-ttl 120s
# plan (2 writes)
#     1 narrow prod/conf/features/new-checkout.json  create
#     2 widen  prod/conf/limits.json  create
# applied 2 writes
```

A value of the wrong type stops before anything is written:

```
remoteconf: limits.json.requests_per_minute: expected an integer
```

In a browser, the reader is an ES module over WebAssembly:

```js
import init, { RemoteConf } from "remoteconf";

await init();
const conf = await RemoteConf.open(
  "s3://acme-config/prod",
  "https://s3.example.com",
  "eu-central-1",
  30_000, // list the bucket every 30 s
  null,   // no staleness bound
  60_000, // back off up to a minute when the store answers 503
);
const config = JSON.parse(conf.get());
// {"features":{"new-checkout":true},"limits":{"region":"eu","requests_per_minute":600}}
```

A browser holds no key, so it reads anonymously: the bucket's policy allows anonymous reads of `conf/` and `blobs/` under the location, and its CORS rules allow the page's origin. Secrets in a configuration stay sealed with [age](https://age-encryption.org); only a reader holding an identity opens them.

The Rust reader takes the same options and also keeps a local copy, reports what it runs, and lets the program refuse a configuration. Its API is on [docs.rs](https://docs.rs/remoteconf).

## Several teams, one configuration

Access rules are where a bucket of files hurts most. Say the platform team owns the list of teams and the security team owns who may do what. With two files, a reader can pick up a grant before the team it names, and a change that revokes one grant and adds another can land in either order. For a moment, readers may allow both.

In remoteconf each team is a writer of its own mounts, and the schema says which way each field moves access:

```kcl
# schema/main.k
schema Team:
    @info(polarity="widen")
    members: [str]

schema Grant:
    @info(polarity="widen", ref="teams")
    teams: [str]
    @info(polarity="widen")
    actions: [str]

    check:
        all a in actions { a in ["read", "write"] }, "an action is read or write"

@info(budgets="platform=200,security=100")
schema Config:
    @info(polarity="widen", writer="platform")
    teams: {str:Team}
    @info(polarity="widen", writer="security")
    grants: {str:Grant}
```

- `writer` gives each mount its owner. The command refuses a part written by anyone else.
- `polarity="widen"` says that adding to the field grants more. A writer uses it to order its writes.
- `ref="teams"` ties a grant to entries of `teams`, so adding a member to a team counts as widening every grant that names it.
- `budgets` splits the keys a configuration may hold between its writers, since one listing page of the bucket must hold all of them.
- `check` runs on the whole configuration, both teams' parts together, before anything is written.

The platform team applies its teams, and the security team its grants, each from its own repository or CI job:

```sh
remoteconf apply --writer platform --kcl schema --config teams.json --lease-ttl 120s
remoteconf apply --writer security --kcl schema --config grants.json --lease-ttl 120s
```

Later the security team takes write access from support and gives it read access instead. The plan revokes first:

```sh
remoteconf plan --writer security --kcl schema --config grants.json --lease-ttl 120s
# plan (2 writes)
#     1 narrow prod/conf/grants/support-writes-invoices.json  delete
#     2 widen  prod/conf/grants/support-reads-invoices.json  create
```

Every moment between two writes allows no more than the old configuration, or no more than the new one. A reviewer can approve this exact plan: `plan --json` prints its digest, and `apply --expect <digest>` refuses to apply anything else.

## How it works

The configuration lives under one prefix of a bucket. Each part is one object under `conf/`, and a reader reads one listing of `conf/` and fetches each object on the condition that its ETag is the one the listing named. If a writer changed something in between, a fetch fails and the reader lists again, so what it builds is always one state the store held. It builds the new configuration beside the one it runs and swaps in one step: the program never sees half a change.

A reader learns of changes by listing again at the interval its program sets. On a store that can hold a listing open until it changes, it is told instead, and a lost connection loses nothing since the next listing answers.

Writers never coordinate with each other, since no two own the same part. A writer holds a lease in the bucket while it applies, so two CI jobs of the same writer never interleave, and it writes one object at a time with a conditional write on the ETag it read; when a condition fails, it plans again. The schema itself is stored beside the configuration, and a new one is accepted only when every stored part validates under it.

A mount with thousands of entries would cost a reader thousands of requests as one object per entry, and a rewrite of everything on every change as one object. remoteconf stores it the way a log-structured merge tree does: a base of immutable packs, the entries written since, and a compaction that folds them in.

Inside a Kubernetes cluster, `remoteconf proxy` serves every reader from one listing per location and keeps the states it confirmed on its own volume, so a pod that starts while the store is down still starts. Readers can also acknowledge what they run, and `remoteconf status` reports which ones lag behind.

## Install

| What | Where | Install |
|---|---|---|
| The Rust library, reader and writer | [crates.io](https://crates.io/crates/remoteconf) | `cargo add remoteconf` |
| The `remoteconf` command: writer, schemas, proxy | crates.io | `cargo install remoteconf --features cli` |
| The browser reader | [npm](https://www.npmjs.com/package/remoteconf) | `npm install remoteconf` |
| Python, offline seed reader | [PyPI](https://pypi.org/project/remoteconf/) | `pip install remoteconf` |

Python reads a complete, non-secret seed produced by `remoteconf seed`. Supply a trusted file.
The checksum detects corruption but does not authenticate its author. Each call returns a snapshot
and performs no network requests. Pass `max_age_ms=None` to accept any age.

```python
from pathlib import Path
import remoteconf

config = remoteconf.load_seed(Path("seed.json").read_bytes(), max_age_ms=3600000)
```

The command evaluates KCL with the `kcl` release it pins, which it downloads into the user's cache on first use and checks against its published sha256. On Windows or musl Linux, or where the download cannot run, `REMOTECONF_KCL` names a `kcl` binary of that release.

The bucket needs versioning, and a lifecycle rule that keeps at least as many noncurrent versions of `conf/` as the schema reads back: 5 unless the schema's `noncurrent_versions` says otherwise. A writer checks this before it writes, and `remoteconf probe` checks the store's conditional writes, versions and lifecycle on their own.

## Development

- `cargo test` runs the unit and integration tests on an in-memory store.
- `cargo build --features cli` builds the command; `--features wasm` with `--target wasm32-unknown-unknown` builds the browser reader.
- `tests/e2e/s3.sh start` starts RustFS in Docker and prints the environment the `*_e2e` tests read; without it they skip.

Pushes to `main` build and check the packages. Only a matching `vX.Y.Z` tag can run the
publication jobs in the `release` environment (`.github/workflows/release.yml`).

## License

[MPL-2.0](LICENSE)
