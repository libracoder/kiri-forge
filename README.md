# Kiri Forge

One build engine for everything Kiri runs.

You give Forge a recipe, and it gives back something to run. Today it reads
Dockerfiles and gives back OCI images. WebAssembly comes next, and Kirifiles
after that. `kiri build` stays the command you type; Forge is the engine
behind it.

## How it works

- **Every recipe becomes a graph of small steps.** A Dockerfile's stages and
  instructions are planned into steps, each with the image config and history
  it produces.
- **Each step is cached by exactly what it reads.** Its key is the step
  itself, its parent and the content of the files it takes in, so a step
  whose inputs have not changed comes straight from the cache, and one that
  has changed is never reused by mistake.
- **Steps run in parallel where the graph allows.** Stages that do not
  depend on each other build at the same time.
- **Planning happens in a sealed process with fixed budgets.** The recipe is
  read and planned in a child process with no files, no network and limits
  on memory, stack and time. A hostile recipe can only fail its own build;
  the program that runs Forge goes on.

Forge ships as a standalone executable (`kiri-forge`) with its own release
lifecycle, and as a Rust library (`kiri_forge`) that can be embedded wherever
builds run:

- **`kiri-forge build`**: builds Dockerfiles directly as a complete standalone
  build engine with zero daemon required on Linux:
  - **Registry v2 client**: pulls base images and remote URL contexts over
    HTTPS (with `~/.docker/config.json` auth and `credHelpers`) and pushes
    built images directly with `--push` or `-o type=registry` (as well as
    `-o type=oci|tar|docker|local`).
  - **Linux container sandbox**: runs `RUN` instructions inside an isolated
    Linux namespace (`mount`, `PID`, `UTS`, `IPC`, optional `net`, and rootless
    `user` namespaces) with `overlayfs` and `pivot_root`, supporting both real
    root and unprivileged rootless execution. On macOS/Windows (or when `KIRI_SOCKET`,
    `DOCKER_HOST`, or a local Kiri/Docker socket is configured), `RUN` steps
    delegate to Kiri or Docker, and unsandboxed host execution is refused if
    no sandbox or engine is available.
  - **Cache export and import**: shares build cache across runs and CI with
    `--cache-from` and `--cache-to` (`type=registry`, `type=local`,
    `type=inline`).
  - **Multi-platform images**: builds and assembles multi-arch OCI Image
    Indexes (`--platform linux/amd64,linux/arm64`).
  - **Persistent local store**: keeps layers, step cache, refs, and mounts
    under `$KIRI_FORGE_STATE`, `/var/lib/kiri-forge`, `$XDG_DATA_HOME/kiri-forge`,
    or `~/.local/share/kiri-forge`.
- **`kiri-forge images|rmi|du|prune`**: inspect images, remove tags, check disk
  usage, and reclaim build cache in the standalone store.
- **`kiri-forge worker`**: persistent Unix-socket + `SCM_RIGHTS` build worker
  used by Kiri's engine (`kiri builder use forge` / `kiri builder update`), so
  Kiri and Kiri Forge release and update independently, like Docker and
  BuildKit.
- **`kiri_forge` library**: the parser, isolated planner, `.dockerignore`
  context walker, `COPY`/`ADD` engine, layer splicer, registry client, cache
  exporters, Linux sandbox, and `ports` traits.

## What it reads

| Recipe | Gives back | Status |
|---|---|---|
| Dockerfile | OCI image | Ships in Kiri (off by default; `kiri builder use forge`). Matches BuildKit v0.33.1's output on about 990 test cases. |
| WebAssembly | Wasm component / OCI artifact | Next |
| Kirifile | | Planned |

## What the library contains

The part of the engine that needs no container engine:

- **Parser**: reads a Dockerfile (directives, instructions, heredocs,
  variable expansion) and reports errors and lint warnings with their place
  in the file.
- **Planner**: turns the parsed stages into build steps, with the image
  config and history each step produces.
- **Build context**: walks the context folder, applies `.dockerignore`, and
  hashes what each step reads, so unchanged steps come from the cache.
- **COPY and ADD**: the file rules, including `--chown`, `--chmod`,
  `--exclude`, `--parents`, `--link`, archives unpacked by content, URLs and
  git sources.
- **Layers**: writes each step's changes as a layer and keeps the step cache.
- **Build driver**: runs the steps in order, in parallel where stages allow.
- **Registry, cache, and sandbox**: built-in OCI Registry v2 pull/push,
  local/inline/registry cache export, Linux namespace/`overlayfs`/`pivot_root`
  step runner, and persistent store GC (`du`/`prune`/`images`/`rmi`).

Running steps, storing layers, and pulling base images plug in through three
traits (`ports`). Kiri implements them on its own engine, and `kiri-forge` ships
with standalone Linux sandbox, `LocalStore`, and OCI registry implementations
for daemonless builds.

The Dockerfile rules follow BuildKit (v0.33.1), so that a build gives the
same result as `docker build` does, byte for byte where it can.

## Limitations

These are the places where Forge does not yet do what BuildKit does.

- **Other frontends.** Forge builds Dockerfiles with the built-in frontend
  only (`# syntax=docker/dockerfile:1`, up to `1.27.1`). A `# syntax=` line or
  `BUILDKIT_SYNTAX` build arg naming any other frontend image is not run, and
  neither are `docker buildx bake` files.
- **Cache backends.** `--cache-from` takes `type=local` and `type=registry`;
  `--cache-to` takes `type=local`, `type=inline` and `type=registry`. Others,
  such as `type=gha` and `type=s3`, are refused with
  `"unsupported --cache-from type"` or `"unsupported --cache-to type"`.
- **RUN for another CPU architecture.** Standalone `kiri-forge` builds
  multi-platform images with only `COPY`/`ADD` steps on any host. Foreign `RUN`
  steps need an enabled Linux `binfmt_misc` emulator with the `F` (`fix-binary`)
  flag, as `qemu-user-static` installs; Forge does not ship emulators.
- **RUN needs Linux.** On macOS, standalone `kiri-forge` cannot run `RUN`
  steps alone (they need Linux namespaces); inside Kiri the engine runs them.

The standalone store keeps unpacked layers under `<store>/unpacked` beside the
layer tars so `RUN` mounts are fast; this uses extra disk until
`kiri-forge prune`. Forge removes build-engine overhead, not the work inside a
step: a long compile or download in a cold `RUN` takes about as long as with
BuildKit.

## Use

Run `kiri-forge` directly:

```sh
kiri-forge version
kiri-forge build -t myreg.io/org/app:latest --push --platform linux/amd64,linux/arm64 .
kiri-forge build -t myapp:latest -o type=tar,dest=myapp.tar --cache-to type=inline .
kiri-forge images
kiri-forge du -v
kiri-forge prune -a -f
kiri-forge worker --socket /run/kiri/forge.sock --state /var/lib/kiri/build
```

Inside Kiri, check for and install newer `kiri-forge` releases independently of
Kiri updates:

```sh
kiri builder status
kiri builder check
kiri builder update
```

Or use `kiri-forge` as a Rust library at a tagged release:

```toml
kiri-forge = { git = "https://github.com/libracoder/kiri-forge", tag = "v0.1.0" }
```

It builds on Linux and macOS (it uses Unix file calls).

## Tests

```sh
cargo test
cargo clippy --all-targets
```

Some tests compare Forge with BuildKit through large recorded data (the
golden vectors). That data is kept in a separate repository that needs
access to fetch. Without it those tests print `SKIPPED: needs the builder
test data` and pass. With access, `scripts/fetch-test-data.sh` fetches the
commit named in `tests/test-data.pin` into `tests/data-cache/`; the
repository's address comes from `KIRI_TEST_DATA_URL` or from
`tests/test-data.local` (copy `tests/test-data.local.example`). The tests
look in `KIRI_TEST_DATA` first, then in `tests/data-cache/`.
`KIRI_TEST_DATA_REQUIRED=1` makes missing data a failure.

## Credits

Parts of the code are translations of BuildKit, moby/patternmatcher,
containerd and other projects, made so that a build gives the same result as
theirs. Every one is credited, with its licence, in NOTICE.

## Licence

Apache-2.0 (LICENSE).
