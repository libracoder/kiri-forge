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

Forge is a library, not a daemon. Kiri embeds it in its engine, and it is
built to be embedded wherever builds run, CI included.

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

Running a step, storing layers and pulling base images are left to the
program that uses the library, through three plug-in points (`ports`). Kiri
implements them on its own engine; the tests here use a small local
implementation.

The Dockerfile rules follow BuildKit (v0.33.1), so that a build gives the
same result as `docker build` does, byte for byte where it can.

## Use

Kiri depends on it at a tagged release:

```toml
kiri-forge = { git = "https://github.com/libracoder/kiri-forge", tag = "v0.1.0" }
```

It builds on Linux and macOS (it uses Unix file calls).

## Command line

`kiri-forge check [-f FILE] [CONTEXT]` parses a Dockerfile and runs the lint
rules, printing what `docker buildx build --check` prints (`-f -` reads stdin;
`--format json` prints a JSON list instead). It exits 0 when nothing is found,
1 when there are warnings or an error in the Dockerfile, and 2 when the file
cannot be read, is over the size limit or the arguments are wrong. Building
comes in later phases.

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
