# Stale receipts that survive a move on one machine

Serdar, this is the write-up with the runs. The order you agreed to is Steps 1 and 2 below: record a cwd read as the string the program saw, then move `PWD` and `TMPDIR`. Steps 3 to 5 are the rest of what a move misses on. The short version:

1. **There is a wrong hit to close first.** A test that reads its working directory is recorded relative to a root, not as the string it saw. `PWD` in the compiler environment is what stops that receipt hitting in another checkout today. With `PWD` unset I got the hit: the test passes in `a`, hits in a copy `b`, and fails when it is run there.
2. **After that, `PWD` and `TMPDIR` can be locators.**
3. **argv stays as it is.** The test is handed the scratch path, so the fix is a scratch base that does not follow the cache.
4. **The checkout's path and the library's path are in the call path** three ways: the `file = __FILE__` defaults of `raise` and the assertions, cast locations, and the keys of file-private elements. With only the toolchain at another path, every test misses.
5. **Not in reach: another runner image.** That is the toolchain digest, and relative paths do not touch it.

The rule under all of it: a location can be keyed relative to a root only where the program cannot see the absolute string. Where it can, the string stays in the key or becomes an observation of what the program saw.

## The runs

Three scripts in this directory, each with the output of its run beside it:

| Script | Argument | Sequences | Output |
|---|---|---|---|
| `receipts_probe.sh` | absolute path of an `iyi` binary | s1 to s4 | `receipts_probe.out` |
| `receipts_probe2.sh` | absolute path of an `iyi` binary | s5 to s7 | `receipts_probe2.out` |
| `receipts_probe3.sh` | a checkout with a built `.build/iyi` | s8 and s9 | `receipts_probe3.out` |

```sh
make iyi
bash receipts-move/receipts_probe.sh  "$PWD/.build/iyi"
bash receipts-move/receipts_probe2.sh "$PWD/.build/iyi"
bash receipts-move/receipts_probe3.sh "$PWD"
```

- Each script writes only under a new directory in `/tmp` and prints that path. It leaves the directory there, with every run's JSON and the element dumps in it.
- They need `bash` and `python3`. The three take about three minutes together on my Mac.
- The outputs here are from 2026-12-02, on macOS arm64, with the compiler built at master 503a893d5d. I ran the same scripts on 556fa08074 on 30 November. With digests, paths and times taken out, the two sets of output are the same line for line.
- I ran them on macOS only.

File and line references below are at master 503a893d5d. train2 at bf0f72a352 moves the ones in `toolchain.cr` down by 11 lines and changes none of the code cited.

## What a move misses on today

Each row moves one thing and keeps one cache, one TMPDIR and one toolchain. The tests are one or two lines each.

| What moved | Run | What the run showed | Where it enters |
|---|---|---|---|
| The test's directory (copied), `PWD` set | s2 | all 3 miss: `compiler environment changed` | `Dir.current` returns `PWD` (`src/crystal/system/unix/dir.cr:59-67`), a value-class read (`compiler_env.cr:14-25`, `:42-46`) |
| The test's directory, `PWD` unset in both runs | s1, s6, s7 | a test with a `raise`, an `assert` or a `__FILE__` of its own misses: `call path`. A test with none hits, and so does one that reads its cwd and fails there | for the `raise` test the one element that differs is `main`, which holds the call and its expanded default (`call_path.cr:1262-1287`); the cwd read is `trace.cr:456-467` |
| TMPDIR | s3 | all 3 miss: `compiler environment changed` | the check reads it for a scratch root (`roots.cr:56`, from `check.cr:106`) before the fingerprint is taken (`check.cr:136`) |
| The cache (copied to another path) | s4 | all 3 miss: `profile changed`, builds equal | the scratch path is under the store and is the test's argv (`runner.cr:542-544`, `:596`; `receipt.cr:118-121`) |
| The run's directory, when it is above the test's root | s5 | miss: `profile changed`, build equal | a cwd under no root is `abs:<path>` (`roots.cr:125`) |
| The toolchain (the same bytes, cloned to another path) | s8, s9 | all 3 miss: `call path`, naming ten library files | see below |

For the last row the smallest test has 1,901 elements. 77 differ by digest (69 defs, 7 funs and `main`). 5 more have the prelude's absolute path in their key: three instances of `__iyi_say`, `__iyi_native_library_site?`, and the file's own `type` element. Keys are hashed (`call_path.cr:441-452`).

A side note from the same runs: when a test's own top-level code moves, the reason reads `call path (std/env.iyi)`. The element that differs is `main`, and its row carries `std/env.iyi:416` as its file.

## The wrong hit

`Program.cwd` is observed as a `cwd` record, and the record keeps the root and the path under it (`trace.cr:456-467`, replayed at `:658-677`). In a copy of the directory the root moves with it and the record still matches. This is s1 in `receipts_probe.out`.

- The test, recorded in `…/a`: `cwd = Program.cwd || ""`, then `exit(cwd.ends_with?("/a") ? 0 : 1)`. It passes.
- Copied to `…/b` and run against the same cache and TMPDIR, `PWD` unset in both runs: `cached: true`, `status: pass`.
- Run in `b` without receipts: `status: fail`, exit 1.
- With `PWD` set the copy misses with `compiler environment changed` (s2). So today it takes an unset `PWD` and a test with no `raise` or assertion of its own.

Windows reads no `PWD` (`src/crystal/system/win32/dir.cr:118-120`), so by the code the hit needs nothing unusual there. I have not run it on Windows.

## Steps

Step 2 needs Step 1. The others stand alone.

**Step 1. A cwd read is recorded as the string the program saw.** A new observed kind that keeps the root position and the real path, compares the strings on replay, and is dropped on export the way `abs` is (`snapshot.cr:207-212`). It only tightens: such a test still hits in place and misses anywhere else. The control is the test above. It must miss in `b`, and today it hits.

**Step 2. `PWD`, `TMPDIR`, `TEMP` and `TMP` become locators.** What keeps that sound:

- A value a macro bakes into the program reaches the key as code, whatever the variable's class. Row 35 already holds it: a reached macro `env` change is `miss: call path` (`stale_tests.sh:1115-1118`).
- The program's own reads are in the trace. `env_get` keeps the value, and a TMPDIR read is recorded as `scratch` (`observe.iyi:586-592`), which argv pins.
- The compiler's own reads place its temporary files and spell its cwd. Neither reaches the program except as a source position, which the call path keys.
- The program's cwd read is Step 1.

**Step 3. The scratch path stops following the cache.** argv stays verbatim in the profile, so a hit still means the program saw the same string. The scratch base becomes a setting whose default is where it is now, and CI sets it. A relative argv in the key is not an option: the test is still handed the absolute path, and `argv_test` in the process-profile step (`stale_tests.sh:1268-1296`) would hit in `cache-b`, where it fails.

**Step 4. Positions the program cannot compute on are keyed by root.**

- The `file = __FILE__` defaults of `raise` (`prelude.iyi:12400`), `assert` (`:12530`) and the `testing.iyi` assertions. By my reading `raise` uses `file` only for the panic line on stderr (`prelude.iyi:12436-12439`), and a task that catches a panic gets the message (`:12510`). That should be a rule the compiler holds and not a reading: a marked parameter that can only be passed on to another marked parameter. An explicit `__FILE__`, and a user def with that default, stay absolute.
- The keys of file-private elements, spelled `root:path` the way the dump's `mapped` column already spells them.
- Pointer casts stop keying a location. The hasher keys every cast between two different types (`call_path.cr:1289-1305`), and codegen gives a pointer cast no failure path (`codegen.cr:1996-2008`).
- Cast-failure locations are the hard part. The location is in the message (`concurrency.iyi:9183-9184`), so a program can read it. Either the message loses it, or CI keeps the library at one path.

**Step 5. CI.** Run the samples from `samples/iyi`, so the profile's cwd is under the test's root. After Steps 1 to 4, `stale-darwin` and `stale-darwin-fresh` can drop the clone and the run-scoped TMPDIR. What is left of the run's directory is the scratch base. The pinned PATH stays: the runners' PATHs differ in content, and PATH picks the linker.

Every receipt misses once at Steps 2 and 4, and at Step 3 wherever the base is set, because the build or the profile changes. That needs no format bump.

## What stays tied to the machine

- The toolchain digest: the linker's path, version line and sha256, and the LLVM library's path and sha256 when it is shared (`toolchain.cr:156-185`).
- The link fingerprint: PATH and the other child-environment values.
- The profile's argv, and a cwd under no root.
- Anything the program read as a string: `abs` paths, environment values and, after Step 1, its cwd.
- An explicit `__FILE__` or `__DIR__`.
- The fast record. Build-input keys are absolute, so a moved checkout costs one compiler check per test (`check_reason: the working directory changed`) and never a miss.

Carrying a receipt to another runner image is a different problem: showing that two toolchains emit the same program. The Windows audit's misses across two windows-2025 images fit that, but the component that differed was never printed, so they do not show it. Once the audit names the component, that question has an answer.

## Yours to choose

- **Step 1's shape.** A new observed kind, so the test still hits in place. Or mark the read as host state: no new trace code, and such a test is never cached.
- **Closing the hit at once.** A `FORMAT_VERSION` bump (`receipt.cr:8`) with Step 1 retires the old receipts, and every exported snapshot is refused until master republishes (`snapshot.cr:345-349`). Without the bump, Step 2 retires them.
- **The scratch base.** A setting with today's default, or a per-user default outside `IYI_CACHE_DIR`.
- **Cast locations.** Take the location out of the cast-failure message, or keep one library path in CI and stop Step 4 before it.

## Not shown

- Nothing here is built. The steps come from reading the code and from the runs above.
- Windows and Linux are not run.
- Of the 77 elements that differ when the toolchain moves, I traced `main` only. By their source 47 hold a `raise`, an assertion or a cast. Of the other 29, 8 are defs that pass a block to `String.new` or `Array.new`, and 21 are runtime internals whose rows carry no mapped file. Step 4 is done when a dump shows that count at zero.
