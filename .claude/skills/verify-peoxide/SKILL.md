---
name: verify-peoxide
description: Prove a peoxide behaviour in the real installed package. Builds the wheel from a checkout, installs it in an isolated environment, reads PE files through the public Python API next to pefile, and saves transcripts. Use after changing peoxide-core or peoxide-py, before claiming that a peoxide change works, or to reproduce a reported parsing bug.
---

peoxide is a Python library: `import peoxide; peoxide.PE(path)`. There is no CLI, server or UI, and the Rust crate `peoxide-core` is not published. So a user's path is the installed wheel, and every proof goes through it.

This skill proves behaviour from the user's side. It does not replace `cargo test`, `pytest` or `scripts/parity_sweep.py`.

Run every command from the main checkout's root. `verify.py` needs `git`, `uv` and `cargo` on `PATH`, and its first launch needs the network for crates and pefile.

```sh
V=.claude/skills/verify-peoxide/verify.py
```

## Launch

```sh
python $V launch --run my-change
python $V launch --run my-change --repo ../peoxide-wt    # another checkout or worktree
```

Builds a release wheel, creates a Python 3.13 environment, and installs the wheel and `pefile==2024.8.26` (the version `CI.yml` pins). It takes about a minute from cold. It is ready when the last line is `READY`.

Everything goes in `<temp>/peoxide-verify/<run>`, with its own cargo target folder. Runs with different ids can work side by side. A run id that already exists is refused.

Launch again after every source change: clean up, then launch, or use a new id.

## Doctor

```sh
python $V doctor --run my-change
```

Read-only. Checks that the sources still match the build, that `peoxide` imports from this run's environment, and that it parses `sample64.dll`. Prints `READY`, or `NOT READY:` with the reason and exit code 1. `drive` and `exec` run it first and stop if it fails.

A `warning:` line names fixtures deleted from the checkout. The wheel does not need them, but `cargo test` does not compile without `top_image_base.dll`, and `pytest` fails `test_fixtures_match_the_generator`. Report it. Do not restore the file or change the fixture unless you are asked.

## Drive

Pick the feature in [features/README.md](features/README.md), then:

```sh
python $V drive --run my-change imports-exports
```

Each drive in `drives/` is a short user script. It prints what it read under a `[sub-feature]` tag, compares it with pefile and with known values, and ends with `PASS`. An assertion that fails is exit code 1.

For behaviour that no drive covers, write a script in your scratch folder and run it with the same recording:

```sh
python $V exec --run my-change path/to/script.py [args]
```

The script gets the fixtures folder in the `PEOXIDE_FIXTURES` environment variable. Use only the public API in `peoxide.pyi`.

## Evidence

Each `drive` and `exec` writes `.claude/verify-evidence/<run>/<name>-<time>.txt` in the checkout that holds the `verify.py` you ran, even when `--repo` is a worktree. Run the main checkout's copy, because evidence saved inside a worktree is deleted with it. Transcripts contain local paths, so Git ignores the folder. Remove the paths before you share one. A transcript holds the command, commit, source hash, `git status`, exit code, script, stdout and stderr.

- Print the value that you read, not only `PASS`. The transcript has to show the behaviour.
- For a bug fix, run the same script on a run built from the base commit and on one built from the fix. Keep both transcripts.
- Compare with pefile where it has the feature. The README's "Differences from pefile" lists the intended differences. Another difference is a finding.
- Do not mock, and do not import from the repo.
- Report `NOT COVERED` lines as not verified.

## Cleanup

```sh
python $V cleanup --run my-change
```

Deletes only that run's folder. The transcripts stay. Nothing keeps running after a command ends, so there is no process to stop. A failed launch leaves its folder: clean it up too.
