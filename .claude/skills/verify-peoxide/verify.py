"""Build peoxide the way a user installs it, then drive it and keep the transcripts.

    python verify.py launch  --run ID [--repo PATH]
    python verify.py doctor  --run ID
    python verify.py drive   --run ID FEATURE        (a file name in drives/, without .py)
    python verify.py exec    --run ID SCRIPT [ARGS]  (your own script, same recording)
    python verify.py cleanup --run ID

Standard library only. Needs `uv` and `cargo` on PATH.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SKILL = Path(__file__).resolve().parent
HOME_CHECKOUT = SKILL.parents[2]
# Kept beside the skill, not in --repo, so removing a worktree does not remove the proof.
EVIDENCE = HOME_CHECKOUT / ".claude" / "verify-evidence"
RUNS = Path(tempfile.gettempdir()) / "peoxide-verify"
STATE = "verify-run.json"
PYTHON_VERSION = "3.13"
PEFILE = "pefile==2024.8.26"  # the version CI.yml pins
SOURCES = ["Cargo.toml", "Cargo.lock", "pyproject.toml", "peoxide-core", "peoxide-py"]


def run_dir(run_id):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", run_id):
        sys.exit(f"bad run id {run_id!r}: use letters, digits, '.', '_' and '-'")
    return RUNS / run_id


def git(repo, *args):
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return done.stdout.strip()


def source_hash(repo):
    """Hash of everything compiled into the wheel, so a stale build is detectable."""
    digest = hashlib.sha256()
    for root in SOURCES:
        path = repo / root
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
        for file in files:
            digest.update(file.relative_to(repo).as_posix().encode() + b"\0" + file.read_bytes())
    return digest.hexdigest()


def load(run_id):
    path = run_dir(run_id) / STATE
    if not path.exists():
        sys.exit(f"run {run_id!r} is not launched (no {path})")
    return json.loads(path.read_text(encoding="utf-8"))


def venv_python(run):
    return run / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def launch(args):
    run, repo = run_dir(args.run), Path(args.repo).resolve()
    if run.exists():
        sys.exit(f"{run} already exists: clean it up or pick another --run")
    run.mkdir(parents=True)
    state = {"run": args.run, "repo": str(repo), "commit": git(repo, "rev-parse", "HEAD")}
    # Written before the build, so cleanup also works after a failed launch.
    (run / STATE).write_text(json.dumps(state), encoding="utf-8")
    before = source_hash(repo)
    env = {**os.environ, "CARGO_TARGET_DIR": str(run / "target")}
    # `uv build`, not `uv pip install <repo>`: uv may reuse a cached wheel after a .rs edit.
    subprocess.run(["uv", "build", "--wheel", "--python", PYTHON_VERSION, "--out-dir", str(run / "dist"), str(repo)],
                   env=env, check=True)
    wheel = next((run / "dist").glob("peoxide-*.whl"))
    subprocess.run(["uv", "venv", "--python", PYTHON_VERSION, str(run / "venv")], check=True)
    subprocess.run(["uv", "pip", "install", "--python", str(venv_python(run)), str(wheel), PEFILE], check=True)
    state |= {"source": before, "wheel": wheel.name}
    (run / STATE).write_text(json.dumps(state), encoding="utf-8")
    return doctor(args)


def doctor(args):
    run, state = run_dir(args.run), load(args.run)
    repo = Path(state["repo"])
    problems = []
    if "source" not in state:
        problems.append("launch did not finish: clean up and launch again")
    elif not repo.exists():
        problems.append(f"{repo} is gone")
    else:
        if source_hash(repo) != state["source"]:
            problems.append("STALE: the sources changed after this build. Clean up and launch again")
        probe = ("import peoxide, pefile, sys; pe = peoxide.PE(sys.argv[1]); "
                 "print(peoxide.__file__); assert pe.is_dll()")
        done = subprocess.run([str(venv_python(run)), "-I", "-c", probe, str(repo / "tests/fixtures/sample64.dll")],
                              cwd=run, capture_output=True, text=True)
        loaded = done.stdout.strip()
        if done.returncode:
            problems.append("the installed module does not work:\n" + done.stderr)
        elif not Path(loaded).resolve().is_relative_to((run / "venv").resolve()):
            problems.append(f"imported peoxide from outside this run: {loaded}")
        missing = git(repo, "ls-files", "--deleted", "tests/fixtures").splitlines()
        for name in missing:
            print(f"warning: {name} is deleted from the checkout; `cargo test` cannot compile without it")
    print(f"run {args.run}: {state.get('wheel', 'no wheel')} from {repo} at {state['commit'][:10]}")
    for problem in problems:
        print(f"NOT READY: {problem}")
    if not problems:
        print("READY")
    return 1 if problems else 0


def record(args, name, script, extra):
    if doctor(args):
        return 1
    run, state = run_dir(args.run), load(args.run)
    env = {**os.environ, "PEOXIDE_FIXTURES": str(Path(state["repo"]) / "tests" / "fixtures")}
    command = [str(venv_python(run)), "-I", "-X", "utf8", str(script), *extra]
    done = subprocess.run(command, cwd=run, env=env, capture_output=True, text=True, encoding="utf-8")
    dirty = git(state["repo"], "status", "--short") or "clean"
    out = EVIDENCE / args.run
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    path.write_text(
        f"command: {subprocess.list2cmdline(command)}\ncommit: {state['commit']}\nsources: {state['source']}\n"
        f"worktree:\n{dirty}\nexit code: {done.returncode}\n\n--- script ---\n{script.read_text(encoding='utf-8')}\n"
        f"--- stdout ---\n{done.stdout}\n--- stderr ---\n{done.stderr}",
        encoding="utf-8",
    )
    print(done.stdout + done.stderr)
    print(f"exit code {done.returncode}, evidence: {path}")
    return done.returncode


def drive(args):
    script = SKILL / "drives" / f"{args.feature}.py"
    if not script.exists():
        sys.exit(f"no such feature; pick one of {sorted(p.stem for p in (SKILL / 'drives').glob('*.py'))}")
    return record(args, args.feature, script, [])


def execute(args):
    script = Path(args.script).resolve()
    return record(args, script.stem, script, args.args)


def cleanup(args):
    load(args.run)  # refuses a folder that this script did not create
    shutil.rmtree(run_dir(args.run))
    print(f"removed {run_dir(args.run)}; evidence stays in {EVIDENCE / args.run}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    for name, function in [("launch", launch), ("doctor", doctor), ("drive", drive), ("exec", execute),
                           ("cleanup", cleanup)]:
        command = commands.add_parser(name)
        command.set_defaults(function=function)
        command.add_argument("--run", required=True)
        if name == "launch":
            command.add_argument("--repo", default=str(HOME_CHECKOUT))
        if name == "drive":
            command.add_argument("feature")
        if name == "exec":
            command.add_argument("script")
            command.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    return args.function(args)


if __name__ == "__main__":
    sys.exit(main())
