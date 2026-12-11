#!/usr/bin/env python3
"""Every public function that takes a given ephemeral private key exists only with the cargo feature
`test-vectors`: a reused ephemeral key voids the confidentiality of every message sealed with it (RFC 9180
section 4.1 requires a fresh one per setup), so no build that ships may reach one. This checks that:

- the source: every `pub fn` under src/ whose name contains `ephemeral`, or with a parameter named `e`,
  `sk_e` or containing `ephemeral`, is in EPHEMERAL and carries a `#[cfg(...)]` naming
  `feature = "test-vectors"`. A function found and not listed, a listed one not found, one without the
  gate, or 0 found is a failure
- the manifest: `test-vectors` is a feature, it is not in `default`, and no other feature names it
  (`test-vectors`, `dep:...` or `alice-crypto/test-vectors` in its list)
- the type system: a crate that depends on this one with its default features, with `std,ffi` (the
  native feature set of CI) and with `full` without default features, and calls each listed function,
  fails with E0425 naming it; the same calls compile when the dependent enables
  `alice-crypto/test-vectors` (the control)

A small crate is written under the target directory with a path dependency on this one and this
repository's Cargo.lock. Running fewer checks than listed (0 included) is a failure.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FEATURE = "test-vectors"
CRATE = "alice-crypto"

# every public function that takes a given ephemeral key: (file under src/, function) -> the fixture call
EPHEMERAL = {
    ("hpke.rs", "setup_base_sender_with_ephemeral"): (
        "let _ = alice_crypto::hpke::setup_base_sender_with_ephemeral(&[9; 32], b\"\", &[1; 32]);"
    ),
}

# fixture build -> (the alice-crypto features it enables, default features on); the control adds test-vectors
BUILDS = {
    "default": ([], True),
    "native": (["std", "ffi"], True),
    "full_no_default": (["full"], False),
}

CASES = {
    **{f"{build}_{i}": (build, i) for build in BUILDS for i in range(len(EPHEMERAL))},
    "control": (None, None),
}

CARGO_TOML = """[package]
name = "alice-crypto-test-vectors-fixture"
version = "0.0.0"
edition = "2021"
publish = false
license = "LicenseRef-Proprietary"

[lib]
path = "lib.rs"

[dependencies]
alice-crypto = {{ path = "{root}", default-features = false }}

[features]
{features}

[workspace]
"""

PUB_FN = re.compile(r"^(\s*)pub fn (\w+)\s*(?:<[^>]*>)?\s*\(")


def params(text: str, open_at: int) -> str:
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1 : i]
    raise ValueError("unbalanced parameter list")


def takes_ephemeral(name: str, plist: str) -> bool:
    if "ephemeral" in name:
        return True
    for param in re.split(r",(?![^<\[(]*[>\])])", plist):
        if ":" not in param:
            continue
        pname = param.split(":", 1)[0].strip().removeprefix("mut ").strip()
        if pname in ("e", "sk_e") or "ephemeral" in pname:
            return True
    return False


def gated(lines: list[str], index: int) -> bool:
    i = index - 1
    while i >= 0 and lines[i].strip().startswith(("#[", "///", "//")):
        line = lines[i].strip()
        if line.startswith("#[cfg") and f'feature = "{FEATURE}"' in line:
            return True
        i -= 1
    return False


def source_problems() -> tuple[int, list[str]]:
    found: dict[tuple[str, str], bool] = {}
    problems = []
    src = ROOT / "src"
    for path in sorted(src.rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)
        for index, line in enumerate(lines):
            m = PUB_FN.match(line)
            if not m or not takes_ephemeral(m.group(2), params(text, offsets[index] + m.end() - 1)):
                continue
            key = (path.relative_to(src).as_posix(), m.group(2))
            if key in found:
                problems.append(f"src/{key[0]}: `{key[1]}` defined twice")
            found[key] = gated(lines, index)
    for key, ok in sorted(found.items()):
        if key not in EPHEMERAL:
            problems.append(f"src/{key[0]}: `{key[1]}` takes an ephemeral key and is not in EPHEMERAL")
        elif not ok:
            problems.append(f"src/{key[0]}: `{key[1]}` has no #[cfg] naming `{FEATURE}`")
        else:
            print(f"ok   src/{key[0]}: `{key[1]}` (feature `{FEATURE}`)")
    for key in sorted(set(EPHEMERAL) - set(found)):
        problems.append(f"src/{key[0]}: `{key[1]}` is in EPHEMERAL and was not found")
    if not found:
        problems.append("no public function with an ephemeral key was found (the scan read nothing)")
    return len(found), problems


def manifest_problems() -> tuple[int, list[str]]:
    features = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8")).get("features", {})
    problems = []
    checks = 2
    if FEATURE not in features:
        problems.append(f"Cargo.toml has no feature `{FEATURE}`")
    if FEATURE in features.get("default", []):
        problems.append(f"`{FEATURE}` is in `default`")
    for name, enables in features.items():
        if name == FEATURE:
            continue
        checks += 1
        for item in enables:
            if item in (FEATURE, f"dep:{FEATURE}") or item.endswith(f"/{FEATURE}"):
                problems.append(f"feature `{name}` enables `{FEATURE}` ({item})")
    return checks, problems


def lib_rs() -> str:
    parts = ["#![allow(dead_code, unused_variables, unused_imports)]\n"]
    for i, call in enumerate(EPHEMERAL.values()):
        cfg = ", ".join(f'feature = "{build}_{i}"' for build in BUILDS)
        parts.append(f'#[cfg(any({cfg}, feature = "control"))]\nfn case_{i}() {{\n    {call}\n}}\n')
    return "\n".join(parts)


def write_fixture() -> Path:
    fixture = ROOT / "target" / "test-vectors-fixture"
    if fixture.exists():
        shutil.rmtree(fixture)
    fixture.mkdir(parents=True)
    lines = []
    for name, (build, _) in CASES.items():
        if build is None:
            enables = ["std", FEATURE]
        else:
            enables, default = BUILDS[build]
            enables = (["default"] if default else []) + enables
        deps = ", ".join(f'"{CRATE}/{f}"' for f in enables)
        lines.append(f"{name} = [{deps}]")
    (fixture / "Cargo.toml").write_text(
        CARGO_TOML.format(root=ROOT.as_posix(), features="\n".join(lines)), encoding="utf-8"
    )
    (fixture / "lib.rs").write_text(lib_rs(), encoding="utf-8")
    shutil.copy(ROOT / "Cargo.lock", fixture / "Cargo.lock")
    return fixture


def check(fixture: Path, feature: str) -> subprocess.CompletedProcess[str]:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    return subprocess.run(
        ["cargo", "check", "--lib", "--message-format", "short", "--features", feature],
        cwd=fixture,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "CARGO_TARGET_DIR": str(target)},
    )


def main() -> int:
    scanned, problems = source_problems()
    ran, manifest = manifest_problems()
    problems += manifest
    ran += scanned
    expected = ran + len(CASES)
    fixture = write_fixture()
    names = [f for _, f in EPHEMERAL]
    for feature, (build, i) in CASES.items():
        out = check(fixture, feature)
        ran += 1
        tail = "\n".join(out.stderr.strip().splitlines()[-6:])
        if build is None:
            if out.returncode != 0:
                problems.append(f"{feature}: does not compile with `{FEATURE}`:\n{tail}")
            else:
                print(f"ok   {feature}: compiles with `{FEATURE}`")
            continue
        item = names[i]
        errors = [l for l in out.stderr.splitlines() if "error[E0425]" in l]
        if out.returncode == 0:
            problems.append(f"{feature}: `{item}` resolved without `{FEATURE}`")
        elif not any(f"`{item}`" in l for l in errors):
            problems.append(f"{feature}: failed without E0425 naming `{item}`:\n{tail}")
        else:
            print(f"ok   {feature}: refused (E0425 `{item}`)")
    for p in problems:
        print(f"FAIL {p}")
    print(f"test-vectors-gated: {ran} checks, {len(problems)} problems")
    if ran != expected or ran == 0 or scanned == 0:
        print(f"::error::ran {ran} of {expected} checks ({scanned} functions scanned)")
        return 1
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
