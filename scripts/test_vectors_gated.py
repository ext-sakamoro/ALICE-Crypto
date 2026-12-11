#!/usr/bin/env python3
"""Every public function that takes a given ephemeral private key exists only with the cargo feature
`test-vectors`: a reused ephemeral key voids the confidentiality of every message sealed with it (RFC 9180
section 4.1 requires a fresh one per setup), so no build that ships may reach one. This checks that:

- the source: every public function under src/ (free functions, inherent and trait `impl` methods, public
  trait declarations, with any `const` / `async` / `unsafe` qualifier) with a parameter whose type holds a key
  (`[u8; N]` with N = 32 or a const of value 32 or an N this crate cannot resolve, `Keypair`, `StaticSecret`,
  `SecretKey`, `PrivateKey`), whatever the parameter is called, or whose name contains `ephemeral`, is in
  exactly one of EPHEMERAL (with a `cfg` naming `feature = "test-vectors"` on it or around it) or
  NOT_EPHEMERAL (with the reason it does not take an ephemeral key), keyed by file and `Type::function`.
  The signatures are read by parsing the source with syn (scripts/sigscan, modules followed from lib.rs; a
  file no module reaches, a `#[path]` module or a source that does not parse is a failure), not by matching
  text. A function found and not listed, a listed one not found, one in both tables, one in EPHEMERAL
  without the gate, a reason under 12 characters, or 0 read or found is a failure. A self-check runs the scan
  on synthetic sources, one fixed-ephemeral setup per form a text match misses (parameter named `kp`,
  `&[u8; x25519::KEY_SIZE]`, `[u8; 32]`, a foreign length, `const fn`, `async fn`, `unsafe fn`, generics over
  several lines, `Option<&[u8; 32]>`, a trait impl, `ephemeral` in the name with a `&[u8]` key, a file
  module), an EPHEMERAL function without its gate, and on the real source with a stale row; it fails
  unless each is reported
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

# every other public function that takes a key type: (file under src/, function) -> why it is not an
# ephemeral key
NOT_EPHEMERAL = {
    ("aes_gcm.rs", "seal"): "the AEAD key of a message, chosen by the caller",
    ("aes_gcm.rs", "open"): "the AEAD key of a message, chosen by the caller",
    ("chacha20poly1305_ietf.rs", "seal"): "the AEAD key of a message, chosen by the caller",
    ("chacha20poly1305_ietf.rs", "open"): "the AEAD key of a message, chosen by the caller",
    ("chunked.rs", "ChunkOpener::new"): "the stream header read from the ciphertext (its length is not resolved here), not a key",
    ("dp.rs", "SecureRng::from_key"): "the seed of the noise generator (same key, same sequence), not a DH key",
    ("dp.rs", "DpNoise::with_key"): "the seed of the noise generator (same key, same sequence), not a DH key",
    ("dp.rs", "DpNoise::try_with_key"): "the seed of the noise generator (same key, same sequence), not a DH key",
    ("hash.rs", "keyed_hash"): "the key of a keyed hash (a MAC key), not a DH key",
    ("hpke.rs", "setup_base_sender"): "the recipient's public key; the ephemeral key is drawn inside",
    ("hpke.rs", "setup_base_receiver"): "the sender's encapsulated public key and the recipient's long-term private key",
    ("key_ops.rs", "KeyOps::verify_mac"): "the MAC tag to compare, not a key",
    ("key_ops.rs", "AsyncKeyOps::verify_mac"): "the MAC tag to compare, not a key",
    ("keystore.rs", "KeyStore::insert"): "key material stored under an id, not used in a key exchange here",
    ("mac.rs", "MacKey::from_bytes"): "a MAC key from its stored bytes, not a DH key",
    ("mac.rs", "Tag::from_bytes"): "a MAC tag from its bytes, not a key",
    ("sha256.rs", "hkdf_expand"): "the pseudorandom key of HKDF-Expand (RFC 5869), derived by HKDF-Extract, not a DH key",
    ("signature.rs", "SigningKey::from_bytes"): "a long-term signing key from its stored bytes, not a DH key",
    ("signature.rs", "VerifyingKey::from_bytes"): "a public verifying key from its bytes",
    ("signature.rs", "Signature::from_bytes"): "a signature from its bytes, not a key",
    ("stream.rs", "Key::from_bytes"): "a stream cipher key from its stored bytes, not a DH key",
    ("x25519.rs", "x25519"): "the X25519 function itself; it runs no setup and picks no key",
    ("x25519.rs", "public_key"): "derives the public key of a private key the caller holds",
    ("x25519.rs", "diffie_hellman"): "a DH with the caller's own private key; HPKE setup is in hpke.rs",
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

# the names of key types besides 32-byte arrays (the scanner looks through references, Option and tuples)
KEY_TYPES = ["Keypair", "StaticSecret", "SecretKey", "PrivateKey"]
SIGSCAN = ROOT / "scripts" / "sigscan"


def sigscan(src: Path) -> tuple[int, dict[tuple[str, str], list[str]], list[str]]:
    """the public functions under `src` that take a key or have `ephemeral` in their name, read by parsing
    the source with syn (scripts/sigscan): (functions read, (file, qualified name) -> cfg attributes, problems)"""
    args = ["cargo", "run", "--quiet", "--release", "--locked", "--manifest-path", str(SIGSCAN / "Cargo.toml"),
            "--target-dir", str(ROOT / "target" / "sigscan"), "--", str(src), "--name-contains", "ephemeral"]
    for k in KEY_TYPES:
        args += ["--key-type", k]
    out = subprocess.run(args, capture_output=True, text=True, check=False)
    found: dict[tuple[str, str], list[str]] = {}
    problems = []
    read = 0
    for line in out.stdout.splitlines():
        f = line.split("\t")
        if f[0] == "fn":
            key = (f[1], f[3])
            if key in found:
                problems.append(f"src/{key[0]}: `{key[1]}` defined twice")
            found[key] = [g for g in f[4].split(";") if g]
        elif f[0] == "problem":
            problems.append(f"sigscan: {f[1]}")
        elif f[0] == "scanned":
            read = int(f[1])
    if out.returncode != 0 and not problems:
        problems.append(f"sigscan exited {out.returncode}: {out.stderr.strip()[-400:]}")
    return read, found, problems


def source_problems(src: Path | None = None) -> tuple[int, list[str]]:
    read, raw, problems = sigscan(ROOT / "src" if src is None else src)
    found = {key: any(f'feature = "{FEATURE}"' in c for c in cfgs) for key, cfgs in raw.items()}
    for key in sorted(set(EPHEMERAL) & set(NOT_EPHEMERAL)):
        problems.append(f"src/{key[0]}: `{key[1]}` is in both EPHEMERAL and NOT_EPHEMERAL")
    for key, reason in sorted(NOT_EPHEMERAL.items()):
        if len(reason) < 12:
            problems.append(f"src/{key[0]}: `{key[1]}`: NOT_EPHEMERAL reason under 12 characters")
    for key, ok in sorted(found.items()):
        if key in NOT_EPHEMERAL and key not in EPHEMERAL:
            print(f"ok   src/{key[0]}: `{key[1]}` (not ephemeral: {NOT_EPHEMERAL[key]})")
        elif key not in EPHEMERAL:
            problems.append(f"src/{key[0]}: `{key[1]}` takes a key and is in neither EPHEMERAL nor NOT_EPHEMERAL")
        elif not ok:
            problems.append(f"src/{key[0]}: `{key[1]}` has no cfg naming `{FEATURE}` on it or around it")
        else:
            print(f"ok   src/{key[0]}: `{key[1]}` (feature `{FEATURE}`)")
    if src is None:
        for key in sorted((set(EPHEMERAL) | set(NOT_EPHEMERAL)) - set(found)):
            problems.append(f"src/{key[0]}: `{key[1]}` is listed and was not found with a key parameter")
    if read == 0 or not found:
        problems.append(f"the scan read {read} functions and found {len(found)} with a key parameter")
    print(f"scanned {read} public functions, {len(found)} take a key")
    return len(found), problems


# fixed-ephemeral setups written the ways a text match misses: each must be reported as unlisted
TOOTH = {
    "key_size": "pub mod x25519 {\n    pub const KEY_SIZE: usize = 32;\n}\npub fn setup_sender_given(pk_r: &[u8; x25519::KEY_SIZE], kp: &[u8; x25519::KEY_SIZE]) -> u8 {\n    0\n}\n",
    "bytes": "pub fn setup_sender_given(pk_r: &[u8], kp: [u8; 32]) -> u8 {\n    0\n}\n",
    "foreign_len": "pub fn setup_sender_given(kp: &[u8; other_crate::LEN]) {}\n",
    "const_fn": "pub struct K;\nimpl K {\n    pub const fn from_bytes(b: [u8; 32]) -> Self {\n        K\n    }\n}\n",
    "async_fn": "pub async fn setup(kp: StaticSecret) {}\n",
    "unsafe_fn": "pub unsafe fn setup(kp: &SecretKey) {}\n",
    "multiline_generics": "pub fn setup<\n    T,\n>(t: T, kp: Option<&[u8; 32]>) {}\n",
    "trait_impl": "pub struct K;\nimpl From<[u8; 32]> for K {\n    fn from(b: [u8; 32]) -> Self {\n        K\n    }\n}\n",
    "named": "pub fn setup_with_ephemeral(sk_e: &[u8]) {}\n",
    "impl_trait": "pub fn go(e: impl Into<StaticSecret>) {}\n",
    "generic_bound": "pub fn go<E: Into<StaticSecret>>(e: E) {}\n",
    "where_bound": "pub fn go<E>(e: E)\nwhere\n    E: Into<StaticSecret>,\n{\n}\n",
    "impl_generic": "pub struct W<T>(T);\nimpl<T: Into<StaticSecret>> W<T> {\n    pub fn new(t: T) -> Self {\n        W(t)\n    }\n}\n",
    "dyn_bound": "pub fn go(e: Box<dyn AsRef<[u8; 32]>>) {}\n",
    "assoc_type": "pub fn go(e: impl Iterator<Item = StaticSecret>) {}\n",
    "bound_cycle": "pub fn go<E: Into<E>>(e: E) {}\n",
    "alias_key": "pub type Held = StaticSecret;\npub fn go(e: Held) {}\n",
    "alias_array": "pub type Secret = [u8; 32];\npub fn go(e: &Secret) {}\n",
    "alias_twice": "pub mod a {\n    pub type S = u64;\n}\npub mod b {\n    pub type S = u8;\n}\npub fn go(e: S) {}\n",
    "alias_path": "pub mod m {\n    pub type K = super::StaticSecret;\n}\npub fn go(e: m::K) {}\n",
    "self_in_impl": "pub struct StaticSecret;\nimpl StaticSecret {\n    pub fn same(&self, other: Self) -> bool {\n        true\n    }\n}\n",
    "file_module": None,
}


def self_check(scan=None) -> tuple[int, list[str]]:
    """the scan reports each TOOTH function as unlisted (it parses the source, so qualifiers, line breaks,
    const lengths, trait impls and file modules do not hide a key parameter), and a stale row as not found"""
    import tempfile

    scan = source_problems if scan is None else scan

    problems = []
    for name, body in TOOTH.items():
        with tempfile.TemporaryDirectory() as d:
            src = Path(d)
            if body is None:
                (src / "lib.rs").write_text("pub mod inner;\n", encoding="utf-8")
                (src / "inner.rs").write_text("pub fn setup(kp: PrivateKey) {}\n", encoding="utf-8")
            else:
                (src / "lib.rs").write_text(body, encoding="utf-8")
            _, found = scan(src)
        if not any("in neither EPHEMERAL nor NOT_EPHEMERAL" in p for p in found):
            problems.append(f"self-check: the scan did not report the `{name}` tooth as unlisted: {found}")
        else:
            print(f"ok   self-check: `{name}` tooth reported")
    # an EPHEMERAL function without its gate is reported
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "lib.rs").write_text("pub mod hpke;\n", encoding="utf-8")
        (Path(d) / "hpke.rs").write_text("pub fn setup_base_sender_with_ephemeral(pk_r: &[u8; 32], sk_e: &[u8; 32]) {}\n", encoding="utf-8")
        _, found = scan(Path(d))
    if not any("has no cfg naming" in p for p in found):
        problems.append(f"self-check: an ungated EPHEMERAL function was not reported: {found}")
    else:
        print("ok   self-check: ungated EPHEMERAL function reported")
    # an item macro the scan cannot expand is reported, both when its tokens hold `fn` and when it comes from
    # outside the source
    for label, body, needle in (
        ("macro_rules holding fn", "macro_rules! m {\n    () => {\n        pub fn go(e: [u8; 32]) {}\n    };\n}\nm!();\n", "holds `fn`"),
        ("outside macro call", "other_crate::make_setup!(Go);\n", "is defined outside the source"),
    ):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "lib.rs").write_text(body, encoding="utf-8")
            _, found = scan(Path(d))
        if not any(needle in p for p in found):
            problems.append(f"self-check: an item macro ({label}) was not reported: {found}")
        else:
            print(f"ok   self-check: item macro ({label}) reported")
    phantom = ("x25519.rs", "removed_since")
    NOT_EPHEMERAL[phantom] = "a row for a function that does not exist"
    try:
        _, found = scan()
    finally:
        del NOT_EPHEMERAL[phantom]
    if not any("`removed_since` is listed and was not found" in p for p in found):
        problems.append(f"self-check: a stale NOT_EPHEMERAL row was not reported: {found}")
    else:
        print("ok   self-check: stale row reported")
    return len(TOOTH) + EXTRA_CHECKS, problems


# checks the self-check runs besides one per TOOTH: the ungated EPHEMERAL function, two item macros, the stale row
EXTRA_CHECKS = 4

# what the self-check looks for in a scan's report, per check (a canned report holds them all)
SELF_CHECK_NEEDLES = ['in neither EPHEMERAL nor NOT_EPHEMERAL', 'has no cfg naming', 'holds `fn`', 'is defined outside the source', '`removed_since` is listed and was not found']


def self_check_bites() -> tuple[int, list[str]]:
    """the self-check's own comparison fails when a scan reports nothing, and when a scan misses one tooth only
    (so a self-check that passed whatever the scan said would be caught)"""
    problems = []
    every = [f"x {n} y" for n in SELF_CHECK_NEEDLES]
    total = len(TOOTH) + EXTRA_CHECKS
    _, none = self_check(lambda src=None: (0, []))
    if len(none) != total:
        problems.append(f"self-check bite: a scan that reports nothing gave {len(none)} of {total} failures")
    first = next(b for b in TOOTH.values() if b is not None)

    def missing_one(src=None):
        if src is not None and (Path(src) / "lib.rs").read_text(encoding="utf-8") == first:
            return 1, []
        return 1, every

    _, one = self_check(missing_one)
    if len(one) != 1:
        problems.append(f"self-check bite: a scan that misses one tooth gave {len(one)} failures, not 1")
    if not problems:
        print("ok   self-check bites: nothing reported -> all fail, one tooth missed -> 1 fails")
    return 2, problems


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
    teeth, tooth_problems = self_check()
    problems += tooth_problems
    scanned += teeth
    bites, bite_problems = self_check_bites()
    problems += bite_problems
    scanned += bites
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
