#!/usr/bin/env python3
"""Build LLVM 18 as static libraries for linking into Bunkai (ADR-0046).

    python tools/llvm/build.py [--prefix DIR]

Prints the prefix to use as LLVM_SYS_181_PREFIX. Meant for Windows, where the official LLVM
installer has neither the static libraries nor `llvm-config`; on Linux install `llvm-18-dev`.
Needs CMake and Ninja (Visual Studio 2022 ships both) and the MSVC build tools on Windows.
Only the targets Bunkai lifts for are built (X86, AArch64, RISCV), and no tools but llvm-config.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "18.1.8"
URL = f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{VERSION}/llvm-{VERSION}.src.tar.xz"
CMAKE_URL = f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{VERSION}/cmake-{VERSION}.src.tar.xz"
ROOT = Path(__file__).resolve().parents[2] / ".llvm"

FLAGS = [
    "-DCMAKE_BUILD_TYPE=Release",
    "-DLLVM_TARGETS_TO_BUILD=X86;AArch64;RISCV",
    "-DLLVM_BUILD_TOOLS=OFF",
    "-DLLVM_INCLUDE_TESTS=OFF",
    "-DLLVM_INCLUDE_EXAMPLES=OFF",
    "-DLLVM_INCLUDE_BENCHMARKS=OFF",
    "-DLLVM_INCLUDE_DOCS=OFF",
    "-DLLVM_INCLUDE_UTILS=OFF",
    "-DLLVM_ENABLE_ASSERTIONS=OFF",
    "-DLLVM_ENABLE_ZLIB=OFF",
    "-DLLVM_ENABLE_ZSTD=OFF",
    "-DLLVM_ENABLE_LIBXML2=OFF",
    "-DLLVM_ENABLE_TERMINFO=OFF",
    "-DLLVM_ENABLE_PLUGINS=OFF",
    "-DLLVM_BUILD_LLVM_DYLIB=OFF",
]
TARGETS = ["llvm-config", "install-llvm-libraries", "install-llvm-headers", "install-cmake-exports"]


def fetch(url: str, dest: Path) -> None:
    if dest.exists():
        return
    print(f"downloading {url}", flush=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    urllib.request.urlretrieve(url, tmp)
    tmp.rename(dest)


def extract(archive: Path, into: Path, name: str) -> Path:
    out = into / name
    if (out / ".done").exists():
        return out
    print(f"extracting {archive.name}", flush=True)
    top = archive.name.removesuffix(".tar.xz")
    shutil.rmtree(out, ignore_errors=True)
    with tarfile.open(archive) as t:
        members = []
        for m in t:
            # `llvm-18.1.8.src/...` -> `llvm/...` (no rename afterwards: virus scanners hold the files)
            if m.name == top or m.name.startswith(top + "/"):
                m.name = name + m.name[len(top):]
                members.append(m)
        t.extractall(into, members=members, filter="data")
    (out / ".done").touch()
    return out


def msvc_env() -> dict:
    """The environment of the MSVC x64 build tools (what vcvars64.bat sets)."""
    if os.name != "nt" or shutil.which("cl"):
        return dict(os.environ)
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft Visual Studio/Installer/vswhere.exe"
    install = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not install:
        sys.exit("the MSVC build tools (VC.Tools.x86.x64) are not installed")
    bat = Path(install) / "VC/Auxiliary/Build/vcvars64.bat"
    dump = subprocess.run(f'"{bat}" >nul && set', shell=True, capture_output=True, text=True, check=True).stdout
    return dict(line.split("=", 1) for line in dump.splitlines() if "=" in line)


def find_tool(name: str, env: dict) -> str:
    found = shutil.which(name, path=env.get("PATH") or env.get("Path"))
    if not found:
        sys.exit(f"{name} not found (Visual Studio 2022 ships it; or install it)")
    return found


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", type=Path, default=ROOT / VERSION)
    args = ap.parse_args()
    given = os.environ.get("LLVM_SYS_181_PREFIX")
    if given and args.prefix == ROOT / VERSION:
        print(given)  # an LLVM 18 that is installed already (Linux: llvm-18-dev)
        return
    prefix = args.prefix.resolve()
    exe = ".exe" if os.name == "nt" else ""
    if (prefix / "bin" / f"llvm-config{exe}").exists():
        print(prefix)
        return
    env = msvc_env()
    cmake, ninja = find_tool("cmake", env), find_tool("ninja", env)
    # the cmake modules sit beside the sources and are found as ../cmake
    src_dir = ROOT / "src"
    llvm = extract_src(src_dir)
    build = ROOT / f"build-{VERSION}"
    subprocess.run(
        [cmake, "-G", "Ninja", "-S", str(llvm), "-B", str(build), f"-DCMAKE_INSTALL_PREFIX={prefix}", f"-DCMAKE_MAKE_PROGRAM={ninja}", *FLAGS],
        env=env, check=True,
    )
    subprocess.run([cmake, "--build", str(build), "--target", *TARGETS], env=env, check=True)
    # with the tools off there is no install target for llvm-config: it works from `bin/` of the
    # prefix, whose parent it takes for the install root
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    shutil.copy2(build / "bin" / f"llvm-config{exe}", prefix / "bin")
    print(prefix)


def extract_src(src_dir: Path) -> Path:
    dl = ROOT / "download"
    # `llvm-18.1.8.src` finds the shared cmake modules at `../cmake`
    cmake_dir = extract(_get(CMAKE_URL, dl), src_dir, "cmake")
    llvm = extract(_get(URL, dl), src_dir, "llvm")
    return llvm


def _get(url: str, dl: Path) -> Path:
    dest = dl / url.rsplit("/", 1)[1]
    fetch(url, dest)
    return dest


if __name__ == "__main__":
    main()
