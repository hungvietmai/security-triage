"""Build the demonstration stack from one identified commit, and record what was built.

Standard library only. Run from any directory with Docker and Git available:

    python docs/demo/build_demo_stack.py --commit <sha> --out D:/demo/build-<date> [--up]
        [--project st-demo] [--api-port 18080] [--fe-port 15180] [--joern-image IMAGE]

It exports the commit with `git archive` into <out>/src (never the working tree), writes an
override that gives every image a tag of its own (`<project>-<service>:<short sha>`) and moves
the published ports, builds the images, and writes <out>/BUILD-RECORD.json: the commit, the pinned
tool versions (tools/pins.env and the Joern and Pyright pins), the image IDs, the resolved Compose
configuration and, with --up, what the running worker reports (/api/v1/health/ready). It never
touches another Compose project: a project name that starts with "security-triage" is refused,
so the long-running research stack cannot be stopped, rebuilt or retagged by this script.
Joern is not built in unless --joern-image is given (the default worker has no Joern).
"""

import argparse
import io
import json
import subprocess
import tarfile
import sys
import time
import urllib.request
from pathlib import Path

SERVICES = ("migrate", "storage-init", "api", "worker", "frontend")


def run(args: list[str], *, cwd: Path | None = None, capture: bool = True) -> str:
    print("+", " ".join(args), flush=True)
    result = subprocess.run(
        args, cwd=cwd, check=True, text=True, encoding="utf-8", capture_output=capture
    )
    return result.stdout if capture else ""


def read_pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            pins[key] = value
    return pins


def write_override(path: Path, project: str, tag: str, api_port: int, fe_port: int,
                   joern_image: str | None) -> None:
    lines = [
        f"# Demonstration stack {project} built from {tag} (docs/demo/build_demo_stack.py).",
        "services:",
    ]
    for service in SERVICES:
        lines.append(f"  {service}:")
        lines.append(f"    image: {project}-{service}:{tag}")
        if service == "api":
            lines += ["    ports: !override", f'      - "127.0.0.1:{api_port}:8000"']
        if service == "frontend":
            lines += ["    ports: !override", f'      - "127.0.0.1:{fe_port}:80"']
        if service == "worker" and joern_image:
            lines += ["    build:", "      args:", f"        JOERN_IMAGE: {joern_image}"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--project", default="st-demo")
    parser.add_argument("--api-port", type=int, default=18080)
    parser.add_argument("--fe-port", type=int, default=15180)
    parser.add_argument("--joern-image")
    parser.add_argument("--up", action="store_true", help="start the stack after building it")
    args = parser.parse_args()
    if args.project.startswith("security-triage"):
        sys.exit("Refused: the security-triage project is the research stack; pick another name")
    if args.out.exists():
        sys.exit(f"Refused: {args.out} exists; every build gets a new folder")

    commit = run(["git", "-C", str(args.repo), "rev-parse", "--verify", f"{args.commit}^{{commit}}"]).strip()
    tag = commit[:12]
    source = args.out / "src"
    source.mkdir(parents=True)
    archive = subprocess.run(
        ["git", "-C", str(args.repo), "archive", "--format=tar", commit],
        check=True, capture_output=True,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        bundle.extractall(source, filter="data")
    override = args.out / "override.yaml"
    write_override(override, args.project, tag, args.api_port, args.fe_port, args.joern_image)
    compose = ["docker", "compose", "-p", args.project, "-f", str(source / "compose.yaml"),
               "-f", str(override)]

    started = time.monotonic()
    run([*compose, "build", *SERVICES], capture=False)
    build_seconds = round(time.monotonic() - started, 1)
    images = {}
    for service in SERVICES:
        name = f"{args.project}-{service}:{tag}"
        images[name] = run(["docker", "image", "inspect", "--format", "{{.Id}}", name]).strip()
    record: dict[str, object] = {
        "commit": commit,
        "commit_date": run(["git", "-C", str(args.repo), "show", "-s", "--format=%cI", commit]).strip(),
        "project": args.project,
        "urls": {"api": f"http://127.0.0.1:{args.api_port}/api/docs",
                 "interface": f"http://127.0.0.1:{args.fe_port}/"},
        "joern_image": args.joern_image,
        "tool_pins": read_pins(source / "tools/pins.env"),
        "joern_pins": read_pins(source / "tools/joern/pins.env"),
        "pyright_pins": read_pins(source / "tools/pyright/pins.env"),
        "images": images,
        "build_seconds": build_seconds,
        "compose_config": run([*compose, "config"]),
        "start": " ".join([*compose, "up", "-d", "--wait"]),
        "stop": " ".join([*compose, "stop"]) + "   (never 'down -v': it deletes the stored scans)",
    }
    if args.up:
        run([*compose, "up", "-d", "--wait", "--wait-timeout", "900"], capture=False)
        url = f"http://127.0.0.1:{args.api_port}/api/v1/health/ready"
        for _ in range(60):
            try:
                with urllib.request.urlopen(url, timeout=10) as response:
                    ready = json.loads(response.read())
                if ready.get("checks", {}).get("worker") == "ok":
                    record["readiness"] = ready
                    break
            except OSError:
                pass
            time.sleep(5)
        else:
            record["readiness"] = "worker not ready after 5 minutes; see docker compose logs worker"
    (args.out / "BUILD-RECORD.json").write_text(
        json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Recorded {args.out / 'BUILD-RECORD.json'}")
    print(f"Start: {record['start']}")
    print(f"Interface: http://127.0.0.1:{args.fe_port}/  API: http://127.0.0.1:{args.api_port}/api/docs")


if __name__ == "__main__":
    main()
