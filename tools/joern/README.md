# Joern image

[Joern](https://github.com/joernio/joern) (Apache-2.0) is the second, independent source for the
constant-command proofs of the CWE-78 Python filter step (rule G9, profile `command-injection-v0.8`,
`docs/plans/pipeline-v2.md`). It is built as an image of its own; the scan worker image contains it
only when built with that image (see "Worker image").

## Pins

`pins.env` names the release, the asset and its SHA-256. It is a separate file on purpose:
`tools/pins.env` is pinned by the preregistered evaluations and must not change.

| Pin | Value |
|---|---|
| Release | `v4.0.690` (published 2026-11-23) |
| Asset | `joern-cli-linux-x86_64.zip`, 1 838 251 431 bytes |
| SHA-256 | `47eeb69461ca4b7910952e022f001a621737db70ce607d03dcd87f5d612f6072` (GitHub asset digest, checked 2026-11-24) |
| Base image | `eclipse-temurin:21-jdk-jammy` (Joern asks for JDK 21) |

Joern publishes a release every day. If the pinned tag is ever removed, pick a new tag, update the
three values together and re-run every measurement that names the old one.

## Build

From the repository root (Git Bash):

```bash
set -a && . tools/joern/pins.env && set +a
docker build --build-arg JOERN_VERSION --build-arg JOERN_ASSET --build-arg JOERN_SHA256 \
  --build-arg JOERN_JDK_IMAGE -f tools/joern/Dockerfile -t security-triage-joern:v4.0.690 tools/joern
```

The build downloads the asset and stops when its SHA-256 differs from the pin. Built on 2026-11-24:
image `2fa275fd8d25`, 2.66 GB, OpenJDK 21.0.13.1. All language frontends of the release are kept;
only `pysrc2cpg` is used so far.

## Use

The image only parses source into a code property graph; the scanned code is never run.

```bash
joern-parse <source folder> --language PYTHONSRC -o /tmp/cpg.bin
joern --script confirm.sc --param cpgFile=/tmp/cpg.bin --param seedsFile=seeds.json --param outFile=out.json
```

The script is `rules/joern/const-origin-v0.1/confirm.sc`; `backend/app/scanners/joern.py` runs these
two commands as the scan step `joern-confirm`.

## Worker image

`backend/Dockerfile.worker` copies Joern and its JDK from this image when it is built with
`JOERN_IMAGE`; Compose passes the variable through:

```bash
JOERN_IMAGE=security-triage-joern:v4.0.690 docker compose up --build -d
```

Without the variable the worker holds no Joern (2.2 GB instead of 4.7 GB): the step `joern-confirm`
fails, rule G9 filters nothing and every other rule acts as before. A later `docker compose build`
without the variable builds that default image again.

`scripts/check_worker.py` runs when the worker starts. A profile that names Joern as its second
source must name `JOERN_VERSION` of `pins.env`. An installed Joern must be that version, read from the
distribution's own `lib/io.joern.joern-cli-<version>.jar` (its launchers print no version); another
version stops the worker. The ready line ends with `joern v4.0.690` or
`joern not installed (rule G9 keeps every candidate)`.
