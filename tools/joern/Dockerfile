# Joern in its own image: the scanned source is only parsed into a code property graph, never run.
# Build from the repository root with the pins of tools/joern/pins.env (see README.md).
ARG JOERN_JDK_IMAGE
FROM ${JOERN_JDK_IMAGE}

ARG JOERN_VERSION
ARG JOERN_ASSET
ARG JOERN_SHA256

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

# The build stops when the archive does not match the pinned SHA-256.
RUN curl -fsSL -o /tmp/joern.zip \
        "https://github.com/joernio/joern/releases/download/${JOERN_VERSION}/${JOERN_ASSET}" \
    && echo "${JOERN_SHA256}  /tmp/joern.zip" | sha256sum -c - \
    && unzip -q /tmp/joern.zip -d /opt \
    && rm /tmp/joern.zip \
    && test -x /opt/joern-cli/joern \
    && test -x /opt/joern-cli/joern-parse

ENV PATH="/opt/joern-cli:${PATH}"
WORKDIR /work
