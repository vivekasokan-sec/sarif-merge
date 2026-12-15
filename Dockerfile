# linux/amd64 manifest for public.ecr.aws/docker/library/python:3.12-slim
# resolved 2026-12-15. Docker Hub answered 429, so the pin is the ECR copy.
FROM public.ecr.aws/docker/library/python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH="/usr/local/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        make \
        util-linux \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/sarif-merge
COPY requirements-docker.txt requirements-scanners.txt ./
# Bandit only. Semgrep 1.189.0 pins mcp 1.29.0 and wcmatch 8.5.2, and
# `semgrep scan` imports the mcp command, so those packages are not installed
# here. The lab runs semgrep/semgrep by the digest in scripts/run_lab.py.
RUN python -m pip install --require-hashes -r requirements-docker.txt \
    && python -m venv /opt/scanners \
    && /opt/scanners/bin/pip install --require-hashes -r requirements-scanners.txt \
    && ln -s /opt/scanners/bin/bandit /usr/local/bin/bandit

COPY . .
# setuptools 84.2.1 is in the hashed requirements, so this step can import
# the build backend without a separate unpinned install.
RUN python -m pip install --no-deps --no-build-isolation . \
    && useradd --create-home --shell /bin/bash viveka \
    && chown -R viveka:viveka /opt/sarif-merge

USER viveka
WORKDIR /opt/sarif-merge
CMD ["sarif-merge", "--version"]
