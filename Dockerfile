FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 agentbox \
    && useradd -m -u 10001 -g 10001 -s /bin/sh agentbox

WORKDIR /workspace
USER 10001:10001
