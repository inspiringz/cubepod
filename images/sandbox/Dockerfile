# CubePod Default Sandbox OS Image (CEP-0018 E2B drop-in compatible, minimal)
#
# podd-init and podd are NEVER baked into sandbox images. They are injected at
# container startup by the cubepod-podd initContainer (or hostPath) into
# /opt/cubepod/bin. Any standard Linux OCI image with the packages below can be
# used as a CubePod sandbox image.
#
# Required by podd-init (runs as PID 1 inside the guest):
#   e2fsprogs   - mkfs.ext4 / e2fsck on the raw rootfs and workspace block devices
#   util-linux  - mount --bind for volumes and the composed MITM CA bundle
#
# Required for a usable agent sandbox:
#   bash        - shell for exec/PTY commands (podd defaults to /bin/bash)
#   ca-certificates - /etc/ssl/certs/ca-certificates.crt is where podd-init
#                    merges the per-sandbox MITM CA; without it HTTPS fails
#   curl, git   - common agent tooling
#
# /workspace is created up front and owned by the default cubeplex user
# (1000:1000) so agent commands and uploads never need a follow-up chown.

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        e2fsprogs \
        git \
        iproute2 \
        procps \
        util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /workspace \
    && chown 1000:1000 /workspace \
    && chmod 0775 /workspace \
    && rm -rf /root/.cache /tmp/*

WORKDIR /workspace

# podd takes over as PID 1 at runtime; this only matters for bare `docker run`.
CMD ["/bin/bash"]
