# ================================================
# Stage 1: Build stateless IBM i runtime (C11)
# ================================================
FROM debian:trixie-slim AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src/c

COPY c/Makefile ./Makefile
COPY c/include ./include
COPY c/src ./src

RUN make -j"$(nproc)" \
        CC=gcc \
        CFLAGS="-O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIC -std=c11 -Wall -Wextra -Werror" \
        LDFLAGS="-pie -Wl,-z,relro,-z,now" \
        build/libibmi.a build/ibmilib build/ibmitermd build/ibmic build/ppcrun \
    && strip --strip-unneeded build/ibmilib build/ibmitermd build/ibmic build/ppcrun

# ================================================
# Stage 2: Minimal production runtime image (zero compiler toolchain)
# ================================================
# Build for Kubernetes / stateless prod:
#   docker build --target runtime-prod -t ghcr.io/kraudy/ilerun:prod .
FROM debian:trixie-slim AS runtime-prod

LABEL org.opencontainers.image.source="https://github.com/kraudy/ilerun"

# Install ONLY libpq5 (for lazy dlopen("libpq.so.5") PostgreSQL backend).
# No gcc, no libc6-dev, no headers — minimal production attack surface.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpq5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 10001 ibmi \
    && useradd -r -u 10001 -g ibmi -d /nonexistent -s /usr/sbin/nologin ibmi \
    && mkdir -p /opt/ibmi/objects /opt/ibmi/src /opt/ibmi/work \
                /usr/local/share/ibmi \
    && chown root:ibmi /opt/ibmi /opt/ibmi/src /usr/local/share/ibmi \
    && chown ibmi:ibmi /opt/ibmi/objects /opt/ibmi/work \
    && chmod 0555 /opt/ibmi /opt/ibmi/src /usr/local/share/ibmi \
    && chmod 0775 /opt/ibmi/objects /opt/ibmi/work

COPY --from=builder --chmod=0755 /src/c/build/ibmilib /usr/local/bin/ibmilib
COPY --from=builder --chmod=0755 /src/c/build/ibmitermd /usr/local/bin/ibmitermd
COPY --from=builder --chmod=0755 /src/c/build/ppcrun /usr/local/bin/ppcrun
COPY --chmod=0444 ui/web/acs5250.html /usr/local/share/ibmi/acs5250.html

ENV IBMI_SRC_DIR=/opt/ibmi/src

WORKDIR /opt/ibmi
USER ibmi

# Stateless: each connection gets a fresh IbmiJob torn down on disconnect.
#   8080: Zero-install HTTP + RFC 6455 WebSocket (/ws, /api/*, /healthz, /readyz, /metrics)
#   5250: Raw TCP NDJSON ("ibmi-5250-ndjson/1") control & native Qt6 ACS client
#   2323: RFC 1205 TN5250 terminal server
EXPOSE 2323 5250 8080

# Zero-dependency check verifying all 3 listening sockets in /proc/net/tcp
# (5250=0x1482, 2323=0x0913, 8080=0x1F90, state 0A=TCP_LISTEN) without session churn.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD /bin/sh -c 'grep -Eq ":1482 [0-9A-F:]+ 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null && grep -Eq ":0913 [0-9A-F:]+ 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null && grep -Eq ":1F90 [0-9A-F:]+ 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null'

CMD ["/usr/local/bin/ibmitermd", \
     "--bind", "0.0.0.0", \
     "--tcp", "5250", \
     "--tn5250", "2323", \
     "--http", "8080", \
     "--web-file", "/usr/local/share/ibmi/acs5250.html", \
     "--src-dir", "/opt/ibmi/src", \
     "--ppcrun", "/usr/local/bin/ppcrun"]

# ================================================
# Stage 3: Full runtime + in-container ILE compiler image (default target)
# ================================================
# Layers gcc + libc6-dev + ibmic + libibmi headers on top of runtime-prod for
# in-container CRTBNDC / CRTCMOD / CRTPGM / CRTSRVPGM / CRTBNDCL / CRTBNDRPG /
# CRTSQLRPGI builds (default target for `docker compose up --build`).
FROM runtime-prod AS runtime

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/include/ibmi \
    && chown root:ibmi /usr/local/include/ibmi \
    && chmod 0555 /usr/local/include/ibmi

COPY --from=builder --chmod=0755 /src/c/build/ibmic /usr/local/bin/ibmic
COPY --chmod=0444 \
    c/include/ibmi_batch.h \
    c/include/ibmi_build.h \
    c/include/ibmi_cl.h \
    c/include/ibmi_dec.h \
    c/include/ibmi_dsp.h \
    c/include/ibmi_dt.h \
    c/include/ibmi_ile_rt.h \
    c/include/ibmi_ir.h \
    c/include/ibmi_job.h \
    c/include/ibmi_lib.h \
    c/include/ibmi_msgq.h \
    c/include/ibmi_name.h \
    c/include/ibmi_obj.h \
    c/include/ibmi_rpc.h \
    c/include/ibmi_savf.h \
    c/include/ibmi_savf_dspf.h \
    c/include/ibmi_splf.h \
    c/include/ibmi_sql.h \
    c/include/ibmi_store.h \
    c/include/ibmi_store_ops.h \
    c/include/ibmi_term.h \
    /usr/local/include/ibmi/

ENV IBMI_CC=gcc \
    IBMI_INCLUDE_DIR=/usr/local/include/ibmi \
    IBMI_SRC_DIR=/opt/ibmi/src

USER ibmi
