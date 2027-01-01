# syntax=docker/dockerfile:1.28-labs@sha256:ad43eec41369d9ef94412c0d1eb3203d12218d01da225afc92a3aeba3a0e7796
# nosemgrep: dockerfile.security.last-user-is-root.last-user-is-root
# Using "labs" due to "COPY --parents", https://docs.docker.com/reference/dockerfile/#copy---parents
ARG APP_ROOT=/app
ARG APP=mermin


# ---- Build Stage ----
FROM debian:13.7-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad AS dependency-hack
ARG APP_ROOT

WORKDIR ${APP_ROOT}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --parents **/Cargo.lock **/Cargo.toml ./

# Changes mermin version in both mermin/Cargo.toml and Cargo.lock to 0.0.1 to prevent dependency cache invalidation
RUN cp mermin/Cargo.toml mermin/Cargo.toml.orig \
  && cp Cargo.lock Cargo.lock.orig \
  && sed -i 's/^version = ".*"/version = "0.0.1"/' mermin/Cargo.toml \
  && cat Cargo.lock.orig | tr '\n' '\r' \
    | sed 's/name = "mermin"\rversion = "[0-9]\{,999\}\.[0-9]\{,999\}\.[0-9]\{,999\}"\r/name = "mermin"\rversion = "0.0.1"\r/' \
    | tr '\r' '\n' > Cargo.lock

# ---- Build Stage ----
FROM rust:1.96.1-trixie@sha256:767c71592f7d1f3f242292000f8efd4e67b6732363da176772f4d220332e264f AS base
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Since Mermin needs root to be ran, switching to non-root in in the base/builder stages does not improve the security.
# nosemgrep: dockerfile.security.last-user-is-root.last-user-is-root # root is needed due to eBPF
USER root

# Install Dev Container essentials
# hadolint ignore=DL3059,DL3008 # multi-stage build, more RUN -> better caching, not pinning versions for now
RUN apt-get update && apt-get install -y --no-install-recommends \
    sudo \
    git \
    ca-certificates \
    lsb-release \
    wget \
    gnupg \
    # Jetbrains specific dependencies: https://www.jetbrains.com/help/idea/prerequisites-for-dev-containers.html#remote_container
    default-jdk \
    curl \
    unzip \
    libxext6 \
    libxrender1 \
    libxtst6 \
    libxi6 \
    libfreetype6 \
    procps \
    bpftool \
    iproute2 \
    pkg-config \
    libssl-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Configure passwordless sudo for the poseidon user
# Create a non-root user 'poseidon' and grant sudo privileges
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN useradd --create-home --shell /bin/bash poseidon \
    && echo "poseidon ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/poseidon

# Install LLVM - https://apt.llvm.org/
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN wget --progress=dot:giga -O /etc/apt/trusted.gpg.d/apt.llvm.org.asc https://apt.llvm.org/llvm-snapshot.gpg.key \
  && gpg --show-keys --with-fingerprint /etc/apt/trusted.gpg.d/apt.llvm.org.asc | grep '6084 F3CF 814B 57C1 CF12  EFD5 15CF 4D18 AF4F 7421'
# hadolint ignore=DL3059,SC2102 # multi-stage build, more RUN -> better caching
RUN cat <<EOF > /etc/apt/sources.list.d/llvm-trixie-22.list
deb [signed-by=/etc/apt/trusted.gpg.d/apt.llvm.org.asc] http://apt.llvm.org/trixie/ llvm-toolchain-trixie-22 main
deb-src [signed-by=/etc/apt/trusted.gpg.d/apt.llvm.org.asc] http://apt.llvm.org/trixie/ llvm-toolchain-trixie-22 main
EOF

# hadolint ignore=DL3059,DL3008,DL3009 # multi-stage build, more RUN -> better caching
RUN apt-get update && apt-get install -y --no-install-recommends \
    llvm-22-dev \
    libclang-22-dev

# Install eBPF Dependencies
# hadolint ignore=DL3059,DL3008,DL3009 # multi-stage build, more RUN -> better caching, not pinning versions for now
RUN apt-get install -y --no-install-recommends \
    iputils-ping \
    libelf-dev \
    zlib1g-dev \
    libzstd-dev \
    libbpf-tools

# Download bpftool and make it available system-wide
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN wget -c --progress=dot:giga -O /tmp/bpftool.tar.gz https://github.com/libbpf/bpftool/releases/download/v7.6.0/bpftool-v7.6.0-"$(dpkg --print-architecture)".tar.gz && \
  tar xfvpz /tmp/bpftool.tar.gz -C /usr/bin/ bpftool && \
  chmod 0755 /usr/bin/bpftool

# Verify bpftool is working
RUN bpftool --version

# Set environment variables to help Rust's build scripts find LLVM 20.
# The `llvm-sys` crate specifically looks for the `LLVM_SYS_..._PREFIX` variable format.
# Also add LLVM's tools (like llvm-config) to the PATH
ENV LLVM_SYS_200_PREFIX=/usr/lib/llvm-20
ENV PATH="/usr/lib/llvm-20/bin:${PATH}"

# Install the core Aya build tools
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN cargo install cargo-binstall
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN cargo binstall --disable-telemetry -y bpf-linker --version 0.11.1
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN cargo binstall --disable-telemetry -y bindgen-cli
# hadolint ignore=DL3059 # multi-stage build, more RUN -> better caching
RUN cargo install --git https://github.com/aya-rs/aya --locked --rev aya-v0.14.0 aya-tool

# ---- Builder Stage ----
FROM base AS builder
ARG APP_ROOT APP
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3002 # root is needed due to eBPF
USER root

WORKDIR ${APP_ROOT}

# jemalloc aborts on kernels with pages larger than it was built for, and some arm64 distros use 64K (2^16)
# Build dependencies (hack, https://github.com/rust-lang/cargo/issues/2644#issuecomment-2335499312)
# Cleanup everything related Mermin code in "./target" afterwards
COPY --parents **/rust-toolchain.toml **/rustfmt.toml ./
## Download cargo components
RUN cargo --version
COPY --from=dependency-hack --parents ${APP_ROOT}/**/Cargo.lock ${APP_ROOT}/**/Cargo.toml ./
# --parents copies everything to the ${APP_ROOT}${APP_ROOT} ("/app/app") subdir
RUN mv ${APP_ROOT}${APP_ROOT}/* ./ && rm -rf ${APP_ROOT}${APP_ROOT}
RUN find . -type d | while read -r i; do mkdir -p "$i/src"; echo 'fn main() {}' > "$i/src/main.rs"; echo '// dummy line' > "$i/src/lib.rs"; done \
  && JEMALLOC_SYS_WITH_LG_PAGE="$([ "$(uname -m)" = aarch64 ] && echo 16 || echo 12)" cargo build --release \
  && find . -type d -name 'src' -not -path './target/*' -prune -exec rm -rf {} \; \
  && find . -mindepth 1 -maxdepth 1 -type d | while read -r i; do find ./target/ -type d -name "${i#./}-*" -prune -exec rm -rf {} \;; done

# Copy source code (heavily relies on .dockerignore)
COPY . .
# Build the final application, leveraging the cached dependencies
RUN JEMALLOC_SYS_WITH_LG_PAGE="$([ "$(uname -m)" = aarch64 ] && echo 16 || echo 12)" cargo build --release

# ---- Runtime Stage ----
# Use a distroless base image for the final container without shell support, to get sha run:
#   skopeo inspect --override-os=linux --override-arch=amd64 --format "Name: {{.Name}} Digest: {{.Digest}}" docker://gcr.io/distroless/cc-debian13:latest
# hadolint ignore=DL3006 # gcr.io/distroless/cc-debian12 don't have tags
FROM gcr.io/distroless/cc-debian13@sha256:b2e43dc72acf58a146ed6feaf350806ae3bf4243eb5c68062d06bc13228ca2bd AS runner
ARG APP_ROOT APP

COPY --from=builder ${APP_ROOT}/target/release/${APP} /usr/bin/${APP}
ENTRYPOINT ["/usr/bin/mermin"]

# ---- Runtime Stage ----
# Use a distroless base image for the final container with shell support
FROM debian:13.7-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad AS runner-debug
ARG APP_ROOT APP

COPY --from=builder ${APP_ROOT}/target/release/${APP} /usr/bin/${APP}
# Ignoring package versions warning, debug image not intended for production usage but for debug purposes
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
  bpftool \
  iproute2 \
  && apt-get clean \
  && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["/usr/bin/mermin"]
