FROM aflplusplus/aflplusplus:latest

ENV DEBIAN_FRONTEND=noninteractive
ENV PATH="/usr/lib/llvm-20/bin:${PATH}"

RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    nasm \
    yasm \
    git \
    wget \
    curl \
    python3 \
    python3-pip \
    imagemagick \
    netpbm \
    gdb \
    llvm-20-tools \
    binutils-dev \
    libunwind-dev \
    libblocksruntime-dev \
    liblzma-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch 2.6 https://github.com/google/honggfuzz.git /opt/honggfuzz \
    && make -C /opt/honggfuzz -j"$(nproc)"

ENV PATH="/opt/honggfuzz:/opt/honggfuzz/hfuzz_cc:${PATH}"

# --- Static Analysis Tools (TV3) ---
RUN apt-get update && apt-get install -y --no-install-recommends \
    cppcheck \
    clang-tools-20 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace