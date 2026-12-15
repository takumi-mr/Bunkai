FROM ubuntu:24.04 AS spike
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl device-tree-compiler libboost-regex-dev libboost-system-dev
ARG SPIKE_REV=129eaa195093de986dda812ba283f923f6883062
WORKDIR /src
RUN curl -fsSL --retry 3 "https://codeload.github.com/riscv-software-src/riscv-isa-sim/tar.gz/${SPIKE_REV}" -o spike.tar.gz \
    && tar -xzf spike.tar.gz --strip-components=1 && mkdir build
# The GitHub archive omits the gitlink recorded by SPIKE_REV.
ARG SOFTFLOAT_REV=afdc157e71f0d97508301ac0965defead49c679b
RUN curl -fsSL --retry 3 "https://codeload.github.com/ucb-bar/berkeley-softfloat-3/tar.gz/${SOFTFLOAT_REV}" -o float.tar.gz \
    && tar -xzf float.tar.gz --strip-components=1 -C berkeley-softfloat-3
WORKDIR /src/build
RUN ../configure --prefix=/opt/spike CXXFLAGS="-O0 -g0" && make -j6 && make install

FROM ubuntu:24.04 AS qemu
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-system-arm qemu-system-misc openocd gdb-multiarch \
    binutils-arm-none-eabi binutils-riscv64-unknown-elf \
    device-tree-compiler libboost-regex1.83.0 libboost-system1.83.0 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /targets
COPY arm.s riscv.s ./
# Use -n to keep the ELF headers out of the page below Spike's RAM.
RUN arm-none-eabi-as -g arm.s -o arm.o \
    && arm-none-eabi-ld -Ttext=0 -o arm.elf arm.o \
    && for bits in 32 64; do \
        riscv64-unknown-elf-as -g -march=rv${bits}i riscv.s -o rv$bits.o \
        && riscv64-unknown-elf-ld -n -m elf${bits}lriscv -Ttext=0x80000000 -o rv$bits.elf rv$bits.o || exit 1; \
    done
COPY spike.cfg start.sh ./
USER 65534:65534
ENTRYPOINT ["sh", "/targets/start.sh"]

FROM qemu AS jtag
COPY --from=spike /opt/spike /opt/spike
ENV PATH="/opt/spike/bin:${PATH}" LD_LIBRARY_PATH=/opt/spike/lib
