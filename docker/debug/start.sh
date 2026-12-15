#!/bin/sh
set -eu
case "$1" in
  aarch64)
    exec qemu-system-aarch64 -M virt -cpu cortex-a53 -nic none -kernel aarch64.elf -nographic -S -gdb tcp::3333
    ;;
  arm)
    exec qemu-system-arm -M lm3s6965evb -kernel arm.elf -nographic -S -gdb tcp::3333
    ;;
  rv32|rv64)
    exec "qemu-system-riscv${1#rv}" -M virt -bios none -kernel "$1.elf" -nographic -S -gdb tcp::3333
    ;;
  spike)
    spike -m16 --rbb-port=9824 rv64.elf &
    pid=$!
    # Wait for LISTEN without opening a competing remote_bitbang connection.
    for attempt in $(seq 1 100); do
      kill -0 "$pid"
      if grep -q ':2660 .* 0A ' /proc/net/tcp; then
        exec openocd -f spike.cfg
      fi
      sleep 0.1
    done
    echo "Spike did not listen on port 9824" >&2
    exit 1
    ;;
  *) exit 2 ;;
esac
