// Run task emu:wasm before bun test tests/emu.test.ts in app/.
import { expect, mock, test } from "bun:test";
import { hex } from "../src/util";

// Replace Vite's asset URL only. Execute the real Wasm module.
mock.module("../src/emu/bunkai_emu.wasm?url", () => ({
  default: new URL("../src/emu/bunkai_emu.wasm", import.meta.url).href,
}));
const { Emulator } = await import("../src/emu/emu");

test("SIMD comparison masks round-trip through register editing and reverse steps", async () => {
  const e = await Emulator.create("x86_64");
  if (!e) throw new Error("missing x86_64 emulator");
  try {
    // cmpeqps xmm0, xmm0
    expect(e.load(0n, Uint8Array.of(0x0f, 0xc2, 0xc0, 0))).toBe(true);
    e.reset(0n, 0n);
    e.setHistory(1);
    const index = e.names.indexOf("xmm0_hi");
    expect(index).toBeGreaterThan(0);
    expect(e.run(1)).toBe("limit");
    const value = hex(e.regs()[index]);
    expect(value).toBe("0xffffffffffffffff");
    e.back(1);
    expect(e.reg(index)).toBe(0n);
    e.setReg(index, BigInt(value));
    expect(e.reg(index)).toBe(0xffffffffffffffffn);
  } finally {
    e.free();
  }
});
