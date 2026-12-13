import { useState } from "react";
import { useTranslation } from "react-i18next";
import { MEM_BYTES, useEmu } from "../emu/store";
import { WATCH_READ, WATCH_WRITE } from "../emu/emu";
import { useStore } from "../store";
import { findInsn } from "../insn";
import { hex } from "../util";

const digits = (bits: number) => bits / 4;
const word = (v: bigint, bits: number) => v.toString(16).padStart(digits(bits), "0");

/** the emulator under the listing: controls, registers, memory and what the program printed */
export function EmuPanel() {
  const { t } = useTranslation();
  const e = useEmu();
  const func = useStore(s => s.func);
  const [addr, setAddr] = useState("");
  const running = e.status === "running";
  const ready = e.status === "ready";
  const here = findInsn(func, hex(e.pc));

  const goMem = () => {
    try {
      e.setMemAddr(BigInt(addr.trim()));
      setAddr("");
    } catch {
      useStore.getState().showToast(t("emu.badValue"));
    }
  };
  const stopText =
    e.stop &&
    t(`emu.stop.${e.stop}`, {
      addr: hex(e.info),
      code: Number(BigInt.asIntN(32, e.info)),
      word: "0x" + e.info.toString(16).padStart(8, "0"),
    });

  const rows = [];
  for (let off = 0; off < MEM_BYTES; off += 16) rows.push(off);

  return (
    <div className="emu">
      <div className="emu-bar">
        <b>{t("emu.title")}</b>
        <button onClick={() => e.reset()} disabled={e.status === "loading"} title={t("emu.resetTitle")}>
          {t("emu.reset")}
        </button>
        <button onClick={() => e.back()} disabled={!ready || e.history === 0} title={t("emu.backTitle")}>
          {t("emu.back")}
        </button>
        <button onClick={() => e.back(true)} disabled={!ready || e.history === 0} title={t("emu.backRunTitle")}>
          {t("emu.backRun")}
        </button>
        <button onClick={() => e.step()} disabled={!ready} title={t("emu.stepTitle")}>
          {t("emu.step")}
        </button>
        <button onClick={() => e.stepOver()} disabled={!ready} title={t("emu.stepOverTitle")}>
          {t("emu.stepOver")}
        </button>
        <button onClick={() => e.stepOut()} disabled={!ready} title={t("emu.stepOutTitle")}>
          {t("emu.stepOut")}
        </button>
        {running ? (
          <button onClick={() => e.pause()} title={t("emu.pauseTitle")}>
            {t("emu.pause")}
          </button>
        ) : (
          <button onClick={() => e.run()} disabled={!ready} title={t("emu.runTitle")}>
            {t("emu.run")}
          </button>
        )}
        <span className="mono">{ready || running ? `pc ${hex(e.pc)}` : ""}</span>
        {here && (
          <span className="mono emu-next">
            {here.m} {here.o}
          </span>
        )}
        <span className="dim">
          {ready || running
            ? t("emu.steps", { n: e.steps.toString() })
            : e.status === "loading"
              ? t("emu.loading")
              : ""}
        </span>
        {stopText && <span className={"emu-stop " + e.stop}>{stopText}</span>}
        <span className="sp" />
        <button onClick={() => e.close()} title={t("common.close")}>
          ✕
        </button>
      </div>
      {e.error ? (
        <div className="emu-error">{e.error}</div>
      ) : (
        <div className="emu-body">
          <div className="emu-col emu-regs">
            <h4>{t("emu.registers")}</h4>
            <div className="regs">
              {e.names.map((name, i) => (
                <div key={name} className={e.regs[i] !== e.prev[i] ? "chg" : ""}>
                  <span className="dim">{name}</span>
                  <span className="mono val" title={e.regs[i]?.toString()} onClick={() => ready && e.editReg(i)}>
                    {e.regs[i] === undefined ? "" : word(e.regs[i], e.bits)}
                  </span>
                </div>
              ))}
            </div>
          </div>
          <div className="emu-col emu-mem">
            <h4>
              {t("emu.memory")}
              <input
                className="mono"
                placeholder={t("emu.memoryGo")}
                value={addr}
                onChange={ev => setAddr(ev.target.value)}
                onKeyDown={ev => ev.key === "Enter" && goMem()}
              />
              <button
                disabled={!ready}
                title={t("emu.watchTitle")}
                onClick={() => e.addWatch(e.memAddr, 4, WATCH_WRITE)}
              >
                {t("emu.watch")}
              </button>
            </h4>
            <div className="mono mem">
              {e.mem.length === 0 && <div className="dim">{t("emu.unmapped", { addr: hex(e.memAddr) })}</div>}
              {rows
                .filter(off => off < e.mem.length)
                .map(off => {
                  const bytes = Array.from(e.mem.slice(off, off + 16));
                  return (
                    <div key={off}>
                      <span className="a">{(e.memAddr + BigInt(off)).toString(16).padStart(digits(e.bits), "0")}</span>{" "}
                      {bytes.map((b, i) => (
                        <span key={i} className={b !== e.prevMem[off + i] ? "chg" : b === 0 ? "z" : ""}>
                          {b.toString(16).padStart(2, "0")}{" "}
                        </span>
                      ))}
                      <span className="dim">
                        {" "}
                        {bytes.map(b => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("")}
                      </span>
                    </div>
                  );
                })}
            </div>
          </div>
          <div className="emu-col emu-out">
            <h4>{t("emu.output")}</h4>
            <pre className="mono">{e.output}</pre>
            <h4>{t("emu.breakpoints")}</h4>
            <div className="mono">
              {e.breakpoints.length === 0 && <span className="dim">{t("emu.noBreakpoints")}</span>}
              {e.breakpoints.map(b => (
                <span key={b} className="chip" onClick={() => e.toggleBreakpoint(b)} title={t("emu.removeTitle")}>
                  {b} ✕
                </span>
              ))}
              {e.watches.map((w, i) => (
                <span key={i} className="chip" onClick={() => e.removeWatch(i)} title={t("emu.removeTitle")}>
                  {(w.mode & WATCH_READ ? "r" : "") + (w.mode & WATCH_WRITE ? "w" : "")} {hex(w.addr)}+{w.len} ✕
                </span>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
