// capture.ts — Live network capture orchestrator for pcap-capture product
// Spawns tcpdump on available interfaces (PC eth0, tailscale0, kite interfaces),
// writes pcapng files to ./captures/, and exposes a parse/replay API.

import { execSync, spawn } from "child_process";
import { readFileSync, existsSync, mkdirSync, readdirSync } from "fs";
import { join } from "path";
import { pcapExtract } from "./pcap.ts";

const CAPTURE_DIR = join(process.cwd(), "captures");
const INTERFACE_MAP: Record<string, string[]> = {
  pc: ["eth0", "en0", "enp*", "wlan0", "wlp*"],
  tailscale: ["tailscale0"],
  kite: ["kite*", "kite0", "kite1"],
};

export interface CaptureSession {
  interface: string;
  label: string;
  pid: number | null;
  startTime: number;
  outputFile: string;
  status: "running" | "stopped" | "error";
}

const sessions: Map<string, CaptureSession> = new Map();

function ensureCaptureDir() {
  if (!existsSync(CAPTURE_DIR)) mkdirSync(CAPTURE_DIR, { recursive: true });
}

function findInterface(candidates: string[]): string | null {
  try {
    const links = execSync("ip link show 2>/dev/null || ifconfig -a 2>/dev/null", { encoding: "utf-8", timeout: 5000 });
    const lines = links.split("\n");
    const ifaces: string[] = [];
    for (const line of lines) {
      const m = line.match(/^\d+:\s+([^:@]+)/);
      if (m) ifaces.push(m[1]);
    }
    for (const cand of candidates) {
      const regex = new RegExp("^" + cand.replace(/\*/g, ".*") + "$");
      for (const iface of ifaces) {
        if (regex.test(iface)) return iface;
      }
    }
  } catch {}
  return null;
}

export function startCapture(label: "pc" | "tailscale" | "kite", durationSec: number = 300): CaptureSession {
  ensureCaptureDir();
  const candidates = INTERFACE_MAP[label];
  const iface = findInterface(candidates);
  if (!iface) {
    const session: CaptureSession = {
      interface: "none",
      label,
      pid: null,
      startTime: Date.now(),
      outputFile: "",
      status: "error",
    };
    sessions.set(label, session);
    return session;
  }

  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const outputFile = join(CAPTURE_DIR, `${label}-${ts}.pcapng`);

  const proc = spawn("tcpdump", ["-i", iface, "-s", "65535", "-w", outputFile, "-G", String(durationSec), "-W", "1"], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  proc.stderr?.on("data", () => {});

  const session: CaptureSession = {
    interface: iface,
    label,
    pid: proc.pid ?? null,
    startTime: Date.now(),
    outputFile,
    status: "running",
  };
  sessions.set(label, session);

  setTimeout(() => {
    try { proc.kill("SIGTERM"); } catch {}
    session.status = "stopped";
  }, durationSec * 1000 + 2000);

  return session;
}

export function stopCapture(label: string): boolean {
  const s = sessions.get(label);
  if (!s || s.pid === null) return false;
  try { process.kill(s.pid, "SIGTERM"); } catch {}
  s.status = "stopped";
  return true;
}

export function listSessions(): CaptureSession[] {
  return Array.from(sessions.values());
}

export function listCaptures(): string[] {
  ensureCaptureDir();
  return readdirSync(CAPTURE_DIR)
    .filter((f) => f.endsWith(".pcapng"))
    .map((f) => join(CAPTURE_DIR, f))
    .sort((a, b) => b.localeCompare(a));
}

export function parseCapture(path: string) {
  const buf = readFileSync(path);
  return pcapExtract(buf);
}

export function replayCapture(path: string, flowIndex: number = 0) {
  const buf = readFileSync(path);
  const result = pcapExtract(buf);
  if (!result.replay.ok) return result;
  const flows = result.flows || [];
  if (flowIndex >= flows.length) {
    return { ...result, error: `flowIndex ${flowIndex} out of range (${flows.length} flows)` };
  }
  return result;
}

if (process.argv[1] && process.argv[1].endsWith("capture.ts")) {
  const cmd = process.argv[2];
  if (cmd === "start") {
    const label = (process.argv[3] as "pc" | "tailscale" | "kite") || "pc";
    const dur = parseInt(process.argv[4] || "300", 10);
    const s = startCapture(label, dur);
    console.log(JSON.stringify(s, null, 2));
  } else if (cmd === "stop") {
    const ok = stopCapture(process.argv[3] || "");
    console.log(JSON.stringify({ stopped: ok }, null, 2));
  } else if (cmd === "list") {
    console.log(JSON.stringify(listSessions(), null, 2));
  } else if (cmd === "files") {
    console.log(JSON.stringify(listCaptures(), null, 2));
  } else if (cmd === "parse") {
    const f = process.argv[3];
    if (!f || !existsSync(f)) { console.error("Usage: bun capture.ts parse <file.pcapng>"); process.exit(1); }
    console.log(JSON.stringify(parseCapture(f), null, 2));
  } else if (cmd === "replay") {
    const f = process.argv[3];
    const idx = parseInt(process.argv[4] || "0", 10);
    if (!f || !existsSync(f)) { console.error("Usage: bun capture.ts replay <file.pcapng> [flowIndex]"); process.exit(1); }
    console.log(JSON.stringify(replayCapture(f, idx), null, 2));
  } else {
    console.log("Usage: bun capture.ts <start|stop|list|files|parse|replay> [args]");
  }
}
