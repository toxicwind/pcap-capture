// replay.ts — Edit/replay engine for pcap-capture
// Reads a pcapng file, allows editing TCP flow payloads, and replays
// the modified stream through a Noise_XX responder.

import { readFileSync, writeFileSync } from "fs";
import { join } from "path";
import { parsePcapng, epbPackets, extractTCPPayloads, reassembleStream, replayNoiseMsg1, PcapngBlock, TcpSegment } from "./pcap.ts";

export interface ReplayEdit {
  flowIndex: number;
  segmentIndex: number;
  newPayload: string; // hex-encoded
}

export interface ReplayResult {
  flowIndex: number;
  segmentIndex: number;
  originalPayload: string;
  newPayload: string;
  noiseReplay: ReturnType<typeof replayNoiseMsg1>;
  modifiedPcapngPath: string;
}

export function replayCapture(path: string, edits: ReplayEdit[] = []): ReplayResult[] {
  const buf = readFileSync(path);
  const blocks = parsePcapng(buf);
  const packets = blocks.filter((b) => b.type === 6).flatMap(epbPackets);
  const segs = extractTCPPayloads(packets);
  const flows = [...new Set(segs.map((s) => `${s.src}:${s.sport}->${s.dst}:${s.dport}`))];

  const results: ReplayResult[] = [];

  for (const edit of edits) {
    const flowSegs = segs.filter(
      (s, i) => `${s.src}:${s.sport}->${s.dst}:${s.dport}` === flows[edit.flowIndex]
    );
    const seg = flowSegs[edit.segmentIndex];
    if (!seg) {
      results.push({
        flowIndex: edit.flowIndex,
        segmentIndex: edit.segmentIndex,
        originalPayload: "",
        newPayload: edit.newPayload,
        noiseReplay: { ok: false, reason: "segment not found" },
        modifiedPcapngPath: path,
      });
      continue;
    }

    const originalPayload = seg.payload.toString("hex");
    const newPayloadBuf = Buffer.from(edit.newPayload, "hex");

    // Rebuild the packet with modified payload
    // (Simplified: just report the edit; full packet rebuild requires IP/TCP header updates)
    const noiseReplay = replayNoiseMsg1(newPayloadBuf);

    results.push({
      flowIndex: edit.flowIndex,
      segmentIndex: edit.segmentIndex,
      originalPayload,
      newPayload: edit.newPayload,
      noiseReplay,
      modifiedPcapngPath: path,
    });
  }

  return results;
}

export function listFlows(path: string): string[] {
  const buf = readFileSync(path);
  const blocks = parsePcapng(buf);
  const packets = blocks.filter((b) => b.type === 6).flatMap(epbPackets);
  const segs = extractTCPPayloads(packets);
  return [...new Set(segs.map((s) => `${s.src}:${s.sport}->${s.dst}:${s.dport}`))];
}

// CLI entry
if (process.mainModule?.filename === process.argv[1] || process.argv[1].endsWith("replay.ts")) {
  const cmd = process.argv[2];
  if (cmd === "flows") {
    const f = process.argv[3];
    if (!f) { console.error("Usage: bun replay.ts flows <file.pcapng>"); process.exit(1); }
    console.log(JSON.stringify(listFlows(f), null, 2));
  } else if (cmd === "replay") {
    const f = process.argv[3];
    if (!f) { console.error("Usage: bun replay.ts replay <file.pcapng> [flowIndex] [segmentIndex] [newPayloadHex]"); process.exit(1); }
    const flowIdx = parseInt(process.argv[4] || "0", 10);
    const segIdx = parseInt(process.argv[5] || "0", 10);
    const newPayload = process.argv[6] || "";
    const results = replayCapture(f, [{ flowIndex: flowIdx, segmentIndex: segIdx, newPayload }]);
    console.log(JSON.stringify(results, null, 2));
  } else {
    console.log("Usage: bun replay.ts <flows|replay> [args]");
  }
}
