# pcap-capture

Live network capture product for the geode inference plane. Captures PC + tailscale + kite traffic via tcpdump, parses pcapng, reassembles TCP flows, and supports edit/replay.

## Structure

```
src/
  capture.ts      # Live tcpdump capture orchestrator
  pcap.ts         # Pcapng parser + TCP reassembly + Noise replay (from hatch-kite-cli)
  replay.ts       # Edit/replay engine
  noise.ts        # Noise_XX handshake state (from hatch-kite-cli)
bin/
  capture.sh      # tcpdump launcher for PC/tailscale/kite interfaces
```

## Usage

```bash
# Start live capture on all interfaces
./bin/capture.sh

# Parse a pcapng file
bun src/pcap.ts parse /path/to/capture.pcapng

# Replay a captured flow
bun src/replay.ts replay /path/to/capture.pcapng --flow 0
```
