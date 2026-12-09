---
name: open-packet-tracer
description: >-
  Build, simulate, verify, and inspect native Cisco Packet Tracer 9.0 (.pkt and .pkz)
  network labs offline via a zero-dependency Node.js CLI. Use when the user asks to
  create, edit, troubleshoot, explain, or inspect Cisco Packet Tracer topologies,
  .pkt/.pkz files, CCNA/CCNP labs, VLAN/trunk/Router-on-a-Stick, DHCP, OSPF/static
  routing, ACLs, or WLC-3504/LAP-PT wireless networks, or convert a network diagram
  into a working Packet Tracer file.
license: MIT
compatibility: Requires Node.js >= 18 (zero external npm dependencies; runs fully offline).
metadata:
  author: rabiulrahat
  version: "1.0.0"
  repository: https://github.com/rabiulrahat/open-packet-tracer
---

# OpenPacketTracer Skill

Build, compile, verify, and inspect native **Cisco Packet Tracer 9.0.1.0858** `.pkt` and `.pkz` files completely offline using the bundled Node.js CLI at [opt-cli.mjs](./scripts/opt-cli.mjs).

Set `CLI` relative to this skill folder before running commands:

```bash
CLI="<path-to-this-skill-dir>/scripts/opt-cli.mjs"
```

## Quick Commands

| Task | Command |
| :--- | :--- |
| List starter templates | `node "$CLI" presets` |
| Print a preset script | `node "$CLI" presets show lab-roas-dhcp` |
| List supported models & ports | `node "$CLI" models` |
| Compile `.pkt` (+ optional `.pkz` / `.xml`) | `node "$CLI" build lab.ptbuilder -o lab.pkt --pkz lab.pkz` |
| Summarize VLANs, IPs, OSPF, ACLs, WLC | `node "$CLI" analyze lab.ptbuilder` |
| Run all auto-guided packet checks | `node "$CLI" simulate lab.ptbuilder --all-guided` |
| Assert specific pass or ACL drop | `node "$CLI" simulate lab.ptbuilder --from HostA --to HostB --proto icmp --expect pass` |
| Inspect an existing `.pkt` / `.pkz` | `node "$CLI" inspect lab.pkt --configs` |

Inputs to `build`, `analyze`, and `simulate` accept a `.ptbuilder` script file, a JSON `{ devices, links }` file, Markdown containing a ```` ```ptbuilder ```` block, `-` (stdin), or `--preset <id>`. Pass `--json` to any subcommand for structured output.

## Standard Build & Verify Workflow

1. **Author or transcribe the topology** into a `.ptbuilder` script (or JSON) using [PTBuilder DSL Reference](./references/ptbuilder-dsl.md) and [Examples](./references/examples.md). When transcribing an image/diagram, reproduce every visible hostname, device model, port label, cable type, IP/subnet, VLAN, routing protocol, ACL, and `(x, y)` coordinate cleanly.
2. **Compile the native `.pkt` (and `.pkz` if needed):**
   ```bash
   node "$CLI" build lab.ptbuilder -o out/lab.pkt --pkz out/lab.pkz
   ```
   Check the printed summary for DHCP lease resolution, OSPF adjacencies, and any warnings (`DHCP failed`, `Wireless Association Failed`, etc.).
3. **Inspect architecture & guided checks:**
   ```bash
   node "$CLI" analyze lab.ptbuilder
   ```
   Confirm every VLAN has expected members and gateways, DHCP hosts receive expected IPs, and no endpoint shows `Unassigned`.
4. **Verify packet forwarding and security policies (`--expect pass|drop` exits code `2` on mismatch):**
   ```bash
   node "$CLI" simulate lab.ptbuilder --all-guided
   node "$CLI" simulate lab.ptbuilder --from Guest-Laptop --to Admin-PC --proto icmp --expect drop
   node "$CLI" simulate lab.ptbuilder --from Sales-PC --proto dhcp --expect pass
   ```
   If a hop drops unexpectedly (`shutdown`, trunk VLAN mismatch, missing route, Wi-Fi passphrase/SSID mismatch, or unintended ACL rule), fix the `.ptbuilder` script, rebuild, and re-simulate until every pass/drop test succeeds.
5. **Deliver to the user:** Provide the compiled `.pkt` / `.pkz` file path(s), a concise IP & VLAN table, and the exact Packet Tracer CLI verification commands.

## Inspecting or Repairing Existing `.pkt` / `.pkz` Files

When the user supplies an existing Packet Tracer archive:

1. Run `node "$CLI" inspect path/to/lab.pkt --configs` (works on `.pkz` too; add `--dump-xml raw.xml` if XML inspection is needed).
2. Identify misconfigured IOS commands, missing trunks/subinterfaces, wrong gateways, or ACL errors.
3. Either rebuild an updated `.ptbuilder` script using `-o fixed.pkt` (optionally passing `--seed path/to/lab.pkt` to preserve custom seed device templates).

## Critical Packet Tracer 9.0 Rules

- **Exact native models:** Use `"2911"`, `"2960-24TT"`, `"WLC-3504"`, `"LAP-PT"`, `"Server-PT"`, `"PC-PT"`, `"Laptop-PT"`, or `"Laptop-PT-Wireless"`.
- **Bring every router interface up:** Always put `no shutdown` on **both** the physical parent interface (e.g., `GigabitEthernet0/0`) and every `GigabitEthernet0/0.<vlan>` subinterface.
- **Match dot1Q & switch trunks:** Ensure every VLAN used on subinterfaces appears in `switchport trunk allowed vlan ...` on the uplink switchport, with matching `native` VLAN tags (`encapsulation dot1Q <id> native` <-> `switchport trunk native vlan <id>`).
- **Use correct cable types:** `"cross"` for router-to-router or switch-to-switch copper links; `"straight"` for router-to-switch, host-to-switch, WLC-to-switch, and AP-to-switch links.
- **Wireless (WLC-3504 + LAP-PT + WPC300N):** Do **not** cable `Laptop-PT-Wireless` with `addLink`. Configure `configureWlcIp`, `configureWlcAdmin`, `configureWlcInterface`, `configureWlcWlan`, and `configureWifi` with matching SSID, VLAN ID, and passphrase (`WPA2-PSK`), plus DHCP pool + `option 43 ip <wlc-ip>` if using router DHCP. `LAP-PT` is pre-powered in the bundled seed.
- **IOS shortcuts handled automatically:** `interface range FastEthernet0/1 - 12`, short interface names (`gi0/0`, `fa0/1`), and `vlan <id>` / `name <label>` VLAN database entries are expanded and injected into Packet Tracer `VLANS` XML automatically.
- **Strict non-evaluating DSL:** Use static literals, `const`/`let`, `+` string concatenation, and string arrays — never `${...}` template interpolation, loops, or helper function calls.

## References

- [PTBuilder DSL Reference](./references/ptbuilder-dsl.md) — Device catalog, port names, all 10 functions, JSON schema, and parser rules.
- [Examples](./references/examples.md) — Complete ROAS + DHCP, OSPF Dual-Branch, WLC Wireless VLAN, and JSON topology examples.
