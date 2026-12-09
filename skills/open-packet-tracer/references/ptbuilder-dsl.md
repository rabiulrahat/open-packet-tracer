# PTBuilder DSL & JSON Reference

`opt-cli.mjs` compiles either **PTBuilder scripts** (raw JS/text or Markdown fenced inside ```` ```ptbuilder ````) or **JSON topology objects** into native Cisco Packet Tracer `9.0.1.0858` `.pkt`/`.pkz` files via a strict recursive-descent literal parser (no `eval` or `new Function`).

---

## Native Seed Device Models & Exact Ports

| Model (`addDevice`) | PT Type | Role | Default Ports | Accepted Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `"2911"` | `Router` | Router | `GigabitEthernet0/0`, `GigabitEthernet0/1`, `GigabitEthernet0/2` | `router-pt`, `1941`, `2901`, `4321`, `4331`, `isr4321` |
| `"2960-24TT"` | `Switch` | L2 Switch | `FastEthernet0/1` .. `FastEthernet0/24`, `GigabitEthernet0/1`, `GigabitEthernet0/2` | `switch-pt`, `2960`, `3560-24ps`, `3650-24ps` |
| `"WLC-3504"` | `WirelessController` | WLC | `GigabitEthernet1` .. `GigabitEthernet4` | `wlc`, `wlc-2504` |
| `"LAP-PT"` | `AccessPoint` | Lightweight AP | `GigabitEthernet0` (pre-powered AC adaptor) | `ap-pt`, `lap`, `3702i` |
| `"Server-PT"` | `Server` | Server | `FastEthernet0` | `server` |
| `"PC-PT"` | `Pc` | Desktop PC | `FastEthernet0` | `pc` |
| `"Laptop-PT"` | `Pc` | Wired Laptop | `FastEthernet0` | `laptop` |
| `"Laptop-PT-Wireless"` | `Pc` | Wi-Fi Laptop (`WPC300N`) | `Wireless0` (no wired `addLink`) | `laptop-wireless` |

> Tip: Passing `--seed custom.pkt` lets you pull device XML templates from any Packet Tracer save file (matching custom models or other PT versions).

---

## Allowed PTBuilder Functions

Only these 10 functions are permitted:

1. **`addDevice(name, model, x, y)`**
   - Creates a node positioned on the Logical Workspace (`x`: `80..880`, `y`: `60..540`).
   - Also auto-places nodes in `PHYSICALWORKSPACE` (hosts on the office floor, switches/routers/WLCs in the rack) with valid `PHYSICAL` UUID paths.

2. **`addLink(devA, portA, devB, portB, cable)`**
   - `cable`: `"straight"` (default), `"cross"` / `"crossover"`, `"serial"`, `"console"`, `"fiber"`.
   - Use `"cross"` for router-to-router and switch-to-switch links; `"straight"` otherwise.

3. **`configureIosDevice(name, iosConfigStringOrArray)`**
   - Attaches IOS CLI lines to a router or switch.
   - Automatically canonicalized into both `RUNNINGCONFIG` and `STARTUPCONFIG`:
     - Strips transient prompt commands (`enable`, `conf t`, `end`, `exit`, `write memory`).
     - Expands short names (`interface gi0/0.10` -> `interface GigabitEthernet0/0.10`, `fa0/1` -> `interface FastEthernet0/1`, `se0/0/0`, `lo0`, `vl10`).
     - Expands `interface range FastEthernet0/1 - 4, fa0/6` into separate interface blocks (up to 64 ports per range).
     - Parses `vlan <id>` / `name <label>` blocks and writes sorted `<VLANS>` XML entries so Packet Tracer switches load VLANs immediately without `vlan.dat` errors.

4. **`configurePcIp(name, isDhcpBool, ip, mask, gateway, dns)`**
   - For static host/server: `configurePcIp("App-Srv", false, "192.168.30.10", "255.255.255.0", "192.168.30.1", "")`.
   - For DHCP host: `configurePcIp("Sales-PC", true, "", "", "", "")`.

5. **`configureWlcIp(name, ip, mask, gateway, dns)`**
   - Sets the WLC management interface IP/mask/gateway (static).

6. **`configureWlcAdmin(name, username, password)`**
   - Provisions WLC local admin account (`"admin"`, `"Cisco123!"` defaults) and sets `IN_SETUP_MODE` to `false`.

7. **`configureWlcInterface(name, ifaceName, vlanId, ip, mask, gateway, dhcpServerIp, physPort)`**
   - Clones WLC management port into a dynamic VLAN interface (e.g. `vlan10` on physical port `1`).
   - `dhcpServerIp` defaults to `gateway`.

8. **`configureWlcWlan(name, id, profileName, ssid, vlanId, ifaceName, passphrase, security)`**
   - Registers a `WLAN_CONFIG` entry and adds it to `AP_GROUPS > default-group` so `LAP-PT` broadcasts immediately.
   - `security`: `"WPA2-PSK"` (with `passphrase`) or `"Open"` (with `""`).

9. **`configureWifi(name, ssid, passphrase, security)`**
   - Configures `"Laptop-PT-Wireless"` (`WIRELESS_CLIENT` profile) to auto-connect via `WPA2-PSK` or `Open` with DHCP enabled.

10. **`addNote(...)`**
    - Allowed no-op annotation helper.

---

## Safe Parser Syntax Constraints

The PTBuilder parser supports:
- Single/double-quoted strings and backtick multi-line strings **without** `${...}` interpolation
- Numeric literals (`+`/`-` unary and `+` addition), `true`, `false`, `null`, `undefined`
- `const` / `let` / `var` scalar or array declarations
- `+` string concatenation
- Array literals `[...]` (useful for passing line arrays to `configureIosDevice`)
- `// ...` and `/* ... */` comments

Disallowed (throws `Security error:`):
- `${...}` template interpolation
- Dot property access (`.`), loops (`for`/`while`), conditionals, function definitions, or external globals (`window`, `fetch`, `eval`, `Function`, `document`, `constructor`, `__proto__`).

---

## Alternative JSON Input Format

`build`, `analyze`, and `simulate` also accept JSON `{ "devices": [...], "links": [...] }` directly or inside a ```` ```json ```` block:

```json
{
  "devices": [
    {
      "name": "R1",
      "model": "2911",
      "x": 420,
      "y": 100,
      "ios": [
        "hostname R1",
        "interface GigabitEthernet0/0",
        " ip address 192.168.1.1 255.255.255.0",
        " no shutdown"
      ]
    },
    { "name": "SW1", "model": "2960-24TT", "x": 420, "y": 250 },
    { "name": "PC1", "model": "PC-PT", "x": 420, "y": 400, "ip": "192.168.1.10", "mask": "255.255.255.0", "gateway": "192.168.1.1" }
  ],
  "links": [
    { "from": "R1", "fromPort": "GigabitEthernet0/0", "to": "SW1", "toPort": "GigabitEthernet0/1", "type": "straight" },
    { "from": "PC1", "fromPort": "FastEthernet0", "to": "SW1", "toPort": "FastEthernet0/1", "type": "straight" }
  ]
}
```

Optional JSON fields on a device: `dhcp`, `dns`, `wlcIp`, `wlcAdmin`, `wlcInterfaces`, `wlcWlans`, `wifi`.

---

## Packet Simulation Coverage (`NetSim`)

The CLI's `analyze` and `simulate` commands model:
- **Layer 2 Switching:** Access ports (`access vlan`), 802.1Q trunks (`native vlan`, `allowed vlan` lists/ranges/add/none), `shutdown` port state, and `interface range` expansion.
- **Wireless & CAPWAP:** Distance-nearest `LAP-PT` AP association, SSID + WPA2-PSK passphrase validation against `WLC-3504` WLANs, and CAPWAP tunneling between AP and WLC over the management VLAN.
- **DHCP:** Traces broadcast reachability from DHCP hosts / Wi-Fi clients to router `ip dhcp pool` + `ip dhcp excluded-address`, resolving deterministic `.11`/first-free runtime leases.
- **Layer 3 Routing:** Connected interfaces (physical + dot1Q subinterfaces + SVIs), static `ip route`, and OSPF area neighbor discovery + shortest-hop Bellman-Ford route calculation (`passive-interface` honored).
- **ACLs:** Standard (`< 100` / `ip access-list standard`) and extended (`ip access-list extended`) inbound and outbound `ip access-group` ACL evaluation for `icmp` and `http` (`eq 80` / `www`).
