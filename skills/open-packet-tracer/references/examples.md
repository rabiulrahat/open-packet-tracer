# OpenPacketTracer Examples

All examples below can be saved directly to a `.ptbuilder` (or `.json`) file and compiled + verified with [opt-cli.mjs](../scripts/opt-cli.mjs).

---

## Example 1: Router-on-a-Stick + DHCP + App Server (`roas.ptbuilder`)

```javascript
addDevice("Core-R1", "2911", 460, 90);
addDevice("Access-SW1", "2960-24TT", 460, 250);
addDevice("Sales-PC", "PC-PT", 240, 420);
addDevice("Eng-PC", "PC-PT", 460, 420);
addDevice("App-Srv", "Server-PT", 680, 420);

addLink("Core-R1", "GigabitEthernet0/0", "Access-SW1", "GigabitEthernet0/1", "straight");
addLink("Sales-PC", "FastEthernet0", "Access-SW1", "FastEthernet0/1", "straight");
addLink("Eng-PC", "FastEthernet0", "Access-SW1", "FastEthernet0/2", "straight");
addLink("App-Srv", "FastEthernet0", "Access-SW1", "FastEthernet0/3", "straight");

configurePcIp("Sales-PC", true, "", "", "", "");
configurePcIp("Eng-PC", true, "", "", "", "");
configurePcIp("App-Srv", false, "192.168.30.10", "255.255.255.0", "192.168.30.1", "");

configureIosDevice("Access-SW1", `
enable
configure terminal
hostname Access-SW1
vlan 10
 name Sales
vlan 20
 name Engineering
vlan 30
 name Servers
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30
 no shutdown
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
interface FastEthernet0/2
 switchport mode access
 switchport access vlan 20
 spanning-tree portfast
interface FastEthernet0/3
 switchport mode access
 switchport access vlan 30
 spanning-tree portfast
end
write memory
`);

configureIosDevice("Core-R1", `
enable
configure terminal
hostname Core-R1
ip dhcp excluded-address 192.168.10.1 192.168.10.10
ip dhcp excluded-address 192.168.20.1 192.168.20.10
ip dhcp pool SALES
 network 192.168.10.0 255.255.255.0
 default-router 192.168.10.1
ip dhcp pool ENG
 network 192.168.20.0 255.255.255.0
 default-router 192.168.20.1
interface GigabitEthernet0/0
 no shutdown
interface GigabitEthernet0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/0.20
 encapsulation dot1Q 20
 ip address 192.168.20.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/0.30
 encapsulation dot1Q 30
 ip address 192.168.30.1 255.255.255.0
 no shutdown
end
write memory
`);
```

Compile & verify:
```bash
node "$CLI" build roas.ptbuilder -o roas.pkt --pkz roas.pkz
node "$CLI" simulate roas.ptbuilder --from Sales-PC --proto dhcp --expect pass
node "$CLI" simulate roas.ptbuilder --from Sales-PC --to App-Srv --proto icmp --expect pass
```

---

## Example 2: OSPF Dual-Branch Area 0 (`ospf.ptbuilder`)

```javascript
addDevice("HQ-R1", "2911", 260, 120);
addDevice("Branch-R2", "2911", 660, 120);
addDevice("HQ-SW1", "2960-24TT", 260, 290);
addDevice("Branch-SW2", "2960-24TT", 660, 290);
addDevice("HQ-PC1", "PC-PT", 180, 450);
addDevice("Branch-PC2", "PC-PT", 740, 450);

addLink("HQ-R1", "GigabitEthernet0/1", "Branch-R2", "GigabitEthernet0/1", "cross");
addLink("HQ-R1", "GigabitEthernet0/0", "HQ-SW1", "GigabitEthernet0/1", "straight");
addLink("Branch-R2", "GigabitEthernet0/0", "Branch-SW2", "GigabitEthernet0/1", "straight");
addLink("HQ-PC1", "FastEthernet0", "HQ-SW1", "FastEthernet0/1", "straight");
addLink("Branch-PC2", "FastEthernet0", "Branch-SW2", "FastEthernet0/1", "straight");

configurePcIp("HQ-PC1", false, "10.10.1.10", "255.255.255.0", "10.10.1.1", "");
configurePcIp("Branch-PC2", false, "10.20.1.10", "255.255.255.0", "10.20.1.1", "");

configureIosDevice("HQ-R1", `
enable
configure terminal
hostname HQ-R1
interface GigabitEthernet0/0
 ip address 10.10.1.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 172.16.0.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 1.1.1.1
 network 10.10.1.0 0.0.0.255 area 0
 network 172.16.0.0 0.0.0.3 area 0
 passive-interface GigabitEthernet0/0
end
write memory
`);

configureIosDevice("Branch-R2", `
enable
configure terminal
hostname Branch-R2
interface GigabitEthernet0/0
 ip address 10.20.1.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 172.16.0.2 255.255.255.252
 no shutdown
router ospf 1
 router-id 2.2.2.2
 network 10.20.1.0 0.0.0.255 area 0
 network 172.16.0.0 0.0.0.3 area 0
 passive-interface GigabitEthernet0/0
end
write memory
`);
```

Compile & verify:
```bash
node "$CLI" build ospf.ptbuilder -o ospf.pkt
node "$CLI" simulate ospf.ptbuilder --from HQ-PC1 --to Branch-PC2 --proto icmp --expect pass
```

---

## Example 3: Corp & Guest WLC Wireless VLAN + ACL Isolation (`wlc.ptbuilder`)

```javascript
addDevice("R1", "2911", 440, 70);
addDevice("SW1", "2960-24TT", 440, 210);
addDevice("WLC-1", "WLC-3504", 120, 350);
addDevice("RADIUS-Srv", "Server-PT", 280, 350);
addDevice("Admin-PC", "PC-PT", 440, 350);
addDevice("Ext-Web-Srv", "Server-PT", 600, 350);
addDevice("LAP-1", "LAP-PT", 760, 350);
addDevice("Corp-Laptop", "Laptop-PT-Wireless", 660, 500);
addDevice("Guest-Laptop", "Laptop-PT-Wireless", 850, 500);

addLink("R1", "GigabitEthernet0/0", "SW1", "GigabitEthernet0/1", "straight");
addLink("WLC-1", "GigabitEthernet1", "SW1", "GigabitEthernet0/2", "straight");
addLink("LAP-1", "GigabitEthernet0", "SW1", "FastEthernet0/1", "straight");
addLink("RADIUS-Srv", "FastEthernet0", "SW1", "FastEthernet0/2", "straight");
addLink("Admin-PC", "FastEthernet0", "SW1", "FastEthernet0/3", "straight");
addLink("Ext-Web-Srv", "FastEthernet0", "SW1", "FastEthernet0/4", "straight");

configurePcIp("RADIUS-Srv", false, "192.168.99.5", "255.255.255.0", "192.168.99.1", "");
configurePcIp("Admin-PC", false, "192.168.99.10", "255.255.255.0", "192.168.99.1", "");
configurePcIp("Ext-Web-Srv", false, "203.0.113.10", "255.255.255.0", "203.0.113.1", "");
configureWlcIp("WLC-1", "192.168.99.2", "255.255.255.0", "192.168.99.1", "");
configureWlcAdmin("WLC-1", "admin", "Cisco123!");
configureWlcInterface("WLC-1", "vlan10", 10, "192.168.10.2", "255.255.255.0", "192.168.10.1", "192.168.10.1", 1);
configureWlcInterface("WLC-1", "vlan20", 20, "192.168.20.2", "255.255.255.0", "192.168.20.1", "192.168.20.1", 1);
configureWlcWlan("WLC-1", 1, "Corp-WLAN", "Corp-WLAN", 10, "vlan10", "CorpSecure123", "WPA2-PSK");
configureWlcWlan("WLC-1", 2, "Guest-WLAN", "Guest-WLAN", 20, "vlan20", "GuestWiFi123", "WPA2-PSK");
configureWifi("Corp-Laptop", "Corp-WLAN", "CorpSecure123", "WPA2-PSK");
configureWifi("Guest-Laptop", "Guest-WLAN", "GuestWiFi123", "WPA2-PSK");

configureIosDevice("SW1", `
enable
configure terminal
hostname SW1
vlan 10
 name Corp-WLAN
vlan 20
 name Guest-WLAN
vlan 30
 name External-Web
vlan 99
 name Management
exit
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,30,99
 no shutdown
interface GigabitEthernet0/2
 switchport mode trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,99
 no shutdown
interface range FastEthernet0/1 - 3
 switchport mode access
 switchport access vlan 99
 spanning-tree portfast
 no shutdown
interface FastEthernet0/4
 switchport mode access
 switchport access vlan 30
 spanning-tree portfast
 no shutdown
end
write memory
`);

configureIosDevice("R1", `
enable
configure terminal
hostname R1
ip dhcp excluded-address 192.168.99.1 192.168.99.20
ip dhcp excluded-address 192.168.10.1 192.168.10.10
ip dhcp excluded-address 192.168.20.1 192.168.20.10
ip dhcp pool MGMT_POOL
 network 192.168.99.0 255.255.255.0
 default-router 192.168.99.1
 option 43 ip 192.168.99.2
ip dhcp pool CORP_POOL
 network 192.168.10.0 255.255.255.0
 default-router 192.168.10.1
ip dhcp pool GUEST_POOL
 network 192.168.20.0 255.255.255.0
 default-router 192.168.20.1
exit
ip access-list extended BLOCK_GUEST_INTERNAL
 deny ip 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255
 deny ip 192.168.20.0 0.0.0.255 192.168.99.0 0.0.0.255
 permit ip any any
exit
interface GigabitEthernet0/0
 no shutdown
interface GigabitEthernet0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/0.20
 encapsulation dot1Q 20
 ip address 192.168.20.1 255.255.255.0
 ip access-group BLOCK_GUEST_INTERNAL in
 no shutdown
interface GigabitEthernet0/0.30
 encapsulation dot1Q 30
 ip address 203.0.113.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/0.99
 encapsulation dot1Q 99 native
 ip address 192.168.99.1 255.255.255.0
 no shutdown
end
write memory
`);
```

Compile & verify both allowed internet reachability and Guest-to-Admin ACL isolation:
```bash
node "$CLI" build wlc.ptbuilder -o wlc.pkt
node "$CLI" simulate wlc.ptbuilder --from Guest-Laptop --to Ext-Web-Srv --proto icmp --expect pass
node "$CLI" simulate wlc.ptbuilder --from Guest-Laptop --to Admin-PC --proto icmp --expect drop
```

---

## Example 4: Compact JSON Topology Input (`small.json`)

```json
{
  "devices": [
    {
      "name": "R1",
      "model": "2911",
      "x": 420,
      "y": 110,
      "ios": [
        "hostname R1",
        "interface GigabitEthernet0/0",
        " ip address 10.0.0.1 255.255.255.0",
        " no shutdown"
      ]
    },
    {
      "name": "SW1",
      "model": "2960-24TT",
      "x": 420,
      "y": 260,
      "ios": [
        "hostname SW1",
        "interface GigabitEthernet0/1",
        " switchport mode access",
        "interface FastEthernet0/1",
        " switchport mode access"
      ]
    },
    {
      "name": "PC1",
      "model": "PC-PT",
      "x": 420,
      "y": 410,
      "ip": "10.0.0.10",
      "mask": "255.255.255.0",
      "gateway": "10.0.0.1"
    }
  ],
  "links": [
    { "from": "R1", "fromPort": "GigabitEthernet0/0", "to": "SW1", "toPort": "GigabitEthernet0/1", "type": "straight" },
    { "from": "PC1", "fromPort": "FastEthernet0", "to": "SW1", "toPort": "FastEthernet0/1", "type": "straight" }
  ]
}
```

```bash
node "$CLI" build small.json -o small.pkt
node "$CLI" inspect small.pkt --configs
```
