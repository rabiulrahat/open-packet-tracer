// Starter lab templates bundled with OpenPacketTracer.

export const PRESET_LABS = [
  {
    id: 'lab-wlc-vlan',
    title: 'Corp & Guest WLC VLAN Lab',
    shortTitle: 'WLC Wireless VLAN',
    subtitle: 'Router · Switch · WLC · Wi-Fi',
    slug: 'wlc-corp-guest-lab',
    script: `addDevice("R1", "2911", 440, 70);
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

configureIosDevice("SW1", \`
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
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 99
 spanning-tree portfast
 no shutdown
interface FastEthernet0/2
 switchport mode access
 switchport access vlan 99
 spanning-tree portfast
 no shutdown
interface FastEthernet0/3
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
\`);

configureIosDevice("R1", \`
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
\`);`,
    guide: `### Lab Summary
Compiled 9 devices for Packet Tracer **9.0.1.0858** with pre-powered \`LAP-1\`, \`WPC300N\` laptops, WLC SSIDs (\`Corp-WLAN\`, \`Guest-WLAN\`), and Guest ACL isolation.

### Quick Verification
1. On **Admin-PC** (\`192.168.99.10\`), test \`ping 192.168.99.1\`, \`ping 192.168.99.2\`, and \`ping 203.0.113.10\`.
2. Click **Fast Forward Time** twice in Packet Tracer so \`LAP-1\` joins \`WLC-1\` (\`admin\` / \`Cisco123!\`).
3. From **Guest-Laptop**, \`ping 203.0.113.10\` succeeds while \`ping 192.168.10.1\` is blocked by \`BLOCK_GUEST_INTERNAL\`.`
  },
  {
    id: 'lab-ospf-branch',
    title: 'OSPF Dual-Branch Routing Lab',
    shortTitle: 'OSPF Dual-Branch',
    subtitle: '2 Routers · Area 0 · /30',
    slug: 'ospf-dual-branch-lab',
    script: `addDevice("HQ-R1", "2911", 260, 120);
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

configureIosDevice("HQ-R1", \`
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
\`);

configureIosDevice("Branch-R2", \`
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
\`);`,
    guide: `### OSPF Area 0 Dual-Branch Lab Ready

Both routers are pre-configured with OSPF Process 1, explicit router IDs (\`1.1.1.1\` and \`2.2.2.2\`), and passive LAN interfaces.

### Verification Steps
1. Open **HQ-R1 → CLI** and run \`show ip ospf neighbor\` to verify \`FULL/DR\` adjacency with \`172.16.0.2\`.
2. Run \`show ip route ospf\` to confirm \`10.20.1.0/24\` is learned via \`172.16.0.2\`.
3. From **HQ-PC1**, run \`ping 10.20.1.10\` — end-to-end routing works immediately on open.`
  },
  {
    id: 'lab-roas-dhcp',
    title: 'Router-on-a-Stick + DHCP Lab',
    shortTitle: 'Router-on-a-Stick',
    subtitle: '3 VLANs · DHCP · Server',
    slug: 'roas-vlan-dhcp-lab',
    script: `addDevice("Core-R1", "2911", 460, 90);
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

configureIosDevice("Access-SW1", \`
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
\`);

configureIosDevice("Core-R1", \`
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
\`);`,
    guide: `### Router-on-a-Stick + DHCP Lab Compiled

All three VLANs (\`10\`, \`20\`, \`30\`) are trunked between \`Core-R1\` and \`Access-SW1\`, with DHCP pools ready for \`Sales-PC\` and \`Eng-PC\`.

### Verification Steps
1. Click **Fast Forward Time** (\`⏩\`) in Packet Tracer so DHCP leases complete.
2. On **Sales-PC**, run \`ipconfig\` (expect \`192.168.10.11\`) and \`ping 192.168.30.10\`.`
  }
];

export function getPresetById(id) {
  return PRESET_LABS.find(p => p.id === id) || null;
}
