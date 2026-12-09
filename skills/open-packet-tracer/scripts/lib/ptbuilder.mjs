// Strict non-evaluating PTBuilder parser + native Packet Tracer 9.0.1.0858 XML builder & inspector.

import fs from 'node:fs';
import { DOMParser, XMLSerializer } from './xml-dom.mjs';
import { decodePkt, zlibDecompress } from './pkt-codec.mjs';

export const DEVICE_CATALOG = {
  '2911':       { ptType: 'Router', role: 'router', color: '#0284c7', ports: ['GigabitEthernet0/0','GigabitEthernet0/1','GigabitEthernet0/2'] },
  '1941':       { ptType: 'Router', role: 'router', color: '#0284c7', ports: ['GigabitEthernet0/0','GigabitEthernet0/1'] },
  'Router-PT':  { ptType: 'Router', role: 'router', color: '#0284c7', ports: ['FastEthernet0/0','FastEthernet1/0','Serial2/0','Serial3/0'] },
  '2960-24TT':  { ptType: 'Switch', role: 'switch', color: '#4f46e5', ports: [...Array.from({length:24},(_,i)=>`FastEthernet0/${i+1}`),'GigabitEthernet0/1','GigabitEthernet0/2'] },
  'Switch-PT':  { ptType: 'Switch', role: 'switch', color: '#4f46e5', ports: ['FastEthernet0/1','FastEthernet1/1','FastEthernet2/1','FastEthernet3/1'] },
  'WLC-3504':   { ptType: 'WirelessController', role: 'wlc', color: '#7c3aed', ports: ['GigabitEthernet1','GigabitEthernet2','GigabitEthernet3','GigabitEthernet4'] },
  'LAP-PT':     { ptType: 'AccessPoint', role: 'ap', color: '#0d9488', ports: ['GigabitEthernet0'] },
  'Server-PT':  { ptType: 'Server', role: 'server', color: '#ea580c', ports: ['FastEthernet0'] },
  'PC-PT':      { ptType: 'Pc', role: 'pc', color: '#2563eb', ports: ['FastEthernet0'] },
  'Laptop-PT':  { ptType: 'Pc', role: 'laptop', color: '#0891b2', ports: ['FastEthernet0'] },
  'Laptop-PT-Wireless': { ptType: 'Pc', role: 'wifi-laptop', color: '#0d9488', ports: ['Wireless0'] }
};

export const MODEL_ALIASES = {
  'router-pt': '2911', '1941': '2911', '2901': '2911', '4321': '2911', '4331': '2911', 'isr4321': '2911',
  'switch-pt': '2960-24TT', '2960': '2960-24TT', '3560-24ps': '2960-24TT', '3650-24ps': '2960-24TT',
  'ap-pt': 'LAP-PT', 'lap': 'LAP-PT', '3702i': 'LAP-PT', 'wlc': 'WLC-3504', 'wlc-2504': 'WLC-3504',
  'pc': 'PC-PT', 'server': 'Server-PT', 'laptop': 'Laptop-PT', 'laptop-wireless': 'Laptop-PT-Wireless'
};

export const CABLE_MAP = {
  straight: 'eStraightThrough',
  cross: 'eCrossOver',
  crossover: 'eCrossOver',
  serial: 'eSerial',
  console: 'eConsole',
  fiber: 'eFiber'
};

export function makeUuid(seedNum) {
  const hex = (n, len) => (n >>> 0).toString(16).padStart(len, '0');
  return `{${hex(0x1a2b3c00 + seedNum, 8)}-${hex(0x4d5e + seedNum, 4)}-4f60-8a7b-${hex(0x9c0d1e2f + seedNum * 17, 12)}}`;
}

export function parseSeedXml(xmlText) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(xmlText, 'application/xml');
  const models = new Map();
  let validPhysicalPath = '';
  doc.querySelectorAll('NETWORK > DEVICES > DEVICE').forEach(devEl => {
    const typeEl = devEl.querySelector('ENGINE > TYPE');
    const modelName = typeEl ? typeEl.getAttribute('model') : null;
    const physEl = devEl.querySelector('WORKSPACE > PHYSICAL');
    if (physEl && physEl.textContent && !validPhysicalPath) {
      validPhysicalPath = physEl.textContent.trim();
    }
    const devNameEl = devEl.querySelector('ENGINE > NAME');
    const devName = devNameEl ? devNameEl.textContent.trim() : '';
    const modelKey = (modelName === 'Laptop-PT' && devName === 'Laptop-Wireless-Template') ? 'Laptop-PT-Wireless' : modelName;
    if (modelKey && !models.has(modelKey)) {
      models.set(modelKey, new XMLSerializer().serializeToString(devEl));
    }
  });
  const verEl = doc.querySelector('PACKETTRACER5 > VERSION');
  const version = verEl ? verEl.textContent.trim() : '9.0.1.0858';
  return { rawXml: xmlText, models, validPhysicalPath, version };
}

export async function loadSeedFromZlibFile(zlibPath) {
  const compressed = fs.readFileSync(zlibPath);
  const xmlBytes = await zlibDecompress(compressed);
  const rawXml = new TextDecoder().decode(xmlBytes);
  return parseSeedXml(rawXml);
}

export async function loadSeedFromPktFile(pktPath) {
  const pktBytes = fs.readFileSync(pktPath);
  const xmlBytes = await decodePkt(pktBytes);
  const rawXml = new TextDecoder().decode(xmlBytes);
  return parseSeedXml(rawXml);
}

export function expandIosInterface(line) {
  return line.replace(/^interface\s+([a-zA-Z]+)([\d/.]+.*)$/i, (_, prefix, rest) => {
    const p = prefix.toLowerCase();
    if (p === 'g' || p === 'gi' || p === 'gig' || p === 'gigabitethernet') return `interface GigabitEthernet${rest}`;
    if (p === 'f' || p === 'fa' || p === 'fast' || p === 'fastethernet') return `interface FastEthernet${rest}`;
    if (p === 's' || p === 'se' || p === 'ser' || p === 'serial') return `interface Serial${rest}`;
    if (p === 'lo' || p === 'loopback') return `interface Loopback${rest}`;
    if (p === 'vl' || p === 'vlan') return `interface Vlan${rest}`;
    return `interface ${prefix}${rest}`;
  });
}

export function expandIosInterfaceRange(line) {
  const spec = line.replace(/^interface\s+range\s+/i, '').trim();
  const results = [];
  let lastPrefix = '';
  for (const part of spec.split(',')) {
    const seg = part.trim();
    if (!seg) continue;
    const mRange = seg.match(/^([A-Za-z]+\s*[\d/]*\/)?(\d+)\s*-\s*(?:[A-Za-z]+\s*[\d/]*\/)?(\d+)$/);
    if (mRange) {
      const prefix = mRange[1] ? mRange[1].replace(/\s+/g, '') : lastPrefix;
      if (mRange[1]) lastPrefix = prefix;
      const start = parseInt(mRange[2], 10);
      const end = parseInt(mRange[3], 10);
      if (prefix && !isNaN(start) && !isNaN(end) && end >= start && (end - start) <= 64) {
        for (let n = start; n <= end; n++) {
          results.push(expandIosInterface(`interface ${prefix}${n}`));
        }
        continue;
      }
    }
    const mSingle = seg.match(/^([A-Za-z]+\s*[\d/]*\/)?(\d+)$/);
    if (mSingle && (mSingle[1] || lastPrefix)) {
      const prefix = mSingle[1] ? mSingle[1].replace(/\s+/g, '') : lastPrefix;
      if (mSingle[1]) lastPrefix = prefix;
      results.push(expandIosInterface(`interface ${prefix}${mSingle[2]}`));
      continue;
    }
    results.push(expandIosInterface(`interface ${seg}`));
  }
  return results.length ? results : [expandIosInterface(line)];
}

export function canonicalizeIosConfig(rawLines, model) {
  const isSwitch = /2960|switch|3560|3650/i.test(model || '');
  const skipRe = /^(enable|en|configure terminal|conf t|write memory|wr|copy run start|end|exit)$/i;
  const vlans = [];
  let currentVlan = null;
  let inBlock = false;
  let pendingRangeHeaders = null;
  let pendingRangeSubs = [];
  const body = [];

  const flushRange = () => {
    if (!pendingRangeHeaders) return;
    for (const hdr of pendingRangeHeaders) {
      if (body.length && body[body.length - 1] !== '!') body.push('!');
      body.push(hdr);
      for (const sub of pendingRangeSubs) body.push(` ${sub}`);
    }
    pendingRangeHeaders = null;
    pendingRangeSubs = [];
    inBlock = false;
  };

  for (const raw of rawLines) {
    const line = raw.trim();
    if (!line || line === '!') continue;

    if (/^exit$/i.test(line)) {
      currentVlan = null;
      flushRange();
      if (inBlock) { body.push('!'); inBlock = false; }
      continue;
    }
    if (skipRe.test(line)) {
      currentVlan = null;
      flushRange();
      continue;
    }

    const vlanM = line.match(/^vlan\s+(\d+)$/i);
    if (vlanM) {
      flushRange();
      if (inBlock) { body.push('!'); inBlock = false; }
      currentVlan = { number: vlanM[1], name: `VLAN${vlanM[1].padStart(4, '0')}` };
      vlans.push(currentVlan);
      continue;
    }
    if (currentVlan && /^name\s+(.+)$/i.test(line)) {
      currentVlan.name = line.replace(/^name\s+/i, '').trim();
      continue;
    }
    currentVlan = null;

    if (/^interface\s+range\s+/i.test(line)) {
      flushRange();
      pendingRangeHeaders = expandIosInterfaceRange(line);
      pendingRangeSubs = [];
      inBlock = true;
      continue;
    }

    if (/^(interface|ip dhcp pool|ip access-list|router|line)\s+/i.test(line)) {
      flushRange();
      if (body.length && body[body.length - 1] !== '!') body.push('!');
      body.push(/^interface\s+/i.test(line) ? expandIosInterface(line) : line);
      inBlock = true;
      continue;
    }

    if (/^(hostname|ip dhcp excluded-address|ip route|ip default-gateway|spanning-tree mode|spanning-tree extend|enable secret|service |no service |username |banner |ip domain|ip name-server|access-list )/i.test(line)) {
      flushRange();
      if (inBlock) { body.push('!'); inBlock = false; }
      body.push(line);
      continue;
    }

    if (pendingRangeHeaders) {
      pendingRangeSubs.push(line);
    } else {
      body.push(inBlock ? ` ${line}` : line);
    }
  }
  flushRange();

  const lines = [
    '!',
    isSwitch ? 'version 12.2' : 'version 15.1',
    'no service timestamps log datetime msec',
    'no service timestamps debug datetime msec',
    'no service password-encryption',
    '!',
    ...body,
    '!',
    'line con 0',
    '!',
    'line vty 0 4',
    ' login',
    '!',
    'end'
  ];
  return { lines, vlans };
}

function clearChildren(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

export function directChild(parent, tagName) {
  if (!parent) return null;
  for (let c = parent.firstElementChild; c; c = c.nextElementSibling) {
    if (c.tagName === tagName) return c;
  }
  return null;
}

function ensureDirectChild(doc, parent, tagName) {
  let el = directChild(parent, tagName);
  if (!el) {
    el = doc.createElement(tagName);
    parent.appendChild(el);
  }
  return el;
}

function makeCiscoMac(devIdx, portIdx) {
  const a = ((devIdx + 1) & 0xFF).toString(16).padStart(2, '0').toUpperCase();
  const b = ((portIdx + 1) & 0xFF).toString(16).padStart(2, '0').toUpperCase();
  const c = (((devIdx + 1) * 37 + (portIdx + 1) * 13) & 0xFFFF).toString(16).padStart(4, '0').toUpperCase();
  return `0005.${a}${b}.${c}`;
}

export function patchSeedDeviceXml(templateXml, dev, refId, validPhysicalPath, devIdx = 0) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(templateXml, 'application/xml');
  const devEl = doc.documentElement;
  const engine = directChild(devEl, 'ENGINE');
  if (engine) {
    ensureDirectChild(doc, engine, 'NAME').textContent = dev.name;
    const sysNameEl = directChild(engine, 'SYS_NAME');
    if (sysNameEl) sysNameEl.textContent = dev.name;
    ensureDirectChild(doc, engine, 'SAVE_REF_ID').textContent = refId;

    Array.from(engine.getElementsByTagName('PORT')).forEach((pt, pIdx) => {
      const mac = makeCiscoMac(devIdx, pIdx);
      const macEl = directChild(pt, 'MACADDRESS');
      if (macEl && macEl.textContent.trim()) macEl.textContent = mac;
      const biaEl = directChild(pt, 'BIA');
      if (biaEl && biaEl.textContent.trim()) biaEl.textContent = mac;
    });

    if (dev.ip || dev.dhcp) {
      const ports = Array.from(engine.getElementsByTagName('PORT'));
      const isWlc = /WLC/i.test(dev.model || '');
      let targetPorts = [];
      if (isWlc) {
        targetPorts = ports.filter(pt => {
          const t = (directChild(pt, 'TYPE')?.textContent || '').trim();
          const nm = (directChild(pt, 'NAME')?.textContent || '').trim().toLowerCase();
          return t === 'eVlan' || (t === 'eWlcInterface' && nm === 'management');
        });
      } else {
        const tp =
          ports.find(pt => {
            const t = directChild(pt, 'TYPE');
            return t && /Ethernet/i.test(t.textContent || '');
          }) ||
          ports.find(pt => directChild(pt, 'IP')) ||
          ports[0];
        if (tp) targetPorts = [tp];
      }
      targetPorts.forEach(targetPort => {
        ensureDirectChild(doc, targetPort, 'PORT_DHCP_ENABLE').textContent = dev.dhcp ? 'true' : 'false';
        ensureDirectChild(doc, targetPort, 'IP').textContent = dev.dhcp ? '' : dev.ip;
        ensureDirectChild(doc, targetPort, 'SUBNET').textContent = dev.dhcp ? '' : dev.mask;
        ensureDirectChild(doc, targetPort, 'PORT_GATEWAY').textContent = dev.dhcp ? '' : (dev.gateway || '');
        if (dev.dns) {
          ensureDirectChild(doc, targetPort, 'PORT_DNS').textContent = dev.dhcp ? '' : dev.dns;
        }
      });
      if (!isWlc) {
        ensureDirectChild(doc, engine, 'GATEWAY').textContent = dev.dhcp ? '' : (dev.gateway || '');
        if (dev.dns) {
          ensureDirectChild(doc, engine, 'DNS_SERVER').textContent = dev.dns;
        }
      }
    }

    if (/WLC/i.test(dev.model || '') && ((dev.wlcWlans && dev.wlcWlans.length) || (dev.wlcInterfaces && dev.wlcInterfaces.length) || dev.wlcAdmin)) {
      ensureDirectChild(doc, engine, 'IN_SETUP_MODE').textContent = 'false';
      const wlcIfacesEl = directChild(engine, 'WLC_INTERFACES');
      if (wlcIfacesEl) {
        const ifacePorts = Array.from(wlcIfacesEl.children).filter(el => el.tagName === 'PORT');
        const mgmtPort = ifacePorts.find(p => (directChild(p, 'NAME')?.textContent || '').trim().toLowerCase() === 'management');
        const virtPort = ifacePorts.find(p => (directChild(p, 'NAME')?.textContent || '').trim().toLowerCase() === 'virtual');
        if (virtPort) {
          ensureDirectChild(doc, virtPort, 'IP').textContent = '192.0.2.1';
          ensureDirectChild(doc, virtPort, 'SUBNET').textContent = '255.255.255.255';
        }
        if (mgmtPort && dev.wlcInterfaces && dev.wlcInterfaces.length) {
          dev.wlcInterfaces.forEach((wif, wIdx) => {
            const cloned = mgmtPort.cloneNode(true);
            const wMac = makeCiscoMac(devIdx, 20 + wIdx);
            ensureDirectChild(doc, cloned, 'MACADDRESS').textContent = wMac;
            ensureDirectChild(doc, cloned, 'BIA').textContent = wMac;
            ensureDirectChild(doc, cloned, 'NAME').textContent = wif.name;
            ensureDirectChild(doc, cloned, 'IP').textContent = wif.ip;
            ensureDirectChild(doc, cloned, 'SUBNET').textContent = wif.mask;
            ensureDirectChild(doc, cloned, 'PORT_GATEWAY').textContent = wif.gateway;
            ensureDirectChild(doc, cloned, 'DHCP_SERVER_IP').textContent = wif.dhcpServer || wif.gateway || '0.0.0.0';
            ensureDirectChild(doc, cloned, 'VLAN_NUMBER').textContent = wif.vlanId;
            ensureDirectChild(doc, cloned, 'PHYSICAL_PORT_NUMBER').textContent = wif.physPort || '1';
            ensureDirectChild(doc, cloned, 'DYNAMIC_AP_MANAGER_ENABLED').textContent = 'false';
            wlcIfacesEl.appendChild(cloned);
          });
        }
      }
      const capwapEl = ensureDirectChild(doc, engine, 'CAPWAP_AC');
      const wlansEl = ensureDirectChild(doc, capwapEl, 'WLANS');
      clearChildren(wlansEl);
      const wlanList = dev.wlcWlans || [];
      wlanList.forEach((wl, idx) => {
        const isOpen = /open|none/i.test(wl.security || '') || !wl.passphrase;
        const cfg = doc.createElement('WLAN_CONFIG');
        const addTag = (t, v) => { const el = doc.createElement(t); el.textContent = v; cfg.appendChild(el); };
        addTag('NAME', wl.name);
        addTag('SSID', wl.ssid);
        addTag('AUTHEN_TYPE', isOpen ? '0' : '4');
        addTag('ENCRYPT_TYPE', isOpen ? '0' : '4');
        addTag('WEP_KEY', isOpen ? '' : wl.passphrase);
        addTag('RADIUS_IP', '');
        addTag('RADIUS_PORT', '0');
        addTag('RADIUS_SECRET', '');
        addTag('RADIUS_SERVER_INDEX', '0');
        addTag('VLAN', wl.vlanId);
        addTag('ID', wl.id || String(idx + 1));
        addTag('ENABLED', 'true');
        addTag('INTERFACE_NAME', wl.ifaceName);
        addTag('WLAN_SWITCH_MODE', '1');
        addTag('WLAN_AUTHEN_MODE', '1');
        wlansEl.appendChild(cfg);
      });
      const apGroupsEl = ensureDirectChild(doc, capwapEl, 'AP_GROUPS');
      let defGroup = Array.from(apGroupsEl.children).find(g => (directChild(g, 'NAME')?.textContent || '').trim() === 'default-group');
      if (!defGroup) {
        defGroup = doc.createElement('AP_GROUP');
        ensureDirectChild(doc, defGroup, 'NAME').textContent = 'default-group';
        ensureDirectChild(doc, defGroup, 'DESCRIPTION').textContent = '';
        apGroupsEl.appendChild(defGroup);
      }
      const grpWlans = ensureDirectChild(doc, defGroup, 'WLANS');
      clearChildren(grpWlans);
      wlanList.forEach(wl => {
        const wEl = doc.createElement('WLAN');
        const nEl = doc.createElement('NAME');
        nEl.textContent = wl.name;
        wEl.appendChild(nEl);
        grpWlans.appendChild(wEl);
      });
      const usersEl = ensureDirectChild(doc, capwapEl, 'LOCAL_USERS');
      clearChildren(usersEl);
      const adm = dev.wlcAdmin || { username: 'admin', password: 'Cisco123!' };
      ensureDirectChild(doc, usersEl, 'LOCAL_USER_ID').textContent = adm.username;
      ensureDirectChild(doc, usersEl, 'LOCAL_USER_PW').textContent = adm.password;
    }

    if (dev.wifi && dev.wifi.ssid) {
      const isOpen = /open|none/i.test(dev.wifi.security || '') || !dev.wifi.passphrase;
      const wc = directChild(engine, 'WIRELESS_CLIENT');
      if (wc) {
        const common = ensureDirectChild(doc, wc, 'WIRELESS_COMMON');
        ensureDirectChild(doc, common, 'SSID').textContent = dev.wifi.ssid;
        ensureDirectChild(doc, common, 'AUTHEN_TYPE').textContent = isOpen ? '0' : '4';
        ensureDirectChild(doc, common, 'ENCRYPT_TYPE').textContent = isOpen ? '0' : '4';
        const wepProc = ensureDirectChild(doc, common, 'WEP_PROCESS');
        ensureDirectChild(doc, wepProc, 'KEY').textContent = isOpen ? '' : dev.wifi.passphrase;
        ensureDirectChild(doc, wepProc, 'ENCRYPTION').textContent = isOpen ? '0' : '4';
        const curProf = directChild(wc, 'CURRENT_PROFILE');
        const wp = curProf ? directChild(curProf, 'WIRELESS_PROFILE') : null;
        if (wp) {
          ensureDirectChild(doc, wp, 'SSID').textContent = dev.wifi.ssid;
          ensureDirectChild(doc, wp, 'AUTHEN_TYPE').textContent = isOpen ? '0' : '4';
          ensureDirectChild(doc, wp, 'ENCRYPT_TYPE').textContent = isOpen ? '0' : '4';
          ensureDirectChild(doc, wp, 'WEP_KEY').textContent = isOpen ? '' : dev.wifi.passphrase;
          ensureDirectChild(doc, wp, 'DHCP_ENABLED').textContent = '1';
        }
      }
    }

    if (dev.iosConfig.length > 0) {
      Array.from(engine.getElementsByTagName('PORT')).forEach(pt => {
        const ipEl = directChild(pt, 'IP');
        if (ipEl) ipEl.textContent = '';
        const subEl = directChild(pt, 'SUBNET');
        if (subEl) subEl.textContent = '';
      });
      const { lines: cleanLines, vlans } = canonicalizeIosConfig(dev.iosConfig, dev.model);
      ['RUNNINGCONFIG', 'STARTUPCONFIG'].forEach(tag => {
        const cfg = ensureDirectChild(doc, engine, tag);
        clearChildren(cfg);
        cleanLines.forEach(line => {
          const l = doc.createElement('LINE');
          l.textContent = line;
          cfg.appendChild(l);
        });
      });
      if (vlans.length > 0) {
        const defaults = [
          { number: '1', name: 'default' },
          { number: '1002', name: 'fddi-default' },
          { number: '1003', name: 'token-ring-default' },
          { number: '1004', name: 'fddinet-default' },
          { number: '1005', name: 'trnet-default' }
        ];
        const merged = new Map(defaults.map(v => [v.number, v]));
        vlans.forEach(v => merged.set(v.number, v));
        const sortedVlans = Array.from(merged.values()).sort((a, b) => Number(a.number) - Number(b.number));
        Array.from(devEl.getElementsByTagName('VLANS')).forEach(vlansEl => {
          clearChildren(vlansEl);
          sortedVlans.forEach(v => {
            const vEl = doc.createElement('VLAN');
            vEl.setAttribute('name', v.name);
            vEl.setAttribute('number', v.number);
            vEl.setAttribute('rspan', '0');
            vlansEl.appendChild(vEl);
          });
        });
        Array.from(devEl.getElementsByTagName('VLAN_COUNT')).forEach(cntEl => {
          cntEl.textContent = String(sortedVlans.length);
        });
      }
    }
  }

  const workspace = directChild(devEl, 'WORKSPACE');
  const logical = directChild(workspace, 'LOGICAL');
  if (logical) {
    ensureDirectChild(doc, logical, 'X').textContent = String(Math.round(dev.x));
    ensureDirectChild(doc, logical, 'Y').textContent = String(Math.round(dev.y));
    const memEl = directChild(logical, 'MEM_ADDR');
    if (memEl) memEl.textContent = String(94546297780000 + devIdx * 4096);
    const devAddrEl = directChild(logical, 'DEV_ADDR');
    if (devAddrEl) devAddrEl.textContent = String(94546301950000 + devIdx * 4096);
  }
  const phys = ensureDirectChild(doc, workspace, 'PHYSICAL');
  phys.removeAttribute('translate');
  if (validPhysicalPath && typeof validPhysicalPath === 'object') {
    phys.textContent = validPhysicalPath.physicalPath || '';
    const cpur = directChild(workspace, 'PHYSICAL_CPUR');
    if (cpur) {
      ensureDirectChild(doc, cpur, 'X').textContent = String(validPhysicalPath.x ?? devIdx);
      ensureDirectChild(doc, cpur, 'Y').textContent = String(validPhysicalPath.y ?? 0);
      ensureDirectChild(doc, cpur, 'PARENT_PATH').textContent = validPhysicalPath.parentPath || '';
      ensureDirectChild(doc, cpur, 'CONTAINER_ID').textContent = validPhysicalPath.containerId || '';
      ensureDirectChild(doc, cpur, 'ORIGINAL_DEVICE_UUID').textContent = validPhysicalPath.origDevUuid || '';
    }
  } else {
    phys.textContent = typeof validPhysicalPath === 'string' ? validPhysicalPath : '';
  }
  return new XMLSerializer().serializeToString(devEl);
}

export function parsePtBuilderScript(scriptText) {
  const devices = [];
  const devMap = new Map();
  const links = [];

  const api = {
    addDevice(name, model, x, y) {
      const d = {
        name: String(name),
        model: String(model),
        x: Number(x) || 100,
        y: Number(y) || 100,
        dhcp: false,
        ip: '',
        mask: '255.255.255.0',
        gateway: '',
        dns: '',
        iosConfig: []
      };
      devices.push(d);
      devMap.set(d.name, d);
    },
    addLink(srcDev, srcPort, dstDev, dstPort, cable = 'straight') {
      links.push({
        srcDev: String(srcDev),
        srcPort: String(srcPort),
        dstDev: String(dstDev),
        dstPort: String(dstPort),
        cable: String(cable).toLowerCase()
      });
    },
    configurePcIp(name, dhcp, ip, mask, gateway, dns) {
      const d = devMap.get(String(name));
      if (!d) throw new Error(`configurePcIp: unknown device "${name}"`);
      d.dhcp = Boolean(dhcp);
      d.ip = String(ip || '');
      d.mask = String(mask || '255.255.255.0');
      d.gateway = String(gateway || '');
      d.dns = String(dns || '');
    },
    configureWlcIp(name, ip, mask, gateway, dns = '') {
      const d = devMap.get(String(name));
      if (!d) throw new Error(`configureWlcIp: unknown device "${name}"`);
      d.dhcp = false;
      d.ip = String(ip || '');
      d.mask = String(mask || '255.255.255.0');
      d.gateway = String(gateway || '');
      d.dns = String(dns || '');
    },
    configureIosDevice(name, configStr) {
      const d = devMap.get(String(name));
      if (!d) throw new Error(`configureIosDevice: unknown device "${name}"`);
      const rawCfg = Array.isArray(configStr) ? configStr.join('\n') : String(configStr || '');
      const lines = rawCfg.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      d.iosConfig.push(...lines);
    }
  };

  api.configureWlcAdmin = function(name, username = 'admin', password = 'Cisco123!') {
    const d = devMap.get(String(name));
    if (!d) throw new Error(`configureWlcAdmin: unknown device "${name}"`);
    d.wlcAdmin = { username: String(username || 'admin'), password: String(password || 'Cisco123!') };
  };
  api.configureWlcInterface = function(name, ifaceName, vlanId, ip, mask, gateway, dhcpServer = '', physPort = 1) {
    const d = devMap.get(String(name));
    if (!d) throw new Error(`configureWlcInterface: unknown device "${name}"`);
    if (!d.wlcInterfaces) d.wlcInterfaces = [];
    d.wlcInterfaces.push({
      name: String(ifaceName),
      vlanId: String(vlanId ?? 0),
      ip: String(ip || ''),
      mask: String(mask || '255.255.255.0'),
      gateway: String(gateway || ''),
      dhcpServer: String(dhcpServer || gateway || '0.0.0.0'),
      physPort: String(physPort ?? 1)
    });
  };
  api.configureWlcWlan = function(name, id, profileName, ssid, vlanId, ifaceName, passphrase = '', security = 'WPA2-PSK') {
    const d = devMap.get(String(name));
    if (!d) throw new Error(`configureWlcWlan: unknown device "${name}"`);
    if (!d.wlcWlans) d.wlcWlans = [];
    d.wlcWlans.push({
      id: String(id ?? (d.wlcWlans.length + 1)),
      name: String(profileName || ssid),
      ssid: String(ssid || profileName),
      vlanId: String(vlanId ?? 0),
      ifaceName: String(ifaceName || 'management'),
      passphrase: String(passphrase || ''),
      security: String(security || (passphrase ? 'WPA2-PSK' : 'Open'))
    });
  };
  api.configureWifi = function(name, ssid, passphrase = '', security = 'WPA2-PSK') {
    const d = devMap.get(String(name));
    if (d) { d.wifi = { ssid: String(ssid), passphrase: String(passphrase || ''), security: String(security || 'WPA2-PSK') }; d.dhcp = true; }
  };
  api.addNote = function() {};

  const src = String(scriptText || '');
  if (src.length > 524288) {
    throw new Error('Security error: PTBuilder script exceeds 512 KB size limit');
  }

  const ALLOWED_FNS = new Set([
    'addDevice', 'addLink', 'configurePcIp', 'configureWlcIp',
    'configureWlcAdmin', 'configureWlcInterface', 'configureWlcWlan',
    'configureIosDevice', 'configureWifi', 'addNote'
  ]);
  const FORBIDDEN_VARS = new Set([
    '__proto__', 'constructor', 'prototype', 'window', 'document',
    'globalThis', 'self', 'fetch', 'eval', 'Function'
  ]);

  const tokens = [];
  let pos = 0;
  let line = 1;
  const pushTok = (type, value, tokLine) => {
    if (tokens.length >= 50000) {
      throw new Error('Security error: PTBuilder script exceeds token limit');
    }
    tokens.push({ type, value, line: tokLine });
  };

  const decodeEscape = (quoteChar) => {
    if (pos >= src.length) throw new Error('Syntax error: unterminated escape sequence');
    const esc = src[pos++];
    if (esc === 'n') return '\n';
    if (esc === 'r') return '\r';
    if (esc === 't') return '\t';
    if (esc === 'b') return '\b';
    if (esc === 'f') return '\f';
    if (esc === '\\') return '\\';
    if (esc === '\'') return '\'';
    if (esc === '"') return '"';
    if (esc === '`') return '`';
    if (esc === '$') return '$';
    if (esc === '\r') {
      if (src[pos] === '\n') pos++;
      line++;
      return '';
    }
    if (esc === '\n') { line++; return ''; }
    if (esc === 'x') {
      const hex = src.slice(pos, pos + 2);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new Error('Syntax error: invalid \\x escape');
      pos += 2;
      return String.fromCharCode(parseInt(hex, 16));
    }
    if (esc === 'u') {
      if (src[pos] === '{') {
        const end = src.indexOf('}', pos + 1);
        const hex = end > -1 ? src.slice(pos + 1, end) : '';
        if (!/^[0-9a-fA-F]+$/.test(hex)) throw new Error('Syntax error: invalid \\u{} escape');
        pos = end + 1;
        return String.fromCodePoint(parseInt(hex, 16));
      }
      const hex = src.slice(pos, pos + 4);
      if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new Error('Syntax error: invalid \\u escape');
      pos += 4;
      return String.fromCharCode(parseInt(hex, 16));
    }
    return esc === quoteChar ? quoteChar : esc;
  };

  while (pos < src.length) {
    const ch = src[pos];
    if (ch === ' ' || ch === '\t' || ch === '\r') { pos++; continue; }
    if (ch === '\n') { pos++; line++; continue; }

    if (ch === '/' && src[pos + 1] === '/') {
      pos += 2;
      while (pos < src.length && src[pos] !== '\n') pos++;
      continue;
    }
    if (ch === '/' && src[pos + 1] === '*') {
      const startLine = line;
      pos += 2;
      let closed = false;
      while (pos < src.length) {
        if (src[pos] === '\n') line++;
        if (src[pos] === '*' && src[pos + 1] === '/') {
          pos += 2;
          closed = true;
          break;
        }
        pos++;
      }
      if (!closed) throw new Error(`Syntax error: unterminated comment at line ${startLine}`);
      continue;
    }

    if (ch === '"' || ch === '\'') {
      const quote = ch;
      const tokLine = line;
      pos++;
      let out = '';
      let closed = false;
      while (pos < src.length) {
        const c = src[pos++];
        if (c === quote) { closed = true; break; }
        if (c === '\n' || c === '\r') throw new Error(`Syntax error: unterminated string at line ${tokLine}`);
        if (c === '\\') out += decodeEscape(quote);
        else out += c;
      }
      if (!closed) throw new Error(`Syntax error: unterminated string at line ${tokLine}`);
      pushTok('string', out, tokLine);
      continue;
    }

    if (ch === '`') {
      const tokLine = line;
      pos++;
      let out = '';
      let closed = false;
      while (pos < src.length) {
        const c = src[pos++];
        if (c === '`') { closed = true; break; }
        if (c === '\\') {
          out += decodeEscape('`');
          continue;
        }
        if (c === '$' && src[pos] === '{') {
          throw new Error('Security error: template interpolation is not allowed in PTBuilder scripts');
        }
        if (c === '\r') {
          if (src[pos] === '\n') pos++;
          line++;
          out += '\n';
          continue;
        }
        if (c === '\n') line++;
        out += c;
      }
      if (!closed) throw new Error(`Syntax error: unterminated template string at line ${tokLine}`);
      pushTok('string', out, tokLine);
      continue;
    }

    if (ch >= '0' && ch <= '9') {
      const tokLine = line;
      const m = src.slice(pos).match(/^\d+(?:\.\d+)?/);
      pos += m[0].length;
      pushTok('number', Number(m[0]), tokLine);
      continue;
    }

    if (/[A-Za-z_$]/.test(ch)) {
      const tokLine = line;
      const m = src.slice(pos).match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
      pos += m[0].length;
      pushTok('ident', m[0], tokLine);
      continue;
    }

    if ('()[],;+-='.includes(ch)) {
      pushTok('punct', ch, line);
      pos++;
      continue;
    }

    throw new Error(`Security error: disallowed token "${ch}" at line ${line}`);
  }

  let idx = 0;
  const peek = (offset = 0) => tokens[idx + offset] || null;
  const consume = () => tokens[idx++];
  const vars = new Map();

  function expectPunct(ch) {
    const t = peek();
    if (!t || t.type !== 'punct' || t.value !== ch) {
      throw new Error(`Syntax error: expected "${ch}"${t ? ` near "${t.value}" at line ${t.line}` : ' at end of script'}`);
    }
    return consume();
  }

  function consumeOptionalStatementEnd(prevLine) {
    const t = peek();
    if (!t) return;
    if (t.type === 'punct' && t.value === ';') {
      consume();
      return;
    }
    if (t.line > prevLine) return;
    throw new Error(`Syntax error: unexpected token "${t.value}" at line ${t.line}`);
  }

  function parsePrimary() {
    const t = peek();
    if (!t) throw new Error('Syntax error: unexpected end of script');
    if (t.type === 'string' || t.type === 'number') {
      consume();
      return t.value;
    }
    if (t.type === 'punct' && t.value === '[') {
      consume();
      const arr = [];
      while (peek() && !(peek().type === 'punct' && peek().value === ']')) {
        arr.push(parseExpr());
        if (peek() && peek().type === 'punct' && peek().value === ',') {
          consume();
        } else {
          break;
        }
      }
      expectPunct(']');
      return arr;
    }
    if (t.type === 'punct' && t.value === '(') {
      consume();
      const v = parseExpr();
      expectPunct(')');
      return v;
    }
    if (t.type === 'ident') {
      consume();
      if (t.value === 'true') return true;
      if (t.value === 'false') return false;
      if (t.value === 'null') return null;
      if (t.value === 'undefined') return undefined;
      if (FORBIDDEN_VARS.has(t.value) || !vars.has(t.value)) {
        throw new Error(`Security error: disallowed or undefined identifier "${t.value}" at line ${t.line}`);
      }
      return vars.get(t.value);
    }
    throw new Error(`Syntax error: unexpected token "${t.value}" at line ${t.line}`);
  }

  function parseUnary() {
    const t = peek();
    if (t && t.type === 'punct' && (t.value === '-' || t.value === '+')) {
      consume();
      const val = parseUnary();
      if (typeof val !== 'number') {
        throw new Error(`Syntax error: unary "${t.value}" requires a numeric literal at line ${t.line}`);
      }
      return t.value === '-' ? -val : +val;
    }
    return parsePrimary();
  }

  function parseExpr() {
    let left = parseUnary();
    while (peek() && peek().type === 'punct' && peek().value === '+') {
      consume();
      const right = parseUnary();
      if (typeof left === 'number' && typeof right === 'number') {
        left = left + right;
      } else {
        left = String(left) + String(right);
      }
    }
    return left;
  }

  while (idx < tokens.length) {
    const t = peek();
    if (t.type === 'punct' && t.value === ';') {
      consume();
      continue;
    }
    if (t.type !== 'ident') {
      throw new Error(`Security error: unexpected token "${t.value}" at line ${t.line}`);
    }

    if (t.value === 'const' || t.value === 'let' || t.value === 'var') {
      consume();
      const nameTok = peek();
      if (!nameTok || nameTok.type !== 'ident') {
        throw new Error(`Syntax error: expected variable name at line ${t.line}`);
      }
      consume();
      if (
        FORBIDDEN_VARS.has(nameTok.value) ||
        ALLOWED_FNS.has(nameTok.value) ||
        ['true', 'false', 'null', 'undefined', 'const', 'let', 'var'].includes(nameTok.value)
      ) {
        throw new Error(`Security error: forbidden variable name "${nameTok.value}" at line ${nameTok.line}`);
      }
      expectPunct('=');
      const val = parseExpr();
      const prevLine = tokens[idx - 1].line;
      consumeOptionalStatementEnd(prevLine);
      vars.set(nameTok.value, val);
      continue;
    }

    const fnName = t.value;
    if (!ALLOWED_FNS.has(fnName)) {
      throw new Error(`Security error: call to disallowed symbol "${fnName}" at line ${t.line}`);
    }
    consume();
    expectPunct('(');
    const args = [];
    while (peek() && !(peek().type === 'punct' && peek().value === ')')) {
      args.push(parseExpr());
      if (peek() && peek().type === 'punct' && peek().value === ',') {
        consume();
      } else {
        break;
      }
    }
    const closeTok = expectPunct(')');
    consumeOptionalStatementEnd(closeTok.line);
    api[fnName](...args);
  }

  return { devices, links };
}

export function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function portTypeFor(name) {
  if (/gigabit/i.test(name)) return 'eCopperGigabitEthernet';
  if (/serial/i.test(name)) return 'eSerial';
  return 'eCopperFastEthernet';
}

export function buildLeafPhysicalNodeXml(name, leafId, x, y) {
  return `<NODE>
                <X>${x}</X>
                <Y>${y}</Y>
                <TYPE>6</TYPE>
                <NAME translate="true">${escapeXml(name)}</NAME>
                <SX>1e-05</SX>
                <SY>1e-05</SY>
                <W>0.001</W>
                <H>0.001</H>
                <D>0</D>
                <PATH isanim="false">../art/Background/grid_100x100.png</PATH>
                <CHILDREN/>
                <MANUAL_SCALING>false</MANUAL_SCALING>
                <SCALED_PIXMAP_WIDTH>0</SCALED_PIXMAP_WIDTH>
                <SCALED_PIXMAP_HEIGHT>0</SCALED_PIXMAP_HEIGHT>
                <INIT_WIDTH>0.001</INIT_WIDTH>
                <INIT_HEIGHT>0.001</INIT_HEIGHT>
                <INIT_DEPTH>0</INIT_DEPTH>
                <INIT_SX>1e-05</INIT_SX>
                <INIT_SY>1e-05</INIT_SY>
                <INIT_SZ>1e-05</INIT_SZ>
                <BG_TILED>false</BG_TILED>
                <CUSTOM_IMAGE_WIDTH>-1</CUSTOM_IMAGE_WIDTH>
                <CUSTOM_IMAGE_HEIGHT>-1</CUSTOM_IMAGE_HEIGHT>
                <SCALE_FACTOR>1</SCALE_FACTOR>
                <UUID_STR>${leafId}</UUID_STR>
                <SLOT>0</SLOT>
                <SUB_SLOT>0</SUB_SLOT>
                <ICP_CSX>0</ICP_CSX>
                <ICP_CSY>0</ICP_CSY>
              </NODE>`;
}

export function buildPacketTracerXml(model, version = '9.0.1.0858', seed = null) {
  const refMap = new Map();
  let intercityId = makeUuid(1);
  let cityId = makeUuid(2);
  let bldgId = makeUuid(3);
  let closetId = makeUuid(4);
  let rackId = makeUuid(5);

  let seedPwDoc = null;
  let seedOfficeChildren = null;
  let seedRackChildren = null;
  if (seed && seed.rawXml) {
    const pwMatch = seed.rawXml.match(/<PHYSICALWORKSPACE>[\s\S]*?<\/PHYSICALWORKSPACE>/);
    if (pwMatch) {
      seedPwDoc = new DOMParser().parseFromString(pwMatch[0], 'application/xml');
      const allNodes = Array.from(seedPwDoc.getElementsByTagName('NODE'));
      const findByType = (t) => allNodes.find(n => (directChild(n, 'TYPE')?.textContent || '').trim() === String(t));
      const n0 = findByType(0), n1 = findByType(1), n2 = findByType(2), n3 = findByType(3), n4 = findByType(4);
      if (n0) intercityId = (directChild(n0, 'UUID_STR')?.textContent || intercityId).trim();
      if (n1) cityId = (directChild(n1, 'UUID_STR')?.textContent || cityId).trim();
      if (n2) {
        bldgId = (directChild(n2, 'UUID_STR')?.textContent || bldgId).trim();
        seedOfficeChildren = directChild(n2, 'CHILDREN');
      }
      if (n3) closetId = (directChild(n3, 'UUID_STR')?.textContent || closetId).trim();
      if (n4) {
        rackId = (directChild(n4, 'UUID_STR')?.textContent || rackId).trim();
        seedRackChildren = directChild(n4, 'CHILDREN');
      }
      allNodes.forEach(n => {
        if ((directChild(n, 'TYPE')?.textContent || '').trim() === '6' && n.parentNode) {
          n.parentNode.removeChild(n);
        }
      });
    }
  }

  const basePhys = `${intercityId},${cityId},${bldgId},${closetId},${rackId}`;
  const deviceXmlChunks = [];
  const leafNodes = [];

  model.devices.forEach((dev, idx) => {
    const refId = `save-ref-id:${idx + 1}`;
    refMap.set(dev.name, refId);
    const leafId = makeUuid(100 + idx);

    if (seed) {
      const hasWiredLink = (model.links || []).some(l => l.srcDev === dev.name || l.dstDev === dev.name);
      const wantModel = (dev.model === 'Laptop-PT' && (dev.wifi || !hasWiredLink) && seed.models.has('Laptop-PT-Wireless'))
        ? 'Laptop-PT-Wireless'
        : dev.model;
      let resolved = wantModel;
      if (!seed.models.has(resolved)) {
        const lower = resolved.toLowerCase();
        for (const k of seed.models.keys()) {
          if (k.toLowerCase() === lower) { resolved = k; break; }
        }
        if (!seed.models.has(resolved) && MODEL_ALIASES[lower]) resolved = MODEL_ALIASES[lower];
      }
      if (seed.models.has(resolved)) {
        const isDesk = /PC|Laptop/i.test(resolved || dev.model || '');
        const origDevUuid = makeUuid(500 + idx);
        const nodeX = isDesk ? (80 + idx * 40) : idx;
        const nodeY = isDesk ? 200 : 0;
        const leafXml = buildLeafPhysicalNodeXml(dev.name, leafId, nodeX, nodeY);
        const physInfo = isDesk
          ? {
              physicalPath: `${intercityId},${cityId},${bldgId},${leafId}`,
              parentPath: `${intercityId},${cityId},${bldgId}`,
              containerId: bldgId,
              origDevUuid,
              x: nodeX,
              y: nodeY
            }
          : {
              physicalPath: `${intercityId},${cityId},${bldgId},${closetId},${rackId},${leafId}`,
              parentPath: `${intercityId},${cityId},${bldgId},${closetId}`,
              containerId: rackId,
              origDevUuid,
              x: nodeX,
              y: nodeY
            };
        if (seedPwDoc) {
          const targetParent = (isDesk && seedOfficeChildren) ? seedOfficeChildren : seedRackChildren;
          if (targetParent) {
            const leafDoc = new DOMParser().parseFromString(leafXml, 'application/xml');
            targetParent.appendChild(seedPwDoc.importNode(leafDoc.documentElement, true));
          }
        } else {
          leafNodes.push(leafXml);
        }
        deviceXmlChunks.push(patchSeedDeviceXml(seed.models.get(resolved), dev, refId, physInfo, idx));
        return;
      }
    }

    const cat = DEVICE_CATALOG[dev.model] || { ptType: 'Pc', ports: ['FastEthernet0'] };
    const ports = [...cat.ports];
    model.links.forEach(lk => {
      if (lk.srcDev === dev.name && !ports.includes(lk.srcPort)) ports.push(lk.srcPort);
      if (lk.dstDev === dev.name && !ports.includes(lk.dstPort)) ports.push(lk.dstPort);
    });

    leafNodes.push(
`              <NODE>
                <TYPE>6</TYPE>
                <NAME>${escapeXml(dev.name)}</NAME>
                <X>${idx}</X>
                <Y>0</Y>
                <UUID_STR>${leafId}</UUID_STR>
              </NODE>`
    );

    const dLines = [];
    dLines.push('      <DEVICE>');
    dLines.push('        <ENGINE>');
    dLines.push(`          <TYPE model="${escapeXml(dev.model)}">${escapeXml(cat.ptType)}</TYPE>`);
    dLines.push(`          <NAME>${escapeXml(dev.name)}</NAME>`);
    dLines.push(`          <SAVE_REF_ID>${refId}</SAVE_REF_ID>`);
    dLines.push('          <MODULE>');
    ports.forEach((pname, pIdx) => {
      dLines.push('            <PORT>');
      dLines.push(`              <TYPE>${portTypeFor(pname)}</TYPE>`);
      dLines.push(`              <NAME>${escapeXml(pname)}</NAME>`);
      if (pIdx === 0 && dev.ip) {
        dLines.push(`              <IP>${escapeXml(dev.ip)}</IP>`);
        dLines.push(`              <SUBNET>${escapeXml(dev.mask)}</SUBNET>`);
      }
      dLines.push('            </PORT>');
    });
    dLines.push('          </MODULE>');
    if (dev.gateway) dLines.push(`          <GATEWAY>${escapeXml(dev.gateway)}</GATEWAY>`);
    if (dev.dns) dLines.push(`          <DNS_SERVER>${escapeXml(dev.dns)}</DNS_SERVER>`);
    if (dev.iosConfig.length > 0) {
      dLines.push('          <RUNNINGCONFIG>');
      dev.iosConfig.forEach(line => dLines.push(`            <LINE>${escapeXml(line)}</LINE>`));
      dLines.push('          </RUNNINGCONFIG>');
      dLines.push('          <STARTUPCONFIG>');
      dev.iosConfig.forEach(line => dLines.push(`            <LINE>${escapeXml(line)}</LINE>`));
      dLines.push('          </STARTUPCONFIG>');
    }
    dLines.push('        </ENGINE>');
    dLines.push('        <WORKSPACE>');
    dLines.push('          <LOGICAL>');
    dLines.push(`            <X>${Math.round(dev.x)}</X>`);
    dLines.push(`            <Y>${Math.round(dev.y)}</Y>`);
    dLines.push('            <DEVCLUSTERID>1-1</DEVCLUSTERID>');
    dLines.push('          </LOGICAL>');
    dLines.push(`          <PHYSICAL>${basePhys},${leafId}</PHYSICAL>`);
    dLines.push('        </WORKSPACE>');
    dLines.push('      </DEVICE>');
    deviceXmlChunks.push(dLines.join('\n'));
  });

  const linkXmlChunks = [];
  model.links.forEach((lk, idx) => {
    const fromId = refMap.get(lk.srcDev);
    const toId = refMap.get(lk.dstDev);
    if (!fromId || !toId) return;
    linkXmlChunks.push(
`      <LINK>
        <TYPE>eCopper</TYPE>
        <CABLE>
          <LENGTH>1</LENGTH>
          <FUNCTIONAL>true</FUNCTIONAL>
          <FROM>${fromId}</FROM>
          <PORT>${escapeXml(lk.srcPort)}</PORT>
          <TO>${toId}</TO>
          <PORT>${escapeXml(lk.dstPort)}</PORT>
          <FROM_DEVICE_MEM_ADDR>${1000 + idx * 4}</FROM_DEVICE_MEM_ADDR>
          <TO_DEVICE_MEM_ADDR>${1001 + idx * 4}</TO_DEVICE_MEM_ADDR>
          <FROM_PORT_MEM_ADDR>${1002 + idx * 4}</FROM_PORT_MEM_ADDR>
          <TO_PORT_MEM_ADDR>${1003 + idx * 4}</TO_PORT_MEM_ADDR>
          <GEO_VIEW_COLOR>#6ba72e</GEO_VIEW_COLOR>
          <IS_MANAGED_IN_RACK_VIEW>false</IS_MANAGED_IN_RACK_VIEW>
          <TYPE>${CABLE_MAP[lk.cable] || 'eStraightThrough'}</TYPE>
        </CABLE>
      </LINK>`
    );
  });

  if (seed && seed.rawXml) {
    let patched = seed.rawXml;
    const devsStr = `<DEVICES>\n${deviceXmlChunks.join('\n')}\n    </DEVICES>`;
    const linksStr = `<LINKS>\n${linkXmlChunks.join('\n')}\n    </LINKS>`;
    patched = patched.replace(/<DEVICES>[\s\S]*?<\/DEVICES>/, () => devsStr);
    patched = patched.replace(/<LINKS>[\s\S]*?<\/LINKS>/, () => linksStr);
    if (seedPwDoc) {
      const cleanPwXml = new XMLSerializer().serializeToString(seedPwDoc.documentElement);
      patched = patched.replace(/<PHYSICALWORKSPACE>[\s\S]*?<\/PHYSICALWORKSPACE>/, () => cleanPwXml);
    }
    return patched;
  }

  const out = [];
  out.push('<PACKETTRACER5>');
  out.push(`  <VERSION>${escapeXml(version)}</VERSION>`);
  out.push('  <PIXMAPBANK/>');
  out.push('  <MOVIEBANK/>');
  out.push('  <NETWORK>');
  out.push('    <DEVICES>');
  out.push(deviceXmlChunks.join('\n'));
  out.push('    </DEVICES>');
  out.push('    <LINKS>');
  out.push(linkXmlChunks.join('\n'));
  out.push('    </LINKS>');
  out.push('    <SHAPETESTS/>');
  out.push('    <DESCRIPTION/>');
  out.push('  </NETWORK>');
  out.push('  <SCENARIOSET/>');
  out.push('  <OPTIONS/>');
  out.push('  <PHYSICALWORKSPACE>');
  out.push(`    <HOMERACK>${intercityId},${cityId},${bldgId},${closetId}</HOMERACK>`);
  out.push('    <NODE>');
  out.push('      <X>0</X><Y>0</Y><TYPE>0</TYPE><NAME translate="true">Intercity</NAME>');
  out.push('      <SX>5.8072</SX><SY>5.8072</SY><W>20000</W><H>12415.8</H><D>30.48</D>');
  out.push('      <PATH isanim="false">../art/Background/gGeoViewInterCity.png</PATH>');
  out.push('      <CHILDREN><NODE>');
  out.push('        <X>200</X><Y>200</Y><TYPE>1</TYPE><NAME translate="true">Home City</NAME>');
  out.push('        <SX>0.58072</SX><SY>0.58072</SY><W>2000</W><H>1238.1</H><D>30.48</D>');
  out.push('        <PATH isanim="false">../art/Background/gGeoViewCity.png</PATH>');
  out.push('        <CHILDREN><NODE>');
  out.push('          <X>100</X><Y>100</Y><TYPE>2</TYPE><NAME translate="true">Corporate Office</NAME>');
  out.push('          <SX>0.0580719</SX><SY>0.0580719</SY><W>200</W><H>125.261</H><D>3.6576</D>');
  out.push('          <PATH isanim="false">../art/Background/gGeoViewBuilding.png</PATH>');
  out.push('          <CHILDREN><NODE>');
  out.push('            <X>861</X><Y>300</Y><TYPE>3</TYPE><NAME translate="true">Main Wiring Closet</NAME>');
  out.push('            <SX>0.2</SX><SY>0.2</SY><W>20</W><H>20</H><D>3.6576</D>');
  out.push('            <PATH isanim="false">../art/Background/grid_100x100.png</PATH>');
  out.push('            <CHILDREN><NODE>');
  out.push('              <X>0</X><Y>0</Y><TYPE>4</TYPE><NAME translate="true">Rack</NAME>');
  out.push('              <SX>0.2</SX><SY>0.2</SY><W>20</W><H>20</H><D>0</D>');
  out.push('              <PATH isanim="false">../art/Background/grid_100x100.png</PATH>');
  out.push('              <CHILDREN>');
  out.push(leafNodes.join('\n'));
  out.push('              </CHILDREN>');
  out.push('              <MANUAL_SCALING>false</MANUAL_SCALING><SCALED_PIXMAP_WIDTH>0</SCALED_PIXMAP_WIDTH><SCALED_PIXMAP_HEIGHT>0</SCALED_PIXMAP_HEIGHT>');
  out.push('              <INIT_WIDTH>20</INIT_WIDTH><INIT_HEIGHT>20</INIT_HEIGHT><INIT_DEPTH>0</INIT_DEPTH>');
  out.push('              <INIT_SX>0.2</INIT_SX><INIT_SY>0.2</INIT_SY><INIT_SZ>0.2</INIT_SZ>');
  out.push('              <BG_TILED>false</BG_TILED><CUSTOM_IMAGE_WIDTH>-1</CUSTOM_IMAGE_WIDTH><CUSTOM_IMAGE_HEIGHT>-1</CUSTOM_IMAGE_HEIGHT><SCALE_FACTOR>1</SCALE_FACTOR>');
  out.push(`              <UUID_STR>${rackId}</UUID_STR><SLOT>0</SLOT><SUB_SLOT>0</SUB_SLOT><ICP_CSX>0</ICP_CSX><ICP_CSY>0</ICP_CSY>`);
  out.push('            </NODE></CHILDREN>');
  out.push('            <MANUAL_SCALING>false</MANUAL_SCALING><SCALED_PIXMAP_WIDTH>0</SCALED_PIXMAP_WIDTH><SCALED_PIXMAP_HEIGHT>0</SCALED_PIXMAP_HEIGHT>');
  out.push('            <INIT_WIDTH>20</INIT_WIDTH><INIT_HEIGHT>20</INIT_HEIGHT><INIT_DEPTH>3.6576</INIT_DEPTH>');
  out.push('            <INIT_SX>0.2</INIT_SX><INIT_SY>0.2</INIT_SY><INIT_SZ>0.2</INIT_SZ>');
  out.push('            <BG_TILED>false</BG_TILED><CUSTOM_IMAGE_WIDTH>-1</CUSTOM_IMAGE_WIDTH><CUSTOM_IMAGE_HEIGHT>-1</CUSTOM_IMAGE_HEIGHT><SCALE_FACTOR>1</SCALE_FACTOR>');
  out.push(`            <UUID_STR>${closetId}</UUID_STR><SLOT>0</SLOT><SUB_SLOT>0</SUB_SLOT><ICP_CSX>0</ICP_CSX><ICP_CSY>0</ICP_CSY>`);
  out.push('          </NODE></CHILDREN>');
  out.push('          <MANUAL_SCALING>false</MANUAL_SCALING><SCALED_PIXMAP_WIDTH>0</SCALED_PIXMAP_WIDTH><SCALED_PIXMAP_HEIGHT>0</SCALED_PIXMAP_HEIGHT>');
  out.push('          <INIT_WIDTH>200</INIT_WIDTH><INIT_HEIGHT>125.261</INIT_HEIGHT><INIT_DEPTH>3.6576</INIT_DEPTH>');
  out.push('          <INIT_SX>0.0580719</INIT_SX><INIT_SY>0.0580719</INIT_SY><INIT_SZ>0.0580719</INIT_SZ>');
  out.push('          <BG_TILED>false</BG_TILED><CUSTOM_IMAGE_WIDTH>-1</CUSTOM_IMAGE_WIDTH><CUSTOM_IMAGE_HEIGHT>-1</CUSTOM_IMAGE_HEIGHT><SCALE_FACTOR>1</SCALE_FACTOR>');
  out.push(`          <UUID_STR>${bldgId}</UUID_STR><SLOT>0</SLOT><SUB_SLOT>0</SUB_SLOT><ICP_CSX>0</ICP_CSX><ICP_CSY>0</ICP_CSY>`);
  out.push('        </NODE></CHILDREN>');
  out.push('        <MANUAL_SCALING>false</MANUAL_SCALING><SCALED_PIXMAP_WIDTH>0</SCALED_PIXMAP_WIDTH><SCALED_PIXMAP_HEIGHT>0</SCALED_PIXMAP_HEIGHT>');
  out.push('        <INIT_WIDTH>2000</INIT_WIDTH><INIT_HEIGHT>1238.1</INIT_HEIGHT><INIT_DEPTH>30.48</INIT_DEPTH>');
  out.push('        <INIT_SX>0.58072</INIT_SX><INIT_SY>0.58072</INIT_SY><INIT_SZ>0.58072</INIT_SZ>');
  out.push('        <BG_TILED>false</BG_TILED><CUSTOM_IMAGE_WIDTH>-1</CUSTOM_IMAGE_WIDTH><CUSTOM_IMAGE_HEIGHT>-1</CUSTOM_IMAGE_HEIGHT><SCALE_FACTOR>1</SCALE_FACTOR>');
  out.push(`        <UUID_STR>${cityId}</UUID_STR><SLOT>0</SLOT><SUB_SLOT>0</SUB_SLOT><ICP_CSX>0</ICP_CSX><ICP_CSY>0</ICP_CSY>`);
  out.push('      </NODE></CHILDREN>');
  out.push('      <MANUAL_SCALING>false</MANUAL_SCALING><SCALED_PIXMAP_WIDTH>0</SCALED_PIXMAP_WIDTH><SCALED_PIXMAP_HEIGHT>0</SCALED_PIXMAP_HEIGHT>');
  out.push('      <INIT_WIDTH>20000</INIT_WIDTH><INIT_HEIGHT>12415.8</INIT_HEIGHT><INIT_DEPTH>30.48</INIT_DEPTH>');
  out.push('      <INIT_SX>5.8072</INIT_SX><INIT_SY>5.8072</INIT_SY><INIT_SZ>5.8072</INIT_SZ>');
  out.push('      <BG_TILED>false</BG_TILED><CUSTOM_IMAGE_WIDTH>-1</CUSTOM_IMAGE_WIDTH><CUSTOM_IMAGE_HEIGHT>-1</CUSTOM_IMAGE_HEIGHT><SCALE_FACTOR>1</SCALE_FACTOR>');
  out.push(`      <UUID_STR>${intercityId}</UUID_STR><SLOT>0</SLOT><SUB_SLOT>0</SUB_SLOT><ICP_CSX>0</ICP_CSX><ICP_CSY>0</ICP_CSY>`);
  out.push('    </NODE>');
  out.push('    <BGPATH_TILED>false</BGPATH_TILED>');
  out.push('    <INTERCITY_GRID><X>2000</X><Y>1241</Y><ENABLED>false</ENABLED></INTERCITY_GRID>');
  out.push('    <CITY_GRID><X>200</X><Y>123</Y><ENABLED>false</ENABLED></CITY_GRID>');
  out.push('    <BUILDING_GRID><X>20</X><Y>12</Y><ENABLED>false</ENABLED></BUILDING_GRID>');
  out.push('    <GENERIC_CONTAINER_GRID><X>1</X><Y>1</Y><ENABLED>false</ENABLED></GENERIC_CONTAINER_GRID>');
  out.push('    <GRID_COLOR>#dcdcdc</GRID_COLOR>');
  out.push('    <NOTES/>');
  out.push('  </PHYSICALWORKSPACE>');
  out.push('  <FILTERS/>');
  out.push('  <CLUSTERS><CLUSTER><ID>1-1</ID><NAME>Root</NAME></CLUSTER></CLUSTERS>');
  out.push('  <LINES/>');
  out.push('  <RECTANGLES/>');
  out.push('  <USER_PROFILE/>');
  out.push('  <MULTITUSER/>');
  out.push('  <GEOVIEW_GRAPHICSITEMS/>');
  out.push('</PACKETTRACER5>\n');
  return out.join('\n');
}

export function extractPtScriptFromText(rawText) {
  const fenceRe = /```(?:ptbuilder|javascript|js|pts|json)?\s*([\s\S]*?)```/gi;
  let match;
  while ((match = fenceRe.exec(rawText)) !== null) {
    const body = match[1].trim();
    if (/addDevice\s*\(/.test(body)) return body;
    if (body.startsWith('{') && /"devices"/.test(body)) {
      const converted = convertJsonToScript(body);
      if (converted) return converted;
    }
  }
  if (/addDevice\s*\(/.test(rawText)) return rawText.trim();
  const jsonMatch = rawText.match(/\{[\s\S]*"devices"[\s\S]*\}/);
  if (jsonMatch) {
    const converted = convertJsonToScript(jsonMatch[0]);
    if (converted) return converted;
  }
  return null;
}

export function convertJsonToScript(jsonStr) {
  try {
    const obj = JSON.parse(jsonStr);
    if (!Array.isArray(obj.devices)) return null;
    const lines = [];
    for (const d of obj.devices) {
      lines.push(`addDevice(${JSON.stringify(d.name)}, ${JSON.stringify(d.model || 'PC-PT')}, ${Number(d.x) || 200}, ${Number(d.y) || 200});`);
    }
    for (const l of (obj.links || [])) {
      lines.push(`addLink(${JSON.stringify(l.from || l.srcDev || l.devA)}, ${JSON.stringify(l.fromPort || l.srcPort || l.portA)}, ${JSON.stringify(l.to || l.dstDev || l.devB)}, ${JSON.stringify(l.toPort || l.dstPort || l.portB)}, ${JSON.stringify(l.type || l.cable || 'straight')});`);
    }
    for (const d of obj.devices) {
      if (d.ios || d.config) {
        const cfg = Array.isArray(d.ios || d.config) ? (d.ios || d.config).join('\n') : String(d.ios || d.config);
        lines.push(`configureIosDevice(${JSON.stringify(d.name)}, \`\n${cfg}\n\`);`);
      }
      if (d.ip || d.dhcp) {
        lines.push(`configurePcIp(${JSON.stringify(d.name)}, ${Boolean(d.dhcp)}, ${JSON.stringify(d.ip || '')}, ${JSON.stringify(d.mask || '255.255.255.0')}, ${JSON.stringify(d.gateway || '')}, ${JSON.stringify(d.dns || '')});`);
      }
      if (d.wlcIp) {
        lines.push(`configureWlcIp(${JSON.stringify(d.name)}, ${JSON.stringify(d.wlcIp)}, ${JSON.stringify(d.mask || '255.255.255.0')}, ${JSON.stringify(d.gateway || '')}, "");`);
      }
      if (d.wlcAdmin) {
        lines.push(`configureWlcAdmin(${JSON.stringify(d.name)}, ${JSON.stringify(d.wlcAdmin.username || 'admin')}, ${JSON.stringify(d.wlcAdmin.password || 'Cisco123!')});`);
      }
      if (Array.isArray(d.wlcInterfaces)) {
        for (const wi of d.wlcInterfaces) {
          lines.push(`configureWlcInterface(${JSON.stringify(d.name)}, ${JSON.stringify(wi.name)}, ${Number(wi.vlanId ?? 0)}, ${JSON.stringify(wi.ip || '')}, ${JSON.stringify(wi.mask || '255.255.255.0')}, ${JSON.stringify(wi.gateway || '')}, ${JSON.stringify(wi.dhcpServer || wi.gateway || '')}, ${Number(wi.physPort ?? 1)});`);
        }
      }
      if (Array.isArray(d.wlcWlans)) {
        for (const wl of d.wlcWlans) {
          lines.push(`configureWlcWlan(${JSON.stringify(d.name)}, ${Number(wl.id ?? 1)}, ${JSON.stringify(wl.name || wl.ssid)}, ${JSON.stringify(wl.ssid)}, ${Number(wl.vlanId ?? 0)}, ${JSON.stringify(wl.ifaceName || 'management')}, ${JSON.stringify(wl.passphrase || '')}, ${JSON.stringify(wl.security || 'WPA2-PSK')});`);
        }
      }
      if (d.wifi && d.wifi.ssid) {
        lines.push(`configureWifi(${JSON.stringify(d.name)}, ${JSON.stringify(d.wifi.ssid)}, ${JSON.stringify(d.wifi.passphrase || '')}, ${JSON.stringify(d.wifi.security || 'WPA2-PSK')});`);
      }
    }
    return lines.join('\n');
  } catch {
    return null;
  }
}

export function inspectPktXml(xmlText) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(xmlText, 'application/xml');
  const version = (doc.querySelector('PACKETTRACER5 > VERSION')?.textContent || '').trim();
  const refToName = new Map();
  const devices = [];

  doc.querySelectorAll('NETWORK > DEVICES > DEVICE').forEach(devEl => {
    const engine = directChild(devEl, 'ENGINE');
    const typeEl = engine ? directChild(engine, 'TYPE') : null;
    const modelRaw = typeEl ? (typeEl.getAttribute('model') || '') : '';
    const ptType = typeEl ? typeEl.textContent.trim() : '';
    const name = (directChild(engine, 'NAME')?.textContent || '').trim();
    const refId = (directChild(engine, 'SAVE_REF_ID')?.textContent || '').trim();
    if (refId && name) refToName.set(refId, name);

    const workspace = directChild(devEl, 'WORKSPACE');
    const logical = workspace ? directChild(workspace, 'LOGICAL') : null;
    const x = Number(directChild(logical, 'X')?.textContent || 0);
    const y = Number(directChild(logical, 'Y')?.textContent || 0);

    const portEls = engine ? Array.from(engine.getElementsByTagName('PORT')) : [];
    const ports = portEls.map(pt => ({
      name: (directChild(pt, 'NAME')?.textContent || '').trim(),
      type: (directChild(pt, 'TYPE')?.textContent || '').trim(),
      ip: (directChild(pt, 'IP')?.textContent || '').trim(),
      subnet: (directChild(pt, 'SUBNET')?.textContent || '').trim(),
      dhcp: (directChild(pt, 'PORT_DHCP_ENABLE')?.textContent || '').trim().toLowerCase() === 'true',
      gateway: (directChild(pt, 'PORT_GATEWAY')?.textContent || '').trim(),
      vlan: (directChild(pt, 'VLAN_NUMBER')?.textContent || '').trim()
    })).filter(p => p.name);

    const primaryIpPort = ports.find(p => p.ip || p.dhcp);
    const gateway = (directChild(engine, 'GATEWAY')?.textContent || primaryIpPort?.gateway || '').trim();
    const dns = (directChild(engine, 'DNS_SERVER')?.textContent || '').trim();

    const runCfgEl = engine ? directChild(engine, 'RUNNINGCONFIG') : null;
    const runningConfig = runCfgEl
      ? Array.from(runCfgEl.getElementsByTagName('LINE')).map(l => l.textContent)
      : [];

    const wlcWlans = [];
    const capwap = engine ? directChild(engine, 'CAPWAP_AC') : null;
    const wlansEl = capwap ? directChild(capwap, 'WLANS') : null;
    if (wlansEl) {
      Array.from(wlansEl.children).forEach(cfg => {
        if (cfg.tagName !== 'WLAN_CONFIG') return;
        wlcWlans.push({
          id: (directChild(cfg, 'ID')?.textContent || '').trim(),
          name: (directChild(cfg, 'NAME')?.textContent || '').trim(),
          ssid: (directChild(cfg, 'SSID')?.textContent || '').trim(),
          vlanId: (directChild(cfg, 'VLAN')?.textContent || '').trim(),
          ifaceName: (directChild(cfg, 'INTERFACE_NAME')?.textContent || '').trim()
        });
      });
    }

    let wifi = null;
    const wc = engine ? directChild(engine, 'WIRELESS_CLIENT') : null;
    const wCommon = wc ? directChild(wc, 'WIRELESS_COMMON') : null;
    const ssid = (directChild(wCommon, 'SSID')?.textContent || '').trim();
    if (ssid) {
      wifi = { ssid };
    }

    const model = (modelRaw === 'Laptop-PT' && wifi) ? 'Laptop-PT-Wireless' : modelRaw;

    devices.push({
      name,
      model,
      ptType,
      x,
      y,
      dhcp: Boolean(primaryIpPort?.dhcp),
      ip: primaryIpPort?.ip || '',
      mask: primaryIpPort?.subnet || '',
      gateway,
      dns,
      ports,
      runningConfig,
      wlcWlans,
      wifi
    });
  });

  const links = [];
  doc.querySelectorAll('NETWORK > LINKS > LINK').forEach(lkEl => {
    const cableEl = directChild(lkEl, 'CABLE');
    if (!cableEl) return;
    const fromRef = (directChild(cableEl, 'FROM')?.textContent || '').trim();
    const toRef = (directChild(cableEl, 'TO')?.textContent || '').trim();
    const portTags = Array.from(cableEl.children).filter(c => c.tagName === 'PORT');
    const fromPort = (portTags[0]?.textContent || '').trim();
    const toPort = (portTags[1]?.textContent || '').trim();
    const cable = (directChild(cableEl, 'TYPE')?.textContent || '').trim();
    links.push({
      from: refToName.get(fromRef) || fromRef,
      fromPort,
      to: refToName.get(toRef) || toRef,
      toPort,
      cable
    });
  });

  return { version, devices, links };
}
