// Pure-JS network protocol & packet simulation engine (VLANs, Trunks, CAPWAP/WLC, DHCP, OSPF, Static Routes, ACLs).
// Ports NetSim from OpenPacketTracer for zero-dependency Node CLI verification.

import { expandIosInterface, canonicalizeIosConfig } from './ptbuilder.mjs';

export function shortPortName(port) {
  return String(port || '')
    .replace(/^GigabitEthernet/i, 'Gi')
    .replace(/^FastEthernet/i, 'Fa')
    .replace(/^TenGigabitEthernet/i, 'Te')
    .replace(/^Ethernet/i, 'Eth')
    .replace(/^Serial/i, 'Se')
    .replace(/^Loopback/i, 'Lo')
    .replace(/^Vlan/i, 'Vl');
}

export const NetSim = (() => {
  function ipToInt(ip) {
    const m = String(ip || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    let n = 0;
    for (let i = 1; i <= 4; i++) {
      const oct = Number(m[i]);
      if (oct < 0 || oct > 255) return null;
      n = ((n << 8) | oct) >>> 0;
    }
    return n;
  }

  function intToIp(n) {
    const u = n >>> 0;
    return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
  }

  function maskToPrefix(mask) {
    const m = ipToInt(mask);
    if (m === null) return 24;
    let bits = 0;
    for (let i = 31; i >= 0; i--) {
      if ((m >>> i) & 1) bits++;
      else break;
    }
    return bits;
  }

  function inSubnet(ipA, ipB, mask) {
    const a = ipToInt(ipA), b = ipToInt(ipB), m = ipToInt(mask);
    if (a === null || b === null || m === null) return false;
    return ((a & m) >>> 0) === ((b & m) >>> 0);
  }

  function matchWildcard(ip, netInt, wildInt) {
    const n = ipToInt(ip);
    if (n === null) return false;
    const mask = (~wildInt) >>> 0;
    return ((n & mask) >>> 0) === ((netInt & mask) >>> 0);
  }

  function canonPort(port) {
    const s = String(port || '').trim().replace(/\s+/g, '');
    if (!s) return '';
    return expandIosInterface(`interface ${s}`).replace(/^interface\s+/i, '').toLowerCase();
  }

  function basePort(canon) {
    const s = String(canon || '');
    const dot = s.indexOf('.');
    return dot >= 0 ? s.slice(0, dot) : s;
  }

  function roleForModel(dev) {
    const m = String(dev.model || '');
    if (/2911|1941|4321|4331|router/i.test(m)) return 'router';
    if (/2960|3560|3650|switch/i.test(m)) return 'switch';
    if (/wlc/i.test(m)) return 'wlc';
    if (/Laptop-PT-Wireless/i.test(m) || dev.wifi) return 'wifi-laptop';
    if (/laptop/i.test(m)) return 'host';
    if (/lap-|\blap\b|\bap\b/i.test(m)) return 'ap';
    if (/server/i.test(m)) return 'server';
    return 'host';
  }

  function parseAllowedVlanList(spec, existingSet) {
    const clean = spec.replace(/^add\s+/i, '').trim();
    if (/^all$/i.test(clean)) return null;
    if (/^none$/i.test(clean)) return new Set();
    const set = (/^add\s+/i.test(spec) && existingSet instanceof Set) ? new Set(existingSet) : new Set();
    for (const tok of clean.split(',')) {
      const p = tok.trim();
      const rm = p.match(/^(\d+)\s*-\s*(\d+)$/);
      if (rm) {
        const a = Number(rm[1]), b = Number(rm[2]);
        for (let v = a; v <= b && v <= 4096; v++) set.add(v);
      } else if (/^\d+$/.test(p)) {
        set.add(Number(p));
      }
    }
    return set;
  }

  function consumeAddrSpec(tokens, idx) {
    if (idx >= tokens.length) return { spec: { any: true }, nextIdx: idx };
    const t = tokens[idx].toLowerCase();
    if (t === 'any' || t === 'any4') return { spec: { any: true }, nextIdx: idx + 1 };
    if (t === 'host' && idx + 1 < tokens.length) {
      const ip = ipToInt(tokens[idx + 1]);
      return { spec: ip !== null ? { netInt: ip, wildInt: 0 } : { any: false }, nextIdx: idx + 2 };
    }
    const ip = ipToInt(tokens[idx]);
    if (ip !== null) {
      const wc = idx + 1 < tokens.length ? ipToInt(tokens[idx + 1]) : null;
      if (wc !== null) return { spec: { netInt: ip, wildInt: wc }, nextIdx: idx + 2 };
      return { spec: { netInt: ip, wildInt: 0 }, nextIdx: idx + 1 };
    }
    return { spec: { any: true }, nextIdx: idx + 1 };
  }

  function parseAclRule(line, isStd) {
    const toks = line.trim().split(/\s+/);
    if (toks.length < 2) return null;
    const action = toks[0].toLowerCase();
    if (action !== 'permit' && action !== 'deny') return null;

    let idx = 1;
    let proto = 'ip';
    if (!isStd) {
      proto = (toks[idx] || 'ip').toLowerCase();
      idx++;
    }
    const srcRes = consumeAddrSpec(toks, idx);
    idx = srcRes.nextIdx;
    let dstRes = { spec: { any: true }, nextIdx: idx };
    if (!isStd && idx < toks.length) {
      dstRes = consumeAddrSpec(toks, idx);
      idx = dstRes.nextIdx;
    }
    let dstPort = null;
    if (idx + 1 < toks.length && toks[idx].toLowerCase() === 'eq') {
      const pTok = toks[idx + 1].toLowerCase();
      dstPort = (pTok === 'www' || pTok === 'http') ? 80 : (/^\d+$/.test(pTok) ? Number(pTok) : null);
    }
    return { action, proto, src: srcRes.spec, dst: dstRes.spec, dstPort, raw: line.trim() };
  }

  function evalAcl(rules, proto, srcIp, dstIp, dstPort) {
    if (!rules || !rules.length) return { action: 'permit', rule: '' };
    const p = proto === 'http' ? 'tcp' : proto;
    for (const r of rules) {
      if (r.proto !== 'ip' && r.proto !== p) continue;
      const srcOk = r.src.any || (r.src.netInt !== undefined && matchWildcard(srcIp, r.src.netInt, r.src.wildInt));
      if (!srcOk) continue;
      const dstOk = r.dst.any || (r.dst.netInt !== undefined && matchWildcard(dstIp, r.dst.netInt, r.dst.wildInt));
      if (!dstOk) continue;
      if (r.dstPort !== null && r.dstPort !== dstPort) continue;
      return { action: r.action, rule: r.raw };
    }
    return { action: 'deny', rule: 'implicit deny ip any any' };
  }

  function parseIosForNode(node, dev, vlanDb) {
    if (!Array.isArray(dev.iosConfig) || !dev.iosConfig.length) return;
    const { lines, vlans } = canonicalizeIosConfig(dev.iosConfig, dev.model);
    for (const v of vlans) {
      const num = Number(v.number);
      if (num > 0 && !vlanDb.has(num)) vlanDb.set(num, v.name || `VLAN${v.number}`);
    }

    let ctx = '';
    let curIface = null;
    let curPool = null;
    let curAclName = '';
    let curAclStd = false;

    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line === '!') {
        if (line === '!') { ctx = ''; curIface = null; curPool = null; curAclName = ''; }
        continue;
      }

      if (/^interface\s+/i.test(line)) {
        const name = line.replace(/^interface\s+/i, '').trim();
        const canon = canonPort(name);
        curIface = node.ifaces.get(canon) || {
          name,
          canon,
          base: basePort(canon),
          ip: '',
          mask: '',
          prefix: 0,
          vlan: null,
          isNative: false,
          shutdown: false,
          mode: '',
          accessVlan: 1,
          nativeVlan: 1,
          allowedVlans: null,
          aclIn: '',
          aclOut: ''
        };
        const sviM = canon.match(/^vlan(\d+)$/);
        if (sviM) curIface.vlan = Number(sviM[1]);
        node.ifaces.set(canon, curIface);
        ctx = 'iface';
        continue;
      }

      if (/^ip dhcp excluded-address\s+/i.test(line)) {
        const parts = line.split(/\s+/);
        const s = ipToInt(parts[3]);
        const e = parts[4] ? ipToInt(parts[4]) : s;
        if (s !== null && e !== null) node.dhcpExcluded.push([Math.min(s, e), Math.max(s, e)]);
        continue;
      }

      if (/^ip dhcp pool\s+/i.test(line)) {
        const name = line.replace(/^ip dhcp pool\s+/i, '').trim();
        curPool = { name, network: '', mask: '', router: '', dns: '' };
        node.dhcpPools.push(curPool);
        ctx = 'dhcp';
        continue;
      }

      if (/^ip access-list\s+(standard|extended)\s+/i.test(line)) {
        const m = line.match(/^ip access-list\s+(standard|extended)\s+(\S+)/i);
        curAclStd = m[1].toLowerCase() === 'standard';
        curAclName = m[2];
        if (!node.acls.has(curAclName)) node.acls.set(curAclName, []);
        ctx = 'acl';
        continue;
      }

      if (/^access-list\s+\d+\s+/i.test(line)) {
        const m = line.match(/^access-list\s+(\d+)\s+(.+)$/i);
        const aclNum = m[1];
        const isStd = Number(aclNum) < 100;
        const rule = parseAclRule(m[2], isStd);
        if (rule) {
          if (!node.acls.has(aclNum)) node.acls.set(aclNum, []);
          node.acls.get(aclNum).push(rule);
        }
        continue;
      }

      if (/^ip route\s+/i.test(line)) {
        const parts = line.split(/\s+/);
        if (parts.length >= 5) {
          const dest = parts[2], mask = parts[3], nextHop = parts[4];
          if (ipToInt(dest) !== null && ipToInt(mask) !== null && ipToInt(nextHop) !== null) {
            node.staticRoutes.push({ dest, mask, prefix: maskToPrefix(mask), nextHop });
          }
        }
        continue;
      }

      if (/^router ospf\s+/i.test(line)) {
        ctx = 'ospf';
        if (!node.ospf) node.ospf = { pid: line.split(/\s+/)[2] || '1', routerId: '', networks: [], passive: new Set() };
        continue;
      }

      if (ctx === 'iface' && curIface) {
        if (/^shutdown$/i.test(line)) curIface.shutdown = true;
        else if (/^no shutdown$/i.test(line)) curIface.shutdown = false;
        else if (/^encapsulation dot1q\s+(\d+)/i.test(line)) {
          const m = line.match(/^encapsulation dot1q\s+(\d+)/i);
          curIface.vlan = Number(m[1]);
          curIface.isNative = /\bnative\b/i.test(line);
          if (!vlanDb.has(curIface.vlan)) vlanDb.set(curIface.vlan, `VLAN${String(curIface.vlan).padStart(4, '0')}`);
        } else if (/^ip address\s+/i.test(line)) {
          const parts = line.split(/\s+/);
          if (parts.length >= 4 && ipToInt(parts[2]) !== null && ipToInt(parts[3]) !== null) {
            curIface.ip = parts[2];
            curIface.mask = parts[3];
            curIface.prefix = maskToPrefix(parts[3]);
          }
        } else if (/^switchport mode\s+(access|trunk)/i.test(line)) {
          curIface.mode = line.match(/access|trunk/i)[0].toLowerCase();
        } else if (/^switchport access vlan\s+(\d+)/i.test(line)) {
          const v = Number(line.match(/(\d+)$/)[1]);
          curIface.accessVlan = v;
          if (!curIface.mode) curIface.mode = 'access';
          if (!vlanDb.has(v)) vlanDb.set(v, `VLAN${String(v).padStart(4, '0')}`);
        } else if (/^switchport trunk native vlan\s+(\d+)/i.test(line)) {
          curIface.nativeVlan = Number(line.match(/(\d+)$/)[1]);
        } else if (/^switchport trunk allowed vlan\s+/i.test(line)) {
          const spec = line.replace(/^switchport trunk allowed vlan\s+/i, '');
          curIface.allowedVlans = parseAllowedVlanList(spec, curIface.allowedVlans);
        } else if (/^ip access-group\s+(\S+)\s+(in|out)/i.test(line)) {
          const m = line.match(/^ip access-group\s+(\S+)\s+(in|out)/i);
          if (m[2].toLowerCase() === 'in') curIface.aclIn = m[1];
          else curIface.aclOut = m[1];
        }
      } else if (ctx === 'dhcp' && curPool) {
        const netM = line.match(/^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)/i);
        if (netM) { curPool.network = netM[1]; curPool.mask = netM[2]; }
        const gwM = line.match(/^default-router\s+(\d+\.\d+\.\d+\.\d+)/i);
        if (gwM) curPool.router = gwM[1];
        const dnsM = line.match(/^dns-server\s+(\d+\.\d+\.\d+\.\d+)/i);
        if (dnsM) curPool.dns = dnsM[1];
      } else if (ctx === 'acl' && curAclName) {
        const rule = parseAclRule(line, curAclStd);
        if (rule) node.acls.get(curAclName).push(rule);
      } else if (ctx === 'ospf' && node.ospf) {
        const ridM = line.match(/^router-id\s+(\d+\.\d+\.\d+\.\d+)/i);
        if (ridM) node.ospf.routerId = ridM[1];
        const netM = line.match(/^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\S+)/i);
        if (netM) {
          node.ospf.networks.push({
            net: netM[1],
            netInt: ipToInt(netM[1]),
            wild: netM[2],
            wildInt: ipToInt(netM[2]),
            area: netM[3]
          });
        }
        const pasM = line.match(/^passive-interface\s+(.+)$/i);
        if (pasM) node.ospf.passive.add(canonPort(pasM[1]));
      }
    }
  }

  function getSwitchAccessVlanForPeer(sim, devName) {
    const edges = sim.adj.get(devName) || [];
    for (const e of edges) {
      const peer = sim.nodes.get(e.peerDev);
      if (!peer) continue;
      const pIface = peer.ifaces.get(e.peerCanon);
      if (peer.role === 'switch' && pIface) {
        if (pIface.mode === 'access') return pIface.accessVlan || 1;
        if (pIface.mode === 'trunk') return pIface.nativeVlan || 1;
        return 1;
      }
    }
    return 1;
  }

  function edgePermits(uNode, uIface, vNode, vIface, curVlan, fromUntagged) {
    if (uIface && uIface.shutdown) {
      return { ok: false, reason: `Interface ${shortPortName(uIface.name)} on ${uNode.name} is shutdown.` };
    }
    if (vIface && vIface.shutdown) {
      return { ok: false, reason: `Interface ${shortPortName(vIface.name)} on ${vNode.name} is shutdown.` };
    }
    let vlan = curVlan || 1;
    if (uNode.role === 'switch' && uIface) {
      if (uIface.mode === 'access') {
        if (curVlan && uIface.accessVlan !== curVlan) {
          return { ok: false, reason: `Port ${shortPortName(uIface.name)} on ${uNode.name} is Access VLAN ${uIface.accessVlan} (cannot forward VLAN ${curVlan}).` };
        }
        vlan = uIface.accessVlan || 1;
      } else if (uIface.mode === 'trunk') {
        if (uIface.allowedVlans && !uIface.allowedVlans.has(vlan)) {
          return { ok: false, reason: `Trunk ${shortPortName(uIface.name)} on ${uNode.name} blocks VLAN ${vlan}.` };
        }
      }
    }
    if (vNode.role === 'switch' && vIface) {
      if (vIface.mode === 'access') {
        if (fromUntagged) {
          vlan = vIface.accessVlan || 1;
        } else if (vlan !== (vIface.accessVlan || 1)) {
          return { ok: false, reason: `Port ${shortPortName(vIface.name)} on ${vNode.name} expects VLAN ${vIface.accessVlan || 1}, not VLAN ${vlan}.` };
        }
      } else if (vIface.mode === 'trunk') {
        if (vIface.allowedVlans && !vIface.allowedVlans.has(vlan)) {
          return { ok: false, reason: `Trunk ${shortPortName(vIface.name)} on ${vNode.name} does not allow VLAN ${vlan}.` };
        }
      }
    }
    return { ok: true, nextVlan: vlan };
  }

  function bfsWired(sim, startName, startVlan, targetPred) {
    const startNode = sim.nodes.get(startName);
    if (!startNode) return { ok: false, hops: [], dropHop: { from: startName, to: startName, title: 'Unknown Device', detail: `Device ${startName} not found.` } };

    const queue = [{ devName: startName, vlan: startVlan || 1, hops: [] }];
    const visited = new Set([`${startName}@${startVlan || 1}`]);
    let bestFail = null;

    while (queue.length) {
      const cur = queue.shift();
      const u = sim.nodes.get(cur.devName);
      const edges = sim.adj.get(u.name) || [];

      for (const e of edges) {
        const v = sim.nodes.get(e.peerDev);
        if (!v) continue;
        const uIface = u.ifaces.get(e.localCanon);
        const vIface = v.ifaces.get(e.peerCanon);
        const fromUntagged = (u.role === 'host' || u.role === 'server' || u.role === 'ap') && cur.hops.length === 0;

        const perm = edgePermits(u, uIface, v, vIface, cur.vlan, fromUntagged);
        if (!perm.ok) {
          if (!bestFail || cur.hops.length + 1 >= bestFail.hops.length) {
            bestFail = {
              hops: cur.hops,
              dropHop: {
                from: u.name, fromPort: e.localPort,
                to: v.name, toPort: e.peerPort,
                isWireless: false, vlan: cur.vlan,
                title: 'Link / VLAN Blocked',
                detail: perm.reason
              }
            };
          }
          continue;
        }

        const hop = {
          from: u.name,
          fromPort: e.localPort,
          to: v.name,
          toPort: e.peerPort,
          isWireless: false,
          vlan: perm.nextVlan
        };
        const nextHops = [...cur.hops, hop];

        const matchRes = targetPred(v, e, perm.nextVlan, u);
        if (matchRes) {
          return { ok: true, hops: nextHops, finalVlan: perm.nextVlan, matched: matchRes, endNode: v };
        }

        if (v.role === 'switch') {
          const vKey = `${v.name}@${perm.nextVlan}`;
          if (!visited.has(vKey)) {
            visited.add(vKey);
            queue.push({ devName: v.name, vlan: perm.nextVlan, hops: nextHops });
          }
        }
      }
    }
    return bestFail ? { ok: false, hops: bestFail.hops, dropHop: bestFail.dropHop } : {
      ok: false,
      hops: [],
      dropHop: { from: startName, fromPort: '', to: startName, toPort: '', isWireless: false, vlan: startVlan || 1, title: 'Unreachable at L2', detail: `No Layer-2 switching path found from ${startName} on VLAN ${startVlan || 1}.` }
    };
  }

  function findRouterIfaceForVlan(routerNode, physCanon, vlan) {
    const candidates = [];
    for (const iface of routerNode.ifaces.values()) {
      if (iface.base !== physCanon || !iface.ip) continue;
      if (iface.vlan === vlan || (iface.vlan === null && vlan === 1) || iface.isNative && iface.vlan === vlan) {
        candidates.push(iface);
      }
    }
    if (candidates.length) return candidates.find(i => !i.shutdown) || candidates[0];
    for (const iface of routerNode.ifaces.values()) {
      if (iface.base === physCanon && iface.ip && iface.vlan === null) return iface;
    }
    return null;
  }

  function traceL2(sim, srcName, vlan, targetDevName, targetCheckFn) {
    const srcNode = sim.nodes.get(srcName);
    const dstNode = targetDevName ? sim.nodes.get(targetDevName) : null;
    const hops = [];
    let entryName = srcName;
    let entryVlan = vlan || (srcNode?.runtimeVlan || 1);

    if (srcNode && srcNode.role === 'wifi-laptop') {
      const wa = srcNode.wifiAssoc;
      if (!wa || !wa.ok) {
        return {
          ok: false,
          hops: [],
          dropHop: {
            from: srcName, fromPort: 'Wi-Fi', to: wa?.apName || srcName, toPort: 'Dot11Radio0',
            isWireless: true, vlan: 0,
            title: 'Wireless Association Failed',
            detail: wa?.reason || `${srcName} could not associate with an Access Point.`
          }
        };
      }
      hops.push({
        from: srcName, fromPort: 'WPC300N', to: wa.apName, toPort: 'Wi-Fi',
        isWireless: true, vlan: wa.vlanId,
        detailNote: `Wi-Fi frame on SSID "${wa.ssid}" (VLAN ${wa.vlanId}) received by ${wa.apName}.`
      });
      entryVlan = wa.vlanId;
      if (wa.wlcName && wa.wlcName !== wa.apName) {
        const apMgmtVlan = getSwitchAccessVlanForPeer(sim, wa.apName);
        const capwap = bfsWired(sim, wa.apName, apMgmtVlan, (v) => v.name === wa.wlcName ? { ok: true } : false);
        if (!capwap.ok) {
          return { ok: false, hops: [...hops, ...capwap.hops], dropHop: capwap.dropHop };
        }
        capwap.hops.forEach(h => { h.capwap = true; h.detailNote = `CAPWAP tunnel encapsulates Wi-Fi client frame over VLAN ${h.vlan} toward ${wa.wlcName}.`; });
        hops.push(...capwap.hops);
        if (targetDevName && wa.wlcName === targetDevName) {
          return { ok: true, hops, finalVlan: entryVlan, endNode: sim.nodes.get(wa.wlcName) };
        }
        entryName = wa.wlcName;
      } else {
        entryName = wa.apName;
      }
    }

    if (dstNode && dstNode.role === 'wifi-laptop') {
      const wa = dstNode.wifiAssoc;
      if (!wa || !wa.ok) {
        return {
          ok: false,
          hops,
          dropHop: {
            from: entryName, fromPort: '', to: dstNode.name, toPort: 'Wi-Fi',
            isWireless: true, vlan: entryVlan,
            title: 'Target Wi-Fi Client Offline',
            detail: wa?.reason || `${dstNode.name} is not associated with any WLC/AP.`
          }
        };
      }
      if (wa.wlcName && wa.wlcName !== wa.apName) {
        if (entryName !== wa.wlcName) {
          const toWlc = bfsWired(sim, entryName, entryVlan, (v) => v.name === wa.wlcName);
          if (!toWlc.ok) return { ok: false, hops: [...hops, ...toWlc.hops], dropHop: toWlc.dropHop };
          hops.push(...toWlc.hops);
        }
        const apMgmtVlan = getSwitchAccessVlanForPeer(sim, wa.apName);
        const toAp = bfsWired(sim, wa.wlcName, apMgmtVlan, (v) => v.name === wa.apName);
        if (!toAp.ok) return { ok: false, hops: [...hops, ...toAp.hops], dropHop: toAp.dropHop };
        toAp.hops.forEach(h => { h.capwap = true; h.detailNote = `CAPWAP tunnel forwards VLAN ${wa.vlanId} frame over MGMT VLAN ${h.vlan} to ${wa.apName}.`; });
        hops.push(...toAp.hops);
        hops.push({
          from: wa.apName, fromPort: 'Wi-Fi', to: dstNode.name, toPort: 'WPC300N',
          isWireless: true, vlan: wa.vlanId,
          detailNote: `${wa.apName} transmits wireless frame on "${wa.ssid}" to ${dstNode.name}.`
        });
        return { ok: true, hops, finalVlan: wa.vlanId, endNode: dstNode };
      }
    }

    const res = bfsWired(sim, entryName, entryVlan, targetCheckFn);
    return {
      ok: res.ok,
      hops: [...hops, ...res.hops],
      dropHop: res.dropHop,
      finalVlan: res.finalVlan,
      matched: res.matched,
      endNode: res.endNode
    };
  }

  function computeRouterRoutes(sim) {
    const routers = [...sim.nodes.values()].filter(n => n.role === 'router');
    for (const r of routers) {
      r.routes = [];
      for (const iface of r.ifaces.values()) {
        if (!iface.ip || !iface.mask || iface.shutdown) continue;
        const netInt = ((ipToInt(iface.ip) & ipToInt(iface.mask)) >>> 0);
        r.routes.push({
          type: 'C',
          netInt,
          mask: iface.mask,
          prefix: iface.prefix,
          nextHopIp: '',
          nextHopDev: null,
          outIface: iface,
          cost: 0
        });
      }
    }

    for (let i = 0; i < routers.length; i++) {
      const r1 = routers[i];
      if (!r1.ospf) continue;
      for (const if1 of r1.ifaces.values()) {
        if (!if1.ip || !if1.mask || if1.shutdown || r1.ospf.passive.has(if1.canon)) continue;
        const m1 = r1.ospf.networks.find(n => matchWildcard(if1.ip, n.netInt, n.wildInt));
        if (!m1) continue;
        const v1 = if1.vlan || getSwitchAccessVlanForPeer(sim, r1.name) || 1;
        const reach = traceL2(sim, r1.name, v1, null, (v, e, fv) => {
          if (v.name === r1.name || v.role !== 'router' || !v.ospf) return false;
          const if2 = findRouterIfaceForVlan(v, e.peerCanon, fv);
          if (!if2 || if2.shutdown || !inSubnet(if1.ip, if2.ip, if1.mask)) return false;
          if (v.ospf.passive.has(if2.canon)) return false;
          const m2 = v.ospf.networks.find(n => matchWildcard(if2.ip, n.netInt, n.wildInt));
          if (!m2 || m2.area !== m1.area) return false;
          return { iface: if2, area: m1.area };
        });
        if (reach.ok && reach.endNode && !sim.ospfNeighbors.some(o =>
          (o.r1 === r1.name && o.r2 === reach.endNode.name) || (o.r1 === reach.endNode.name && o.r2 === r1.name)
        )) {
          sim.ospfNeighbors.push({
            r1: r1.name,
            ip1: if1.ip,
            if1,
            r2: reach.endNode.name,
            ip2: reach.matched.iface.ip,
            if2: reach.matched.iface,
            area: reach.matched.area
          });
        }
      }
    }

    for (const r of routers) {
      for (const sr of r.staticRoutes) {
        const outConn = r.routes.find(rt => rt.type === 'C' && inSubnet(sr.nextHop, intToIp(rt.netInt), rt.mask));
        if (!outConn) continue;
        const nhRouter = routers.find(o => o.name !== r.name && [...o.ifaces.values()].some(i => i.ip === sr.nextHop && !i.shutdown));
        r.routes.push({
          type: 'S',
          netInt: ((ipToInt(sr.dest) & ipToInt(sr.mask)) >>> 0),
          mask: sr.mask,
          prefix: sr.prefix,
          nextHopIp: sr.nextHop,
          nextHopDev: nhRouter ? nhRouter.name : null,
          outIface: outConn.outIface,
          cost: 1
        });
      }
    }

    const adjOspf = new Map(routers.map(r => [r.name, []]));
    for (const nb of sim.ospfNeighbors) {
      adjOspf.get(nb.r1).push({ peer: nb.r2, outIface: nb.if1, peerIp: nb.ip2 });
      adjOspf.get(nb.r2).push({ peer: nb.r1, outIface: nb.if2, peerIp: nb.ip1 });
    }
    let changed = true;
    for (let iter = 0; iter < routers.length + 2 && changed; iter++) {
      changed = false;
      for (const r of routers) {
        if (!r.ospf) continue;
        const nbs = adjOspf.get(r.name) || [];
        for (const nb of nbs) {
          const peerRouter = sim.nodes.get(nb.peer);
          if (!peerRouter) continue;
          for (const prt of peerRouter.routes) {
            if (prt.type === 'S') continue;
            if (prt.type === 'C' && !peerRouter.ospf.networks.some(n => matchWildcard(prt.outIface.ip, n.netInt, n.wildInt))) continue;
            const candCost = prt.cost + 1;
            const existing = r.routes.find(x => x.netInt === prt.netInt && x.prefix === prt.prefix);
            if (!existing) {
              r.routes.push({
                type: 'O',
                netInt: prt.netInt,
                mask: prt.mask,
                prefix: prt.prefix,
                nextHopIp: nb.peerIp,
                nextHopDev: nb.peer,
                outIface: nb.outIface,
                cost: candCost
              });
              changed = true;
            } else if (existing.type === 'O' && candCost < existing.cost) {
              existing.nextHopIp = nb.peerIp;
              existing.nextHopDev = nb.peer;
              existing.outIface = nb.outIface;
              existing.cost = candCost;
              changed = true;
            }
          }
        }
      }
    }
  }

  function lookupRoute(routerNode, dstIp) {
    const dInt = ipToInt(dstIp);
    if (dInt === null || !routerNode.routes) return null;
    let best = null;
    for (const rt of routerNode.routes) {
      const mInt = ipToInt(rt.mask);
      if (((dInt & mInt) >>> 0) === rt.netInt) {
        if (!best || rt.prefix > best.prefix || (rt.prefix === best.prefix && rt.cost < best.cost)) {
          best = rt;
        }
      }
    }
    return best;
  }

  function analyze(model) {
    const sim = {
      nodes: new Map(),
      adj: new Map(),
      vlanDb: new Map([[1, 'default']]),
      dhcpLeases: [],
      ospfNeighbors: [],
      walkthrough: null
    };
    if (!model || !Array.isArray(model.devices)) return sim;

    const usedIps = new Set();

    for (const dev of model.devices) {
      const role = roleForModel(dev);
      const node = {
        name: dev.name,
        model: dev.model,
        role,
        raw: dev,
        ifaces: new Map(),
        dhcpPools: [],
        dhcpExcluded: [],
        staticRoutes: [],
        acls: new Map(),
        ospf: null,
        routes: [],
        wifiAssoc: null,
        runtimeIp: dev.ip || '',
        runtimeMask: dev.mask || '255.255.255.0',
        runtimeGateway: dev.gateway || '',
        runtimeVlan: 1,
        ipSource: dev.ip ? 'Static' : (dev.dhcp ? 'DHCP Pending' : '')
      };
      parseIosForNode(node, dev, sim.vlanDb);
      if (node.runtimeIp) usedIps.add(ipToInt(node.runtimeIp));
      for (const ifc of node.ifaces.values()) {
        if (ifc.ip) usedIps.add(ipToInt(ifc.ip));
      }
      if (dev.wlcInterfaces) {
        for (const wi of dev.wlcInterfaces) {
          const v = Number(wi.vlanId || 0);
          if (v > 0 && !sim.vlanDb.has(v)) sim.vlanDb.set(v, wi.name || `VLAN${v}`);
          if (wi.ip) usedIps.add(ipToInt(wi.ip));
        }
      }
      sim.nodes.set(dev.name, node);
      sim.adj.set(dev.name, []);
    }

    for (const l of (model.links || [])) {
      const nA = sim.nodes.get(l.srcDev), nB = sim.nodes.get(l.dstDev);
      if (!nA || !nB) continue;
      const cA = canonPort(l.srcPort), cB = canonPort(l.dstPort);
      sim.adj.get(nA.name).push({ localPort: l.srcPort, localCanon: cA, peerDev: nB.name, peerPort: l.dstPort, peerCanon: cB, cable: l.cable });
      sim.adj.get(nB.name).push({ localPort: l.dstPort, localCanon: cB, peerDev: nA.name, peerPort: l.srcPort, peerCanon: cA, cable: l.cable });
    }

    const aps = [...sim.nodes.values()].filter(n => n.role === 'ap');
    const wlcs = [...sim.nodes.values()].filter(n => n.role === 'wlc');
    const wlc = wlcs[0] || null;
    for (const node of sim.nodes.values()) {
      if (node.role !== 'wifi-laptop') continue;
      const wifi = node.raw.wifi;
      if (!aps.length) {
        node.wifiAssoc = { ok: false, reason: 'No LAP-PT Access Point in topology.' };
        continue;
      }
      let bestAp = aps[0], bestDist = Infinity;
      for (const ap of aps) {
        const dist = Math.hypot((node.raw.x || 0) - (ap.raw.x || 0), (node.raw.y || 0) - (ap.raw.y || 0));
        if (dist < bestDist) { bestDist = dist; bestAp = ap; }
      }
      if (!wifi || !wifi.ssid) {
        node.wifiAssoc = { ok: false, apName: bestAp.name, wlcName: wlc ? wlc.name : '', reason: `${node.name} has no Wi-Fi SSID configured.` };
        continue;
      }
      if (wlc && Array.isArray(wlc.raw.wlcWlans) && wlc.raw.wlcWlans.length) {
        const wlan = wlc.raw.wlcWlans.find(w => w.ssid === wifi.ssid);
        if (!wlan) {
          node.wifiAssoc = { ok: false, apName: bestAp.name, wlcName: wlc.name, reason: `SSID "${wifi.ssid}" is not broadcasted by ${wlc.name}.` };
          continue;
        }
        if (wlan.passphrase && wlan.security !== 'Open' && wifi.passphrase !== wlan.passphrase) {
          node.wifiAssoc = { ok: false, apName: bestAp.name, wlcName: wlc.name, reason: `WPA2-PSK passphrase mismatch for SSID "${wifi.ssid}".` };
          continue;
        }
        const vlanId = Number(wlan.vlanId || 1);
        node.runtimeVlan = vlanId;
        node.wifiAssoc = { ok: true, apName: bestAp.name, wlcName: wlc.name, ssid: wlan.ssid, vlanId };
      } else {
        const vlanId = getSwitchAccessVlanForPeer(sim, bestAp.name);
        node.runtimeVlan = vlanId;
        node.wifiAssoc = { ok: true, apName: bestAp.name, wlcName: '', ssid: wifi.ssid, vlanId };
      }
    }

    for (const node of sim.nodes.values()) {
      if (node.role === 'host' || node.role === 'server') {
        node.runtimeVlan = getSwitchAccessVlanForPeer(sim, node.name);
      } else if (node.role === 'router' || node.role === 'wlc') {
        const firstIf = [...node.ifaces.values()].find(i => i.ip && !i.canon.startsWith('loopback') && !i.shutdown);
        if (!node.runtimeIp && firstIf) {
          node.runtimeIp = firstIf.ip;
          node.runtimeMask = firstIf.mask;
          node.runtimeVlan = firstIf.vlan || 1;
        }
        node.ipSource = 'Interface IP';
      }
    }

    for (const node of sim.nodes.values()) {
      if (!node.raw.dhcp && !(node.role === 'wifi-laptop' && !node.runtimeIp)) continue;
      const dhcpReach = traceL2(sim, node.name, node.runtimeVlan, null, (v, e, fv) => {
        if (v.role !== 'router' || !v.dhcpPools.length) return false;
        const rIf = findRouterIfaceForVlan(v, e.peerCanon, fv);
        if (!rIf || rIf.shutdown) return false;
        const pool = v.dhcpPools.find(p => p.network && p.mask && inSubnet(rIf.ip, p.network, p.mask));
        if (!pool) return false;
        return { router: v, iface: rIf, pool };
      });
      if (!dhcpReach.ok) {
        node.ipSource = 'DHCP Failed';
        node.dhcpError = dhcpReach.dropHop?.detail || 'No reachable DHCP pool.';
        continue;
      }
      const { router, iface, pool } = dhcpReach.matched;
      const netInt = ipToInt(pool.network);
      const maskInt = ipToInt(pool.mask);
      const hostBits = (~maskInt) >>> 0;
      const bcastInt = (netInt | hostBits) >>> 0;
      let assigned = null;
      for (let cand = (netInt + 1) >>> 0; cand < bcastInt && (cand - netInt) < 512; cand = (cand + 1) >>> 0) {
        if (usedIps.has(cand)) continue;
        if (router.dhcpExcluded.some(([s, e]) => cand >= s && cand <= e)) continue;
        assigned = intToIp(cand);
        usedIps.add(cand);
        break;
      }
      if (assigned) {
        node.runtimeIp = assigned;
        node.runtimeMask = pool.mask;
        node.runtimeGateway = pool.router || iface.ip;
        node.ipSource = `DHCP (${pool.name})`;
        node.dhcpServer = router.name;
        sim.dhcpLeases.push({
          host: node.name,
          ip: assigned,
          mask: pool.mask,
          gateway: node.runtimeGateway,
          pool: pool.name,
          server: router.name,
          vlan: node.runtimeVlan
        });
      }
    }

    computeRouterRoutes(sim);
    sim.walkthrough = buildWalkthroughData(sim);
    return sim;
  }

  function buildWalkthroughData(sim) {
    const nodes = [...sim.nodes.values()];
    const routers = nodes.filter(n => n.role === 'router');
    const switches = nodes.filter(n => n.role === 'switch');
    const wlcs = nodes.filter(n => n.role === 'wlc');
    const hosts = nodes.filter(n => ['host', 'server', 'wifi-laptop'].includes(n.role));

    const vlanIds = [...sim.vlanDb.keys()].sort((a, b) => a - b);
    const vlans = vlanIds.map(vid => {
      let subnet = '', gw = '';
      for (const r of routers) {
        const rif = [...r.ifaces.values()].find(i => (i.vlan === vid || (vid === 1 && i.vlan === null)) && i.ip);
        if (rif) {
          subnet = `${intToIp((ipToInt(rif.ip) & ipToInt(rif.mask)) >>> 0)}/${rif.prefix}`;
          gw = rif.ip;
          break;
        }
      }
      const members = hosts.filter(h => h.runtimeVlan === vid).map(h => h.name);
      return { id: vid, name: sim.vlanDb.get(vid), subnet, gateway: gw, members };
    });

    const acls = [];
    for (const r of routers) {
      for (const ifc of r.ifaces.values()) {
        if (ifc.aclIn) acls.push({ device: r.name, iface: shortPortName(ifc.name), dir: 'in', name: ifc.aclIn, rules: (r.acls.get(ifc.aclIn) || []).length });
        if (ifc.aclOut) acls.push({ device: r.name, iface: shortPortName(ifc.name), dir: 'out', name: ifc.aclOut, rules: (r.acls.get(ifc.aclOut) || []).length });
      }
    }

    const parts = [];
    parts.push(`${routers.length} router${routers.length !== 1 ? 's' : ''}, ${switches.length} switch${switches.length !== 1 ? 'es' : ''}, ${hosts.length} endpoint${hosts.length !== 1 ? 's' : ''}`);
    if (vlanIds.length > 1) parts.push(`${vlanIds.filter(v => v > 1).length} segmented VLANs`);
    if (sim.ospfNeighbors.length) parts.push(`OSPF Area ${sim.ospfNeighbors[0].area} routing`);
    if (sim.dhcpLeases.length) parts.push(`${sim.dhcpLeases.length} DHCP-leased host${sim.dhcpLeases.length > 1 ? 's' : ''}`);
    if (wlcs.length) parts.push(`CAPWAP WLC wireless (${wlcs.map(w => w.name).join(', ')})`);
    if (acls.length) parts.push(`${acls.length} active ACL filter${acls.length > 1 ? 's' : ''}`);
    const summary = `Topology integrates ${parts.join(', ')}.`;

    const scenarios = [];
    const addScenario = (title, tag, srcName, dstName, protocol) => {
      if (!srcName) return;
      if (scenarios.some(s => s.srcName === srcName && s.dstName === dstName && s.protocol === protocol)) return;
      scenarios.push({ title, tag, srcName, dstName, protocol });
    };

    const servers = hosts.filter(h => h.role === 'server' && h.runtimeIp);
    const pcs = hosts.filter(h => (h.role === 'host' || h.role === 'wifi-laptop') && h.runtimeIp);
    const wifiHosts = hosts.filter(h => h.role === 'wifi-laptop' && h.runtimeIp);

    if (sim.dhcpLeases.length) {
      const dh = sim.dhcpLeases[0];
      addScenario(`Trace DHCP Lease (${dh.host} → ${dh.ip})`, 'DHCP', dh.host, dh.server || dh.host, 'dhcp');
    }

    if (acls.length && pcs.length >= 2) {
      let foundAllow = false, foundDeny = false;
      for (const a of pcs) {
        for (const b of [...servers, ...pcs]) {
          if (a.name === b.name) continue;
          const probe = simulate(sim, { srcName: a.name, dstName: b.name, protocol: 'icmp' });
          if (probe.ok && !foundAllow) {
            addScenario(`Reachability: ${a.name} → ${b.name}`, 'PING OK', a.name, b.name, 'icmp');
            foundAllow = true;
          } else if (!probe.ok && probe.failedStep?.aclMatch && !foundDeny) {
            addScenario(`ACL Policy Block: ${a.name} → ${b.name}`, 'ACL DROP', a.name, b.name, 'icmp');
            foundDeny = true;
          }
          if (foundAllow && foundDeny) break;
        }
        if (foundAllow && foundDeny) break;
      }
    }

    if (wifiHosts.length && servers.length) {
      addScenario(`Wi-Fi via WLC: ${wifiHosts[0].name} → ${servers[0].name}`, 'WI-FI', wifiHosts[0].name, servers[0].name, 'http');
    } else if (pcs.length && servers.length) {
      addScenario(`Inter-VLAN Ping: ${pcs[0].name} → ${servers[0].name}`, 'PING', pcs[0].name, servers[0].name, 'icmp');
      addScenario(`HTTP Request: ${pcs[0].name} → ${servers[0].name}`, 'HTTP', pcs[0].name, servers[0].name, 'http');
    } else if (pcs.length >= 2) {
      addScenario(`End-to-End Ping: ${pcs[0].name} → ${pcs[1].name}`, 'PING', pcs[0].name, pcs[1].name, 'icmp');
    }

    return {
      summary,
      vlans,
      hosts: hosts.map(h => ({
        name: h.name,
        model: h.model,
        ip: h.runtimeIp || 'Unassigned',
        mask: h.runtimeMask,
        gateway: h.runtimeGateway || '—',
        source: h.ipSource || '—',
        vlan: h.runtimeVlan,
        ssid: h.wifiAssoc?.ssid || ''
      })),
      ospfNeighbors: sim.ospfNeighbors.map(o => ({ r1: o.r1, ip1: o.ip1, r2: o.r2, ip2: o.ip2, area: o.area })),
      acls,
      wlans: wlcs.flatMap(w => (w.raw.wlcWlans || []).map(wl => ({ wlc: w.name, ssid: wl.ssid, vlanId: wl.vlanId, security: wl.security }))),
      scenarios: scenarios.slice(0, 4)
    };
  }

  function pickTargetIp(sim, srcNode, dstNode) {
    if (dstNode.role !== 'router' && dstNode.runtimeIp) return dstNode.runtimeIp;
    const candidates = [...dstNode.ifaces.values()].filter(i => i.ip && !i.shutdown && !i.canon.startsWith('loopback'));
    if (!candidates.length) return dstNode.runtimeIp || '';
    if (srcNode.runtimeIp) {
      const sameNet = candidates.find(i => inSubnet(srcNode.runtimeIp, i.ip, i.mask));
      if (sameNet) return sameNet.ip;
    }
    return candidates[0].ip;
  }

  function tracePacketPath(sim, srcName, srcIp, dstName, dstIp, protocol, phaseLabel, dstPort, steps, ttlStart) {
    const srcNode = sim.nodes.get(srcName);
    const dstNode = sim.nodes.get(dstName);
    const protoLabel = protocol === 'http' ? (phaseLabel === 'Reply' ? 'HTTP 200 OK' : 'HTTP GET :80') : (phaseLabel === 'Reply' ? 'ICMP Reply' : 'ICMP Echo');
    let ttl = ttlStart;

    const addStep = (rawHop, overrides = {}) => {
      steps.push({
        index: steps.length,
        phase: phaseLabel,
        from: rawHop.from,
        fromPort: rawHop.fromPort || '',
        to: rawHop.to,
        toPort: rawHop.toPort || '',
        isWireless: Boolean(rawHop.isWireless),
        vlan: rawHop.vlan || 1,
        srcIp,
        dstIp,
        ttl,
        protocolLabel: protoLabel,
        status: 'ok',
        title: `${rawHop.from} → ${rawHop.to}`,
        detail: rawHop.detailNote || `Forwarded ${protoLabel} on VLAN ${rawHop.vlan || 1}.`,
        aclMatch: '',
        ...overrides
      });
    };

    const sameSubnet = srcNode.role !== 'router' && dstNode.role !== 'router'
      && srcNode.runtimeMask && inSubnet(srcIp, dstIp, srcNode.runtimeMask)
      && srcNode.runtimeVlan === dstNode.runtimeVlan;

    if (sameSubnet) {
      const l2 = traceL2(sim, srcNode.name, srcNode.runtimeVlan, dstNode.name, (v) => v.name === dstNode.name);
      l2.hops.forEach(h => addStep(h, { title: `L2 Switched (${h.from} → ${h.to})` }));
      if (!l2.ok) {
        addStep(l2.dropHop, { status: 'drop', title: l2.dropHop.title, detail: l2.dropHop.detail });
        return { ok: false };
      }
      return { ok: true };
    }

    let curRouter = null;
    let inRouterIface = null;

    if (srcNode.role === 'router') {
      curRouter = srcNode;
    } else {
      const gwIp = srcNode.runtimeGateway;
      if (!gwIp) {
        addStep({ from: srcNode.name, to: srcNode.name, vlan: srcNode.runtimeVlan }, {
          status: 'drop', title: 'No Default Gateway',
          detail: `${srcNode.name} has IP ${srcIp} but no default gateway to reach ${dstIp}.`
        });
        return { ok: false };
      }
      const toGw = traceL2(sim, srcNode.name, srcNode.runtimeVlan, null, (v, e, fv) => {
        if (v.role !== 'router') return false;
        const rIf = findRouterIfaceForVlan(v, e.peerCanon, fv);
        if (rIf && rIf.ip === gwIp) return { iface: rIf };
        return false;
      });
      toGw.hops.forEach(h => addStep(h, { title: h.isWireless ? `Wi-Fi Tx (${h.from} → ${h.to})` : `L2 to Gateway (${h.from} → ${h.to})` }));
      if (!toGw.ok) {
        addStep(toGw.dropHop, { status: 'drop', title: toGw.dropHop.title, detail: toGw.dropHop.detail });
        return { ok: false };
      }
      curRouter = toGw.endNode;
      inRouterIface = toGw.matched.iface;
    }

    for (let guard = 0; guard < 12; guard++) {
      if (inRouterIface && inRouterIface.aclIn) {
        const rules = curRouter.acls.get(inRouterIface.aclIn) || [];
        const res = evalAcl(rules, protocol, srcIp, dstIp, dstPort);
        if (res.action === 'deny') {
          steps.push({
            index: steps.length,
            phase: phaseLabel,
            from: curRouter.name,
            fromPort: inRouterIface.name,
            to: curRouter.name,
            toPort: inRouterIface.name,
            isWireless: false,
            vlan: inRouterIface.vlan || 1,
            srcIp,
            dstIp,
            ttl,
            protocolLabel: protoLabel,
            status: 'drop',
            title: `ACL Drop on ${curRouter.name}`,
            detail: `Inbound ACL "${inRouterIface.aclIn}" on ${shortPortName(inRouterIface.name)} denied packet (${res.rule}).`,
            aclMatch: `${inRouterIface.aclIn}: ${res.rule}`
          });
          return { ok: false };
        }
      }

      if (curRouter.name === dstNode.name && [...curRouter.ifaces.values()].some(i => i.ip === dstIp)) {
        return { ok: true };
      }

      ttl--;
      if (ttl <= 0) {
        steps.push({
          index: steps.length, phase: phaseLabel, from: curRouter.name, fromPort: '', to: curRouter.name, toPort: '',
          isWireless: false, vlan: 1, srcIp, dstIp, ttl: 0, protocolLabel: protoLabel,
          status: 'drop', title: 'TTL Expired', detail: `TTL reached 0 on ${curRouter.name}.`, aclMatch: ''
        });
        return { ok: false };
      }

      const rt = lookupRoute(curRouter, dstIp);
      if (!rt) {
        steps.push({
          index: steps.length, phase: phaseLabel, from: curRouter.name, fromPort: '', to: curRouter.name, toPort: '',
          isWireless: false, vlan: 1, srcIp, dstIp, ttl, protocolLabel: protoLabel,
          status: 'drop', title: `No Route on ${curRouter.name}`,
          detail: `${curRouter.name} has no route to ${dstIp} in its routing table.`, aclMatch: ''
        });
        return { ok: false };
      }

      const outIf = rt.outIface;
      if (outIf.aclOut) {
        const rules = curRouter.acls.get(outIf.aclOut) || [];
        const res = evalAcl(rules, protocol, srcIp, dstIp, dstPort);
        if (res.action === 'deny') {
          steps.push({
            index: steps.length, phase: phaseLabel, from: curRouter.name, fromPort: outIf.name, to: curRouter.name, toPort: outIf.name,
            isWireless: false, vlan: outIf.vlan || 1, srcIp, dstIp, ttl, protocolLabel: protoLabel,
            status: 'drop', title: `Outbound ACL Drop on ${curRouter.name}`,
            detail: `Outbound ACL "${outIf.aclOut}" on ${shortPortName(outIf.name)} denied packet (${res.rule}).`,
            aclMatch: `${outIf.aclOut}: ${res.rule}`
          });
          return { ok: false };
        }
      }

      const outVlan = outIf.vlan || getSwitchAccessVlanForPeer(sim, curRouter.name) || 1;
      if (rt.type === 'C') {
        const toDst = traceL2(sim, curRouter.name, outVlan, dstNode.name, (v, e) => {
          if (v.name !== dstNode.name) return false;
          if (dstNode.role === 'router') {
            const rif = findRouterIfaceForVlan(v, e.peerCanon, outVlan);
            return rif && rif.ip === dstIp ? { iface: rif } : false;
          }
          return true;
        });
        toDst.hops.forEach((h, hi) => addStep(h, {
          title: hi === 0 ? `Routed (${curRouter.name} → ${h.to})` : (h.isWireless ? `Wi-Fi Delivery (${h.from} → ${h.to})` : `L2 Delivery (${h.from} → ${h.to})`),
          detail: h.detailNote || (hi === 0
            ? `${curRouter.name} matched connected ${intToIp(rt.netInt)}/${rt.prefix} out ${shortPortName(outIf.name)} (VLAN ${h.vlan}).`
            : `Switched on VLAN ${h.vlan} toward ${dstNode.name}.`)
        }));
        if (!toDst.ok) {
          addStep(toDst.dropHop, { status: 'drop', title: toDst.dropHop.title, detail: toDst.dropHop.detail });
          return { ok: false };
        }
        return { ok: true };
      }

      const toNext = traceL2(sim, curRouter.name, outVlan, null, (v, e, fv) => {
        if (v.name !== rt.nextHopDev) return false;
        const rif = findRouterIfaceForVlan(v, e.peerCanon, fv);
        return rif && !rif.shutdown ? { iface: rif } : false;
      });
      toNext.hops.forEach((h, hi) => addStep(h, {
        title: hi === 0 ? `${rt.type === 'O' ? 'OSPF' : 'Static'} Route (${curRouter.name} → ${rt.nextHopDev})` : `Transit (${h.from} → ${h.to})`,
        detail: hi === 0
          ? `${curRouter.name} matched ${rt.type === 'O' ? 'OSPF' : 'static'} route ${intToIp(rt.netInt)}/${rt.prefix} via ${rt.nextHopIp} (${shortPortName(outIf.name)}).`
          : h.detail
      }));
      if (!toNext.ok) {
        addStep(toNext.dropHop, { status: 'drop', title: toNext.dropHop.title, detail: toNext.dropHop.detail });
        return { ok: false };
      }
      curRouter = toNext.endNode;
      inRouterIface = toNext.matched.iface;
    }
    return { ok: false };
  }

  function simulate(sim, { srcName, dstName, protocol = 'icmp' }) {
    const steps = [];
    const srcNode = sim.nodes.get(srcName);
    if (!srcNode) return { ok: false, summary: 'Unknown source device.', srcIp: '', dstIp: '', protocol, steps, failedStep: null };

    if (protocol === 'dhcp') {
      const lease = sim.dhcpLeases.find(l => l.host === srcName);
      if (!srcNode.raw.dhcp && srcNode.role !== 'wifi-laptop') {
        const fail = {
          index: 0, phase: 'DHCP', from: srcName, fromPort: '', to: srcName, toPort: '', isWireless: false,
          vlan: srcNode.runtimeVlan, srcIp: srcNode.runtimeIp || '0.0.0.0', dstIp: '255.255.255.255', ttl: 64,
          protocolLabel: 'DHCP Discover', status: 'drop', title: 'Static Host',
          detail: `${srcName} is configured with static IP (${srcNode.runtimeIp || 'none'}), not DHCP.`, aclMatch: ''
        };
        return { ok: false, summary: fail.detail, srcIp: fail.srcIp, dstIp: '255.255.255.255', protocol, steps: [fail], failedStep: fail };
      }
      const reach = traceL2(sim, srcName, srcNode.runtimeVlan, null, (v, e, fv) => {
        if (v.role !== 'router' || !v.dhcpPools.length) return false;
        const rIf = findRouterIfaceForVlan(v, e.peerCanon, fv);
        if (!rIf || rIf.shutdown) return false;
        const pool = v.dhcpPools.find(p => p.network && p.mask && inSubnet(rIf.ip, p.network, p.mask));
        return pool ? { router: v, iface: rIf, pool } : false;
      });
      reach.hops.forEach(h => {
        steps.push({
          index: steps.length, phase: 'DHCP Discover', from: h.from, fromPort: h.fromPort, to: h.to, toPort: h.toPort,
          isWireless: Boolean(h.isWireless), vlan: h.vlan, srcIp: '0.0.0.0', dstIp: '255.255.255.255', ttl: 64,
          protocolLabel: 'DHCP Discover', status: 'ok', title: `DHCP Discover (${h.from} → ${h.to})`,
          detail: h.detailNote || `Broadcast DHCP Discover on VLAN ${h.vlan}.`, aclMatch: ''
        });
      });
      if (!reach.ok || !lease) {
        const dh = reach.dropHop || { from: srcName, fromPort: '', to: srcName, toPort: '', isWireless: false, vlan: srcNode.runtimeVlan, title: 'DHCP Failed', detail: srcNode.dhcpError || 'No DHCP server reached.' };
        const fail = {
          index: steps.length, phase: 'DHCP', from: dh.from, fromPort: dh.fromPort, to: dh.to, toPort: dh.toPort,
          isWireless: Boolean(dh.isWireless), vlan: dh.vlan, srcIp: '0.0.0.0', dstIp: '255.255.255.255', ttl: 64,
          protocolLabel: 'DHCP Error', status: 'drop', title: dh.title, detail: dh.detail, aclMatch: ''
        };
        steps.push(fail);
        return { ok: false, summary: dh.detail, srcIp: '0.0.0.0', dstIp: '255.255.255.255', protocol, steps, failedStep: fail };
      }
      const srv = reach.endNode;
      const back = traceL2(sim, srv.name, reach.matched.iface.vlan || srcNode.runtimeVlan, srcName, (v) => v.name === srcName);
      back.hops.forEach((h, idx) => {
        steps.push({
          index: steps.length, phase: 'DHCP Offer/ACK', from: h.from, fromPort: h.fromPort, to: h.to, toPort: h.toPort,
          isWireless: Boolean(h.isWireless), vlan: h.vlan, srcIp: lease.gateway, dstIp: lease.ip, ttl: 64,
          protocolLabel: idx === 0 ? 'DHCP Offer' : 'DHCP ACK', status: 'ok',
          title: `${idx === 0 ? 'DHCP Lease Granted' : 'DHCP Reply'} (${h.from} → ${h.to})`,
          detail: `${srv.name} (pool ${lease.pool}) assigned ${lease.ip}/${maskToPrefix(lease.mask)} (GW ${lease.gateway}) to ${srcName}.`, aclMatch: ''
        });
      });
      return {
        ok: true,
        summary: `DHCP ACK: ${srcName} leased ${lease.ip} from ${lease.server} (${lease.pool}).`,
        srcIp: lease.ip, dstIp: lease.gateway, protocol, steps, failedStep: null
      };
    }

    const dstNode = sim.nodes.get(dstName);
    if (!dstNode) return { ok: false, summary: 'Unknown destination device.', srcIp: '', dstIp: '', protocol, steps, failedStep: null };
    const srcIp = srcNode.runtimeIp;
    if (!srcIp) {
      const fail = {
        index: 0, phase: 'Request', from: srcName, fromPort: '', to: srcName, toPort: '', isWireless: srcNode.role === 'wifi-laptop',
        vlan: srcNode.runtimeVlan, srcIp: '0.0.0.0', dstIp: '', ttl: 64, protocolLabel: protocol.toUpperCase(),
        status: 'drop', title: 'No Source IP', detail: srcNode.wifiAssoc && !srcNode.wifiAssoc.ok ? srcNode.wifiAssoc.reason : (srcNode.dhcpError || `${srcName} has no IP address.`), aclMatch: ''
      };
      return { ok: false, summary: fail.detail, srcIp: '0.0.0.0', dstIp: '', protocol, steps: [fail], failedStep: fail };
    }
    const dstIp = pickTargetIp(sim, srcNode, dstNode);
    if (!dstIp) {
      const fail = {
        index: 0, phase: 'Request', from: srcName, fromPort: '', to: dstName, toPort: '', isWireless: false,
        vlan: srcNode.runtimeVlan, srcIp, dstIp: '—', ttl: 64, protocolLabel: protocol.toUpperCase(),
        status: 'drop', title: 'No Destination IP', detail: `${dstName} has no configured IP address.`, aclMatch: ''
      };
      return { ok: false, summary: fail.detail, srcIp, dstIp: '—', protocol, steps: [fail], failedStep: fail };
    }

    const dPort = protocol === 'http' ? 80 : null;
    const fwd = tracePacketPath(sim, srcName, srcIp, dstName, dstIp, protocol, 'Request', dPort, steps, 64);
    if (!fwd.ok) {
      const failed = steps.find(s => s.status === 'drop') || steps[steps.length - 1];
      return { ok: false, summary: failed ? failed.detail : 'Packet dropped.', srcIp, dstIp, protocol, steps, failedStep: failed };
    }

    const rev = tracePacketPath(sim, dstName, dstIp, srcName, srcIp, protocol, 'Reply', null, steps, 64);
    if (!rev.ok) {
      const failed = steps.find(s => s.status === 'drop') || steps[steps.length - 1];
      return { ok: false, summary: failed ? failed.detail : 'Reply dropped.', srcIp, dstIp, protocol, steps, failedStep: failed };
    }

    return {
      ok: true,
      summary: `${protocol === 'http' ? 'HTTP 200 OK' : 'Ping Successful'}: ${srcName} (${srcIp}) ↔ ${dstName} (${dstIp}) in ${steps.length} hops.`,
      srcIp, dstIp, protocol, steps, failedStep: null
    };
  }

  return { analyze, simulate, canonPort, maskToPrefix };
})();
