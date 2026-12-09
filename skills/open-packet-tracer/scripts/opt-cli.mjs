#!/usr/bin/env node
// Standalone CLI for building, analyzing, simulating, and inspecting Cisco Packet Tracer (.pkt / .pkz) labs.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  decodePkt,
  encodePkt,
  createZipArchive,
  extractZipEntries
} from './lib/pkt-codec.mjs';
import {
  DEVICE_CATALOG,
  MODEL_ALIASES,
  loadSeedFromZlibFile,
  loadSeedFromPktFile,
  extractPtScriptFromText,
  parsePtBuilderScript,
  buildPacketTracerXml,
  inspectPktXml
} from './lib/ptbuilder.mjs';
import { NetSim, shortPortName } from './lib/netsim.mjs';
import { PRESET_LABS, getPresetById } from './lib/presets.mjs';

const DEFAULT_SEED_URL = new URL('../assets/pt9-seed.zlib', import.meta.url);

function printUsage() {
  console.log(`OpenPacketTracer CLI (PT 9.0.1.0858 · zero dependencies)

Usage:
  opt-cli.mjs presets [--json]
  opt-cli.mjs presets show <id>
  opt-cli.mjs models [--seed <file.pkt>] [--json]
  opt-cli.mjs build [input|-] -o <out.pkt> [--pkz <out.pkz>] [--xml <out.xml>] [--guide <file.md>] [--seed <custom.pkt>] [--preset <id>] [--title "..."] [--json]
  opt-cli.mjs analyze [input|-] [--preset <id>] [--json]
  opt-cli.mjs simulate [input|-] [--preset <id>] (--from <dev> [--to <dev>] [--proto icmp|dhcp|http] | --all-guided) [--expect pass|drop] [--json]
  opt-cli.mjs inspect <file.pkt|file.pkz> [--configs] [--dump-xml <out.xml>] [--json]

Notes:
  - [input] may be a .ptbuilder/.js script, JSON topology ({devices,links}), Markdown with a \`\`\`ptbuilder block, or "-" for stdin.
  - --expect pass|drop exits with code 2 when the trace result mismatches.`);
}

function parseArgs(argv) {
  const positionals = [];
  const opts = {};
  const VALUE_FLAGS = new Set([
    '-o', '--out', '--pkz', '--xml', '--guide', '--seed', '--preset',
    '--title', '--from', '--to', '--proto', '--expect', '--dump-xml'
  ]);
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (tok === '-h' || tok === '--help') {
      opts.help = true;
      continue;
    }
    if (tok === '-o') {
      if (i + 1 >= argv.length) throw new Error('Missing value for -o');
      opts.out = argv[++i];
      continue;
    }
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq !== -1) {
        opts[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else if (VALUE_FLAGS.has(tok)) {
        if (i + 1 >= argv.length) throw new Error(`Missing value for ${tok}`);
        opts[tok.slice(2)] = argv[++i];
      } else {
        opts[tok.slice(2)] = true;
      }
      continue;
    }
    positionals.push(tok);
  }
  return { positionals, opts };
}

function loadInputTopology({ inputArg, presetId }) {
  let rawText = '';
  let preset = null;
  let sourceLabel = '';

  if (presetId) {
    preset = getPresetById(presetId);
    if (!preset) {
      const avail = PRESET_LABS.map(p => p.id).join(', ');
      throw new Error(`Unknown preset "${presetId}". Available: ${avail}`);
    }
    rawText = preset.script;
    sourceLabel = `preset:${preset.id}`;
  } else if (inputArg === '-') {
    rawText = fs.readFileSync(0, 'utf8');
    sourceLabel = 'stdin';
  } else if (inputArg) {
    if (!fs.existsSync(inputArg)) throw new Error(`Input file not found: ${inputArg}`);
    rawText = fs.readFileSync(inputArg, 'utf8');
    sourceLabel = inputArg;
  } else if (!process.stdin.isTTY) {
    rawText = fs.readFileSync(0, 'utf8');
    sourceLabel = 'stdin';
  } else {
    throw new Error('Provide an input file path, "-" for stdin, or --preset <id>');
  }

  const script = extractPtScriptFromText(rawText);
  if (!script) {
    throw new Error(`Could not find a valid PTBuilder script or JSON topology in ${sourceLabel}`);
  }
  const model = parsePtBuilderScript(script);
  if (!model.devices.length) {
    throw new Error(`Topology in ${sourceLabel} defines 0 devices`);
  }
  return { script, model, preset, sourceLabel };
}

async function resolveSeed(customSeedPath) {
  if (customSeedPath) {
    if (!fs.existsSync(customSeedPath)) throw new Error(`Custom seed .pkt not found: ${customSeedPath}`);
    return loadSeedFromPktFile(customSeedPath);
  }
  const seedFile = fileURLToPath(DEFAULT_SEED_URL);
  if (!fs.existsSync(seedFile)) throw new Error(`Built-in seed missing: ${seedFile}`);
  return loadSeedFromZlibFile(seedFile);
}

function collectWarnings(sim) {
  const warnings = [];
  for (const node of sim.nodes.values()) {
    if (node.wifiAssoc && !node.wifiAssoc.ok) {
      warnings.push(`${node.name}: ${node.wifiAssoc.reason}`);
    }
    if (node.dhcpError) {
      warnings.push(`${node.name}: DHCP failed (${node.dhcpError})`);
    }
  }
  return warnings;
}

function formatTable(headers, rows) {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map(r => String(r[i] ?? '').length)));
  const fmtRow = cols => cols.map((c, i) => String(c ?? '').padEnd(widths[i])).join(' | ');
  const sep = widths.map(w => '-'.repeat(w)).join('-+-');
  return [fmtRow(headers), sep, ...rows.map(fmtRow)].join('\n');
}

function printAnalyzeReport(sim, label) {
  const wt = sim.walkthrough;
  console.log(`=== Topology Analysis${label ? ` (${label})` : ''} ===`);
  console.log(wt.summary);

  if (wt.vlans.length) {
    console.log('\nVLANs:');
    console.log(formatTable(
      ['VLAN', 'Name', 'Subnet', 'Gateway', 'Members'],
      wt.vlans.map(v => [v.id, v.name, v.subnet || '-', v.gateway || '-', v.members.join(', ') || '-'])
    ));
  }

  if (wt.hosts.length) {
    console.log('\nEndpoints & Runtime IPs:');
    console.log(formatTable(
      ['Host', 'Model', 'IP', 'Gateway', 'VLAN', 'Source', 'Wi-Fi SSID'],
      wt.hosts.map(h => [h.name, h.model, h.ip, h.gateway, h.vlan, h.source, h.ssid || '-'])
    ));
  }

  if (wt.ospfNeighbors.length) {
    console.log('\nOSPF Neighbors:');
    wt.ospfNeighbors.forEach(o => console.log(`  - ${o.r1} (${o.ip1}) <-> ${o.r2} (${o.ip2}) [Area ${o.area}]`));
  }

  if (wt.wlans.length) {
    console.log('\nWLC WLAN SSIDs:');
    wt.wlans.forEach(w => console.log(`  - ${w.wlc}: SSID "${w.ssid}" -> VLAN ${w.vlanId} (${w.security})`));
  }

  if (wt.acls.length) {
    console.log('\nActive ACLs:');
    wt.acls.forEach(a => console.log(`  - ${a.device} ${a.iface} (${a.dir}): ${a.name} (${a.rules} rule${a.rules === 1 ? '' : 's'})`));
  }

  if (wt.scenarios.length) {
    console.log('\nGuided Test Scenarios:');
    wt.scenarios.forEach((s, i) => console.log(`  ${i + 1}. [${s.tag}] ${s.title} (--from ${s.srcName} --to ${s.dstName} --proto ${s.protocol})`));
  }

  const warnings = collectWarnings(sim);
  if (warnings.length) {
    console.log('\nWarnings:');
    warnings.forEach(w => console.log(`  ! ${w}`));
  }
}

function printTraceReport(trace, title) {
  const statusTag = trace.ok ? 'DELIVERED' : 'DROPPED';
  console.log(`\n=== ${title || 'Simulation Trace'} [${statusTag}] ===`);
  console.log(trace.summary);
  if (trace.failedStep && trace.failedStep.aclMatch) {
    console.log(`ACL Match: ${trace.failedStep.aclMatch}`);
  }
  if (trace.steps.length) {
    console.log(formatTable(
      ['#', 'Phase', 'Hop', 'Ports', 'VLAN', 'Src -> Dst', 'TTL', 'Status', 'Detail'],
      trace.steps.map(s => [
        s.index + 1,
        s.phase,
        `${s.from} -> ${s.to}`,
        `${shortPortName(s.fromPort) || '-'} -> ${shortPortName(s.toPort) || '-'}`,
        s.vlan || 1,
        `${s.srcIp} -> ${s.dstIp}`,
        s.ttl,
        s.status.toUpperCase(),
        s.detail
      ])
    ));
  }
}

async function cmdPresets(positionals, opts) {
  if (positionals[0] === 'show') {
    const id = positionals[1];
    if (!id) throw new Error('Usage: presets show <id>');
    const p = getPresetById(id);
    if (!p) throw new Error(`Unknown preset "${id}"`);
    if (opts.json) {
      console.log(JSON.stringify(p, null, 2));
    } else {
      console.log(p.script);
    }
    return;
  }
  if (opts.json) {
    console.log(JSON.stringify(PRESET_LABS.map(({ id, title, shortTitle, subtitle, slug }) => ({
      id, title, shortTitle, subtitle, slug
    })), null, 2));
    return;
  }
  console.log(formatTable(
    ['ID', 'Title', 'Scope', 'Slug'],
    PRESET_LABS.map(p => [p.id, p.title, p.subtitle, p.slug])
  ));
}

async function cmdModels(opts) {
  const seed = await resolveSeed(opts.seed);
  const models = [];
  for (const [modelName, devXml] of seed.models.entries()) {
    const cat = DEVICE_CATALOG[modelName];
    let ports = cat ? cat.ports : [];
    if (!ports.length) {
      const inspected = inspectPktXml(`<PACKETTRACER5><VERSION>${seed.version}</VERSION><NETWORK><DEVICES>${devXml}</DEVICES><LINKS/></NETWORK></PACKETTRACER5>`);
      ports = inspected.devices[0]?.ports?.map(p => p.name) || [];
    }
    models.push({
      model: modelName,
      ptType: cat?.ptType || 'Unknown',
      role: cat?.role || 'device',
      ports
    });
  }
  if (opts.json) {
    console.log(JSON.stringify({ version: seed.version, models, aliases: MODEL_ALIASES }, null, 2));
    return;
  }
  console.log(`Seed Version: ${seed.version} (${models.length} models)`);
  console.log(formatTable(
    ['Model', 'PT Type', 'Role', 'Ports'],
    models.map(m => [
      m.model,
      m.ptType,
      m.role,
      m.ports.length > 5 ? `${m.ports.slice(0, 3).join(', ')}, ... (${m.ports.length} total)` : m.ports.join(', ')
    ])
  ));
  console.log('\nSupported Aliases:');
  console.log(Object.entries(MODEL_ALIASES).map(([k, v]) => `${k} -> ${v}`).join(', '));
}

async function cmdBuild(positionals, opts) {
  if (!opts.out && !opts.pkz && !opts.xml) {
    throw new Error('Specify at least one output path: -o <out.pkt>, --pkz <out.pkz>, or --xml <out.xml>');
  }
  const { script, model, preset, sourceLabel } = loadInputTopology({
    inputArg: positionals[0],
    presetId: opts.preset
  });
  const seed = await resolveSeed(opts.seed);
  const xml = buildPacketTracerXml(model, seed.version || '9.0.1.0858', seed);
  const pktBytes = await encodePkt(Buffer.from(xml, 'utf8'));

  const written = [];
  if (opts.out) {
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
    fs.writeFileSync(opts.out, pktBytes);
    written.push({ type: 'pkt', path: opts.out, bytes: pktBytes.length });
  }
  if (opts.xml) {
    fs.mkdirSync(path.dirname(path.resolve(opts.xml)), { recursive: true });
    fs.writeFileSync(opts.xml, xml, 'utf8');
    written.push({ type: 'xml', path: opts.xml, bytes: Buffer.byteLength(xml, 'utf8') });
  }
  if (opts.pkz) {
    let guideText = '';
    if (opts.guide) {
      if (!fs.existsSync(opts.guide)) throw new Error(`Guide file not found: ${opts.guide}`);
      guideText = fs.readFileSync(opts.guide, 'utf8');
    } else if (preset && preset.guide) {
      guideText = preset.guide;
    } else {
      guideText = 'Generated with OpenPacketTracer CLI.';
    }
    const baseName = path.basename(opts.out || opts.pkz, path.extname(opts.out || opts.pkz));
    const title = opts.title || preset?.title || baseName;
    const guideMd = `# ${title}\n\n${guideText}\n\n## PTBuilder Script\n\n\`\`\`javascript\n${script}\n\`\`\`\n`;
    const pkzBytes = createZipArchive([
      { name: `${baseName}.pkt`, data: pktBytes },
      { name: `${baseName}-guide.md`, data: Buffer.from(guideMd, 'utf8') }
    ]);
    fs.mkdirSync(path.dirname(path.resolve(opts.pkz)), { recursive: true });
    fs.writeFileSync(opts.pkz, pkzBytes);
    written.push({ type: 'pkz', path: opts.pkz, bytes: pkzBytes.length });
  }

  const sim = NetSim.analyze(model);
  const warnings = collectWarnings(sim);

  if (opts.json) {
    console.log(JSON.stringify({
      ok: true,
      source: sourceLabel,
      version: seed.version,
      deviceCount: model.devices.length,
      linkCount: model.links.length,
      files: written,
      walkthrough: sim.walkthrough,
      warnings
    }, null, 2));
    return;
  }

  console.log(`Built PT ${seed.version} lab (${model.devices.length} devices, ${model.links.length} links) from ${sourceLabel}`);
  written.forEach(f => console.log(`  - ${f.type.toUpperCase()}: ${f.path} (${f.bytes} bytes)`));
  console.log(`\nSummary: ${sim.walkthrough.summary}`);
  if (sim.dhcpLeases.length) {
    console.log('DHCP Leases:');
    sim.dhcpLeases.forEach(l => console.log(`  - ${l.host}: ${l.ip} (GW ${l.gateway}, pool ${l.pool} on ${l.server})`));
  }
  if (sim.ospfNeighbors.length) {
    console.log('OSPF Neighbors:');
    sim.ospfNeighbors.forEach(o => console.log(`  - ${o.r1} (${o.ip1}) <-> ${o.r2} (${o.ip2}) [Area ${o.area}]`));
  }
  if (warnings.length) {
    console.log('Warnings:');
    warnings.forEach(w => console.log(`  ! ${w}`));
  }
}

async function cmdAnalyze(positionals, opts) {
  const { model, sourceLabel } = loadInputTopology({
    inputArg: positionals[0],
    presetId: opts.preset
  });
  const sim = NetSim.analyze(model);
  const warnings = collectWarnings(sim);
  if (opts.json) {
    console.log(JSON.stringify({
      source: sourceLabel,
      deviceCount: model.devices.length,
      linkCount: model.links.length,
      walkthrough: sim.walkthrough,
      warnings
    }, null, 2));
    return;
  }
  printAnalyzeReport(sim, sourceLabel);
}

async function cmdSimulate(positionals, opts) {
  if (!opts['all-guided'] && !opts.from) {
    throw new Error('Specify --from <device> (and optional --to / --proto) or --all-guided');
  }
  const expect = opts.expect ? String(opts.expect).toLowerCase() : null;
  if (expect && expect !== 'pass' && expect !== 'drop') {
    throw new Error(`Invalid --expect "${opts.expect}" (must be "pass" or "drop")`);
  }

  const { model, sourceLabel } = loadInputTopology({
    inputArg: positionals[0],
    presetId: opts.preset
  });
  const sim = NetSim.analyze(model);

  const runs = [];
  if (opts['all-guided']) {
    const scenarios = sim.walkthrough.scenarios || [];
    if (!scenarios.length) {
      throw new Error('No guided scenarios could be auto-derived from this topology');
    }
    for (const sc of scenarios) {
      const trace = NetSim.simulate(sim, {
        srcName: sc.srcName,
        dstName: sc.dstName,
        protocol: sc.protocol
      });
      runs.push({ scenario: sc.title, tag: sc.tag, srcName: sc.srcName, dstName: sc.dstName, protocol: sc.protocol, trace });
    }
  } else {
    const protocol = String(opts.proto || 'icmp').toLowerCase();
    if (!['icmp', 'dhcp', 'http'].includes(protocol)) {
      throw new Error(`Unsupported protocol "${protocol}" (use icmp, dhcp, or http)`);
    }
    if (protocol !== 'dhcp' && !opts.to) {
      throw new Error(`--to <device> is required for protocol "${protocol}"`);
    }
    const srcName = opts.from;
    const dstName = opts.to || srcName;
    const trace = NetSim.simulate(sim, { srcName, dstName, protocol });
    runs.push({ scenario: `${protocol.toUpperCase()} ${srcName} -> ${dstName}`, tag: protocol.toUpperCase(), srcName, dstName, protocol, trace });
  }

  let expectMismatch = false;
  if (expect === 'pass') {
    expectMismatch = runs.some(r => !r.trace.ok);
  } else if (expect === 'drop') {
    expectMismatch = runs.some(r => r.trace.ok);
  }

  if (opts.json) {
    console.log(JSON.stringify({
      source: sourceLabel,
      expect,
      expectMatched: expect ? !expectMismatch : null,
      runs: runs.map(r => ({
        scenario: r.scenario,
        tag: r.tag,
        ok: r.trace.ok,
        summary: r.trace.summary,
        srcIp: r.trace.srcIp,
        dstIp: r.trace.dstIp,
        protocol: r.trace.protocol,
        stepCount: r.trace.steps.length,
        aclMatch: r.trace.failedStep?.aclMatch || '',
        steps: r.trace.steps
      }))
    }, null, 2));
  } else {
    runs.forEach(r => printTraceReport(r.trace, r.scenario));
    if (expect) {
      console.log(`\nAssertion (--expect ${expect}): ${expectMismatch ? 'FAILED' : 'PASSED'}`);
    }
  }

  if (expectMismatch) process.exit(2);
}

async function cmdInspect(positionals, opts) {
  const file = positionals[0];
  if (!file) throw new Error('Usage: opt-cli.mjs inspect <file.pkt|file.pkz> [--configs] [--dump-xml <out.xml>] [--json]');
  if (!fs.existsSync(file)) throw new Error(`File not found: ${file}`);

  const rawBytes = fs.readFileSync(file);
  let pktBytes = rawBytes;
  let archiveEntries = null;

  if (/\.pkz$/i.test(file) || (rawBytes[0] === 0x50 && rawBytes[1] === 0x4b && rawBytes[2] === 0x03 && rawBytes[3] === 0x04)) {
    const entries = extractZipEntries(rawBytes);
    archiveEntries = entries.map(e => ({ name: e.name, bytes: e.data.length }));
    const pktEntry = entries.find(e => /\.pkt$/i.test(e.name));
    if (!pktEntry) throw new Error(`No .pkt entry found inside archive ${file}`);
    pktBytes = pktEntry.data;
  }

  const xmlBytes = await decodePkt(pktBytes);
  const xmlText = new TextDecoder().decode(xmlBytes);

  if (opts['dump-xml']) {
    fs.mkdirSync(path.dirname(path.resolve(opts['dump-xml'])), { recursive: true });
    fs.writeFileSync(opts['dump-xml'], xmlText, 'utf8');
  }

  const info = inspectPktXml(xmlText);
  if (opts.json) {
    console.log(JSON.stringify({
      file,
      archiveEntries,
      version: info.version,
      deviceCount: info.devices.length,
      linkCount: info.links.length,
      devices: info.devices,
      links: info.links
    }, null, 2));
    return;
  }

  console.log(`=== Inspect: ${file} (PT ${info.version || 'unknown'}) ===`);
  if (archiveEntries) {
    console.log(`Archive entries: ${archiveEntries.map(e => `${e.name} (${e.bytes} B)`).join(', ')}`);
  }
  console.log(`\nDevices (${info.devices.length}):`);
  console.log(formatTable(
    ['Name', 'Model', 'Pos', 'IP / DHCP', 'IOS Lines', 'Wi-Fi / WLC'],
    info.devices.map(d => [
      d.name,
      d.model,
      `${d.x},${d.y}`,
      d.dhcp ? 'DHCP' : (d.ip ? `${d.ip} / ${d.mask}` : '-'),
      d.runningConfig.length,
      d.wlcWlans.length
        ? `WLC: ${d.wlcWlans.map(w => `${w.ssid}(V${w.vlanId})`).join(', ')}`
        : (d.wifi ? `SSID: ${d.wifi.ssid}` : '-')
    ])
  ));

  console.log(`\nLinks (${info.links.length}):`);
  console.log(formatTable(
    ['From', 'Port', 'To', 'Port', 'Cable'],
    info.links.map(l => [l.from, l.fromPort, l.to, l.toPort, l.cable])
  ));

  if (opts.configs) {
    for (const d of info.devices) {
      if (!d.runningConfig.length) continue;
      console.log(`\n--- Running Config: ${d.name} (${d.model}) ---`);
      console.log(d.runningConfig.join('\n'));
    }
  }
}

async function main() {
  const argv = process.argv.slice(2);
  if (!argv.length) {
    printUsage();
    return;
  }
  const { positionals, opts } = parseArgs(argv);
  if (opts.help || !positionals.length) {
    printUsage();
    return;
  }
  const cmd = positionals[0];
  const rest = positionals.slice(1);

  if (cmd === 'presets') await cmdPresets(rest, opts);
  else if (cmd === 'models') await cmdModels(opts);
  else if (cmd === 'build') await cmdBuild(rest, opts);
  else if (cmd === 'analyze') await cmdAnalyze(rest, opts);
  else if (cmd === 'simulate') await cmdSimulate(rest, opts);
  else if (cmd === 'inspect') await cmdInspect(rest, opts);
  else {
    throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
  }
}

main().catch(err => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
