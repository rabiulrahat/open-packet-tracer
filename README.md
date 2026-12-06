# OpenPacketTracer

**AI-powered Cisco Packet Tracer Lab Studio (`.pkt` & `.pkz`) — 100% client-side, local-first, free, and open source.**

**Live Site:** [open-packet-tracer.pages.dev](https://open-packet-tracer.pages.dev/)

OpenPacketTracer turns natural-language prompts, topology diagrams/screenshots, or AI-generated scripts directly into native **Cisco Packet Tracer 9.0.1.0858** `.pkt` and `.pkz` lab files—complete with IOS router/switch configs, VLAN databases, DHCP pools, ACLs, auto-provisioned WLC-3504 SSIDs, pre-powered LAP-PT access points, and pre-paired `WPC300N` wireless laptops.

![OpenPacketTracer UI Preview](assets/preview.png)

## Quick Start

1. **Use Online (Live Site):** Open **[open-packet-tracer.pages.dev](https://open-packet-tracer.pages.dev/)** directly in your browser (zero signup, 100% client-side).
2. **Run Locally:** Clone this repository and serve the folder locally (e.g. `python3 -m http.server 8080`), then open `http://localhost:8080/` in your browser (zero external scripts, zero build tools required).

## Features
- **Interactive Packet Simulation & Topology Walkthrough:** Send animated Ping (`ICMP`), `DHCP`, or `HTTP` probes between any two devices directly in the upgraded Topology Viewer to inspect hop-by-hop VLAN tags, WLC CAPWAP tunnels, OSPF/static routes, DHCP lease resolution, ACL drops, and guided lab walkthroughs.
- **Picture / Diagram to Lab (Multimodal Vision):** Upload, paste (`Ctrl+V`), or drag-and-drop network topology screenshots or whiteboard diagrams into the composer (supports Gemini `inline_data` and OpenAI-compatible Vision endpoints) to transcribe devices, cabling, VLANs, and IP plans straight into `.pkt`/`.pkz`.
- **100% Browser-Side Compiler:** Pure-JS Twofish-128 Crypto++ EAX + Qt `qCompress` `.pkt` encoder and `.pkz` archive packager—no backend server required.
- **Free Gemini API (BYOK) + Code Mode:** Use your own free [Google AI Studio](https://aistudio.google.com/apikey) Gemini key, any OpenAI-compatible HTTPS endpoint, or paste code from any AI with zero API key.
- **Auto-Provisioned Cisco Topologies:** Supports `2911`, `2960-24TT`, `WLC-3504`, `LAP-PT`, `Server-PT`, `PC-PT`, `Laptop-PT`, and `Laptop-PT-Wireless` (`WPC300N`), with automatic `interface range` expansion, 1-to-1 Physical Workspace mapping, and WLC VLAN/WLAN auto-setup.
- **Custom `+Seed` Support:** Drop in any `.pkt` saved from your own Packet Tracer version to target that exact version or add new device models.
- **Browser Cache & Offline Support:** IndexedDB persists your labs (including diagram thumbnails), compiled `.pkt`/`.pkz` builds, custom seeds, and optional AI response cache, paired with a lightweight Service Worker (`sw.js`) for offline app-shell caching.

## Deploy Your Own Copy (Zero Build Step)

### Cloudflare Pages / Netlify / Vercel
- Fork this repository and connect it to **Cloudflare Pages**, **Netlify**, or **Vercel** (or drag and drop the repository folder into [Netlify Drop](https://app.netlify.com/drop)).
- Leave **Build command** empty and set **Output / Publish directory** to `.` (root).
- `_headers` (for Cloudflare Pages & Netlify) and `vercel.json` (for Vercel) are pre-configured with strict response headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`) and `Cache-Control: no-cache` on `/sw.js`.

### GitHub Pages (Fork Self-Hosting)
1. Fork this repository and go to **Settings → Pages → Build and deployment → Source: Deploy from a branch**.
2. Select **`main`** and **`/ (root)`**, then click **Save**.

## Security Architecture
- **Non-Evaluating PTBuilder Parser:** AI-generated and pasted topology scripts are parsed by a strict recursive-descent literal parser—never `eval` or `new Function`.
- **Zero Third-Party Scripts & Strict CSP:** All CSS is compiled and inlined statically with zero external `<script src>` dependencies, enforced by a strict `Content-Security-Policy` (`default-src 'none'`, no `unsafe-eval`, `script-src-attr 'none'`, `no-referrer`).
- **Safe API Key Storage:** Keys default to **Session-only** (`sessionStorage`, cleared when the tab closes), with **Memory-only** and **Passphrase-Encrypted (`AES-256-GCM` + `PBKDF2` 210k iterations)** options. Keys are never stored in plaintext in `localStorage`.
- **Header-Only Auth & Secret Scrubbing:** API keys are sent strictly in HTTPS request headers (`x-goog-api-key` / `Authorization: Bearer`), never in URL query strings, and error messages are scrubbed before rendering.
- **Client-Side Image Sandboxing:** Uploaded/pasted images are normalized and re-encoded in-browser via `<canvas>` (max 4 images, max 15 MB raw, max 1600px) with no external image fetches.
- **Local Single-File Isolation:** Serve or open `index.html` locally to audit and run your own copy isolated from shared hosting origins.

## Contributing
Contributions, bug reports, and lab template suggestions are welcome! Open an [issue](https://github.com/rabiulrahat/open-packet-tracer/issues) or submit a pull request against `main`.

## License
MIT License — see [LICENSE](LICENSE).
