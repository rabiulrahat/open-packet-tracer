# OpenPacketTracer

**AI-powered Cisco Packet Tracer Lab Studio (`.pkt` & `.pkz`) — 100% client-side, free, and open source.**

OpenPacketTracer turns natural-language networking prompts (or AI-generated topology code) directly into native **Cisco Packet Tracer 9.0.1.0858** `.pkt` and `.pkz` lab files—complete with IOS router/switch configs, VLAN databases, DHCP pools, ACLs, auto-provisioned WLC-3504 SSIDs, pre-powered LAP-PT access points, and pre-paired `WPC300N` wireless laptops.

## Features
- **100% Browser-Side Compiler:** Pure-JS Twofish-128 Crypto++ EAX + Qt `qCompress` `.pkt` encoder and `.pkz` archive packager—no backend server required.
- **Free Gemini API (BYOK) + Paste AI Code Mode:** Use your own free [Google AI Studio](https://aistudio.google.com/apikey) Gemini key (stored only in your browser's `localStorage`), any OpenAI-compatible HTTPS endpoint, or paste code from any AI with zero API key.
- **Auto-Provisioned Cisco Topologies:** Supports `2911`, `2960-24TT`, `WLC-3504`, `LAP-PT`, `Server-PT`, `PC-PT`, `Laptop-PT`, and `Laptop-PT-Wireless` (`WPC300N`), with automatic `interface range` expansion, 1-to-1 Physical Workspace mapping, and WLC VLAN/WLAN auto-setup.
- **Custom `+Seed` Support:** Drop in any `.pkt` saved from your own Packet Tracer version to target that exact version or add new device models.
- **Browser Cache & Offline Support:** IndexedDB persists your labs, compiled `.pkt`/`.pkz` builds, custom seeds, and optional AI response cache, paired with a lightweight Service Worker (`sw.js`) for offline app-shell caching.

## Deploy for Free (Zero Build Step)

### GitHub Pages
1. Create a new public repository on GitHub (e.g., `open-packet-tracer`).
2. Upload `index.html`, `sw.js`, `README.md`, `LICENSE`, and `.nojekyll` to the `main` branch.
3. Go to **Settings → Pages → Build and deployment → Source: Deploy from a branch**, select **`main`** and **`/ (root)`**, and click **Save**.
4. Your live site will be available at `https://<your-username>.github.io/open-packet-tracer/`.

### Cloudflare Pages / Netlify / Vercel
- Connect your GitHub repository (or drag and drop this folder directly into [Netlify Drop](https://app.netlify.com/drop)).
- Leave **Build command** empty and set **Output / Publish directory** to `.` (root).

## Security Note
Your Gemini API key is saved only in your own browser (`localStorage`) and is never hardcoded in `index.html` or committed to GitHub.

## License
MIT License — see [LICENSE](LICENSE).
