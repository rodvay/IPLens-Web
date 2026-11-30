<p align="center">
  <img src="assets/banner.png" alt="IPLens Web Banner" width="100%"/>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://rodvay.github.io/IPLens-Web/"><img src="assets/badges/web-en.svg" alt="Online Live"></a>
  <img src="assets/badges/deps-en.svg" alt="Zero API Keys">
  <a href="LICENSE"><img src="assets/badges/license-en.svg" alt="MIT License"></a>
  <a href="https://linux.do"><img src="assets/badges/linuxdo-en.svg" alt="LINUX DO Community"></a>
</p>

<p align="center">
  🌐 <strong>Open Live App Now:</strong> <a href="https://rodvay.github.io/IPLens-Web/"><strong>https://rodvay.github.io/IPLens-Web/</strong></a>
</p>

---

**IPLens Web** is a **100% client-side, zero-backend, zero-API-key, zero-external-CDN** online **IPv4/IPv6 Forensic, IANA Genesis Pedigree, Multi-DB Purity, BGP/RPKI, DoH DNSBL, AI Split-Tunnel & WebRTC Leak Suite** — built for **Windows, macOS, Linux, iOS, and Android browsers**.

Every query runs directly from your browser over verified HTTPS CORS & DNS-over-HTTPS endpoints: **no backend server ever sees or logs your IP queries**, and **zero external font/script CDNs** ensure instant loading worldwide (including Mainland China).

## Live Screenshots

<p align="center">
  <img src="assets/screenshot-genesis-zh.png" alt="IPLens Web Genesis & BGP" width="49%"/>
  <img src="assets/screenshot-split-zh.png" alt="IPLens Web AI Split-Tunnel & WebRTC" width="49%"/>
</p>

## Core Highlights

1. **5-Way AI & Proxy Split-Tunnel Exit Matrix (`ChatGPT / Claude / Cloudflare / AWS / IPv6`):**
   - Simultaneously checks the exact exit IP, Edge PoP (`colo`), and region (`loc`) seen by **OpenAI ChatGPT**, **Anthropic Claude**, **Cloudflare Anycast**, **AWS US-East**, and **IPv6**, with 1-click **Inspect** on any split-routed IP!
2. **IANA Factory Origin (`Genesis`), Chronological Allocation Timeline & BGP/RPKI/RDAP:**
   - Traces any IPv4, IPv6, or domain back to its original **IANA `/8` · `/12` allocation date & status** (`1992-12 LEGACY`, `2010-01 APNIC`, etc.), historical **`allocation-history` chain**, **BGP First-Seen date**, **Global RIS Peer Visibility (`%`)**, **RPKI ROA**, **IRR**, and **Official RIR RDAP + WHOIS (`mnt-by`)**.
3. **6-DB GeoIP Purity (Zero Black-Box Risk Score) + Shodan CVEs + 14 Multi-DoH DNSBLs:**
   - Cross-verifies `ipquery.io`, `freeipapi.com`, `ipwho.is`, `api.ip.sb`, `ipapi.is`, and `MaxMind`, comparing official RIR country against consensus GeoIP for **Native IP vs Broadcast IP** detection.
   - Queries **14 live DNSBL blacklists + Reverse PTR + FCrDNS** directly from the browser over 3-tier DoH failover (`Google DoH` → `Cloudflare DoH` → `AliDNS China DoH`) with **Spamhaus Open-Resolver Guard**.
4. **Browser WebRTC STUN Leak, Timezone Audit & Global/China Latency Matrix:**
   - Tests real `RTCPeerConnection` STUN candidates to catch VPN-bypassing WebRTC IP leaks, checks Browser vs Exit IP timezone alignment, and measures live HTTPS RTT to **Google, YouTube, Netflix, GitHub, Baidu, and Bilibili**.
5. **1-Click Self-Hosting & Desktop Companion:**
   - Pure static HTML/CSS/JS (`index.html`, `styles.css`, `app.js`) — drop onto GitHub Pages, Cloudflare Pages, Vercel, Nginx, or open locally!
   - Need local `socks5://127.0.0.1:7890` direct probing, 18-hop native `CN2 GIA / 9929` ICMP Traceroute, or port `:22` SSH banners? Pair it with the **177 KB native Windows app** [**IPLens Desktop**](https://github.com/rodvay/IPLens)!

## Community & Credits

- Inspired by community feedback on **[LINUX DO](https://linux.do)** — Special thanks to `@steven91` (`尘心雪`) and the LINUX DO open-source community for suggesting the online browser edition!

## License

[MIT License](LICENSE) © 2026 [rodvay](https://github.com/rodvay)
