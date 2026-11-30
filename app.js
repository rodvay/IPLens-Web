(function () {
  "use strict";

  const APP_VERSION = "1.2.0";

  const LIVE_DNSBLS = [
    ["zen.spamhaus.org", "Spamhaus ZEN (SBL/XBL/PBL)", true],
    ["cbl.abuseat.org", "Composite Blocking List", false],
    ["bl.spamcop.net", "SpamCop Abuse", false],
    ["b.barracudacentral.org", "Barracuda Reputation", false],
    ["dnsbl-1.uceprotect.net", "UCEPROTECT Level 1 (IP)", false],
    ["dnsbl-2.uceprotect.net", "UCEPROTECT Level 2 (Net)", false],
    ["psbl.surriel.com", "Passive Spam Block List", false],
    ["dnsbl.dronebl.org", "DroneBL Botnet/Proxy", true],
    ["bl.blocklist.de", "Blocklist.de Attacks", false],
    ["all.s5h.net", "s5h.net Abuse/Proxy", true],
    ["bl.0spam.org", "0spam Main Blocklist", true],
    ["spam.dnsbl.anonmails.de", "Anonmails DNSBL", false],
    ["ix.dnsbl.manitu.net", "NiX Spam (Manitu)", false],
    ["rbl.interserver.net", "InterServer RBL", false]
  ];

  let state = {
    lang: detectInitialLang(),
    theme: detectInitialTheme(),
    activeTab: 0,
    scanning: false,
    scanId: 0,
    abortCtrl: null,
    report: null
  };

  function detectInitialLang() {
    const params = new URLSearchParams(window.location.search);
    const ql = (params.get("lang") || "").toLowerCase();
    if (ql === "en" || ql === "tr" || ql === "zh") return ql;
    const saved = localStorage.getItem("iplens_lang");
    if (saved === "en" || saved === "tr" || saved === "zh") return saved;
    const nav = ((navigator.language || "en") + "").toLowerCase();
    if (nav.startsWith("zh")) return "zh";
    if (nav.startsWith("tr")) return "tr";
    return "en";
  }

  function detectInitialTheme() {
    const params = new URLSearchParams(window.location.search);
    const qt = (params.get("theme") || "").toLowerCase();
    if (qt === "fluent" || qt === "light" || qt === "slate") return qt;
    const saved = localStorage.getItem("iplens_theme");
    if (saved === "fluent" || saved === "light" || saved === "slate") return saved;
    return "fluent";
  }

  function T(en, tr, zh) {
    if (state.lang === "tr") return tr;
    if (state.lang === "zh") return zh;
    return en;
  }

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let toastTimer = null;
  function showToast(msg, borderCol) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.style.borderColor = borderCol || "var(--accent)";
    el.classList.add("show");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 3600);
  }

  // ── IPv4 & IPv6 Parsing, Expansion, ARPA, Bogon & Subnet Math ──
  function parseIpv4Octets(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec((s || "").trim());
    if (!m) return null;
    const o = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    for (let i = 0; i < 4; i++) if (o[i] < 0 || o[i] > 255) return null;
    return o;
  }

  function expandIpv6Bytes(raw) {
    let s = (raw || "").trim().toLowerCase();
    if (!s || s.indexOf(":") < 0) return null;
    const zoneIdx = s.indexOf("%");
    if (zoneIdx > 0) s = s.substring(0, zoneIdx);

    // Handle IPv4-mapped tail like ::ffff:192.0.2.1
    const lastCol = s.lastIndexOf(":");
    if (s.indexOf(".") > 0 && lastCol >= 0) {
      const v4 = parseIpv4Octets(s.substring(lastCol + 1));
      if (!v4) return null;
      const hi = ((v4[0] << 8) | v4[1]).toString(16);
      const lo = ((v4[2] << 8) | v4[3]).toString(16);
      s = s.substring(0, lastCol + 1) + hi + ":" + lo;
    }

    const dbl = s.split("::");
    if (dbl.length > 2) return null;
    let left = dbl[0] ? dbl[0].split(":") : [];
    let right = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
    if (dbl.length === 1 && left.length !== 8) return null;
    if (dbl.length === 2 && left.length + right.length >= 8) return null;

    const missing = 8 - (left.length + right.length);
    const groups = [...left];
    for (let i = 0; i < missing; i++) groups.push("0");
    groups.push(...right);
    if (groups.length !== 8) return null;

    const bytes = new Uint8Array(16);
    for (let i = 0; i < 8; i++) {
      if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
      const v = parseInt(groups[i], 16);
      bytes[i * 2] = (v >> 8) & 0xff;
      bytes[i * 2 + 1] = v & 0xff;
    }
    return bytes;
  }

  function isIpLiteral(s) {
    if (parseIpv4Octets(s)) return 4;
    if (expandIpv6Bytes(s)) return 6;
    return 0;
  }

  function cleanTargetInput(raw) {
    let s = (raw || "").trim();
    if (/^https?:\/\//i.test(s)) s = s.replace(/^https?:\/\//i, "");
    const slash = s.indexOf("/");
    if (slash > 0) s = s.substring(0, slash);
    const q = s.indexOf("?");
    if (q > 0) s = s.substring(0, q);
    if (s.startsWith("[")) {
      const cl = s.indexOf("]");
      if (cl > 1) s = s.substring(1, cl);
    } else {
      const fc = s.indexOf(":"), lc = s.lastIndexOf(":");
      if (fc > 0 && fc === lc) s = s.substring(0, fc);
    }
    return s.trim();
  }

  function checkBogon(ip) {
    const v4 = parseIpv4Octets(ip);
    if (v4) {
      if (v4[0] === 0) return "0.0.0.0/8 This-Network (RFC 1122)";
      if (v4[0] === 10) return "10.0.0.0/8 Private LAN (RFC 1918)";
      if (v4[0] === 127) return "127.0.0.0/8 Loopback";
      if (v4[0] === 100 && v4[1] >= 64 && v4[1] <= 127) return "100.64.0.0/10 Carrier-Grade NAT (RFC 6598)";
      if (v4[0] === 169 && v4[1] === 254) return "169.254.0.0/16 Link-Local APIPA (RFC 3927)";
      if (v4[0] === 172 && v4[1] >= 16 && v4[1] <= 31) return "172.16.0.0/12 Private LAN (RFC 1918)";
      if (v4[0] === 192 && v4[1] === 0 && v4[2] === 2) return "192.0.2.0/24 TEST-NET-1 (RFC 5737)";
      if (v4[0] === 192 && v4[1] === 168) return "192.168.0.0/16 Private LAN (RFC 1918)";
      if (v4[0] === 198 && (v4[1] === 18 || v4[1] === 19)) return "198.18.0.0/15 Clash/Sing-box Fake-IP / Benchmark (RFC 2544)";
      if (v4[0] === 198 && v4[1] === 51 && v4[2] === 100) return "198.51.100.0/24 TEST-NET-2 (RFC 5737)";
      if (v4[0] === 203 && v4[1] === 0 && v4[2] === 113) return "203.0.113.0/24 TEST-NET-3 (RFC 5737)";
      if (v4[0] >= 224) return v4[0] < 240 ? "224.0.0.0/4 Multicast (RFC 5771)" : "240.0.0.0/4 Future Reserved";
      return "";
    }
    const b6 = expandIpv6Bytes(ip);
    if (b6) {
      let allZero = true;
      for (let i = 0; i < 15; i++) if (b6[i] !== 0) allZero = false;
      if (allZero && b6[15] === 0) return "::/128 Unspecified IPv6";
      if (allZero && b6[15] === 1) return "::1/128 Loopback IPv6";
      if ((b6[0] & 0xfe) === 0xfc) return "fc00::/7 Unique Local / TUN Fake-IPv6 (RFC 4193)";
      if (b6[0] === 0xfe && (b6[1] & 0xc0) === 0x80) return "fe80::/10 Link-Local IPv6 (RFC 4291)";
      if (b6[0] === 0x20 && b6[1] === 0x01 && b6[2] === 0x0d && b6[3] === 0xb8) return "2001:db8::/32 Documentation IPv6 (RFC 3849)";
      if (b6[0] === 0xff) return "ff00::/8 Multicast IPv6";
    }
    return "";
  }

  function toBin8(n) {
    return n.toString(2).padStart(8, "0");
  }

  function uintToIpv4(u) {
    return [
      (u >>> 24) & 0xff,
      (u >>> 16) & 0xff,
      (u >>> 8) & 0xff,
      u & 0xff
    ].join(".");
  }

  function computePacketIdentity(r) {
    const v4 = parseIpv4Octets(r.resolvedIp);
    if (v4) {
      const dec = (((v4[0] << 24) >>> 0) + (v4[1] << 16) + (v4[2] << 8) + v4[3]) >>> 0;
      const hex = "0x" + dec.toString(16).toUpperCase().padStart(8, "0");
      const bin = v4.map(toBin8).join(".");
      const arpa = `${v4[3]}.${v4[2]}.${v4[1]}.${v4[0]}.in-addr.arpa`;
      let subnet = r.rdap.ipRange || `${r.resolvedIp}/32`;
      const cidr = r.bgp.prefix || r.rdap.cidr || "";
      const sl = cidr.indexOf("/");
      if (sl > 0) {
        const plen = parseInt(cidr.substring(sl + 1), 10);
        if (plen >= 1 && plen <= 32) {
          const mask = plen === 32 ? 0xffffffff : ((0xffffffff << (32 - plen)) >>> 0);
          const net = (dec & mask) >>> 0;
          const bcast = (net | (~mask >>> 0)) >>> 0;
          const count = Math.pow(2, 32 - plen);
          subnet = `${uintToIpv4(net)} - ${uintToIpv4(bcast)}  (Mask ${uintToIpv4(mask)} · ${count.toLocaleString("en-US")} IPs)`;
        }
      }
      r.packet = {
        ipVersion: "IPv4 (32-bit)",
        canonical: r.resolvedIp,
        intHex: `${dec.toLocaleString("en-US")}  ·  ${hex}`,
        binary: bin,
        reverseArpa: arpa,
        subnetGeometry: subnet,
        rfcScope: r.flagBogon ? "Special / Reserved RFC Space" : (r.flagAnycast ? "Global Anycast (IPv4)" : "Global Unicast (RFC 791)")
      };
      return;
    }

    const b6 = expandIpv6Bytes(r.resolvedIp);
    if (b6) {
      const hextets = [];
      let hexStr = "0x";
      for (let i = 0; i < 16; i += 2) {
        const h = ((b6[i] << 8) | b6[i + 1]).toString(16).padStart(4, "0");
        hextets.push(h);
        hexStr += h.toUpperCase();
      }
      const nibbles = [];
      for (let i = 15; i >= 0; i--) {
        nibbles.push((b6[i] & 0x0f).toString(16));
        nibbles.push(((b6[i] >> 4) & 0x0f).toString(16));
      }
      r.packet = {
        ipVersion: "IPv6 (128-bit)",
        canonical: hextets.join(":"),
        intHex: hexStr,
        binary: `${toBin8(b6[0])}:${toBin8(b6[1])}:${toBin8(b6[2])}:${toBin8(b6[3])} (/32)`,
        reverseArpa: nibbles.join(".") + ".ip6.arpa",
        subnetGeometry: r.bgp.prefix ? `${r.bgp.prefix} (BGP Routed IPv6 Prefix)` : (r.rdap.cidr || `${r.resolvedIp}/128`),
        rfcScope: r.flagBogon ? "Reserved / Link-Local / ULA IPv6" : (r.flagAnycast ? "Global Anycast (IPv6)" : "Global Unicast (RFC 4291 · 2000::/3)")
      };
    }
  }

  // ── Network Fetch Helpers with Timeout & AbortController ──
  async function fetchWithTimeout(url, opts, timeoutMs, parentSignal) {
    const ctrl = new AbortController();
    const onAbort = () => ctrl.abort();
    if (parentSignal) {
      if (parentSignal.aborted) ctrl.abort();
      else parentSignal.addEventListener("abort", onAbort, { once: true });
    }
    const timer = setTimeout(() => ctrl.abort(), timeoutMs || 6500);
    const t0 = performance.now();
    try {
      const resp = await fetch(url, Object.assign({}, opts || {}, { signal: ctrl.signal }));
      const elapsed = Math.round(performance.now() - t0);
      return { resp, elapsed };
    } finally {
      clearTimeout(timer);
      if (parentSignal) parentSignal.removeEventListener("abort", onAbort);
    }
  }

  async function fetchJsonSafe(url, timeoutMs, signal, headers) {
    try {
      const { resp, elapsed } = await fetchWithTimeout(url, { headers: headers || { Accept: "application/json" } }, timeoutMs, signal);
      if (!resp.ok) return { ok: false, status: resp.status, elapsed, data: null };
      const data = await resp.json();
      return { ok: true, status: resp.status, elapsed, data };
    } catch {
      return { ok: false, status: 0, elapsed: -1, data: null };
    }
  }

  async function fetchTextSafe(url, timeoutMs, signal) {
    try {
      const { resp, elapsed } = await fetchWithTimeout(url, {}, timeoutMs, signal);
      if (!resp.ok) return { ok: false, status: resp.status, elapsed, text: "" };
      const text = await resp.text();
      return { ok: true, status: resp.status, elapsed, text };
    } catch {
      return { ok: false, status: 0, elapsed: -1, text: "" };
    }
  }

  async function probeOpaqueTiming(url, timeoutMs, signal) {
    try {
      const sep = url.indexOf("?") >= 0 ? "&" : "?";
      const bustUrl = `${url}${sep}_t=${Date.now()}`;
      const { elapsed } = await fetchWithTimeout(bustUrl, { mode: "no-cors", cache: "no-store" }, timeoutMs || 4200, signal);
      return { ok: true, elapsed };
    } catch {
      return { ok: false, elapsed: -1 };
    }
  }

  function parseCfTraceText(txt) {
    const out = { ip: "", colo: "", loc: "", warp: "", tls: "", http: "" };
    if (!txt) return out;
    txt.split("\n").forEach((ln) => {
      const eq = ln.indexOf("=");
      if (eq <= 0) return;
      const k = ln.substring(0, eq).trim();
      const v = ln.substring(eq + 1).trim();
      if (k === "ip") out.ip = v;
      else if (k === "colo") out.colo = v;
      else if (k === "loc") out.loc = v;
      else if (k === "warp") out.warp = v;
      else if (k === "tls") out.tls = v;
      else if (k === "http") out.http = v;
    });
    return out;
  }

  // Multi-provider CORS-enabled DoH query (Google DoH -> Cloudflare DoH -> AliDNS China DoH!)
  async function queryDoh(name, type, signal) {
    const providers = [
      { url: `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, hdr: { Accept: "application/json" } },
      { url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, hdr: { Accept: "application/dns-json" } },
      { url: `https://dns.alidns.com/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, hdr: { Accept: "application/json" } }
    ];
    for (let i = 0; i < providers.length; i++) {
      const res = await fetchJsonSafe(providers[i].url, 3800, signal, providers[i].hdr);
      if (res.ok && res.data && typeof res.data.Status === "number") {
        return res.data;
      }
    }
    return null;
  }

  // WebRTC STUN Leak Probe (detects real ISP / LAN IPs exposed via RTCPeerConnection)
  function probeWebRtcIps(timeoutMs) {
    return new Promise((resolve) => {
      const found = { publicIps: [], localIps: [], supported: false };
      const RTCPeer = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
      if (!RTCPeer) {
        resolve(found);
        return;
      }
      found.supported = true;
      let pc = null;
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        try { if (pc) pc.close(); } catch {}
        resolve(found);
      };
      const timer = setTimeout(finish, timeoutMs || 2200);
      try {
        pc = new RTCPeer({
          iceServers: [
            { urls: "stun:stun.cloudflare.com:3478" },
            { urls: "stun:stun.l.google.com:19302" }
          ]
        });
        pc.createDataChannel("iplens");
        pc.onicecandidate = (evt) => {
          if (!evt || !evt.candidate || !evt.candidate.candidate) {
            clearTimeout(timer);
            finish();
            return;
          }
          const cand = evt.candidate.candidate;
          const parts = cand.split(/\s+/);
          // SDP candidate format: foundation component protocol priority ip port typ ...
          if (parts.length >= 5) {
            const addr = parts[4];
            if (addr.endsWith(".local")) {
              if (!found.localIps.includes(addr)) found.localIps.push(addr);
            } else if (isIpLiteral(addr)) {
              if (checkBogon(addr)) {
                if (!found.localIps.includes(addr)) found.localIps.push(addr);
              } else {
                if (!found.publicIps.includes(addr)) found.publicIps.push(addr);
              }
            }
          }
        };
        pc.createOffer()
          .then((offer) => pc.setLocalDescription(offer))
          .catch(() => { clearTimeout(timer); finish(); });
      } catch {
        clearTimeout(timer);
        finish();
      }
    });
  }

  function createEmptyReport(rawInput) {
    return {
      scannedAtUtc: new Date().toISOString(),
      rawInput: rawInput || "",
      resolvedIp: "",
      resolvedIpv6: "",
      isExitSelfScan: false,
      scanDurationMs: 0,
      countryCode: "",
      country: "",
      continent: "",
      region: "",
      city: "",
      postal: "",
      coordinates: "",
      timezone: "",
      currency: "",
      asn: "",
      isp: "",
      org: "",
      flagDatacenter: false,
      flagAnycast: false,
      flagVpn: false,
      flagProxy: false,
      flagTor: false,
      flagMobile: false,
      flagBogon: false,
      ipQueryRiskScore: null,
      isBroadcastIp: false,
      nativeReason: "",
      compositeRiskScore: 0,
      purityGrade: "A+",
      scoreFactors: [],
      reversePtr: "",
      forwardConfirmedRdns: false,
      browserTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
      browserLocale: navigator.language || "en",
      timezoneMismatch: false,
      exitIpv4: "",
      exitIpv6: "",
      ipv6SplitLeak: false,
      webrtc: { supported: false, publicIps: [], localIps: [], leaked: false },
      cf: { colo: "", loc: "", warp: "", tls: "", http: "", ip: "" },
      packet: { ipVersion: "", canonical: "", intHex: "", binary: "", reverseArpa: "", subnetGeometry: "", rfcScope: "" },
      genesis: { available: false, block: "", designation: "", allocationDate: "", status: "", whoisServer: "", allocationChain: "" },
      geoCrossCheck: [],
      bgp: {
        available: false, prefix: "", announced: false, originAsn: "", asnHolder: "", ianaBlock: "",
        rpkiStatus: "", rpkiMaxLength: "", bgpFirstSeen: "", bgpLastSeen: "",
        risPeersSeeing: 0, risPeersTotal: 0, irrRegistries: "",
        upstreamsCount: 0, downstreamsCount: 0, peersTotalCount: 0, topNeighbors: [],
        authoritativeRir: "", abuseContacts: []
      },
      rdap: {
        available: false, netName: "", handle: "", ipRange: "", cidr: "",
        registeredCountry: "", status: "", maintainer: "", regDate: "", lastChanged: "", orgName: "", abuseEmail: ""
      },
      shodan: { available: false, openPorts: [], hostnames: [], tags: [], cpes: [], vulns: [] },
      dnsblRows: [],
      dnsblListedCount: 0,
      dnsblCleanCount: 0,
      dnsblSkippedCount: 0,
      splitRoutes: [],
      distinctExitCount: 0,
      latencyProbes: []
    };
  }

  async function resolveOwnExit(r, signal) {
    // Query Cloudflare Trace + IPv4 + Dual-stack IPv6 concurrently
    const [cfRes, v4Res, v64Res] = await Promise.all([
      fetchTextSafe("https://1.1.1.1/cdn-cgi/trace", 5000, signal),
      fetchJsonSafe("https://api4.ipify.org?format=json", 5000, signal),
      fetchJsonSafe("https://api64.ipify.org?format=json", 5000, signal)
    ]);

    if (cfRes.ok && cfRes.text) {
      cfRes.text.split("\n").forEach((ln) => {
        const eq = ln.indexOf("=");
        if (eq <= 0) return;
        const k = ln.substring(0, eq).trim();
        const v = ln.substring(eq + 1).trim();
        if (k === "ip") r.cf.ip = v;
        else if (k === "colo") r.cf.colo = v;
        else if (k === "loc") r.cf.loc = v;
        else if (k === "warp") r.cf.warp = v;
        else if (k === "tls") r.cf.tls = v;
        else if (k === "http") r.cf.http = v;
      });
    }
    if (v4Res.ok && v4Res.data && v4Res.data.ip) r.exitIpv4 = v4Res.data.ip;
    if (v64Res.ok && v64Res.data && v64Res.data.ip) {
      if (isIpLiteral(v64Res.data.ip) === 6) r.exitIpv6 = v64Res.data.ip;
      else if (!r.exitIpv4) r.exitIpv4 = v64Res.data.ip;
    }
    if (!r.exitIpv6 && isIpLiteral(r.cf.ip) === 6) r.exitIpv6 = r.cf.ip;

    let primary = r.exitIpv4 || r.cf.ip || r.exitIpv6 || "";
    if (!primary) {
      const sb = await fetchJsonSafe("https://api.ip.sb/geoip", 5000, signal);
      if (sb.ok && sb.data && sb.data.ip) primary = sb.data.ip;
    }
    r.resolvedIp = primary;
    r.resolvedIpv6 = r.exitIpv6;
  }

  async function resolveDomainViaDoh(domain, r, signal) {
    const [aData, aaaaData] = await Promise.all([
      queryDoh(domain, 1, signal),
      queryDoh(domain, 28, signal)
    ]);
    let v4 = "", v6 = "";
    if (aData && Array.isArray(aData.Answer)) {
      for (const rec of aData.Answer) {
        if (rec.type === 1 && isIpLiteral(rec.data) === 4 && !checkBogon(rec.data).includes("Fake-IP")) {
          v4 = rec.data; break;
        }
      }
    }
    if (aaaaData && Array.isArray(aaaaData.Answer)) {
      for (const rec of aaaaData.Answer) {
        if (rec.type === 28 && isIpLiteral(rec.data) === 6) {
          v6 = rec.data; break;
        }
      }
    }
    r.resolvedIp = v4 || v6 || "";
    r.resolvedIpv6 = v6;
  }

  // ── Parallel Forensic Sub-Engines ──
  async function queryGeoSuite(ip, r, signal) {
    const tasks = [
      // 1. ipquery.io
      fetchJsonSafe(`https://api.ipquery.io/${encodeURIComponent(ip)}`, 6500, signal).then((res) => {
        if (!res.ok || !res.data) return;
        const d = res.data, loc = d.location || {}, isp = d.isp || {}, risk = d.risk || {};
        const fl = [];
        if (risk.is_datacenter) { r.flagDatacenter = true; fl.push("DC"); }
        if (risk.is_vpn) { r.flagVpn = true; fl.push("VPN"); }
        if (risk.is_proxy) { r.flagProxy = true; fl.push("Proxy"); }
        if (risk.is_tor) { r.flagTor = true; fl.push("Tor"); }
        if (risk.is_mobile) { r.flagMobile = true; fl.push("Mobile"); }
        if (typeof risk.risk_score === "number") { r.ipQueryRiskScore = risk.risk_score; fl.push("Risk:" + risk.risk_score); }

        if (!r.countryCode && loc.country_code) r.countryCode = loc.country_code;
        if (!r.country && loc.country) r.country = loc.country;
        if (!r.region && loc.state) r.region = loc.state;
        if (!r.city && loc.city) r.city = loc.city;
        if (!r.postal && loc.zipcode) r.postal = loc.zipcode;
        if (!r.timezone && loc.timezone) r.timezone = loc.timezone;
        if (!r.asn && isp.asn) r.asn = isp.asn;
        if (!r.isp && isp.isp) r.isp = isp.isp;
        if (!r.org && isp.org) r.org = isp.org;
        if (!r.coordinates && (loc.latitude || loc.longitude)) {
          r.coordinates = `${Number(loc.latitude).toFixed(4)}, ${Number(loc.longitude).toFixed(4)}`;
        }
        r.geoCrossCheck.push({
          order: 1, source: "ipquery.io", countryCode: loc.country_code || "", region: loc.state || "",
          city: loc.city || "", isp: isp.isp || isp.org || "", flags: fl.length ? fl.join(" · ") : "Clean"
        });
      }),

      // 2. freeipapi.com
      fetchJsonSafe(`https://freeipapi.com/api/json/${encodeURIComponent(ip)}`, 6000, signal).then((res) => {
        if (!res.ok || !res.data || !res.data.countryCode) return;
        const d = res.data;
        if (d.isProxy) r.flagProxy = true;
        if (!r.countryCode) r.countryCode = d.countryCode;
        if (!r.country) r.country = d.countryName || "";
        if (!r.continent && d.continent) r.continent = d.continent;
        if (!r.currency && Array.isArray(d.currencies) && d.currencies[0]) r.currency = d.currencies[0];
        r.geoCrossCheck.push({
          order: 2, source: "freeipapi.com", countryCode: d.countryCode || "", region: d.regionName || "",
          city: d.cityName || "", isp: d.asnOrganization || "", flags: d.isProxy ? "Proxy" : "Clean"
        });
      }),

      // 3. ipwho.is
      fetchJsonSafe(`https://ipwho.is/${encodeURIComponent(ip)}`, 6000, signal).then((res) => {
        if (!res.ok || !res.data || res.data.success === false) return;
        const d = res.data, conn = d.connection || {}, tz = d.timezone || {};
        if (!r.countryCode && d.country_code) r.countryCode = d.country_code;
        if (!r.country && d.country) r.country = d.country;
        if (!r.region && d.region) r.region = d.region;
        if (!r.city && d.city) r.city = d.city;
        if (!r.timezone && tz.id) r.timezone = tz.id;
        if (!r.isp && conn.isp) r.isp = conn.isp;
        if (!r.org && conn.org) r.org = conn.org;
        if (!r.asn && conn.asn) r.asn = "AS" + conn.asn;
        r.geoCrossCheck.push({
          order: 3, source: "ipwho.is", countryCode: d.country_code || "", region: d.region || "",
          city: d.city || "", isp: conn.isp || conn.org || "", flags: d.type || "Verified"
        });
      }),

      // 4. api.ip.sb
      fetchJsonSafe(`https://api.ip.sb/geoip/${encodeURIComponent(ip)}`, 6000, signal).then((res) => {
        if (!res.ok || !res.data || !res.data.country_code) return;
        const d = res.data;
        if (!r.countryCode) r.countryCode = d.country_code;
        if (!r.country) r.country = d.country || "";
        if (!r.isp && d.isp) r.isp = d.isp;
        if (!r.asn && d.asn) r.asn = "AS" + d.asn;
        r.geoCrossCheck.push({
          order: 4, source: "api.ip.sb", countryCode: d.country_code || "", region: d.region || "",
          city: d.city || "", isp: d.isp || d.organization || "", flags: d.asn ? ("AS" + d.asn) : "Standard"
        });
      }),

      // 5. ipapi.is
      fetchJsonSafe(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`, 6000, signal).then((res) => {
        if (!res.ok || !res.data || !res.data.ip) return;
        const d = res.data;
        const loc = d.location || null;
        const cCode = loc ? (loc.country_code || "") : (d.country || "");
        const city = loc ? (loc.city || "") : (d.city || "");
        const reg = loc ? (loc.state || "") : (d.region || "");
        const comp = (d.company && typeof d.company === "object") ? (d.company.name || "") : (d.company || d.asn || "");
        if (d.is_datacenter) r.flagDatacenter = true;
        if (d.is_vpn) r.flagVpn = true;
        if (d.is_proxy) r.flagProxy = true;
        if (d.is_tor) r.flagTor = true;
        const fl = [];
        if (d.is_datacenter) fl.push("DC");
        if (d.is_vpn) fl.push("VPN");
        if (d.is_proxy) fl.push("Proxy");
        if (!fl.length && typeof d.asn === "string") fl.push(d.asn.split(" ")[0]);
        r.geoCrossCheck.push({
          order: 5, source: "ipapi.is", countryCode: cCode, region: reg,
          city: city, isp: comp, flags: fl.length ? fl.join(" · ") : "Verified"
        });
      }),

      // 6. country.is (MaxMind GeoLite2 daily sync)
      fetchJsonSafe(`https://api.country.is/${encodeURIComponent(ip)}`, 5000, signal).then((res) => {
        if (!res.ok || !res.data || !res.data.country) return;
        r.geoCrossCheck.push({
          order: 6, source: "country.is (MaxMind)", countryCode: res.data.country, region: "-",
          city: "-", isp: "MaxMind GeoLite2", flags: "ISO:" + res.data.country
        });
      })
    ];
    await Promise.all(tasks);
    r.geoCrossCheck.sort((a, b) => a.order - b.order);
  }

  async function fetchRipeStat(endpoint, queryStr, timeoutMs, signal) {
    const url = `https://stat.ripe.net/data/${endpoint}/data.json?${queryStr}&sourceapp=IPLens`;
    let res = await fetchJsonSafe(url, timeoutMs || 10500, signal);
    if (!res.ok && (!signal || !signal.aborted)) {
      await new Promise((r) => setTimeout(r, 350));
      res = await fetchJsonSafe(url, timeoutMs || 10500, signal);
    }
    return res;
  }

  async function queryGenesisAndBgp(ip, r, signal) {
    // Wave 1 (3 lightweight cached RIPE Stat calls — respects RIPE's 8-concurrent-call limit!)
    const [ianaRes, pfxRes, abRes] = await Promise.all([
      fetchRipeStat("iana-registry-info", `resource=${encodeURIComponent(ip)}`, 9500, signal),
      fetchRipeStat("prefix-overview", `resource=${encodeURIComponent(ip)}`, 9500, signal),
      fetchRipeStat("abuse-contact-finder", `resource=${encodeURIComponent(ip)}`, 9000, signal)
    ]);

    if (ianaRes.ok && ianaRes.data && ianaRes.data.data && Array.isArray(ianaRes.data.data.resources) && ianaRes.data.data.resources[0]) {
      const r0 = ianaRes.data.data.resources[0];
      const det = r0.details || {};
      r.genesis.available = true;
      r.genesis.block = r0.resource || "";
      r.genesis.designation = det.Designation || r0.description || "";
      r.genesis.allocationDate = det.Date || "";
      r.genesis.whoisServer = det.WHOIS || "";
      r.genesis.status = det["Status [1]"] || det.Status || "";
    }

    let asnNum = "";
    if (pfxRes.ok && pfxRes.data && pfxRes.data.data) {
      const d = pfxRes.data.data;
      r.bgp.available = true;
      r.bgp.prefix = d.resource || "";
      r.bgp.announced = !!d.announced;
      if (d.block) r.bgp.ianaBlock = `${d.block.resource || ""} · ${d.block.desc || ""}`.trim();
      if (Array.isArray(d.asns) && d.asns[0]) {
        asnNum = String(d.asns[0].asn || "");
        r.bgp.originAsn = asnNum ? ("AS" + asnNum) : "";
        r.bgp.asnHolder = d.asns[0].holder || "";
        if (!r.asn && r.bgp.originAsn) r.asn = r.bgp.originAsn;
      }
    }

    if (abRes.ok && abRes.data && abRes.data.data) {
      const d = abRes.data.data;
      r.bgp.authoritativeRir = (d.authoritative_rir || "").toUpperCase();
      if (Array.isArray(d.abuse_contacts)) r.bgp.abuseContacts = d.abuse_contacts.filter(Boolean);
    }

    // Wave 2 (Historical allocation + BGP routing-status + RPKI + ASN Neighbors — max 4 concurrent calls)
    const wave2 = [
      fetchRipeStat("allocation-history", `resource=${encodeURIComponent(ip)}`, 10500, signal).then((histRes) => {
        if (histRes.ok && histRes.data && histRes.data.data && histRes.data.data.results) {
          const results = histRes.data.data.results;
          const steps = [];
          Object.keys(results).forEach((k) => {
            const arr = results[k];
            if (!Array.isArray(arr)) return;
            arr.forEach((ent) => {
              const st = ent.status || "";
              const blk = ent.resource || "";
              const dt = (Array.isArray(ent.timelines) && ent.timelines[0] && ent.timelines[0].starttime)
                ? ent.timelines[0].starttime.substring(0, 10) : "";
              if (st && steps.length < 4) {
                let label = k !== "IANA" && blk ? `${blk} ${st}` : (!st.toUpperCase().startsWith(k.toUpperCase()) ? `${k}:${st}` : st);
                if (dt) label += ` (${dt})`;
                steps.push(label);
              }
            });
          });
          if (steps.length) {
            r.genesis.available = true;
            r.genesis.allocationChain = steps.join(" → ");
          }
        }
      }),
      fetchRipeStat("routing-status", `resource=${encodeURIComponent(ip)}`, 11000, signal).then((rsRes) => {
        if (rsRes.ok && rsRes.data && rsRes.data.data) {
          const d = rsRes.data.data;
          if (d.first_seen && d.first_seen.time) r.bgp.bgpFirstSeen = d.first_seen.time.substring(0, 10);
          if (d.last_seen && d.last_seen.time) r.bgp.bgpLastSeen = d.last_seen.time.substring(0, 10);
          if (d.visibility) {
            const vp = ip.indexOf(":") >= 0 ? d.visibility.v6 : d.visibility.v4;
            if (vp) {
              r.bgp.risPeersSeeing = vp.ris_peers_seeing || 0;
              r.bgp.risPeersTotal = vp.total_ris_peers || 0;
            }
          }
          if (Array.isArray(d.origins)) {
            const irrs = [];
            d.origins.forEach((o) => {
              if (Array.isArray(o.route_objects)) {
                o.route_objects.forEach((ro) => { if (ro && !irrs.includes(ro)) irrs.push(ro); });
              }
            });
            r.bgp.irrRegistries = irrs.join(", ");
          }
        }
      })
    ];

    if (asnNum && r.bgp.prefix) {
      wave2.push(
        fetchRipeStat("rpki-validation", `resource=${encodeURIComponent(asnNum)}&prefix=${encodeURIComponent(r.bgp.prefix)}`, 9500, signal).then((rp) => {
          if (rp.ok && rp.data && rp.data.data) {
            r.bgp.rpkiStatus = rp.data.data.status || "";
            const roas = rp.data.data.validating_roas;
            if (Array.isArray(roas) && roas[0] && roas[0].max_length) r.bgp.rpkiMaxLength = "/" + roas[0].max_length;
          }
        })
      );
    }
    if (asnNum) {
      wave2.push(
        fetchRipeStat("asn-neighbours", `resource=AS${encodeURIComponent(asnNum)}`, 9500, signal).then((nb) => {
          if (nb.ok && nb.data && nb.data.data) {
            const cnt = nb.data.data.neighbour_counts || {};
            r.bgp.upstreamsCount = cnt.left || 0;
            r.bgp.downstreamsCount = cnt.right || 0;
            r.bgp.peersTotalCount = r.bgp.upstreamsCount + r.bgp.downstreamsCount + (cnt.uncertain || 0);
            const arr = nb.data.data.neighbours || [];
            for (let i = 0; i < arr.length && r.bgp.topNeighbors.length < 10; i++) {
              const ni = arr[i];
              if (ni.type === "left" || r.bgp.topNeighbors.length < 7) {
                const tag = (ni.type === "left" ? "UP" : (ni.type === "right" ? "DN" : "PEER")) + ":AS" + ni.asn;
                r.bgp.topNeighbors.push(tag);
              }
            }
          }
        })
      );
    }
    await Promise.all(wave2);
  }

  function extractRdapEntities(entities, rd) {
    if (!Array.isArray(entities)) return;
    entities.forEach((ent) => {
      const roles = Array.isArray(ent.roles) ? ent.roles.map((x) => String(x).toLowerCase()) : [];
      const isAbuse = roles.includes("abuse");
      const isReg = roles.includes("registrant");
      if (isReg && !rd.maintainer && ent.handle) rd.maintainer = ent.handle;
      if (Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
        ent.vcardArray[1].forEach((prop) => {
          if (!Array.isArray(prop) || prop.length < 4) return;
          const k = prop[0], v = String(prop[3] || "").trim();
          if (k === "fn" && !rd.orgName && v) rd.orgName = v;
          if (k === "email" && v && (isAbuse || !rd.abuseEmail)) rd.abuseEmail = v;
        });
      }
      if (ent.entities) extractRdapEntities(ent.entities, rd);
    });
  }

  async function queryRdapAndWhois(ip, r, signal) {
    // Use official ARIN RDAP bootstrap (supports unescaped IPv6 colons + RIR 302 redirects + ACAO: *) with rdap.org fallback!
    const rdapTask = (async () => {
      let res = await fetchJsonSafe(`https://rdap.arin.net/registry/ip/${ip}`, 8500, signal, { Accept: "application/rdap+json, application/json" });
      if (!res.ok) res = await fetchJsonSafe(`https://rdap.org/ip/${ip}`, 7500, signal);
      return res;
    })();

    const [rdRes, whRes] = await Promise.all([
      rdapTask,
      fetchRipeStat("whois", `resource=${encodeURIComponent(ip)}`, 9500, signal)
    ]);

    const rd = r.rdap;
    if (rdRes.ok && rdRes.data) {
      const root = rdRes.data;
      rd.available = true;
      rd.netName = root.name || "";
      rd.handle = root.handle || "";
      rd.registeredCountry = (root.country || "").toUpperCase();
      if (root.startAddress && root.endAddress) rd.ipRange = `${root.startAddress} - ${root.endAddress}`;
      if (Array.isArray(root.cidr0_cidrs) && root.cidr0_cidrs[0]) {
        const c0 = root.cidr0_cidrs[0];
        const pfx = c0.v4prefix || c0.v6prefix || "";
        if (pfx && c0.length != null) rd.cidr = `${pfx}/${c0.length}`;
      }
      if (Array.isArray(root.status) && root.status[0]) rd.status = String(root.status[0]);
      if (Array.isArray(root.events)) {
        root.events.forEach((ev) => {
          const dt = String(ev.eventDate || "").substring(0, 10);
          if (ev.eventAction === "registration") rd.regDate = dt;
          else if (ev.eventAction === "last changed") rd.lastChanged = dt;
        });
      }
      extractRdapEntities(root.entities, rd);
    }

    if (whRes.ok && whRes.data && whRes.data.data && Array.isArray(whRes.data.data.records)) {
      let descr = "";
      whRes.data.data.records.forEach((grp) => {
        if (!Array.isArray(grp)) return;
        grp.forEach((item) => {
          const k = String(item.key || "").toLowerCase();
          const v = String(item.value || "").trim();
          if (!v) return;
          rd.available = true;
          if (k === "netname" && !rd.netName) rd.netName = v;
          else if ((k === "nethandle" || k === "nic-hdl") && !rd.handle) rd.handle = v;
          else if ((k === "inetnum" || k === "inet6num" || k === "netrange") && !rd.ipRange) rd.ipRange = v;
          else if (k === "cidr" && !rd.cidr) rd.cidr = v;
          else if (k === "country" && !rd.registeredCountry && v.length === 2) rd.registeredCountry = v.toUpperCase();
          else if ((k === "status" || k === "nettype") && (!rd.status || rd.status === "active")) rd.status = v;
          else if (k === "mnt-by" && !rd.maintainer) rd.maintainer = v;
          else if ((k === "orgname" || k === "org-name") && !rd.orgName) rd.orgName = v;
          else if (k === "descr" && !descr) descr = v;
          else if ((k === "regdate" || k === "created") && !rd.regDate) rd.regDate = v.substring(0, 10);
          else if ((k === "updated" || k === "last-modified") && !rd.lastChanged) rd.lastChanged = v.substring(0, 10);
          else if ((k === "orgabuseemail" || k === "abuse-mailbox") && !rd.abuseEmail) rd.abuseEmail = v;
        });
      });
      if (!rd.orgName && descr) rd.orgName = descr;
    }
  }

  async function queryShodan(ip, r, signal) {
    const res = await fetchJsonSafe(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, 6000, signal);
    if (!res.ok || !res.data || res.data.detail) return;
    const d = res.data;
    r.shodan.available = true;
    r.shodan.openPorts = Array.isArray(d.ports) ? d.ports.slice().sort((a, b) => a - b) : [];
    r.shodan.hostnames = Array.isArray(d.hostnames) ? d.hostnames.slice(0, 12) : [];
    r.shodan.tags = Array.isArray(d.tags) ? d.tags.slice(0, 12) : [];
    r.shodan.cpes = Array.isArray(d.cpes) ? d.cpes.slice(0, 12) : [];
    r.shodan.vulns = Array.isArray(d.vulns) ? d.vulns.slice(0, 24) : [];
    r.shodan.tags.forEach((t) => {
      const low = String(t).toLowerCase();
      if (low === "vpn") r.flagVpn = true;
      else if (low === "cloud") r.flagDatacenter = true;
      else if (low === "cdn") r.flagAnycast = true;
    });
  }

  async function queryDnsblAndPtrOverDoh(ip, r, signal) {
    const v4 = parseIpv4Octets(ip);
    const b6 = v4 ? null : expandIpv6Bytes(ip);
    if (!v4 && !b6) return;

    let arpaName = "", dnsblPrefix = "";
    if (v4) {
      dnsblPrefix = `${v4[3]}.${v4[2]}.${v4[1]}.${v4[0]}`;
      arpaName = `${dnsblPrefix}.in-addr.arpa`;
    } else {
      const nibs = [];
      for (let i = 15; i >= 0; i--) {
        nibs.push((b6[i] & 0x0f).toString(16));
        nibs.push(((b6[i] >> 4) & 0x0f).toString(16));
      }
      dnsblPrefix = nibs.join(".");
      arpaName = `${dnsblPrefix}.ip6.arpa`;
    }

    // 1. Reverse PTR + FCrDNS
    const ptrTask = (async () => {
      const ptrResp = await queryDoh(arpaName, 12, signal);
      if (ptrResp && Array.isArray(ptrResp.Answer)) {
        const ptrRec = ptrResp.Answer.find((a) => a.type === 12 && a.data);
        if (ptrRec) {
          const host = String(ptrRec.data).replace(/\.$/, "");
          r.reversePtr = host;
          const fwdType = v4 ? 1 : 28;
          const fwdResp = await queryDoh(host, fwdType, signal);
          if (fwdResp && Array.isArray(fwdResp.Answer)) {
            r.forwardConfirmedRdns = fwdResp.Answer.some((a) => String(a.data).toLowerCase() === ip.toLowerCase());
          }
        }
      }
    })();

    // 2. 14 Parallel DNSBL Queries via DoH
    const blTasks = LIVE_DNSBLS.map(async ([zone, cat, v6Ok]) => {
      if (!v4 && !v6Ok) {
        return { zone, category: cat, status: "IPv4Only", returnCode: "" };
      }
      const qName = `${dnsblPrefix}.${zone}`;
      const dns = await queryDoh(qName, 1, signal);
      if (!dns) return { zone, category: cat, status: "Clean", returnCode: "" };
      if (dns.Status === 3 || !Array.isArray(dns.Answer) || dns.Answer.length === 0) {
        return { zone, category: cat, status: "Clean", returnCode: "" };
      }
      const aRec = dns.Answer.find((x) => x.type === 1 && x.data);
      if (!aRec) return { zone, category: cat, status: "Clean", returnCode: "" };
      const ret = String(aRec.data).trim();
      if (ret === "127.255.255.252" || ret === "127.255.255.254" || ret === "127.255.255.255") {
        return { zone, category: cat, status: "Skipped", returnCode: ret };
      }
      if (ret.startsWith("127.")) {
        return { zone, category: cat, status: "Listed", returnCode: ret };
      }
      return { zone, category: cat, status: "Clean", returnCode: "" };
    });

    const [, rows] = await Promise.all([ptrTask, Promise.all(blTasks)]);
    r.dnsblRows = rows;
    r.dnsblListedCount = rows.filter((x) => x.status === "Listed").length;
    r.dnsblSkippedCount = rows.filter((x) => x.status === "Skipped" || x.status === "IPv4Only").length;
    r.dnsblCleanCount = rows.length - r.dnsblListedCount - r.dnsblSkippedCount;
  }

  async function runBrowserEnvAndLatencyProbes(r, signal) {
    // 1. 5-Way Multi-Route Split-Tunnel Exit Matrix (ChatGPT vs Claude vs Cloudflare vs AWS vs IPv6!)
    const splitTask = Promise.all([
      fetchTextSafe("https://chatgpt.com/cdn-cgi/trace", 4800, signal),
      fetchTextSafe("https://claude.ai/cdn-cgi/trace", 4800, signal),
      fetchTextSafe("https://1.1.1.1/cdn-cgi/trace", 4500, signal),
      fetchTextSafe("https://checkip.amazonaws.com", 4500, signal),
      fetchJsonSafe("https://api64.ipify.org?format=json", 4500, signal)
    ]).then(([gptRes, cldRes, cfRes, awsRes, v64Res]) => {
      const restricted = new Set(["CN", "HK", "RU", "BY", "KP", "IR"]);
      const routes = [];

      const gpt = parseCfTraceText(gptRes.text);
      routes.push({
        target: "OpenAI / ChatGPT",
        ip: gpt.ip,
        status: !gptRes.ok || !gpt.ip ? "Blocked" : (restricted.has(gpt.loc) ? "Restricted" : "Unlocked"),
        detail: gpt.loc ? `Region ${gpt.loc}${gpt.colo ? " · PoP " + gpt.colo : ""}` : "Unreachable",
        latencyMs: gptRes.elapsed
      });

      const cld = parseCfTraceText(cldRes.text);
      routes.push({
        target: "Anthropic Claude",
        ip: cld.ip,
        status: !cldRes.ok || !cld.ip ? "Blocked" : (restricted.has(cld.loc) ? "Restricted" : "Unlocked"),
        detail: cld.loc ? `Region ${cld.loc}${cld.colo ? " · PoP " + cld.colo : ""}` : "Unreachable",
        latencyMs: cldRes.elapsed
      });

      const cf = parseCfTraceText(cfRes.text);
      if (cf.colo && !r.cf.colo) r.cf = cf;
      routes.push({
        target: "Cloudflare Anycast Edge",
        ip: cf.ip,
        status: cfRes.ok && cf.ip ? "Unlocked" : "Blocked",
        detail: cf.colo ? `PoP ${cf.colo} · ${cf.loc || "-"} · WARP ${(cf.warp || "off").toUpperCase()}` : "Unreachable",
        latencyMs: cfRes.elapsed
      });

      const awsIp = (awsRes.text || "").trim();
      routes.push({
        target: "AWS Global (US-East)",
        ip: isIpLiteral(awsIp) ? awsIp : "",
        status: awsRes.ok && isIpLiteral(awsIp) ? "Unlocked" : "Blocked",
        detail: awsRes.ok ? "Direct IPv4 Echo" : "Unreachable",
        latencyMs: awsRes.elapsed
      });

      const v6Cand = v64Res.ok && v64Res.data && v64Res.data.ip && isIpLiteral(v64Res.data.ip) === 6 ? v64Res.data.ip : (r.exitIpv6 || "");
      routes.push({
        target: "IPv6 Dual-Stack Tunnel",
        ip: v6Cand,
        status: v6Cand ? "Unlocked" : "IPv4Only",
        detail: v6Cand ? "Global IPv6 Active" : "IPv4-Only (No IPv6 Exit)",
        latencyMs: v64Res.elapsed
      });

      if (!r.exitIpv4) {
        const v4Cand = (isIpLiteral(cf.ip) === 4 ? cf.ip : "") || (isIpLiteral(awsIp) === 4 ? awsIp : "");
        if (v4Cand) r.exitIpv4 = v4Cand;
      }
      if (!r.exitIpv6 && v6Cand) r.exitIpv6 = v6Cand;

      r.splitRoutes = routes;
      const uniq = new Set(routes.map((x) => x.ip).filter(Boolean));
      r.distinctExitCount = uniq.size;
    });

    // 2. 8-Endpoint Global + AI + Streaming + Domestic CN Connectivity Matrix
    const probeDefs = [
      ["Google / Gemini", "https://www.google.com/generate_204", "opaque", "AI / Global"],
      ["YouTube Media", "https://i.ytimg.com/generate_204", "opaque", "Streaming"],
      ["Netflix Fast CDN", "https://fast.com/favicon.ico", "opaque", "Streaming"],
      ["GitHub API", "https://api.github.com/zen", "text", "Developer"],
      ["Google Public DoH", "https://dns.google/resolve?name=example.com&type=A", "json", "Global DoH"],
      ["AliDNS (国内 DoH)", "https://dns.alidns.com/resolve?name=example.com&type=1", "json", "China DoH"],
      ["Baidu (国内直连)", "https://www.baidu.com/favicon.ico", "opaque", "China Direct"],
      ["Bilibili (国内直连)", "https://www.bilibili.com/favicon.ico", "opaque", "China Direct"]
    ];

    const [webrtcRes, latRows] = await Promise.all([
      probeWebRtcIps(2200),
      Promise.all(
        probeDefs.map(async ([name, url, kind, tag]) => {
          if (kind === "opaque") {
            const oRes = await probeOpaqueTiming(url, 4200, signal);
            return { name, ok: oRes.ok, latencyMs: oRes.elapsed, detail: oRes.ok ? `${tag} · TLS/HTTPS OK` : "Blocked / Timeout" };
          }
          const res = kind === "text"
            ? await fetchTextSafe(url, 4200, signal)
            : await fetchJsonSafe(url, 4200, signal);
          return { name, ok: res.ok, latencyMs: res.elapsed, detail: res.ok ? `${tag} · HTTP ${res.status}` : "Blocked / Timeout" };
        })
      ),
      splitTask
    ]);

    r.webrtc = webrtcRes;
    r.latencyProbes = latRows;

    const exitV4Cc = ((r.cf && r.cf.loc) || (r.isExitSelfScan ? r.countryCode : "") || "").toUpperCase();
    if (r.exitIpv6 && exitV4Cc) {
      const v6Geo = await fetchJsonSafe(`https://api.ip.sb/geoip/${encodeURIComponent(r.exitIpv6)}`, 3500, signal);
      if (v6Geo.ok && v6Geo.data && v6Geo.data.country_code) {
        if (v6Geo.data.country_code.toUpperCase() !== exitV4Cc) {
          r.ipv6SplitLeak = true;
        }
      }
    }
  }

  function finalizeScoringAndPedigree(r) {
    // Anycast heuristics for well-known Anycast ASNs when not already flagged
    if ((r.asn === "AS13335" || r.asn === "AS15169") && (r.resolvedIp === "1.1.1.1" || r.resolvedIp === "8.8.8.8" || r.resolvedIp.startsWith("104.") || r.resolvedIp.startsWith("2606:4700"))) {
      r.flagAnycast = true;
    }

    // Native IP vs Broadcast IP comparison (Official RDAP/WHOIS RIR Country vs Consensus GeoIP Country)
    const rirCc = (r.rdap.registeredCountry || "").toUpperCase();
    const geoCc = (r.countryCode || "").toUpperCase();
    if (rirCc && geoCc && rirCc !== "EU" && rirCc !== "AP" && rirCc !== geoCc) {
      r.isBroadcastIp = true;
      r.nativeReason = `RIR Registered ${rirCc} ≠ GeoIP ${geoCc}`;
    } else if (rirCc && geoCc) {
      r.isBroadcastIp = false;
      r.nativeReason = `RIR ${rirCc} == GeoIP ${geoCc}`;
    }

    // WebRTC Leak detection (if a public WebRTC IP differs from all seen tunnel exit IPs)
    if (r.webrtc.publicIps.length > 0) {
      const knownExits = new Set([r.exitIpv4, r.exitIpv6, ...(r.splitRoutes || []).map((s) => s.ip)].filter(Boolean));
      if (r.isExitSelfScan && r.resolvedIp) knownExits.add(r.resolvedIp);
      if (knownExits.size > 0) {
        r.webrtc.leaked = r.webrtc.publicIps.some((wip) => !knownExits.has(wip));
      }
    }

    // Browser Timezone vs Exit IP Timezone consistency check
    if (r.isExitSelfScan && r.timezone && r.browserTimezone) {
      r.timezoneMismatch = r.timezone.toLowerCase() !== r.browserTimezone.toLowerCase();
    }

    computePacketIdentity(r);

    // Transparent Zero-Black-Box Risk Score
    r.scoreFactors = [];
    let score = 0;
    const addFactor = (delta, src, en, tr, zh) => {
      score += delta;
      r.scoreFactors.push({ delta, source: src, en, tr, zh });
    };

    if (r.flagTor) addFactor(45, "ipquery/DNSBL", "Tor Exit Node detected", "Tor Çıkış Düğümü tespit edildi", "检测到 Tor 出口节点");
    if (r.flagProxy) addFactor(28, "ipquery/freeipapi", "Flagged as Proxy node", "Proxy düğümü olarak işaretli", "被标记为代理 (Proxy) 节点");
    if (r.flagVpn) addFactor(22, "ipquery/Shodan", "Flagged as VPN exit", "VPN çıkışı olarak işaretli", "被标记为 VPN 出口");
    if (r.flagDatacenter) addFactor(18, "ipquery/ipapi.is", "Datacenter / Hosting ASN", "Veri Merkezi / Hosting ASN", "数据中心 / 机房托管 ASN");
    if (r.isBroadcastIp) addFactor(10, "RDAP vs GeoIP", "Broadcast IP (RIR ≠ Geo country)", "Broadcast IP (RIR ≠ GeoIP ülkesi)", "广播 IP（RIR 注册地与定位不一致）");
    if (r.dnsblListedCount > 0) {
      const pen = Math.min(35, r.dnsblListedCount * 12);
      addFactor(pen, "DoH Live DNSBL", `Listed on ${r.dnsblListedCount} DNSBL blacklist(s)`, `${r.dnsblListedCount} DNSBL kara listesinde kayıtlı`, `命中 ${r.dnsblListedCount} 个实时 DNSBL 黑名单`);
    }
    if (r.shodan.available && r.shodan.vulns.length > 0) {
      const pen = Math.min(20, r.shodan.vulns.length * 5);
      addFactor(pen, "Shodan InternetDB", `${r.shodan.vulns.length} indexed CVE vulnerabilities`, `${r.shodan.vulns.length} bilinen CVE zafiyeti`, `Shodan 索引到 ${r.shodan.vulns.length} 个已知 CVE 漏洞`);
    }
    if (r.bgp.available && String(r.bgp.rpkiStatus).toLowerCase() === "invalid") {
      addFactor(12, "RIPE RPKI", "RPKI ROA route is INVALID", "RPKI ROA rotası GEÇERSİZ", "RPKI ROA 路由签名无效 (INVALID)");
    }
    if (typeof r.ipQueryRiskScore === "number" && r.ipQueryRiskScore > score) {
      const diff = Math.min(35, Math.floor((r.ipQueryRiskScore - score) / 2));
      if (diff > 0) addFactor(diff, "ipquery.io", `External risk engine score ${r.ipQueryRiskScore}/100`, `Dış risk motoru puanı ${r.ipQueryRiskScore}/100`, `第三方风控引擎评分 ${r.ipQueryRiskScore}/100`);
    }
    if (r.scoreFactors.length === 0) {
      r.scoreFactors.push({ delta: 0, source: "All Checks", en: "Clean Residential / ISP — 0 risk flags", tr: "Temiz Yerleşik / ISP — 0 risk bayrağı", zh: "纯净宽带 / 住宅 IP — 0 项风险命中" });
    }

    r.compositeRiskScore = Math.max(0, Math.min(100, score));
    const s = r.compositeRiskScore;
    r.purityGrade = s <= 10 ? "A+" : (s <= 22 ? "A" : (s <= 40 ? "B" : (s <= 60 ? "C" : (s <= 78 ? "D" : "F"))));
  }

  function ipTypeLabel(r) {
    if (r.flagBogon) return T("Reserved / Bogon", "Ayrılmış / Bogon", "保留 / 私有地址");
    if (r.flagTor) return T("Tor Exit Node", "Tor Çıkış Düğümü", "Tor 出口节点");
    if (r.flagVpn) return T("VPN / Tunnel", "VPN / Tünel", "VPN / 代理隧道");
    if (r.flagProxy) return T("Public / Open Proxy", "Açık Proxy", "公共代理节点");
    if (r.flagAnycast && r.flagDatacenter) return T("Anycast CDN / Edge", "Anycast CDN / Edge", "Anycast 边缘网络");
    if (r.flagDatacenter) return T("Datacenter / Hosting", "Veri Merkezi / Hosting", "机房 / IDC 托管");
    if (r.flagMobile) return T("Mobile Carrier (4G/5G)", "Mobil Operatör (4G/5G)", "移动蜂窝网络 (4G/5G)");
    return T("Residential / ISP", "Yerleşik / ISP", "住宅家宽 / ISP");
  }

  function riskThemeVars(score) {
    if (score <= 22) return { col: "var(--good)", soft: "var(--good-soft)", cls: "badge-good" };
    if (score <= 50) return { col: "var(--warn)", soft: "var(--warn-soft)", cls: "badge-warn" };
    return { col: "var(--danger)", soft: "var(--danger-soft)", cls: "badge-danger" };
  }

  // ── Scan Orchestrator ──
  async function startScan(overrideTarget) {
    if (state.scanning && state.abortCtrl) {
      state.abortCtrl.abort();
    }

    const inputEl = document.getElementById("targetInput");
    if (typeof overrideTarget === "string") {
      inputEl.value = overrideTarget;
    }
    const rawTarget = (inputEl.value || "").trim();
    const myId = ++state.scanId;
    const ctrl = new AbortController();
    state.abortCtrl = ctrl;
    state.scanning = true;

    setProgress(8, T("Resolving target...", "Hedef çözülüyor...", "正在解析目标 IP..."));
    renderStaticChrome();

    const tStart = performance.now();
    const r = createEmptyReport(rawTarget);
    const selfMode = !rawTarget || /^(my|myip|self)$/i.test(rawTarget);

    try {
      if (selfMode) {
        r.isExitSelfScan = true;
        await resolveOwnExit(r, ctrl.signal);
      } else {
        const cleaned = cleanTargetInput(rawTarget);
        if (isIpLiteral(cleaned)) {
          r.resolvedIp = cleaned;
        } else {
          await resolveDomainViaDoh(cleaned, r, ctrl.signal);
        }
      }

      if (myId !== state.scanId || ctrl.signal.aborted) return;

      if (!r.resolvedIp) {
        state.scanning = false;
        setProgress(0, "");
        renderStaticChrome();
        showToast(T("Could not resolve target IP.", "Hedef IP çözülemedi.", "无法解析目标 IP 或域名。"), "var(--danger)");
        return;
      }

      // Sync shareable ?ip= query string cleanly when scanning explicit target
      try {
        const url = new URL(window.location.href);
        if (selfMode) url.searchParams.delete("ip");
        else url.searchParams.set("ip", r.resolvedIp);
        window.history.replaceState({}, "", url.toString());
      } catch {}

      const bogon = checkBogon(r.resolvedIp);
      if (bogon) {
        r.flagBogon = true;
        r.isp = "Private / Reserved / Bogon Space";
        r.country = "Local / Special Network";
        r.countryCode = "--";
        r.nativeReason = bogon;
        finalizeScoringAndPedigree(r);
        r.scanDurationMs = Math.round(performance.now() - tStart);
        state.report = r;
        state.scanning = false;
        setProgress(0, "");
        renderAll();
        showToast(`${r.resolvedIp} · ${bogon}`, "var(--warn)");
        return;
      }

      let doneCount = 0;
      const totalStages = 5;
      const bump = () => {
        doneCount++;
        if (myId === state.scanId) {
          setProgress(15 + Math.round((doneCount / totalStages) * 80),
            T(`Forensic probes ${doneCount}/${totalStages}...`, `Adli sorgular ${doneCount}/${totalStages}...`, `全链路并发检测 ${doneCount}/${totalStages}...`));
        }
      };

      await Promise.all([
        queryGeoSuite(r.resolvedIp, r, ctrl.signal).finally(bump),
        queryGenesisAndBgp(r.resolvedIp, r, ctrl.signal).finally(bump),
        queryRdapAndWhois(r.resolvedIp, r, ctrl.signal).finally(bump),
        queryShodan(r.resolvedIp, r, ctrl.signal).finally(bump),
        Promise.all([
          queryDnsblAndPtrOverDoh(r.resolvedIp, r, ctrl.signal),
          runBrowserEnvAndLatencyProbes(r, ctrl.signal)
        ]).finally(bump)
      ]);

      if (myId !== state.scanId || ctrl.signal.aborted) return;

      finalizeScoringAndPedigree(r);
      r.scanDurationMs = Math.round(performance.now() - tStart);
      state.report = r;
      state.scanning = false;
      setProgress(100, "");
      renderAll();

      const rv = riskThemeVars(r.compositeRiskScore);
      showToast(
        T(
          `Checked ${r.resolvedIp} in ${r.scanDurationMs} ms · Grade ${r.purityGrade} (${r.compositeRiskScore}/100 Risk)`,
          `${r.resolvedIp} analizi ${r.scanDurationMs} ms · Not ${r.purityGrade} (Risk ${r.compositeRiskScore}/100)`,
          `已完成 ${r.resolvedIp} 深度体检（${r.scanDurationMs} ms）· 评级 ${r.purityGrade}（风险 ${r.compositeRiskScore}/100）`
        ),
        rv.col
      );
    } catch {
      if (myId === state.scanId) {
        state.scanning = false;
        setProgress(0, "");
        renderStaticChrome();
      }
    }
  }

  function stopScan() {
    if (state.abortCtrl) state.abortCtrl.abort();
    state.scanning = false;
    setProgress(0, "");
    renderStaticChrome();
    showToast(T("Scan canceled.", "Tarama iptal edildi.", "检测已取消。"), "var(--warn)");
  }

  function setProgress(pct, txt) {
    const wrap = document.getElementById("progressWrap");
    const fill = document.getElementById("progressFill");
    const lbl = document.getElementById("progressTxt");
    if (!wrap) return;
    if (!state.scanning || !txt) {
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    fill.style.width = `${Math.max(6, Math.min(100, pct))}%`;
    lbl.textContent = txt;
  }

  // ── UI Rendering (100% Escaped / XSS-Safe) ──
  function kvRowHtml(k, v) {
    return `<div class="kv-row"><span class="kv-key">${esc(k)}</span><span class="kv-val mono">${esc(v || "N/A")}</span></div>`;
  }

  function flagChipHtml(label, active, cls) {
    return `<span class="flag-chip ${active ? cls : ""}">${active ? "● " : "○ "}${esc(label)}</span>`;
  }

  function renderStaticChrome() {
    document.documentElement.setAttribute("data-theme", state.theme);
    document.documentElement.lang = state.lang === "zh" ? "zh-CN" : state.lang;

    document.getElementById("editionPill").textContent = T("Web Edition", "Web Sürümü", "在线轻量版");
    document.getElementById("brandSub").textContent = T(
      "Zero-Key IPv4/IPv6 Forensic, IANA Genesis, BGP/RPKI, RDAP/WHOIS, Shodan, DoH DNSBL & WebRTC Leak Suite",
      "Anahtarsız IPv4/IPv6 Fabrika Çıkışı (IANA), BGP/RPKI, RDAP/WHOIS, Shodan, DoH DNSBL & WebRTC Sızıntı Paketi",
      "免 Key 双栈 IP 出厂溯源 · 多库纯净度 · BGP/RPKI · RDAP/WHOIS · DoH 黑名单与 WebRTC 泄漏体检"
    );

    document.getElementById("btnCopyMd").textContent = T("Copy MD", "MD Kopyala", "复制 MD");
    document.getElementById("btnDesktop").textContent = T("Desktop EXE (177 KB)", "Masaüstü EXE (177 KB)", "桌面增强版 (177 KB)");
    const thLabel = state.theme === "light"
      ? T("Theme: Light", "Tema: Açık", "主题：浅色")
      : (state.theme === "slate" ? T("Theme: Slate", "Tema: Slate", "主题：深蓝") : T("Theme: Fluent", "Tema: Fluent", "主题：原生暗色"));
    document.getElementById("btnTheme").textContent = thLabel;

    ["en", "tr", "zh"].forEach((code) => {
      const b = document.getElementById("lang_" + code);
      if (b) b.classList.toggle("active", state.lang === code);
    });

    document.getElementById("prefixTarget").textContent = T("Target:", "Hedef:", "目标:");
    document.getElementById("targetInput").placeholder = T(
      "IPv4, IPv6, or Domain (Leave blank = Check My Exit IP)",
      "IPv4, IPv6 veya Domain (Boş bırak = Kendi IP Çıkışım)",
      "输入任意 IPv4 / IPv6 / 域名（留空 = 检测当前浏览器出口 IP）"
    );

    const scanBtn = document.getElementById("btnScan");
    scanBtn.textContent = state.scanning ? T("Stop", "Durdur", "停止") : T("Check IP", "Analiz Et", "开始检测");
    scanBtn.className = state.scanning ? "btn btn-danger" : "btn btn-primary";

    document.getElementById("btnMyIp").textContent = T("My IP", "IP'm", "测本机");
    document.getElementById("presetLbl").textContent = T("Quick Test:", "Hızlı Test:", "快速体验：");

    const tabNames = [
      T("Overview & Purity", "Özet & Saflık", "总览与纯净度"),
      T("Genesis, BGP & RDAP", "Fabrika Çıkışı & BGP", "出厂溯源与 BGP"),
      T("Security & 14 DNSBL", "Güvenlik & 14 DNSBL", "安全、端口与黑名单"),
      T("AI Split, WebRTC & Latency", "AI Tünel, WebRTC & Gecikme", "AI 分流、WebRTC 与连通性")
    ];
    tabNames.forEach((name, idx) => {
      const tb = document.getElementById("tabBtn_" + idx);
      if (tb) {
        tb.textContent = name;
        tb.classList.toggle("active", state.activeTab === idx);
      }
      const pane = document.getElementById("tabPane_" + idx);
      if (pane) pane.classList.toggle("hidden", state.activeTab !== idx);
    });

    document.getElementById("footLeft").textContent = T(
      "100% Client-Side CORS Queries · Zero Backend Logging · Supports ?ip= URL sharing",
      "%100 İstemci Tarafı Doğrudan Sorgu · Sunucu Kaydı Yok · ?ip= ile doğrudan paylaşılabilir",
      "100% 纯浏览器端并发直连查询 · 零后端日志留存 · 支持 ?ip= 参数分享链接"
    );
  }

  function renderAll() {
    renderStaticChrome();
    const r = state.report;
    if (!r || !r.resolvedIp) return;

    const rv = riskThemeVars(r.compositeRiskScore);
    const isV6 = r.resolvedIp.indexOf(":") >= 0;

    // ── HERO CARD (Visible across top of Overview) ──
    const natBadge = r.flagBogon
      ? `<span class="badge badge-warn">${esc(T("Reserved Space", "Ayrılmış Alan", "保留地址段"))}</span>`
      : (r.isBroadcastIp
        ? `<span class="badge badge-warn">${esc(T("Broadcast IP", "Broadcast IP", "广播 IP"))}</span>`
        : `<span class="badge badge-good">${esc(T("Native IP", "Yerel (Native) IP", "原生 IP"))}</span>`);

    const typeBadgeCls = (r.flagDatacenter || r.flagVpn || r.flagProxy) ? "badge-violet" : "badge-accent";
    const locParts = [
      [r.city, r.region].filter(Boolean).join(", "),
      r.country ? `${r.country}${r.countryCode ? " (" + r.countryCode + ")" : ""}` : "",
      r.timezone,
      r.coordinates
    ].filter(Boolean);

    const genShort = r.genesis.available && r.genesis.block
      ? `IANA ${r.genesis.block}${r.genesis.allocationDate ? " (" + r.genesis.allocationDate + ")" : ""}`
      : "";
    const asnParts = [
      `${r.asn ? r.asn + " · " : ""}${r.isp || ""}${r.org && r.org !== r.isp ? " (" + r.org + ")" : ""}`.trim(),
      r.nativeReason,
      genShort
    ].filter(Boolean);

    document.getElementById("heroContainer").innerHTML = `
      <div class="hero-card">
        <div class="hero-stripe" style="background:${rv.col}"></div>
        <div class="grade-box" style="border-color:${rv.col};background:${rv.soft};color:${rv.col}">
          <div class="grade-letter">${esc(r.purityGrade)}</div>
          <div class="grade-risk">Risk ${r.compositeRiskScore}/100</div>
        </div>
        <div class="hero-main">
          <div class="hero-ip-row">
            <span class="hero-ip mono ${isV6 ? "v6" : ""}">${esc(r.resolvedIp)}</span>
            <button type="button" class="pill-btn" id="btnCopyIp">${esc(T("Copy", "Kopyala", "复制"))}</button>
            <button type="button" class="pill-btn" id="btnShareIp">${esc(T("Share URL", "Link Kopyala", "分享链接"))}</button>
            ${natBadge}
            <span class="badge ${typeBadgeCls}">${esc(ipTypeLabel(r))}</span>
            ${r.isExitSelfScan ? `<span class="badge badge-accent">${esc(T("Your Exit IP", "Kendi Çıkışınız", "当前浏览器出口"))}</span>` : ""}
          </div>
          <div class="hero-loc">${esc(locParts.join(" · ") || "-")}</div>
          <div class="hero-asn">${esc(asnParts.join("  |  ") || "-")}</div>
          <div class="flag-strip">
            ${flagChipHtml("Datacenter", r.flagDatacenter, "on-warn")}
            ${flagChipHtml("Anycast", r.flagAnycast, "on-accent")}
            ${flagChipHtml("VPN", r.flagVpn, "on-danger")}
            ${flagChipHtml("Proxy", r.flagProxy, "on-danger")}
            ${flagChipHtml("Tor", r.flagTor, "on-danger")}
            ${flagChipHtml("Mobile", r.flagMobile, "on-accent")}
            ${flagChipHtml("RPKI:" + (r.bgp.rpkiStatus ? r.bgp.rpkiStatus.toUpperCase() : "N/A"), String(r.bgp.rpkiStatus).toLowerCase() === "invalid", "on-danger")}
            ${flagChipHtml(`DNSBL ${r.dnsblListedCount}/${r.dnsblRows.length || 14}`, r.dnsblListedCount > 0, "on-danger")}
            ${r.isExitSelfScan ? flagChipHtml("WebRTC Leak", r.webrtc.leaked, "on-danger") : ""}
          </div>
        </div>
      </div>
    `;

    const cpBtn = document.getElementById("btnCopyIp");
    if (cpBtn) cpBtn.onclick = () => {
      navigator.clipboard.writeText(r.resolvedIp);
      showToast(T("Copied IP: ", "IP kopyalandı: ", "已复制 IP：") + r.resolvedIp, "var(--good)");
    };
    const shBtn = document.getElementById("btnShareIp");
    if (shBtn) shBtn.onclick = () => {
      const u = new URL(window.location.href);
      u.searchParams.set("ip", r.resolvedIp);
      navigator.clipboard.writeText(u.toString());
      showToast(T("Copied shareable link!", "Paylaşım linki kopyalandı!", "已复制可分享检测链接！"), "var(--accent)");
    };

    // ── TAB 0: OVERVIEW & PURITY ──
    const factorsHtml = r.scoreFactors.map((f) => {
      const lbl = T(f.en, f.tr, f.zh);
      const col = f.delta > 0 ? "var(--danger)" : "var(--good)";
      return `<div class="factor-row">
        <span class="factor-lbl">${esc(lbl)}</span>
        <span class="factor-src mono">${esc(f.source)}</span>
        <span class="factor-delta mono" style="color:${col}">${f.delta > 0 ? "+" + f.delta : "0"}</span>
      </div>`;
    }).join("");

    const genOverview = r.genesis.available
      ? `${r.genesis.block} · ${r.genesis.designation}${r.genesis.allocationDate ? " (" + r.genesis.allocationDate + ")" : ""}`
      : (r.rdap.status || "N/A");

    const geoRowsHtml = r.geoCrossCheck.map((g) => `
      <tr>
        <td class="mono" style="color:var(--accent);font-weight:700">${esc(g.source)}</td>
        <td>${esc([g.countryCode, g.region].filter(Boolean).join(" · "))}</td>
        <td>${esc(g.city || "-")}</td>
        <td style="color:var(--muted)">${esc(g.isp || "-")}</td>
        <td class="mono">${esc(g.flags || "-")}</td>
      </tr>
    `).join("");

    document.getElementById("tabPane_0").innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--accent)"></span><span class="card-title">${esc(T("Transparent Risk Score Breakdown (Zero Black-Box)", "Şeffaf Risk Puanı Dökümü (Sıfır Kara Kutu)", "透明风险扣分明细（零黑箱）"))}</span></div>
          <div>${factorsHtml}</div>
        </div>
        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--good)"></span><span class="card-title">${esc(T("Multi-Engine Purity & Factory Summary", "Çoklu Motor Saflık & Fabrika Özeti", "多引擎风控与出厂溯源摘要"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("IANA Genesis Origin", "IANA Fabrika Çıkışı", "IANA 出厂源头分配"), genOverview)}
            ${kvRowHtml(T("ipquery Risk Score", "ipquery Risk Puanı", "ipquery 风险评分"), r.ipQueryRiskScore != null ? `${r.ipQueryRiskScore}/100` : "0/100")}
            ${kvRowHtml(T("BGP / First Seen", "BGP / İlk Görülme", "BGP 前缀与首次广播"), r.bgp.available ? `${r.bgp.prefix} · ${r.bgp.bgpFirstSeen || "-"} · RPKI ${(r.bgp.rpkiStatus || "N/A").toUpperCase()}` : "N/A")}
            ${kvRowHtml(T("Reverse PTR / FCrDNS", "Ters PTR / FCrDNS", "反向 PTR 与双向验证"), r.reversePtr ? `${r.reversePtr} (${r.forwardConfirmedRdns ? "FCrDNS PASS" : "Unverified"})` : T("(no PTR)", "(PTR yok)", "（无 PTR）"))}
            ${kvRowHtml(T("Shodan Ports / CVEs", "Shodan Port / CVE", "Shodan 暴露端口与漏洞"), r.shodan.available ? `${r.shodan.openPorts.length} ports · ${r.shodan.vulns.length} CVEs` : T("0 indexed", "Kayıt yok", "无暴露记录"))}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-hdr"><span class="card-bar" style="background:var(--violet)"></span><span class="card-title">${esc(T(`Multi-Database GeoIP & Purity Cross-Check (${r.geoCrossCheck.length} Live CORS Sources)`, `Çoklu Veritabanı GeoIP & Saflık Çapraz Doğrulaması (${r.geoCrossCheck.length} Kaynak)`, `多库 GeoIP 定位与风控交叉验证（${r.geoCrossCheck.length} 个独立实时源）`))}</span></div>
        <div class="table-scroll">
          <table class="forensic-tbl">
            <thead>
              <tr>
                <th>${esc(T("Source", "Kaynak", "数据源"))}</th>
                <th>${esc(T("Country / Region", "Ülke / Bölge", "国家 / 地区"))}</th>
                <th>${esc(T("City", "Şehir", "城市"))}</th>
                <th>${esc(T("ISP / Organization", "ISP / Kurum", "运营商 / 所属机构"))}</th>
                <th>${esc(T("Risk / Type Flags", "Risk / Tür Bayrakları", "属性与风控标记"))}</th>
              </tr>
            </thead>
            <tbody>${geoRowsHtml || `<tr><td colspan="5">${esc(T("No GeoIP records returned.", "GeoIP verisi dönmedi.", "暂无定位数据。"))}</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    `;

    // ── TAB 1: IANA GENESIS, PACKET IDENTITY, BGP & RDAP/WHOIS ──
    const genFull = r.genesis.available
      ? `${r.genesis.block}  →  ${r.genesis.designation}${r.genesis.allocationDate ? "  ·  " + r.genesis.allocationDate : ""}${r.genesis.status ? "  [" + r.genesis.status + "]" : ""}${r.genesis.whoisServer ? "  ·  " + r.genesis.whoisServer : ""}`
      : (r.bgp.ianaBlock || "N/A");

    const visTxt = r.bgp.risPeersTotal > 0
      ? `${r.bgp.risPeersSeeing}/${r.bgp.risPeersTotal} RIS Peers (${Math.round((r.bgp.risPeersSeeing * 100) / r.bgp.risPeersTotal)}%)`
      : "N/A";

    const nbPills = r.bgp.topNeighbors.length
      ? r.bgp.topNeighbors.map((nb) => `<span class="badge mono ${nb.startsWith("UP:") ? "badge-accent" : "badge-violet"}">${esc(nb)}</span>`).join("")
      : `<span style="color:var(--muted);font-size:12.5px">${esc(T("No neighbor ASN topology data returned.", "Komşu ASN topoloji verisi dönmedi.", "暂无上游/邻居 ASN 拓扑记录。"))}</span>`;

    document.getElementById("tabPane_1").innerHTML = `
      <div class="card">
        <div class="card-hdr"><span class="card-bar" style="background:var(--warn)"></span><span class="card-title">${esc(T("IANA Factory Origin (Genesis), Allocation Chronology & Packet Identity", "IANA Fabrika Çıkışı (Genesis), Tahsis Kronolojisi & Paket Kimliği", "IANA 出厂源头分配、历史流转时间线与底层包身份"))}</span></div>
        <div class="kv-list">
          ${kvRowHtml(T("IANA Genesis Block", "IANA Fabrika Bloğu", "IANA 原始根地址块"), genFull)}
          ${kvRowHtml(T("Allocation Timeline", "Tahsis Kronolojisi", "历史分配流转链"), r.genesis.allocationChain || T("Direct RIR Assignment", "Doğrudan RIR Tahsisi", "RIR 直接分配"))}
          ${kvRowHtml(T("BGP / CIDR Subnet", "Alt-Ağ (Subnet) Yapısı", "子网范围与容量"), r.packet.subnetGeometry)}
          ${kvRowHtml(T("Numeric / Hex / ARPA", "Sayısal / Hex / ARPA", "十进制 / 十六进制 / ARPA"), `${r.packet.ipVersion}  ·  ${r.packet.intHex}  ·  ${r.packet.reverseArpa}`)}
          ${kvRowHtml(T("Binary Bits & Scope", "İkili (Binary) & Kapsam", "二进制位图与协议范围"), `${r.packet.binary}  ·  ${r.packet.rfcScope}`)}
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--accent)"></span><span class="card-title">${esc(T("RIPE Stat — BGP Routing, First-Seen & RPKI", "RIPE Stat — BGP Anons, İlk Görülme & RPKI", "RIPE Stat — BGP 首次广播、全球可见度与 RPKI"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("BGP Prefix (CIDR)", "BGP Öneki (CIDR)", "BGP 广播前缀"), r.bgp.available ? `${r.bgp.prefix} (${r.bgp.announced ? "Active" : "Withdrawn"})` : "N/A")}
            ${kvRowHtml(T("BGP First / Last Seen", "BGP İlk / Son Görülme", "BGP 首次 / 最近出现"), r.bgp.bgpFirstSeen ? `${r.bgp.bgpFirstSeen}  →  ${r.bgp.bgpLastSeen || "Now"}` : "N/A")}
            ${kvRowHtml(T("Global RIS Visibility", "Küresel BGP Görünürlüğü", "全球 RIS 路由可见度"), visTxt)}
            ${kvRowHtml(T("Origin ASN", "Kaynak ASN", "源自治系统 ASN"), `${r.bgp.originAsn} ${r.bgp.asnHolder}`.trim() || "N/A")}
            ${kvRowHtml(T("RPKI ROA & IRR", "RPKI ROA & IRR Kaydı", "RPKI 签名与 IRR 路由库"), `${(r.bgp.rpkiStatus || "Unknown").toUpperCase()} ${r.bgp.rpkiMaxLength || ""}${r.bgp.irrRegistries ? " · IRR:" + r.bgp.irrRegistries : ""}`.trim())}
            ${kvRowHtml(T("ASN Topology", "ASN Topolojisi", "ASN 互联拓扑"), r.bgp.available ? `${r.bgp.upstreamsCount} Up · ${r.bgp.downstreamsCount} Down · ${r.bgp.peersTotalCount} Peers` : "N/A")}
            ${kvRowHtml(T("Authoritative RIR", "Yetkili RIR", "管辖注册局 RIR"), r.bgp.authoritativeRir || "N/A")}
            ${kvRowHtml(T("Abuse Contacts", "Abuse İletişim", "Abuse 投诉邮箱"), r.bgp.abuseContacts.join(", ") || "N/A")}
          </div>
        </div>

        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--good)"></span><span class="card-title">${esc(T("Official RIR RDAP + Authoritative WHOIS", "Resmi RIR RDAP + Yetkili WHOIS Kaydı", "官方 RIR RDAP 与权威 WHOIS 档案"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("NetName / Handle", "Ağ Adı / Kayıt Kodu", "网络名称与句柄"), [r.rdap.netName, r.rdap.handle].filter(Boolean).join(" · ") || "N/A")}
            ${kvRowHtml(T("Allocation Status", "Tahsis Statüsü", "地址块分配类型"), r.rdap.status || "N/A")}
            ${kvRowHtml(T("Maintainer (mnt-by)", "Sorumlu (mnt-by)", "维护者句柄 (mnt-by)"), r.rdap.maintainer || "N/A")}
            ${kvRowHtml(T("IP Allocation Range", "IP Tahsis Aralığı", "IP 分配地址段"), r.rdap.ipRange || "N/A")}
            ${kvRowHtml(T("RDAP CIDR", "RDAP CIDR", "RDAP 子网段"), r.rdap.cidr || "N/A")}
            ${kvRowHtml(T("RIR Country (Native)", "RIR Ülkesi (Native)", "RIR 注册国家"), r.rdap.registeredCountry ? `${r.rdap.registeredCountry} vs Geo ${r.countryCode || "-"}` : "N/A")}
            ${kvRowHtml(T("Organization", "Organizasyon", "注册机构"), r.rdap.orgName || "N/A")}
            ${kvRowHtml(T("Registered / Updated", "İlk Kayıt / Güncelleme", "注册 / 最近变更日期"), `${r.rdap.regDate || "-"}  /  ${r.rdap.lastChanged || "-"}`)}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-hdr"><span class="card-bar" style="background:var(--violet)"></span><span class="card-title">${esc(T("BGP Top Upstream & Peer Neighbors", "BGP Üst Akış & Komşu ASN'ler", "BGP 核心上游与互联邻居 ASN"))}</span></div>
        <div class="pill-cloud">${nbPills}</div>
      </div>
    `;

    // ── TAB 2: SECURITY, SHODAN & 14 DOH DNSBLS ──
    const dnsblItemsHtml = r.dnsblRows.map((dr) => {
      let badgeCls = "badge-good";
      let stTxt = T("CLEAN", "TEMİZ", "未命中");
      if (dr.status === "Listed") { badgeCls = "badge-danger"; stTxt = `${T("LISTED ", "LİSTELİ ", "命中 ")}${dr.returnCode}`; }
      else if (dr.status === "Skipped") { badgeCls = "badge-warn"; stTxt = T("Public DoH Guard", "Genel DoH Koruması", "公共DNS防误报跳过"); }
      else if (dr.status === "IPv4Only") { badgeCls = "badge-muted"; stTxt = T("IPv4-Only", "Sadece IPv4", "仅支持IPv4"); }
      return `<div class="dnsbl-item"><span class="mono">${esc(dr.zone)}</span><span class="badge ${badgeCls}">${esc(stTxt)}</span></div>`;
    }).join("");

    document.getElementById("tabPane_2").innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--warn)"></span><span class="card-title">${esc(T("Shodan InternetDB — Exposed Ports, CPEs & CVEs", "Shodan InternetDB — Açık Portlar, CPE & CVE'ler", "Shodan InternetDB — 暴露端口与已知漏洞"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("Indexed Open Ports", "İndeksli Açık Portlar", "索引开放端口"), r.shodan.openPorts.length ? r.shodan.openPorts.join(", ") : T("(none indexed)", "(kayıt yok)", "（无索引端口）"))}
            ${kvRowHtml(T("Threat / Service Tags", "Tehdit / Servis Etiketleri", "风险与服务标签"), r.shodan.tags.join(", ") || T("(none)", "(yok)", "（无）"))}
            ${kvRowHtml(T("Passive Hostnames", "Pasif Host Adları", "被动解析域名"), r.shodan.hostnames.join(", ") || T("(none)", "(yok)", "（无）"))}
            ${kvRowHtml(T("CPE Fingerprints", "CPE Parmak İzleri", "CPE 软件指纹"), r.shodan.cpes.join(", ") || T("(none)", "(yok)", "（无）"))}
            ${kvRowHtml(T("Known CVEs", "Bilinen CVE Zafiyetleri", "已知 CVE 漏洞"), r.shodan.vulns.length ? `${r.shodan.vulns.length}: ${r.shodan.vulns.join(", ")}` : T("0 CVEs (Clean)", "0 CVE (Temiz)", "0 个 CVE（安全）"))}
          </div>
        </div>

        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--good)"></span><span class="card-title">${esc(T("DNS Identity (PTR / FCrDNS) & Blacklist Summary", "DNS Kimliği (PTR / FCrDNS) & Kara Liste Özeti", "反向解析 (PTR / FCrDNS) 与黑名单汇总"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("Reverse DNS (PTR)", "Ters DNS (PTR)", "反向解析 PTR"), r.reversePtr || T("(no PTR record)", "(PTR kaydı yok)", "（无 PTR 记录）"))}
            ${kvRowHtml(T("Forward-Confirmed rDNS", "İleri Doğrulamalı rDNS", "前向确认 FCrDNS"), r.forwardConfirmedRdns ? T("PASS (Verified)", "GEÇTİ (Doğrulandı)", "通过 (双向一致)") : T("Not confirmed", "Doğrulanmadı", "未通过 / 无 PTR"))}
            ${kvRowHtml(T("DNSBL Hits (Listed)", "Kara Liste İsabeti", "黑名单命中数"), `${r.dnsblListedCount} ${T("Listed", "Listeli", "个命中")}`)}
            ${kvRowHtml(T("DNSBL Clean", "Temiz Listeler", "未命中（安全）"), `${r.dnsblCleanCount} ${T("Clean", "Temiz", "个通过")}`)}
            ${kvRowHtml(T("Skipped / IPv4-Only", "Atlanan / Sadece IPv4", "防误报跳过 / 仅v4"), String(r.dnsblSkippedCount))}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-hdr"><span class="card-bar" style="background:var(--accent)"></span><span class="card-title">${esc(T("14 Live DNSBL Blacklist Audit (Real-Time Multi-DoH Query)", "14 Canlı DNSBL Kara Liste Denetimi (Gerçek Zamanlı Çoklu-DoH)", "14 个权威 DNSBL 黑名单实时直查（DoH 并发 · 含 Spamhaus 防误报）"))}</span></div>
        <div class="dnsbl-grid">${dnsblItemsHtml}</div>
      </div>
    `;

    // ── TAB 3: AI SPLIT-TUNNEL EXIT MATRIX, WEBRTC LEAK & 8-PLATFORM CONNECTIVITY ──
    const wrtcPub = r.webrtc.publicIps.length
      ? `${r.webrtc.publicIps.join(", ")}${r.webrtc.leaked ? T(" [WEBRTC LEAK!]", " [WEBRTC SIZINTISI!]", " [WebRTC 真实IP泄漏!]") : T(" (Matches Exit)", " (Çıkışla Uyumlu)", "（与出口一致）")}`
      : (r.webrtc.supported ? T("No Public IP Exposed (Safe)", "Açık IP Sızıntısı Yok (Güvenli)", "未暴露公网 IP（安全）") : "WebRTC Disabled");

    const wrtcLoc = r.webrtc.localIps.length ? r.webrtc.localIps.join(", ") : T("Hidden (mDNS / Masked)", "Gizli (mDNS / Maskeli)", "已隐藏 (mDNS 保护)");

    const splitSummary = r.distinctExitCount > 1
      ? T(`${r.distinctExitCount} Distinct Exit IPs (Split-Tunnel Active)`, `${r.distinctExitCount} Farklı Çıkış IP'si (Bölünmüş Tünel Aktif)`, `检测到 ${r.distinctExitCount} 个不同分流出口 IP`)
      : T("Unified Single Exit IP", "Tek Birleşik Çıkış IP'si", "全局统一单一出口 IP");

    const splitRowsHtml = r.splitRoutes.map((sr) => {
      let bCls = "badge-good";
      let bTxt = T("Unlocked", "Açık", "可用 / 解锁");
      if (sr.status === "Restricted") { bCls = "badge-warn"; bTxt = T("Restricted Region", "Kısıtlı Bölge", "地区受限"); }
      else if (sr.status === "IPv4Only") { bCls = "badge-muted"; bTxt = T("IPv4-Only", "Sadece IPv4", "无 IPv6"); }
      else if (sr.status !== "Unlocked") { bCls = "badge-danger"; bTxt = T("Blocked", "Engelli", "连接受阻"); }

      const inspectBtn = sr.ip
        ? `<button type="button" class="chip mono" data-inspect-ip="${esc(sr.ip)}">${esc(T("Inspect", "Analiz Et", "查此IP"))}</button>`
        : "";

      return `
        <tr>
          <td style="font-weight:700">${esc(sr.target)}</td>
          <td class="mono" style="color:var(--accent)">${esc(sr.ip || "-")} ${inspectBtn}</td>
          <td><span class="badge ${bCls}">${esc(bTxt)}</span></td>
          <td class="mono" style="color:var(--muted)">${esc(sr.detail)}</td>
          <td class="mono">${sr.latencyMs >= 0 ? sr.latencyMs + " ms" : "-"}</td>
        </tr>
      `;
    }).join("");

    const latRowsHtml = r.latencyProbes.map((lp) => `
      <tr>
        <td style="font-weight:600">${esc(lp.name)}</td>
        <td><span class="badge ${lp.ok ? "badge-good" : "badge-danger"}">${esc(lp.ok ? T("Reachable", "Erişilebilir", "连通正常") : T("Blocked / Timeout", "Engelli / Zaman Aşımı", "受阻 / 超时"))}</span></td>
        <td class="mono" style="color:var(--muted)">${esc(lp.detail)}</td>
        <td class="mono">${lp.latencyMs >= 0 ? lp.latencyMs + " ms" : "-"}</td>
      </tr>
    `).join("");

    document.getElementById("tabPane_3").innerHTML = `
      <div class="card">
        <div class="card-hdr"><span class="card-bar" style="background:var(--violet)"></span><span class="card-title">${esc(T("5-Way AI & Multi-Route Split-Tunnel Exit IP Matrix", "5 Yönlü AI & Bölünmüş Tünel (Split-Tunnel) Çıkış IP Matrisi", "五路 AI 与多源代理分流出口对比（点击「查此IP」可一键深度溯源该节点）"))} — ${esc(splitSummary)}</span></div>
        <div class="table-scroll">
          <table class="forensic-tbl">
            <thead>
              <tr>
                <th>${esc(T("Service / Route", "Servis / Rota", "分流目标平台"))}</th>
                <th>${esc(T("Seen Exit IP", "Görülen Çıkış IP", "对方看到的出口 IP"))}</th>
                <th>${esc(T("Region / Access", "Bölge / Durum", "地区解锁状态"))}</th>
                <th>${esc(T("Edge PoP / Detail", "Veri Merkezi / Detay", "接入机房与详情"))}</th>
                <th>${esc(T("RTT", "Gecikme", "耗时"))}</th>
              </tr>
            </thead>
            <tbody>${splitRowsHtml}</tbody>
          </table>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--warn)"></span><span class="card-title">${esc(T("Browser WebRTC STUN, IPv6 Split-Tunnel & Timezone Audit", "Tarayıcı WebRTC STUN, IPv6 Sızıntı & Saat Dilimi Denetimi", "浏览器 WebRTC 泄漏、IPv6 分流与时区一致性检查"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("WebRTC Public IP", "WebRTC Açık IP", "WebRTC 公网候选 IP"), wrtcPub)}
            ${kvRowHtml(T("WebRTC LAN / mDNS", "WebRTC Yerel / mDNS", "WebRTC 局域网 / mDNS"), wrtcLoc)}
            ${kvRowHtml(T("IPv4 / IPv6 Dual Exit", "IPv4 / IPv6 Çıkışı", "双栈出口与分流状态"), `v4: ${r.exitIpv4 || "-"} · v6: ${r.exitIpv6 ? r.exitIpv6 + (r.ipv6SplitLeak ? " [SPLIT LEAK!]" : "") : T("None", "Yok", "无")}`)}
            ${kvRowHtml(T("Browser vs IP Timezone", "Tarayıcı vs IP Saat Dilimi", "系统时区与出口一致性"), r.isExitSelfScan ? (r.timezoneMismatch ? `${T("MISMATCH: ", "UYUMSUZ: ", "不一致：")}${r.browserTimezone} ≠ ${r.timezone}` : `${T("Aligned (", "Uyumlu (", "一致 (")}${r.browserTimezone})`) : r.browserTimezone)}
            ${kvRowHtml(T("Browser Locale", "Tarayıcı Dili", "浏览器语言环境"), r.browserLocale)}
          </div>
        </div>

        <div class="card">
          <div class="card-hdr"><span class="card-bar" style="background:var(--accent)"></span><span class="card-title">${esc(T("Cloudflare Anycast Edge Trace (1.1.1.1)", "Cloudflare Anycast Edge Telemetrisi", "Cloudflare 边缘节点 Trace 详情"))}</span></div>
          <div class="kv-list">
            ${kvRowHtml(T("CF Seen Exit IP", "CF Görülen Çıkış IP", "CF 识别出口 IP"), r.cf.ip || "N/A")}
            ${kvRowHtml(T("Edge PoP (Colo)", "Edge Veri Merkezi (Colo)", "接入机房节点 (Colo)"), r.cf.colo || "N/A")}
            ${kvRowHtml(T("CF Geo Location", "CF Ülke Kodu", "CF 识别国家/地区"), r.cf.loc || "N/A")}
            ${kvRowHtml("Cloudflare WARP", r.cf.warp ? r.cf.warp.toUpperCase() : "N/A")}
            ${kvRowHtml(T("Negotiated TLS / HTTP", "TLS / HTTP Protokolü", "协商 TLS 与 HTTP 协议"), r.cf.tls ? `${r.cf.tls} · ${r.cf.http}` : "N/A")}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-hdr"><span class="card-bar" style="background:var(--good)"></span><span class="card-title">${esc(T("Global, Streaming & Domestic China Connectivity / Latency Matrix", "Küresel, Yayın & Çin Uç Nokta Erişim / Gecikme Matrisi", "国内外主流网站、流媒体与 DoH 连通性延迟矩阵"))}</span></div>
        <div class="table-scroll">
          <table class="forensic-tbl">
            <thead>
              <tr>
                <th>${esc(T("Endpoint", "Uç Nokta", "探测目标"))}</th>
                <th>${esc(T("Status", "Durum", "连通状态"))}</th>
                <th>${esc(T("Category / Detail", "Kategori / Detay", "类别与详情"))}</th>
                <th>${esc(T("HTTPS RTT", "Gecikme", "耗时"))}</th>
              </tr>
            </thead>
            <tbody>${latRowsHtml}</tbody>
          </table>
        </div>
      </div>

      <div class="native-callout">
        <div class="callout-text">
          <strong>${esc(T("Need Local socks5://127.0.0.1:7890 Direct Probing, 18-Hop CN2/9929 ICMP Traceroute & Port 22 SSH Banners?", "Yerel socks5://127.0.0.1:7890 Testi, 18-Hop CN2/9929 Gerçek ICMP Traceroute ve Port 22 SSH Banner Analizi mi Lazım?", "需要免改系统代理直测 socks5://127.0.0.1:7890、本机真实 18 跳 CN2/9929 路由追踪与 22 端口 SSH 指纹？"))}</strong>
          <p>${esc(T("Browser sandboxes restrict raw ICMP & local SOCKS5 sockets. Grab the 177 KB single-file native Windows app (zero install, MIT open-source)!", "Tarayıcı kısıtlamaları ham ICMP ve yerel SOCKS5 soketlerine izin vermez. Kurulumsuz 177 KB yerel Windows sürümünü indirin!", "浏览器沙盒无法直接发送原生 ICMP 包或连接本地 SOCKS5 端口，欢迎搭配仅 177 KB 的免安装 Windows 原生桌面版使用！"))}</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <a class="btn btn-primary" href="https://github.com/rodvay/IPLens/releases/latest" target="_blank" rel="noopener">IPLens.exe (177 KB)</a>
          <a class="btn btn-good" href="https://github.com/rodvay/ZeroBox/releases/latest" target="_blank" rel="noopener">ZeroBox Hub</a>
        </div>
      </div>
    `;

    document.querySelectorAll("[data-inspect-ip]").forEach((btn) => {
      btn.onclick = () => {
        const ip = btn.getAttribute("data-inspect-ip");
        if (ip) {
          state.activeTab = 0;
          startScan(ip);
        }
      };
    });
  }

  // ── Export Markdown & JSON ──
  function toMarkdownReport(r) {
    const lines = [
      `## IPLens Web v${APP_VERSION} Forensic Report — \`${r.resolvedIp}\``,
      "",
      `- **Scanned (UTC):** ${r.scannedAtUtc} (${r.scanDurationMs} ms)`,
      `- **Purity Grade & Risk:** **\`${r.purityGrade}\`** (**${r.compositeRiskScore}/100** Risk) · **Type:** ${ipTypeLabel(r)}`,
      `- **IP Origin:** ${r.isBroadcastIp ? "Broadcast IP (广播IP)" : "Native IP (原生IP)"}${r.nativeReason ? " — " + r.nativeReason : ""}`,
      `- **Location:** ${[r.city, r.region, r.country].filter(Boolean).join(", ")} (${r.countryCode || "-"}) · **Timezone:** ${r.timezone || "-"}`,
      `- **ASN / ISP:** \`${r.asn || "-"}\` — ${r.isp || "-"}${r.org ? " (" + r.org + ")" : ""}`,
      `- **Packet Identity:** \`${r.packet.ipVersion}\` · \`${r.packet.intHex}\` · ARPA=\`${r.packet.reverseArpa}\` · Subnet=\`${r.packet.subnetGeometry}\``,
      "",
      "### Factory Origin (IANA Genesis), BGP History & RDAP/WHOIS"
    ];
    if (r.genesis.available) {
      lines.push(`- **IANA Genesis Block:** \`${r.genesis.block}\` → ${r.genesis.designation} (\`${r.genesis.allocationDate}\`, Status=\`${r.genesis.status}\`) · **Chain:** ${r.genesis.allocationChain || "Direct"}`);
    }
    if (r.bgp.available) {
      lines.push(`- **BGP Routing:** Prefix=\`${r.bgp.prefix}\` (Active=${r.bgp.announced}) · **First Seen:** \`${r.bgp.bgpFirstSeen || "-"}\` · **Global RIS:** ${r.bgp.risPeersSeeing}/${r.bgp.risPeersTotal} · **RPKI:** \`${(r.bgp.rpkiStatus || "unknown").toUpperCase()}\` · **IRR:** ${r.bgp.irrRegistries || "-"}`);
    }
    if (r.rdap.available) {
      lines.push(`- **RDAP / WHOIS:** NetName=\`${r.rdap.netName}\` · Status=\`${r.rdap.status}\` · Maintainer=\`${r.rdap.maintainer}\` · Range=\`${r.rdap.ipRange}\` · RIR Country=\`${r.rdap.registeredCountry}\``);
    }
    lines.push("", "### Security, Shodan & 14 DoH DNSBLs");
    lines.push(`- **Reverse PTR:** \`${r.reversePtr || "(none)"}\` · **FCrDNS:** ${r.forwardConfirmedRdns ? "PASS" : "N/A"}`);
    lines.push(`- **DNSBL Blacklists:** ${r.dnsblListedCount} Listed / ${r.dnsblCleanCount} Clean / ${r.dnsblSkippedCount} Skipped`);
    if (r.shodan.available) {
      lines.push(`- **Shodan Open Ports:** ${r.shodan.openPorts.join(", ") || "(none)"} · **CVEs:** ${r.shodan.vulns.length}`);
    }
    lines.push("", `> Generated by [IPLens Web](https://rodvay.github.io/IPLens-Web/?ip=${encodeURIComponent(r.resolvedIp)}) ([GitHub](https://github.com/rodvay/IPLens-Web))`);
    return lines.join("\n");
  }

  // ── Initialization & Event Wiring ──
  function init() {
    ["en", "tr", "zh"].forEach((code) => {
      document.getElementById("lang_" + code).addEventListener("click", () => {
        state.lang = code;
        localStorage.setItem("iplens_lang", code);
        renderAll();
      });
    });

    document.getElementById("btnTheme").addEventListener("click", () => {
      state.theme = state.theme === "fluent" ? "light" : (state.theme === "light" ? "slate" : "fluent");
      localStorage.setItem("iplens_theme", state.theme);
      renderStaticChrome();
    });

    document.getElementById("btnCopyMd").addEventListener("click", () => {
      if (!state.report || !state.report.resolvedIp) return;
      navigator.clipboard.writeText(toMarkdownReport(state.report));
      showToast(T("Full Markdown report copied!", "Markdown raporu panoya kopyalandı!", "完整 Markdown 报告已复制！"), "var(--good)");
    });

    document.getElementById("btnExportJson").addEventListener("click", () => {
      if (!state.report || !state.report.resolvedIp) return;
      const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `IPLens_${state.report.resolvedIp.replace(/:/g, "_")}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1500);
      showToast(T("Downloaded JSON report!", "JSON raporu indirildi!", "已导出 JSON 报告！"), "var(--violet)");
    });

    document.getElementById("btnScan").addEventListener("click", () => {
      if (state.scanning) stopScan();
      else startScan();
    });

    document.getElementById("btnMyIp").addEventListener("click", () => startScan(""));

    document.getElementById("targetInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); startScan(); }
    });

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => startScan(btn.getAttribute("data-preset") || ""));
    });

    for (let i = 0; i < 4; i++) {
      document.getElementById("tabBtn_" + i).addEventListener("click", () => {
        state.activeTab = i;
        renderStaticChrome();
      });
    }

    document.addEventListener("keydown", (e) => {
      if (e.ctrlKey && e.key >= "1" && e.key <= "4") {
        e.preventDefault();
        state.activeTab = Number(e.key) - 1;
        renderStaticChrome();
      }
    });

    renderStaticChrome();

    const params = new URLSearchParams(window.location.search);
    const qIp = params.get("ip") || (window.location.hash ? decodeURIComponent(window.location.hash.substring(1)) : "");
    startScan(qIp || "");
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
