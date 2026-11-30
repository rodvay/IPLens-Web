<p align="center">
  <img src="assets/banner-zh.png" alt="IPLens Web 横幅" width="100%"/>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://rodvay.github.io/IPLens-Web/"><img src="assets/badges/web-zh.svg" alt="在线即用版"></a>
  <img src="assets/badges/deps-zh.svg" alt="零 API Key">
  <a href="LICENSE"><img src="assets/badges/license-zh.svg" alt="MIT 协议"></a>
  <a href="https://linux.do"><img src="assets/badges/linuxdo-zh.svg" alt="LINUX DO 社区"></a>
</p>

<p align="center">
  🌐 <strong>免下载在线即开即查（支持 Windows / Mac / Linux / iOS / Android）：</strong> <a href="https://rodvay.github.io/IPLens-Web/"><strong>https://rodvay.github.io/IPLens-Web/</strong></a>
</p>

---

**IPLens Web** 是一款 **100% 纯前端浏览器直连、零后端服务器、零日志留存、零外部阻塞 CDN、免任何 API Key** 的 **IPv4/IPv6 出厂溯源、多库纯净度、BGP/RPKI、DoH 黑名单、AI 分流对比与 WebRTC 泄漏在线体检站**！

## 界面实拍

<p align="center">
  <img src="assets/screenshot-genesis-zh.png" alt="IPLens Web IANA 出厂溯源与 BGP" width="49%"/>
  <img src="assets/screenshot-split-zh.png" alt="IPLens Web 五路 AI 分流与 WebRTC 泄漏审计" width="49%"/>
</p>

## 四大核心能力（零后端 · 零黑箱）

1. **五路 AI 与多源代理分流出口对比（`ChatGPT / Claude / Cloudflare / AWS / IPv6`）：**
   - 实时并发检测 **OpenAI ChatGPT**、**Anthropic Claude**、**Cloudflare 边缘**、**AWS 美东** 与 **IPv6** 各自看到的真实出口 IP、接入机房 (`PoP`) 与地区解锁状态，一键验证 Clash / Sing-box 分流规则是否生效；点击任意分流 IP 旁的 **「查此IP」** 即可直接深度溯源该节点！
2. **查到“出厂源头”：IANA 原始根块分配 + 历史流转链 + RIPE BGP / RPKI / RDAP：**
   - 直查官方 **IANA `/8` (IPv4) / `/12` (IPv6) 原始分配年月与状态**（如 `1992-12 LEGACY` 或 `2010-01 APNIC`）、**`allocation-history` 历史流转时间线**、底层 **二进制/十六进制/反向 ARPA/子网容量**。
   - 秒查 **BGP 首次现网广播日期**、**全球 324+ RIS 节点可见度 (`%`)**、**RPKI ROA 签名**、**IRR 路由库** 与官方 **ARIN/RIR 双栈 RDAP + WHOIS (`mnt-by`)**。
3. **6 库交叉纯净度定位（零黑箱透明扣分）+ Shodan 漏洞 + 14 个实时 DoH 黑名单：**
   - 并发聚合 `ipquery.io`、`freeipapi`、`ipwho.is`、`api.ip.sb`、`ipapi.is` 与 `MaxMind`，比对官方 RIR 注册国与共识定位识别 **原生 IP vs 广播 IP**，逐条透明展示 `0–100` 风险分扣分明细。
   - 基于 `Google DoH` → `Cloudflare DoH` → `阿里 DoH` 三级自动容灾，在浏览器内实时并发直查 **14 个权威 DNSBL 黑名单**（内置 Spamhaus 公共 DNS 防误报机制）及 **反向 PTR / FCrDNS**，并查询 **Shodan InternetDB** 暴露端口与已知 CVE。
4. **浏览器 WebRTC 真实 IP 泄漏检测 + 国内外平台连通性延迟 + 一键分享：**
   - 通过 `RTCPeerConnection` STUN 实测浏览器是否绕过代理泄漏真实家宽公网 IP，检查系统时区与出口 IP 时区偏差，并实测 **Google / YouTube / Netflix / GitHub / 百度 / B站** HTTPS 响应耗时。
   - 内置 **原生暗色 / 清爽浅色 / 深蓝** 三套护眼主题与 **中/英/土** 三语，支持 `?ip=` 参数一键分享检测链接、复制 Markdown 报告与导出 JSON！
   - 若需本地 `socks5://127.0.0.1:7890` 免改系统代理直测、本机真实 18 跳 `CN2/9929` 原生 ICMP 路由追踪或 `22` 端口 SSH 指纹，欢迎搭配仅 177 KB 的 [**IPLens 桌面增强版**](https://github.com/rodvay/IPLens)！

## 零门槛自部署

纯静态单页应用（仅 `index.html`、`styles.css`、`app.js` 三个文件，无构建依赖），可直接 Fork 开启 GitHub Pages，或丢进 Cloudflare Pages / Vercel / Nginx 即刻拥有你自己的私有 IP 体检站。

## 社区与致谢

- 本项目源自 **[LINUX DO](https://linux.do)** 社区的开源交流 —— 特别感谢 `@steven91`（`尘心雪`）佬友提出“做成在线测试”的绝佳建议！

## 开源协议

[MIT License](LICENSE) © 2026 [rodvay](https://github.com/rodvay)
