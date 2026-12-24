# Expired Good Domains

纯 GitHub 开源、全云端零成本的过期英文老域名自动发现与展示系统。

- **在线榜单**：<https://stackwalker-wtf.github.io/expired-good-domains/>
- **核心约束**：见 [AGENTS.md](./AGENTS.md)

## 工作原理

1. **全网免费数据源**：GitHub Actions 每 6 小时自动轮询 Common Crawl 全网链接排名图谱（覆盖存量历史老米）与 SnapNames 公开每日过期名单（错峰 2 天避开抢注机）。
2. **英文词与后缀过滤**：仅保留 `.com` / `.net` / `.org`（无注册局溢价）、5–14 字母、由 1～2 个常见英文单词组成的候选域名。
3. **官方可用性与排雷**：异步公网 DNS `NS` 粗筛 → Verisign/PIR 官方 RDAP 精确确认未注册 → Wayback Machine 历史快照校验（要求真实历史建站，自动剔除赌博、色情、恶意跳转与纯停放站）。
4. **自动保鲜与公开展示**：每次运行自动复查已上榜域名，已被他人买走的即时下架，结果发布至 GitHub Pages 免登录公开访问。
