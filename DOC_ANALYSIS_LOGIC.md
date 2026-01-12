# 行为基元分析逻辑与报告规范文档

本文件详细说明了当前流量行为分析引擎中实现的 46 个行为基元的判定逻辑及其输出格式规范。

---

## 1. 报告格式规范

系统分析完成后会产出两个核心文件：`primitives.json`（结构化数据）和 `report.txt`（人类可读简报）。

### 1.1 `primitives.json` 格式

每个基元项包含以下字段：

- `type`: 基元唯一标识符（如 `ZEEK_SCAN_INFERENCE`）。
- `src_ip`: 行为发起方 IP。
- `dst_ip`: 行为目标方 IP（若适用，否则为 `null`）。
- `timestamp`: 行为发生时间。
- `rule`: 触发判定的具体逻辑描述。
- `source`: 数据来源（如 `conn.log`）。
- `evidence`: **核心证据信息**，包含判定时的关键数值（如包计数、字节数、具体命中签名等）。

### 1.2 `report.txt` 格式

按序号排列的文本格式，包含基本字段、判定规则及证据摘要（JSON 格式展示）。

---

## 2. 行为基元分析逻辑分类详解

基元按攻击阶段（MITRE ATT&CK 映射）分为以下七类：

### 2.1 侦察阶段 (RECON)

| 基元名称               | 分析逻辑                                                              | 核心证据 (Evidence) |
| :--------------------- | :-------------------------------------------------------------------- | :------------------ |
| ZEEK_SCAN_INFERENCE    | 检测 `scan.log` 记录或 `conn.log` 中单源 60s 内访问 >20 个不同目标。  | `unique_targets`    |
| SHORT_FAIL_BURST       | TCP 协议下，单源 60s 内产生 >20 次时长 <1s 且状态为 S/Sr 的失败连接。 | `fail_count`        |
| SCANNER_FINGERPRINT    | HTTP/SSL 日志中检测到 Nmap, Masscan, Sqlmap 等已知扫描器的特征。      | `ua` (User-Agent)   |
| SURICATA_EXPLOIT_ALERT | Suricata 命中分类为 "Exploit" 或 "Attempted" 的漏洞利用告警。         | 告警元数据          |
| HIGH_ERROR_RATE        | HTTP 单源 60s 内请求数 >10 且 4xx/5xx 错误率 >70%。                   | `total`, `errors`   |
| SENSITIVE_URI_HIT      | 匹配 `/admin`, `/config`, `/passwd` 等敏感路径的访问。                | `uri`               |
| HTTP_CRAWLER_BEHAVIOR  | 单源 10s 内产生 >30 次 HTTP 请求（高频爬取）。                        | `req_count`         |
| SUSPICIOUS_SMTP_LINK   | 检测 SMTP 协议中可能存在的钓鱼或异常链接触发。                        | `subj` (主题)       |

### 2.2 准入与凭据获取 (ACCESS)

| 基元名称                | 分析逻辑                                                                | 核心证据         |
| :---------------------- | :---------------------------------------------------------------------- | :--------------- |
| HTTP_REDIRECT_CHAIN     | 命中 HTTP 3xx 重定向，可能属于重定向钓鱼链。                            | `status`, `uri`  |
| MALWARE_STRING_SURICATA | Suricata 告警类别中包含 "Malware" 或 "Trojan" 的高危签名。              | 告警元数据       |
| FILE_DOWNLOAD_EXE       | HTTP 下载或文件扫描发现 `.exe`, `.dll`, `.sh` 等可执行脚本。            | `uri`            |
| MIME_TYPE_MISMATCH      | 文件名后缀（如 `.jpg`）与响应头 MIME 类型（非 `image`）不符。           | `uri`, `mime`    |
| RDP_COOKIE_COUNT        | RDP 协议中单源累计使用 >5 个不同的 Cookie（指纹）。                     | `unique_cookies` |
| SSH_GUESSING_INFERENCE  | SSH 协议中单源 60s 内失败认证次数 >10 次。                              | `failed_count`   |
| HTTP_BRUTE_FORCE        | HTTP 登录接口（POST 且在 60s 内频率 >15 次）。                          | `attempts`       |
| GENERIC_SERVICE_GUESS   | `conn.log` 中大量小负载（上下行均 <100 字节）的连接爆发（>50 次/60s）。 | `count`          |

### 2.3 中间人攻击 (AITM)

| 基元名称             | 分析逻辑                                            | 核心证据   |
| :------------------- | :-------------------------------------------------- | :--------- |
| SURICATA_MITM_ALERT  | Suricata 的 ARP/DHCP 伪造、中间人攻击专项规则命中。 | 告警元数据 |
| UNSOLICITED_RESPONSE | Zeek 捕获到未请求的 ARP 响应（ARP 欺骗）。          | `msg`      |

### 2.4 横向移动 (LATERAL)

| 基元名称                | 分析逻辑                                                   | 核心证据 |
| :---------------------- | :--------------------------------------------------------- | :------- |
| SMB_OUTBOUND_ANOMALY    | 访问外部（非私有 IP）的 445/139 端口行为。                 | `dest_h` |
| SMB_LARGE_FLOW          | SMB 协议下单个连接的上传流量超过 100MB（数据漫游）。       | `bytes`  |
| NEW_INTERNAL_CONN       | 内网私有 IP 之间首次连接 3389/5985/445 等高风险维护端口。  | `port`   |
| DCE_RPC_SENSITIVE_PIPE  | 访问 `svcctl`, `samr`, `lsarpc` 等 Windows 敏感 RPC 管道。 | `pipe`   |
| NEW_INTERNAL_AdminShare | 访问 `ADMIN$`, `C$`, `D$` 等管理共享路径。                 | `share`  |

### 2.5 防御规避与持久化 (EVASION)

| 基元名称            | 分析逻辑                                                       | 核心证据            |
| :------------------ | :------------------------------------------------------------- | :------------------ |
| CONSISTENT_OUTBOUND | 持续时间 >1 小时且上传流量 >10MB 的长连接（反弹 Shell 特征）。 | `duration`, `bytes` |

### 2.6 命令与控制 (C2)

| 基元名称              | 分析逻辑                                                                  | 核心证据            |
| :-------------------- | :------------------------------------------------------------------------ | :------------------ |
| BEACONING_PERIODIC    | 同一源目 IP 对在全流量中出现频率极高（>50 次，简单计数）。                | `flow_count`        |
| HIGH_ENTROPY_BINARY   | 非图片 MIME 类型但响应大小 >1MB 的加密或压缩二进制传输。                  | `bytes`, `mime`     |
| DNS_LONG_HIGH_ENTROPY | 域名查询字符串长度 >50，可能用于 DNS 隧道传数。                           | `query`             |
| DOH_TRAFFIC_SHAPE     | 访问 1.1.1.1, 8.8.8.8 等公认 DoH 服务提供商的 443 端口。                  | `resp_h`, `port`    |
| SNI_HOST_MISMATCH     | 通过 `uid` 关联 SSL 与 HTTP，检测 TLS SNI 与 HTTP Host 不一致（域前置）。 | `sni`, `host`       |
| NON_STD_PORT_TRAFFIC  | 流量识别为 HTTP 但端口非 80/443/8080 等常用端口。                         | `port`              |
| RARE_JA3_HASH         | SSL 握手中出现极罕见（全局计数 <=2）的客户端指纹（恶意软件特征）。        | `ja3`               |
| SELF_SIGNED_CERT      | SSL 证书验证状态标记为 "Self-signed"（自签名证书常用作 C2 通道）。        | `subject`, `issuer` |
| DNS_NXDOMAIN_RATE     | DNS 60s 内查询数 >20 且 NXDOMAIN 占比 >80%（DGA 算法特征）。              | `nx_count`, `total` |
| DNS_AMP_RESPONSE      | DNS 响应负载超过 512 字节（可能用于探测或放大攻击）。                     | `size`              |
| ICMP_LARGE_PAYLOAD    | ICMP 单个流的原始负荷 >1000 字节（潜在 ICMP 隧道）。                      | `bytes`             |
| C2_DEST_REUSE         | 一个目的 IP 被内网 >3 台主机同时高频访问（C2 资产。                       | `shared_target`     |
| C2_BYTE_SPIKE         | 单连接上传流量出现突发的 >50MB 激增。                                     | `bytes`             |
| FIXED_SIZE_UPLOAD     | 同一源目对流的上传字节数标准差 <5.0（固定心跳包特征）。                   | `std`               |
| OFF_HOURS_UPLOAD      | 在非工作时间（20:00-08:00 或周末）产生超过 100MB 的上传。                 | `hour`, `bytes`     |

### 2.7 影响与挖矿 (IMPACT)

| 基元名称               | 分析逻辑                                                     | 核心证据            |
| :--------------------- | :----------------------------------------------------------- | :------------------ |
| TCP_SYN_NO_ACK         | 单端口收到超过 100 个只有 SYN 无 ACK 的连接（SYN Flood）。   | `port`, `syn_count` |
| ZEEK_NOTICE_SYNFLOOD   | Zeek 自身的攻击检测插件产生的 SYN Flood 告警。               | `msg`               |
| UDP_PACKET_STORM       | 单个 UDP 流的 PPS（每秒包数）超过 5000 次（UDP 洪水）。      | `pps`, `dur`        |
| SURICATA_UDP_FLOOD     | Suricata 专门的 UDP 拒绝服务攻击告警命中。                   | 告警元数据          |
| SURICATA_MINING_ALERT  | Suricata 捕获到的挖矿池协议或相关算力资产指纹告警。          | 告警元数据          |
| CONSTANT_SMALL_PACKETS | 连接时长 >1min，包数 >100 且平均大小 <100 字节（挖矿心跳）。 | `avg_size`, `pkts`  |
| HTTP_UNUSUAL_METHOD    | 使用 PUT, DELETE, TRACE 等在普通流量中极少见的 HTTP 方法。   | `method`, `uri`     |

---

_注：逻辑中的阈值（如频次、字节数、时长等）旨在适应常见的高价值威胁发现场景，可根据具体环境进行调优。_



小白在看了L站上很多关于cloudflare优选域名的教程后，决定也自己尝试一下，主要的实现想法是这样的：

* 在cloudflare上托管域名 A，增加了一个CNAME的@解析，解析到 pages 博客域名。博客域名是cloudflare托管给的*.pages.dev
* 在cloudflare上定义了回源域名，也为 A，然后增加自定义主机名，一个 www 的，一个@，获得了两条 txt 解析，至于为什么没有acme解析，可能是尝试过几次后，主域名 B 在阿里云上，已经认识了
* 在阿里云上托管自己的正式博客域名 B，添加的 DNS 解析有：
  * 两条 txt（其实是 4条） 
  * 一个 CNAME，解析到优选域名 saas.sin.fan （参考了L站分享），用于国内访问提速
  * 一个 CNAME，解析到回源域名 A，用于海外访问保底

查看 nslookup 结果，优选应该也已经跑通了，现在的问题是，我只能访问回源域名，无法访问主域名，cloudflare错误代码是 522，应该怎么解决？

