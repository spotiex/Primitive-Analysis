# Primitives V2 Behavior Analysis Tool

## 1. 项目简介

Primitives V2 是一个基于会话（Session）流量特征的行为基元提取工具。它通过对聚合后的流量特征（如 NFStream、Zeek 等提供的统计信息）进行多维矢量化分析，识别出网络流量中的底层行为基元，并将其映射到 MITRE ATT&CK 攻击阶段。

## 2. 核心架构

项目采用了高内聚、低耦合的模块化设计：

- **`analyze.py`**: 统一的命令行工具入口，负责调度分析流程。
- **`lib/`**: 核心逻辑库
  - **`models.py`**: 定义列映射（Normalization）、协议映射、MITRE ATT&CK 映射关系及基础验证工具。
  - **`rules.py`**: 包含 8 大类共 40+ 个分析规则逻辑（如交互性、时序性、大小、流量、协议特征等）。
  - **`extractor.py`**: 核心调度引擎，负责数据标准化、运行规则集并生成多格式报告。
- **`data/`**: 数据中心
  - **`features/`**: 存放待分析的原始特征文件（`.json`）。
  - **`results/`**: 存放分析结果。每次分析都会生成一个以时间戳命名的子文件夹。

## 3. 安装说明

建议在 Python 3.8+ 环境下运行：

```bash
# 创建虚拟环境 (可选)
python -m venv .venv
source .venv/bin/activate

# 安装依赖
pip install pandas numpy
```

## 4. 使用方法

### 4.1 全量分析

对指定的特征文件进行所有基元的分析：

```bash
python analyze.py data/features/sample.json
```

### 4.2 指定攻击子技术分析 (Sub-technique Filtering)

使用 `--subtech` 参数按 MITRE ATT&CK 子技术名称进行**精确**筛选（不区分大小写）。例如，只需分析特定的子技术行为：

```bash
# 严格匹配子技术名称 (Strict matches like IPBlockScan)
python analyze.py data/features/sample.json --subtech IPBlockScan

# 如果不指定参数，则分析并展示所有命中的子技术
python analyze.py data/features/sample.json
```

#### 可选攻击子技术列表 (Available Sub-techniques)

工具根据 `lib/models.py` 中的映射关系，支持按以下子技术进行过滤分析：

| 子技术 (Sub-technique)                                                                     | 攻击技术 (Technique) | 攻击阶段 (Phase)  |
| :----------------------------------------------------------------------------------------- | :------------------- | :---------------- |
| `IPBlockScan`, `PortScan`, `VulnerabilityScan`, `WordlistScanning`                         | Active Scanning      | Reconnaissance    |
| `EmailAddressCrawling`, `InfoHarvestingViaPhishing`                                        | Info Gathering       | Reconnaissance    |
| `SQLExploitAttempt`, `WebAppExploit`                                                       | Exploit Facing       | Initial Access    |
| `MaliciousRedirect`                                                                        | Drive-by             | Initial Access    |
| `MaliciousLinkOrAttachment`                                                                | Phishing             | Initial Access    |
| `RDP/SSH/Web/Other`                                                                        | Brute Force          | Initial Access    |
| `InternalServiceExploit`                                                                   | Service Exploit      | Lateral Movement  |
| `AnomalousInternalLogon`, `PSTools/FileShare`                                              | Tool Transfer        | Lateral Movement  |
| `Beaconing`, `ViaWebServiceAPI`                                                            | C2 Over HTTP         | C2 & Exfiltration |
| `Tunneling`                                                                                | C2 Over DNS          | C2 & Exfiltration |
| `ProtocolOnNonStandardPort`, `EncryptedChannel.Cert`                                       | C2 Custom            | C2 & Exfiltration |
| `DGA_DomainAccess`                                                                         | DGA                  | C2 & Exfiltration |
| `DataUploadToWeb`                                                                          | Exfil Over HTTP      | C2 & Exfiltration |
| `Exfiltration.OverDns`                                                                     | Exfil Over DNS       | C2 & Exfiltration |
| `IcmpTunneling`                                                                            | Exfil Protocol       | C2 & Exfiltration |
| `DataChunking`, `ScheduledTransfer`                                                        | Exfil Evasion        | C2 & Exfiltration |
| `NetworkFlood.SYN`, `NetworkFlood.UDP`, `ReflectionAmplification`, `ApplicationExhaustion` | DoS                  | Impact            |
| `CryptominingTraffic`                                                                      | Hijacking            | Impact            |
| `WebPageTampering`                                                                         | Defacement           | Impact            |
| `PortKnocking`                                                                             | Signaling            | Defense Evasion   |
| `ReverseTunnel`                                                                            | Remote Services      | Defense Evasion   |

## 5. 输出结果

每次分析成功后，会在 `data/results/<TIMESTAMP>/` 目录下生成两个文件：

- **`report.txt`**:
  - **聚焦子技术**: 直接展示 `Sub: [基元列表]`，去除冗余的层级路径。
  - **上下文富集**: 包含触发规则、数据源字段、证据摘要。
  - **关联对比**: 展示对应子技术下的其他基元，并使用 `(hit)` 标记当前触发项。
- **`results.json`**:
  - **机器可读**: 结构化的 JSON 格式。
  - **全量字段**: 包含 `type`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `rule`, `source`, `evidence` 等。

## 6. 特征映射 (COLUMN_MAP)

工具会自动将不同引擎的原始字段映射为内部统一变量，目前支持：

- `nfstream.bidirectional_packets` -> `total_packets`
- `nfstream.src2dst_packets` -> `src2dst_packets`
- `zeekflowmeter.active.max` -> `active_max`
- (以及更多 40+ 关键特征字段)

## 数据字段全量手册 (Full Data Field Glossary)

本项目支持从高维度数据源提取 300+ 个细粒度字段。以下为核心分类手册：

### 1. Tshark 报文序列特征 (`tshark.*`)

记录会话中前 13 个 (`_00` 到 `_12`) 和最后 6 个 (`_00` 到 `_05`) 报文的精确属性。

| 字段模式                                           | 功能描述                                |
| :------------------------------------------------- | :-------------------------------------- |
| `tshark.frame.len_[first/last]_pkt_NN`             | 报文帧长度 (用于识别特定工具的握手大小) |
| `tshark.frame.time_epoch_[first/last]_pkt_NN`      | 精确到微秒的报文到达纪元时间戳          |
| `tshark.ip.ttl_[first/last]_pkt_NN`                | IP 生存时间 (识别操作系统或跳数)        |
| `tshark.tcp.flags.str_[first/last]_pkt_NN`         | TCP 标志位组合 (如 `[SYN, ACK]`)        |
| `tshark.tcp.window_size_value_[first/last]_pkt_NN` | TCP 滑动窗口值 (识别扫描器的关键指纹)   |
| `tshark.tcp.hdr_len_[first/last]_pkt_NN`           | TCP 头部长度                            |
| `tshark.ip.hdr_len_[first/last]_pkt_NN`            | IP 头部长度                             |
| `tshark.ip.flags_[first/last]_pkt_NN`              | IP 层标志位                             |
| `tshark.udp.length_first_pkt_NN`                   | UDP 数据长度                            |
| `tshark.eth.type_[first/last]_pkt_NN`              | 以太网协议类型                          |

### 2. Zeek 深度协议分析 (`zeek.*`)

基于 Zeek 协议解析引擎提取的语义化元数据。

| 字段名                             | 功能描述                                  |
| :--------------------------------- | :---------------------------------------- |
| `zeek.query / zeek.qtype_name`     | DNS 查询内容及记录类型 (A, AAAA, TXT 等)  |
| `zeek.rcode_name`                  | DNS 响应代码 (NOERROR, NXDOMAIN 等)       |
| `zeek.AA / TC / RD / RA / Z`       | DNS 标志位 (权威/截断/递归等控制位)       |
| `zeek.name`                        | 协议服务的具体子名称                      |
| `zeek.cipher / zeek.version`       | TLS 加密套件与协议版本 (TLSv1.2, TLSv1.3) |
| `zeek.curve`                       | TLS 密钥交换使用的椭圆曲线                |
| `zeek.cert_chain_fps`              | SSL 证书链指纹序列                        |
| `zeek.notice`                      | Zeek 引擎检测到的安全性备注               |
| `zeek.established / zeek.rejected` | 连接是否建立成功或被拒绝                  |
| `zeek.resumed`                     | TLS 会话是否重用                          |
| `zeek.duration`                    | Zeek 视角的连接持续时间                   |

### 3. NFStream 统计与识别 (`nfstream.*`)

包含基础流量统计、应用识别及其置信度。

| 字段名                               | 功能描述                                           |
| :----------------------------------- | :------------------------------------------------- |
| `nfstream.requested_server_name`     | TLS SNI / HTTP Host 请求域名                       |
| `nfstream.user_agent`                | 客户端 User-Agent 字符串                           |
| `nfstream.splt_ps / splt_piat_ms`    | **SPLT (序列长度/间隔)**: 指纹识别的核心           |
| `nfstream.application_name`          | 识别出的应用协议名称 (如 WeChat, BitTorrent)       |
| `nfstream.application_category_name` | 应用分类 (Web, Mail, P2P 等)                       |
| `nfstream.application_confidence`    | 识别结果的置信度 (0-100)                           |
| `nfstream.application_is_guessed`    | 识别是否基于猜测（无特征命中）                     |
| `nfstream.client_fingerprint`        | JA3 客户端指纹                                     |
| `nfstream.server_fingerprint`        | JA3S 服务端指纹                                    |
| `nfstream.bidirectional_*`           | 双向报文数、字节数、各标志位 (SYN/ACK/RST 等) 统计 |

### 4. ZeekFlowMeter 流量计 (`zeekflowmeter.*`)

提供更精细的流特征时间分布。

| 字段名                                   | 功能描述               |
| :--------------------------------------- | :--------------------- |
| `zeekflowmeter.fwd/bwd_init_window_size` | 前向/后向初始窗口大小  |
| `zeekflowmeter.fwd/bwd_data_pkts_tot`    | 含载荷的有效数据包总数 |
| `zeekflowmeter.active.avg/max/min`       | 会话活跃状态时间分布   |
| `zeekflowmeter.idle.avg/max/min`         | 会话空闲状态时间分布   |

---

_注：NN 代表索引号，如 `_00` 到 `_12`。完整 JSON 包含 300+ 离散表项。_
