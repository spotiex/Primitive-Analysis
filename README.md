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
