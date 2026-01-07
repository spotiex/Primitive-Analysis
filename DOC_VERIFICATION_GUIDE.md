# 全量行为基元验证指南

本文档针对所有实现的核心行为基元提供“原始日志对照验证”方法。

## 0. 验证环境准备

验证过程依赖 `jq` (JSON 处理工具)。

- 查看日志头部：`head -n 1 log_name.log | jq .`
- 格式化输出：`cat log.log | jq -r '[.field1, .field2] | @tsv'`

---

## 1. 侦察阶段 (RECON)

| 基元名称                | 原始日志   | 命令行验证示例          |
| :---------------------- | :--------- | :---------------------- | ------------------------------------------------------------------ | ---------------------------------------- | -------------------- | --------------------- |
| **ZEEK_SCAN_INFERENCE** | `conn.log` | `grep "SRC_IP" conn.log | jq -r '.id.resp_h'                                                 | sort                                     | uniq                 | wc -l` (检查是否 >20) |
| **SHORT_FAIL_BURST**    | `conn.log` | `grep "SRC_IP" conn.log | jq -r 'select(.proto=="tcp" and (.history=="S" or .history=="Sr")) | .ts'                                     | wc -l`               |
| **SCANNER_FINGERPRINT** | `http.log` | `grep -E "Nmap          | Masscan                                                            | Sqlmap" http.log                         | jq -r '.user_agent'` |
| **HIGH_ERROR_RATE**     | `http.log` | `grep "SRC_IP" http.log | jq -s 'map(select(.status_code >= 400))                            | length / (map(.)                         | length)'`            |
| **SENSITIVE_URI_HIT**   | `http.log` | `grep -E "/admin        | /config                                                            | /etc/passwd" http.log                    | jq -r '.uri'`        |
| **HTTP_CRAWLER**        | `http.log` | `grep "SRC_IP" http.log | jq -r '.ts'                                                        | head -n 31` (检查连续 30 条的时间戳间隔) |

---

## 2. 准入与凭据获取 (ACCESS)

| 基元名称                | 原始日志   | 命令行验证示例                  |
| :---------------------- | :--------- | :------------------------------ | ------------------------------------- | ----------------- | ------------- | ------------------ |
| **HTTP_REDIRECT_CHAIN** | `http.log` | `grep "30[12]" http.log         | jq -r '[.id.orig_h, .id.resp_h, .uri] | @tsv'`            |
| **FILE_DOWNLOAD_EXE**   | `http.log` | `grep -iE "\.exe                | \.dll                                 | \.sh" http.log    | jq -r '.uri'` |
| **MIME_MISMATCH**       | `http.log` | `grep "\.jpg" http.log          | jq -r 'select(.resp_mime_types        | contains("image") | not)          | .resp_mime_types'` |
| **SSH_GUESSING**        | `ssh.log`  | `grep "SRC_IP" ssh.log          | jq -r 'select(.auth_success == false) | .ts'              | wc -l`        |
| **HTTP_BRUTE_FORCE**    | `http.log` | `grep "POST" http.log           | grep "/login"                         | wc -l`            |
| **SMB_OUTBOUND**        | `conn.log` | `jq -r 'select(.id.resp_p==445) | .id.resp_h' conn.log` (选出非内网 IP) |

---

## 3. 中间人与欺骗 (AITM)

| 基元名称            | 原始日志     | 命令行验证示例                                |
| :------------------ | :----------- | :-------------------------------------------- | ---------------------------------- |
| **SURICATA_MITM**   | `eve.json`   | `grep "ARP" eve.json                          | jq 'select(.event_type=="alert")'` |
| **UNSOLICITED_ARP** | `notice.log` | `grep "ARP::Unsolicited_Response" notice.log` |

---

## 4. 横向移动 (LATERAL)

| 基元名称              | 原始日志        | 命令行验证示例                                                      |
| :-------------------- | :-------------- | :------------------------------------------------------------------ | ------------------------ | ------------------- | --------------- |
| **NEW_INTERNAL_CONN** | `conn.log`      | `jq -r 'select(.id.resp_p==3389)                                    | [.id.orig_h, .id.resp_h] | @tsv' conn.log`     |
| **SMB_LARGE_FLOW**    | `conn.log`      | `jq 'select(.id.resp_p==445 and .orig_bytes > 104857600)' conn.log` |
| **DCE_RPC_PIPE**      | `dce_rpc.log`   | `grep -E "svcctl                                                    | samr                     | winreg" dce_rpc.log | jq .endpoint`   |
| **ADMIN_SHARE**       | `smb_files.log` | `grep -E "ADMIN\\$                                                  | C\\$                     | D\\$" smb_files.log | jq .share_name` |

---

## 5. 命令与控制 (C2) - 核心重点

| 基元名称              | 原始日志               | 命令行验证示例                                                           |
| :-------------------- | :--------------------- | :----------------------------------------------------------------------- | ------------------------------------------- | ---------------- | --------- | --------------------- |
| **DOH_TRAFFIC**       | `conn.log`             | `grep -E "1.1.1.1                                                        | 8.8.8.8" conn.log                           | jq .id.resp_p`   |
| **SNI_HOST_MISMATCH** | `ssl.log` / `http.log` | `grep "UID" ssl.log \| jq .server_name; grep "UID" http.log \| jq .host` |
| **DNS_LONG_QUERY**    | `dns.log`              | `jq -r 'select(.query                                                    | length > 50)                                | .query' dns.log` |
| **RARE_JA3_HASH**     | `ssl.log`              | `jq -r '.ja3' ssl.log                                                    | sort                                        | uniq -c          | sort -n   | head` (检查低频 hash) |
| **SELF_SIGNED_CERT**  | `ssl.log`              | `grep -i "self signed" ssl.log                                           | jq .subject`                                |
| **DNS_DGA_DETECT**    | `dns.log`              | `grep "NXDOMAIN" dns.log                                                 | wc -l` (结合源 IP 统计占比)                 |
| **ICMP_TUNNEL**       | `conn.log`             | `jq 'select(.proto=="icmp" and .orig_bytes > 1000)' conn.log`            |
| **C2_DEST_REUSE**     | `conn.log`             | `jq -r '.id.resp_h' conn.log                                             | sort                                        | uniq -c          | sort -nr` |
| **FIXED_SIZE_FLOW**   | `conn.log`             | `grep "DST_IP" conn.log                                                  | jq -r '.orig_bytes'` (观察数值是否几乎一致) |
| **OFF_HOURS_DATA**    | `conn.log`             | `jq 'select(.orig_bytes > 100000000)                                     | .ts' conn.log` (解析时间戳检查是否在凌晨)   |

---

## 6. 影响与生存 (IMPACT)

| 基元名称             | 原始日志   | 命令行验证示例                              |
| :------------------- | :--------- | :------------------------------------------ | --------------------------------- | ---------------- | -------- |
| **SYN_FLOOD**        | `conn.log` | `jq -c 'select(.history=="S")               | .id.resp_p' conn.log              | sort             | uniq -c` |
| **UDP_PPS_STORM**    | `conn.log` | `jq 'select(.proto=="udp")                  | .orig_pkts / .duration' conn.log` |
| **MINING_HEARTBEAT** | `conn.log` | `jq 'select(.orig_bytes / .orig_pkts < 100) | .id.resp_h' conn.log`             |
| **UNUSUAL_HTTP**     | `http.log` | `grep -E "PUT                               | DELETE                            | TRACE" http.log` |
