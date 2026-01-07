import pandas as pd
import numpy as np
import re
import json
import ipaddress
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import timedelta


def is_private(ip_str):
    # 检验是否为私有IP (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private
    except ValueError:
        if ip_str.startswith('10.') or ip_str.startswith('192.168.') or ip_str.startswith('172.'):
            return True
        return False


class PrimitiveExtractor:
    # 规则与方法的映射 (用于按需提取以降低开销)
    # 格式: "基元名称": (处理函数名, [需要的日志文件名1, NeededLog2, ...])
    RULE_MAP = {
        "ZEEK_SCAN_INFERENCE": ("_rule_zeek_scan_inference", ["scan", "conn"]),
        "SHORT_FAIL_BURST": ("_rule_short_fail_burst", ["conn"]),
        "SCANNER_FINGERPRINT": ("_rule_scanner_fingerprint", ["http", "ssl"]),
        "SURICATA_EXPLOIT_ALERT": ("_rule_suricata_exploit_alert", ["suricata"]),
        "HIGH_ERROR_RATE": ("_rule_high_error_rate", ["http"]),
        "SENSITIVE_URI_HIT": ("_rule_sensitive_uri_hit", ["http"]),
        "HTTP_CRAWLER_BEHAVIOR": ("_rule_http_crawler_behavior", ["http"]),
        "SUSPICIOUS_SMTP_LINK": ("_rule_suspicious_smtp_link", ["smtp", "suricata"]),
        "HTTP_REDIRECT_CHAIN": ("_rule_http_redirect_chain", ["http"]),
        "MALWARE_STRING_SURICATA": ("_rule_malware_string_suricata", ["suricata"]),
        "FILE_DOWNLOAD_EXECUTABLE": ("_rule_file_download_executable", ["http", "files"]),
        "MIME_TYPE_MISMATCH": ("_rule_mime_type_mismatch", ["http"]),
        "RDP_COOKIE_COUNT": ("_rule_rdp_cookie_count", ["rdp"]),
        "SSH_GUESSING_INFERENCE": ("_rule_ssh_guessing_inference", ["ssh"]),
        "HTTP_BRUTE_FORCE": ("_rule_http_brute_force", ["http"]),
        "GENERIC_SERVICE_GUESS": ("_rule_generic_service_guess", ["conn"]),
        "SURICATA_MITM_ALERT": ("_rule_suricata_mitm_alert", ["suricata"]),
        "UNSOLICITED_RESPONSE_FLOOD": ("_rule_unsolicited_response_flood", ["conn", "notice"]),
        "SMB_OUTBOUND_ANOMALY": ("_rule_smb_outbound_anomaly", ["conn"]),
        "SMB_LARGE_FLOW": ("_rule_smb_large_flow", ["conn"]),
        "NEW_INTERNAL_CONNECTION": ("_rule_new_internal_connection", ["conn"]),
        "DCE_RPC_SENSITIVE_PIPE": ("_rule_dce_rpc_sensitive_pipe", ["dce_rpc"]),
        "NEW_INTERNAL_AdminShare": ("_rule_new_internal_admin_share", ["smb_files"]),
        "CONSISTENT_OUTBOUND_FLOW": ("_rule_consistent_outbound_flow", ["conn"]),
        "BEACONING_PERIODIC": ("_rule_beaconing_periodic", ["conn"]),
        "HIGH_ENTROPY_NON_IMAGE": ("_rule_high_entropy_non_image", ["http"]),
        "SNI_HOST_MISMATCH": ("_rule_sni_host_mismatch", ["ssl", "http"]),
        "DNS_LONG_HIGH_ENTROPY": ("_rule_dns_long_high_entropy", ["dns"]),
        "DOH_TRAFFIC_SHAPE": ("_rule_doh_traffic_shape", ["conn", "ssl"]),
        "NON_STD_PORT_TRAFFIC": ("_rule_non_std_port_traffic", ["conn"]),
        "RARE_JA3_HASH": ("_rule_rare_ja3_hash", ["ssl"]),
        "SELF_SIGNED_CERT": ("_rule_self_signed_cert", ["ssl"]),
        "DNS_NXDOMAIN_HIGH_RATE": ("_rule_dns_nxdomain_high_rate", ["dns"]),
        "DNS_AMP_RESPONSE": ("_rule_dns_amp_response", ["dns"]),
        "ICMP_LARGE_PAYLOAD": ("_rule_icmp_tunnel", ["conn"]),
        "C2_DESTINATION_REUSE": ("_rule_c2_destination_reuse", ["conn"]),
        "C2_BYTE_SPIKE": ("_rule_c2_byte_spike", ["conn"]),
        "FIXED_SIZE_UPLOAD_SEQ": ("_rule_fixed_size_upload_seq", ["conn"]),
        "OFF_HOURS_LARGE_UPLOAD": ("_rule_off_hours_large_upload", ["conn"]),
        "TCP_SYN_NO_ACK": ("_rule_tcp_syn_no_ack", ["conn"]),
        "ZEEK_NOTICE_SYNFLOOD": ("_rule_zeek_notice_synflood", ["notice"]),
        "UDP_PACKET_STORM": ("_rule_udp_packet_storm", ["conn"]),
        "SURICATA_UDP_FLOOD": ("_rule_suricata_udp_flood", ["suricata"]),
        "SURICATA_MINING_ALERT": ("_rule_suricata_mining_alert", ["suricata"]),
        "CONSTANT_SMALL_PACKETS": ("_rule_constant_small_packets", ["conn"]),
        "HTTP_UNUSUAL_METHOD": ("_rule_http_unusual_method", ["http"]),
    }

    # 攻击阶段与对应基元的映射
    STAGE_MAP = {
        "RECON": ["ZEEK_SCAN_INFERENCE", "SHORT_FAIL_BURST", "SCANNER_FINGERPRINT", "SURICATA_EXPLOIT_ALERT", "HIGH_ERROR_RATE", "SENSITIVE_URI_HIT", "HTTP_CRAWLER_BEHAVIOR", "SUSPICIOUS_SMTP_LINK"],
        "ACCESS": ["SURICATA_EXPLOIT_ALERT", "HIGH_ERROR_RATE", "HTTP_REDIRECT_CHAIN", "MALWARE_STRING_SURICATA", "FILE_DOWNLOAD_EXECUTABLE", "MIME_TYPE_MISMATCH", "RDP_COOKIE_COUNT", "SSH_GUESSING_INFERENCE", "HTTP_BRUTE_FORCE", "GENERIC_SERVICE_GUESS", "SMB_OUTBOUND_ANOMALY"],
        "AITM": ["SURICATA_MITM_ALERT", "UNSOLICITED_RESPONSE_FLOOD"],
        "LATERAL": ["SURICATA_EXPLOIT_ALERT", "SMB_LARGE_FLOW", "NEW_INTERNAL_CONNECTION", "DCE_RPC_SENSITIVE_PIPE", "NEW_INTERNAL_AdminShare", "RDP_COOKIE_COUNT"],
        "EVASION": ["SHORT_FAIL_BURST", "CONSISTENT_OUTBOUND_FLOW"],
        "C2": ["BEACONING_PERIODIC", "HIGH_ENTROPY_NON_IMAGE", "SNI_HOST_MISMATCH", "DNS_LONG_HIGH_ENTROPY", "DOH_TRAFFIC_SHAPE", "NON_STD_PORT_TRAFFIC", "RARE_JA3_HASH", "SELF_SIGNED_CERT", "DNS_NXDOMAIN_HIGH_RATE", "CONSISTENT_OUTBOUND_FLOW", "DNS_AMP_RESPONSE", "ICMP_LARGE_PAYLOAD", "C2_DESTINATION_REUSE", "C2_BYTE_SPIKE", "FIXED_SIZE_UPLOAD_SEQ", "OFF_HOURS_LARGE_UPLOAD"],
        "IMPACT": ["TCP_SYN_NO_ACK", "ZEEK_NOTICE_SYNFLOOD", "UDP_PACKET_STORM", "SURICATA_UDP_FLOOD", "DNS_AMP_RESPONSE", "HIGH_ERROR_RATE", "SURICATA_MINING_ALERT", "CONSTANT_SMALL_PACKETS", "HTTP_UNUSUAL_METHOD"],
    }

    @staticmethod
    def get_supported_types() -> List[str]:
        # 返回所有支持的基元类型
        return sorted(list(PrimitiveExtractor.RULE_MAP.keys()) + list(PrimitiveExtractor.STAGE_MAP.keys()))

    def __init__(self, loader):
        self.loader = loader
        self.log_dir = loader.log_dir
        self.primitives: List[Dict[str, Any]] = []

    def _add_primitive(self, p_type: str, src: str, dst: Optional[str] = None,
                       ts: Any = None, rule: str = "", source: str = "", evidence: Dict[str, Any] = None):
        # 添加基元
        self.primitives.append({
            "type": p_type,
            "src_ip": src,
            "dst_ip": dst,
            "timestamp": str(ts) if ts else None,
            "rule": rule,
            "source": source,
            "evidence": evidence or {}
        })

    def extract_all(self, filter_type: Optional[str] = None) -> List[Dict[str, Any]]:
        # 提取所有基元
        self.primitives = []
        filter_type = filter_type.upper() if filter_type else None
        active_rules = []
        needed_logs = set()

        requested_primitives = []
        if filter_type:
            if filter_type in self.STAGE_MAP:
                requested_primitives = self.STAGE_MAP[filter_type]
            else:
                requested_primitives = [
                    r for r in self.RULE_MAP.keys() if filter_type in r]
        else:
            requested_primitives = list(self.RULE_MAP.keys())

        for r_name in requested_primitives:
            if r_name in self.RULE_MAP:
                func_name, logs = self.RULE_MAP[r_name]
                active_rules.append((r_name, func_name, logs))
                needed_logs.update(logs)

        loaded_data = {}
        for log in needed_logs:
            if log == "suricata":
                loaded_data[log] = self.loader.load_suricata_alerts()
            else:
                loaded_data[log] = self.loader.load_zeek_log(log)

        for r_type, func_name, logs in active_rules:
            args = [loaded_data[log_name] for log_name in logs]
            func = getattr(self, func_name)
            func(*args)

        return self.primitives

    # --- 规则实现 ---

    def _rule_zeek_scan_inference(self, scan_df, conn_df):
        if not scan_df.empty:
            # 检查 zeek scan.log 是否有记录
            for _, row in scan_df.iterrows():
                # 遍历日志，记录 zeek_scan_inference 基元
                # row.get('id_orig_h') 为源 IP，row.get('ts') 为时间戳，row.get('uid') 为 zeek 的唯一 ID
                self._add_primitive("ZEEK_SCAN_INFERENCE", row.get('id_orig_h'), ts=row.get('ts'),
                                    rule="scan.log detection hit", source=f"{self.log_dir}/scan.log",
                                    evidence={"id": row.get('uid')})
        elif not conn_df.empty:
            # 如果没有 scan.log 记录
            # 聚合 conn.log 手动分析，若单一源 IP 在 60s 内连接超过 20 个不同 IP 或 端口，判定为扫描
            if 'ts' not in conn_df.columns:
                return
            temp_df = conn_df.set_index('ts')  # 将时间戳设置为索引
            for src_ip, group in temp_df.groupby('id_orig_h'):
                # 按源 IP 分组，观察每一个 IP
                for ts, window in group.resample('60s'):
                    # 将该 IP 的记录按照 60s 切分为窗口
                    count = window['id_resp_h'].nunique() + window['id_resp_p'].nunique(
                    ) if 'id_resp_h' in window.columns else 0  # 统计窗口内连接的不同目标 IP 和端口数量
                    if count > 20:
                        self._add_primitive("ZEEK_SCAN_INFERENCE", src_ip, ts=ts,
                                            rule="conn.log: >20 unique targets within 60s",
                                            source=f"{self.log_dir}/conn.log",
                                            evidence={"unique_targets": count})

    def _rule_short_fail_burst(self, conn_df):
        if conn_df.empty or 'proto' not in conn_df.columns:
            return
        failed = conn_df[(conn_df['proto'] == 'tcp') & (
            conn_df['history'].isin(['S', 'Sr'])) & (conn_df.get('duration', 0) < 1.0)]
        # 定义短时间失败：TCP协议 & 特定的连接状态（SYN/SYN-ACK）& 连接时长小于1秒
        # 按源 IP 分组
        for src_ip, group in failed.set_index('ts').groupby('id_orig_h'):
            # 按 60s 切分窗口
            for ts, count in group.resample('60s')['id_resp_h'].count().items():
                if count > 20:  # 统计窗口内失败次数
                    self._add_primitive("SHORT_FAIL_BURST", src_ip, ts=ts,
                                        rule="conn.log: >20 TCP short failures within 60s",
                                        source=f"{self.log_dir}/conn.log",
                                        evidence={"fail_count": int(count)})
    # 恶意域名黑名单 (威胁情报示例)
    THREAT_INTEL_DOMAINS = {
        "malicious-site.com",
        "phishing-portal.net",
        "update-service.cc",
        "secure-login-verify.org"
    }

    def _rule_scanner_fingerprint(self, http_df, ssl_df):
        # 定义已知扫描器的 User-Agent 关键词
        scanners = ["Nmap", "Masscan", "ZMap", "Nessus", "OpenVAS", "Sqlmap"]

        # 定义已知扫描器或自动化工具的 JA3 指纹黑名单
        # 哈希值是示例，实际中维护一个动态更新的库
        known_scanner_ja3 = {
            "6734f374316331ad3006f359d1ad6447": "Nmap (Standard)",
            "bb1f6764ee3296c096c466487959080b": "Nmap (Aggressive)",
            "de350849203685324328394467ec6a11": "Go-http-client (Common in scanners)",
            "7c1266205cf525492193b2169661501c": "Sqlmap / Python Requests",
        }

        if not http_df.empty and 'user_agent' in http_df.columns:
            ua_pattern = r'(?:' + '|'.join(scanners) + ')'
            match_http = http_df[http_df['user_agent'].str.contains(
                ua_pattern, na=False, case=False)]  # 正则匹配，查找 http.log，匹配 User-Agent 字段

            for _, row in match_http.iterrows():
                self._add_primitive("SCANNER_FINGERPRINT", row['id_orig_h'], ts=row['ts'],
                                    rule="http.log: scanner user-agent detected",
                                    source=f"{self.log_dir}/http.log",
                                    evidence={"ua": row['user_agent']})

        if not ssl_df.empty and 'ja3' in ssl_df.columns:
            # 过滤出匹配已知黑名单的记录
            match_ssl = ssl_df[ssl_df['ja3'].isin(known_scanner_ja3.keys())]

            for _, row in match_ssl.iterrows():
                scanner_name = known_scanner_ja3.get(
                    row['ja3'], "Unknown Scanner")
                self._add_primitive("SCANNER_FINGERPRINT", row['id_orig_h'], ts=row['ts'],
                                    rule=f"ssl.log: scanner ja3 fingerprint detected ({scanner_name})",
                                    source=f"{self.log_dir}/ssl.log",
                                    evidence={
                                        "ja3": row['ja3'],
                                        # 记录 SNI 增加证据链
                                        "server_name": row.get('server_name', 'unknown')
                })

    def _rule_suricata_exploit_alert(self, suricata_df):
        if suricata_df.empty:
            return
        for _, row in suricata_df.iterrows():
            # 读取 suricata 日志 eve.json 的信息
            alert = row.get('alert', {})
            if "Exploit" in alert.get('category', '') or "Attempted" in alert.get('category', ''):
                # 筛选 Exploit 和 Attempted 告警
                # 同时记录攻击者和受害者 ip
                self._add_primitive("SURICATA_EXPLOIT_ALERT", row.get('src_ip'), row.get('dest_ip'), ts=row.get('timestamp'),
                                    rule=f"eve.json: {alert.get('signature')}", source=f"{self.log_dir}/eve.json",
                                    evidence=alert)

    def _rule_high_error_rate(self, http_df):
        # 应用层 http 分析
        if http_df.empty or 'status_code' not in http_df.columns:
            return
        for src_ip, group in http_df.set_index('ts').groupby('id_orig_h'):
            # 时间戳为索引，按源 IP 分组
            for ts, window in group.resample('60s'):
                # 60s 滑动窗口切分
                total = len(window)
                errors = (window['status_code'] >= 400).sum()
                # 统计窗口内错误代码为 4xx 和 5xx 的比例
                if total > 10 and errors / total > 0.7:
                    self._add_primitive("HIGH_ERROR_RATE", src_ip, ts=ts,
                                        rule="http.log: Error rate > 70% within 60s",
                                        source=f"{self.log_dir}/http.log",
                                        evidence={"total": total, "errors": int(errors)})

    def _rule_sensitive_uri_hit(self, http_df):
        if http_df.empty or 'uri' not in http_df.columns:
            return
        # 管理后台/安装包/敏感文件/版本控制
        pattern = r"/(?:admin|config|setup|phpmyadmin|git|env|passwd|shadow)"
        match = http_df[http_df['uri'].str.contains(
            pattern, na=False, case=False)]
        for _, row in match.iterrows():
            # 逐条触发
            self._add_primitive("SENSITIVE_URI_HIT", row['id_orig_h'], ts=row['ts'],
                                rule="http.log: Access to sensitive URI", source=f"{self.log_dir}/http.log",
                                evidence={"uri": row['uri']})

    def _rule_http_crawler_behavior(self, http_df):
        if http_df.empty:
            return
        for src_ip, group in http_df.set_index('ts').groupby('id_orig_h'):
            # 时间窗口聚合，高频采样 10s，按源 IP 分组
            for ts, window in group.resample('10s'):
                if len(window) > 30:
                    self._add_primitive("HTTP_CRAWLER_BEHAVIOR", src_ip, ts=ts,
                                        rule="http.log: High frequency GET requests within 10s",
                                        source=f"{self.log_dir}/http.log",
                                        evidence={"req_count": len(window)})

    def _rule_suspicious_smtp_link(self, smtp_df, suricata_df):
        # 检查 Zeek smtp.log 中的恶意链接 (需配合 SMTPURL 脚本)
        if not smtp_df.empty:
            # 尝试从 urls 或 link 字段提取域名进行匹配
            for _, row in smtp_df.iterrows():
                found_malicious = []
                # 检查几个可能的字段名
                for field in ['urls', 'link', 'url']:
                    val = row.get(field)
                    if not val:
                        continue

                    # 处理列表或字符串
                    urls = val if isinstance(val, list) else [val]
                    for url in urls:
                        try:
                            # 提取域名：简单正则提取
                            domain_match = re.search(
                                r'https?://([^/:\s]+)', str(url))
                            if domain_match:
                                domain = domain_match.group(1).lower()
                                if domain in self.THREAT_INTEL_DOMAINS:
                                    found_malicious.append(domain)
                        except Exception:
                            continue

                if found_malicious:
                    self._add_primitive("SUSPICIOUS_SMTP_LINK", row.get('id_orig_h', 'Unknown'), ts=row['ts'],
                                        rule=f"smtp.log: Malicious domain(s) detected: {', '.join(found_malicious)}",
                                        source=f"{self.log_dir}/smtp.log",
                                        evidence={"malicious_domains": found_malicious, "subject": row.get('subject')})

        # 检查 Suricata 告警是否包含 Phishing 或 Malicious Link
        if not suricata_df.empty:
            for _, row in suricata_df.iterrows():
                alert = row.get('alert', {})
                sig = alert.get('signature', '')
                if "Phishing" in sig or "Malicious Link" in sig:
                    self._add_primitive("SUSPICIOUS_SMTP_LINK", row.get('src_ip'), row.get('dest_ip'), ts=row.get('timestamp'),
                                        rule=f"eve.json: Suricata {sig}",
                                        source=f"{self.log_dir}/eve.json",
                                        evidence=alert)

    def _rule_http_redirect_chain(self, http_df):
        if http_df.empty or 'status_code' not in http_df.columns:
            return
        redirects = http_df[http_df['status_code'].astype(
            str).str.startswith('3', na=False)]  # 筛选重定向
        for _, row in redirects.iterrows():
            self._add_primitive("HTTP_REDIRECT_CHAIN", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="http.log: HTTP Redirect chain detected",
                                source=f"{self.log_dir}/http.log",
                                evidence={"status": row['status_code'], "uri": row.get('uri')})

    def _rule_malware_string_suricata(self, suricata_df):
        if suricata_df.empty:
            return
        for _, row in suricata_df.iterrows():
            alert = row.get('alert', {})
            # 分析 Trojan 和 Malware
            if "Malware" in alert.get('category', '') or "Trojan" in alert.get('category', ''):
                self._add_primitive("MALWARE_STRING_SURICATA", row.get('src_ip'), ts=row.get('timestamp'),
                                    rule=f"eve.json: Malware signature hit: {alert.get('signature')}",
                                    source=f"{self.log_dir}/eve.json",
                                    evidence=alert)

    def _rule_file_download_executable(self, http_df, files_df):
        exec_exts = ['.exe', '.dll', '.sh', '.py', '.msi', '.bat']  # 可执行文件扩展名
        if not http_df.empty and 'uri' in http_df.columns:
            match = http_df[http_df['uri'].str.lower(
            ).str.endswith(tuple(exec_exts), na=False)]
            for _, row in match.iterrows():
                self._add_primitive("FILE_DOWNLOAD_EXECUTABLE", row['id_orig_h'], ts=row['ts'],
                                    rule="http.log: Executable file download detected",
                                    source=f"{self.log_dir}/http.log",
                                    evidence={"uri": row['uri']})

    def _rule_mime_type_mismatch(self, http_df):
        if http_df.empty or 'resp_mime_types' not in http_df.columns:
            return
        # 检查文件扩展名是否为 .jpg，但 MIME 类型不为 image
        match = http_df[http_df['uri'].str.lower().str.endswith('.jpg', na=False) & (
            ~http_df['resp_mime_types'].astype(str).str.contains('image', na=False))]
        for _, row in match.iterrows():
            self._add_primitive("MIME_TYPE_MISMATCH", row['id_orig_h'], ts=row['ts'],
                                rule="http.log: MIME type does not match file extension",
                                source=f"{self.log_dir}/http.log",
                                evidence={"uri": row['uri'], "mime": row['resp_mime_types']})

    def _rule_rdp_cookie_count(self, rdp_df):
        # RDP 协议，针对暴力破解
        if rdp_df.empty or 'cookie' not in rdp_df.columns:
            return
        for src_ip, group in rdp_df.groupby('id_orig_h'):  # 按源 IP 分组
            for ts, window in group.resample("5min", on='ts'):  # 5 分钟为一个
                cookies = window['cookie'].nunique()  # 统计唯一 cookie 数
                if cookies > 5:
                    self._add_primitive("RDP_COOKIE_COUNT", src_ip, ts=ts,
                                        rule="rdp.log: High number of unique cookies (brute-force)",
                                        source=f"{self.log_dir}/rdp.log",
                                        evidence={"unique_cookies": cookies})

    def _rule_ssh_guessing_inference(self, ssh_df):
        if ssh_df.empty or 'auth_success' not in ssh_df.columns:
            return
        # 以 ts 为索引，按源 IP 分组
        for src_ip, group in ssh_df.set_index('ts').groupby('id_orig_h'):
            for ts, window in group.resample('60s'):  # 划分 60s 的窗口
                failed = (window['auth_success'] == False).sum()  # 统计失败次数
                if failed > 10:
                    self._add_primitive("SSH_GUESSING_INFERENCE", src_ip, ts=ts,
                                        rule="ssh.log: >10 failed auth within 60s",
                                        source=f"{self.log_dir}/ssh.log",
                                        evidence={"failed_count": int(failed)})

    def _rule_http_brute_force(self, http_df):
        if http_df.empty or 'method' not in http_df.columns:
            return
        logins = http_df[http_df['method'] == 'POST']  # POST 请求
        for src_ip, group in logins.set_index('ts').groupby('id_orig_h'):
            for ts, window in group.resample('60s'):
                if len(window) > 15:  # 15 次以上
                    self._add_primitive("HTTP_BRUTE_FORCE", src_ip, ts=ts,
                                        rule="http.log: High frequency POST requests (potential brute-force)",
                                        source=f"{self.log_dir}/http.log",
                                        evidence={"attempts": len(window)})

    def _rule_generic_service_guess(self, conn_df):
        if conn_df.empty:
            return
        match = conn_df[(conn_df.get('orig_bytes', 0) < 100) &
                        # 发送和接受传输字节数均小于 100B 的请求
                        (conn_df.get('resp_bytes', 0) < 100)]
        for src_ip, group in match.set_index('ts').groupby('id_orig_h'):
            for ts, count in group.resample('60s')['id_resp_h'].count().items():
                if count > 50:
                    self._add_primitive("GENERIC_SERVICE_GUESS", src_ip, ts=ts,
                                        rule="conn.log: Connection flood with small payloads",
                                        source=f"{self.log_dir}/conn.log",
                                        evidence={"count": int(count)})

    def _rule_suricata_mitm_alert(self, suricata_df):
        if suricata_df.empty:
            return
        match = suricata_df[suricata_df['alert'].apply(lambda x: any(
            # 在 alert 字段中筛选 mitm、arp、dhcp、spoof、poison 等关键词
            k in str(x).lower() for k in ['mitm', 'arp', 'dhcp', 'spoof', 'poison']))]
        for _, row in match.iterrows():
            # 生成 Suricata 命中的具体签名
            self._add_primitive("SURICATA_MITM_ALERT", row.get('src_ip'), ts=row.get('timestamp'),
                                rule=f"eve.json: MitM/Arp Spoofing alert: {row['alert'].get('signature')}",
                                source=f"{self.log_dir}/eve.json",
                                evidence=row['alert'])

    def _rule_unsolicited_response_flood(self, conn_df, notice_df):
        if not notice_df.empty:
            match = notice_df[notice_df.get(
                'note', '') == 'ARP::Unsolicited_Response']
            # Unsolicated Response: A 没问谁是网关，B 出来回答“我是网关”，A 以为 B 是网关。这种方式通常被黑客用于强制刷新其他主机的 ARP 缓存表
            for _, row in match.iterrows():
                self._add_primitive("UNSOLICITED_RESPONSE_FLOOD", row.get('id_orig_h'), ts=row['ts'],
                                    rule="notice.log: Unsolicited ARP response detected",
                                    source=f"{self.log_dir}/notice.log",
                                    evidence={"msg": row.get('msg')})

    def _rule_smb_outbound_anomaly(self, conn_df):
        # SMB协议：文件共享协议，端口 445 用于文件共享，端口 139 用于 NetBIOS
        if conn_df.empty:
            return
        smb = conn_df[conn_df['id_resp_p'].isin([445, 139])]  # 锁定 SMB 协议端口
        for _, row in smb.iterrows():
            if not is_private(row.get('id_resp_h')):  # 检查目标 IP 是否为私有 IP
                self._add_primitive("SMB_OUTBOUND_ANOMALY", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                    rule="conn.log: SMB connection to public IP address",
                                    source=f"{self.log_dir}/conn.log",
                                    evidence={"dest_h": row['id_resp_h']})

    def _rule_smb_large_flow(self, conn_df):
        if conn_df.empty or 'orig_bytes' not in conn_df.columns:
            return
        smb = conn_df[conn_df['id_resp_p'].isin([445, 139])]  # 锁定 SMB 协议端口
        match = smb[smb['orig_bytes'] > 100 * 1024 * 1024]  # 100MB
        for _, row in match.iterrows():
            self._add_primitive("SMB_LARGE_FLOW", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="conn.log: Large SMB file transfer (>100MB)",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"bytes": row['orig_bytes']})

    def _rule_new_internal_connection(self, conn_df):
        if conn_df.empty:
            return
        internal = conn_df[conn_df['id_orig_h'].apply(
            # 筛选出源 IP 和目标 IP 都是私有 IP 的连接
            is_private) & conn_df['id_resp_h'].apply(is_private)]
        lateral_ports = [3389, 5985, 5986, 22, 445]
        """
            3389: RDP
            5985: WinRM
            5986: WinRM over HTTPS
            22: SSH
            445: SMB
        """
        match = internal[internal['id_resp_p'].isin(lateral_ports)]
        for _, row in match.iterrows():
            self._add_primitive("NEW_INTERNAL_CONNECTION", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="conn.log: Internal connection to lateral port (RDP/SSH/WinRM/SMB)",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"port": row['id_resp_p']})

    def _rule_dce_rpc_sensitive_pipe(self, dce_rpc_df):
        if dce_rpc_df.empty or 'endpoint' not in dce_rpc_df.columns:
            return
        pipes = ["svcctl", "atsvc", "samr", "lsarpc", "winreg"]
        """
            svcctl(Service Control Manager): 用于远程创建、启动或删除服务
            atsvc(Scheduled Tasks): 用于远程管理计划任务
            samr(Security Account Manager): 用于远程管理用户账户，查询用户名、修改密码
            lsarpc(Local Security Authority): 用于远程管理本地安全策略
            winreg(Win32 Registry): 用于远程访问 Windows 注册表
        """
        match = dce_rpc_df[dce_rpc_df['endpoint'].str.contains(
            r'(?:' + '|'.join(pipes) + ')', na=False, case=False)]
        for _, row in match.iterrows():
            self._add_primitive("DCE_RPC_SENSITIVE_PIPE", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="dce_rpc.log: Access to sensitive RPC pipe",
                                source=f"{self.log_dir}/dce_rpc.log",
                                evidence={"pipe": row['endpoint']})

    def _rule_new_internal_admin_share(self, smb_files_df):
        if smb_files_df.empty or 'share_name' not in smb_files_df.columns:
            return
        shares = ["ADMIN$", "C$", "D$"]
        """
            ADMIN$: 管理共享文件夹
            C$: C 盘
            D$: D 盘
        """
        match = smb_files_df[smb_files_df['share_name'].str.upper().isin(
            shares)]
        for _, row in match.iterrows():
            self._add_primitive("NEW_INTERNAL_AdminShare", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="smb_files.log: Access to administrative share",
                                source=f"{self.log_dir}/smb_files.log",
                                evidence={"share": row['share_name']})

    def _rule_consistent_outbound_flow(self, conn_df):
        if conn_df.empty:
            return
        # 持续时间超过 1 小时，且出站流量超过 10MB
        match = conn_df[(conn_df.get('duration', 0) > 3600) & (
            conn_df.get('orig_bytes', 0) > 10 * 1024 * 1024)]
        for _, row in match.iterrows():
            self._add_primitive("CONSISTENT_OUTBOUND_FLOW", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="conn.log: Persistent high-volume outbound flow",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"duration": row['duration'], "bytes": row['orig_bytes']})

    def _rule_beaconing_periodic(self, conn_df):
        if conn_df.empty:
            return
        # 简单的间隔检查跳过，仅标记重复的小流量
        for (src, dst), group in conn_df.groupby(['id_orig_h', 'id_resp_h']):
            # IP 对连接次数超过 50 次
            if len(group) > 50:
                self._add_primitive("BEACONING_PERIODIC", src, dst, ts=group.iloc[0]['ts'],
                                    rule="conn.log: Periodic beaconing detected (High flow count)",
                                    source=f"{self.log_dir}/conn.log",
                                    evidence={"flow_count": len(group)})

    def _rule_high_entropy_non_image(self, http_df):
        if http_df.empty or 'resp_mime_types' not in http_df.columns:
            return
        match = http_df[(~http_df['resp_mime_types'].astype(str).str.contains(
            # 过滤高熵的图片，筛选大体积的二进制流
            'image', na=False)) & (http_df.get('resp_bytes', 0) > 1000000)]
        # 可能是加密的 C2 负载 / HTTP 中的木马 / 加密的数据隧道
        for _, row in match.iterrows():
            self._add_primitive("HIGH_ENTROPY_NON_IMAGE", row['id_orig_h'], ts=row['ts'],
                                rule="http.log: High volume binary download (potential encrypted C2)",
                                source=f"{self.log_dir}/http.log",
                                evidence={"bytes": row.get('resp_bytes'), "mime": row.get('resp_mime_types')})

    def _rule_sni_host_mismatch(self, ssl_df, http_df):
        if ssl_df.empty or http_df.empty:
            return
        if 'uid' not in ssl_df.columns or 'uid' not in http_df.columns:
            return
        if 'server_name' not in ssl_df.columns or 'host' not in http_df.columns:
            return
        # 通过 uid 关联 SSL 和 HTTP 日志
        merged = pd.merge(ssl_df[['uid', 'server_name', 'ts', 'id_orig_h', 'id_resp_h']],
                          http_df[['uid', 'host']], on='uid')
        for _, row in merged.iterrows():
            sni = str(row['server_name']) if not pd.isna(
                row['server_name']) else ""
            host = str(row['host']) if not pd.isna(row['host']) else ""
            # 判定: SNI 与 Host 不相等且不属于包含关系
            if sni and host and sni != host and sni not in host and host not in sni:
                self._add_primitive("SNI_HOST_MISMATCH", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                    rule="SNI and HTTP Host mismatch (Domain Fronting indication)",
                                    source=f"{self.log_dir}/ssl.log & http.log",
                                    evidence={"sni": sni, "host": host})

    def _rule_dns_long_high_entropy(self, dns_df):
        if dns_df.empty or 'query' not in dns_df.columns:
            return
        match = dns_df[dns_df['query'].str.len() > 50]  # DNS 查询长度 > 50
        for _, row in match.iterrows():
            self._add_primitive("DNS_LONG_HIGH_ENTROPY", row['id_orig_h'], ts=row['ts'],
                                rule="dns.log: Abnormally long DNS query (potential tunnel)",
                                source=f"{self.log_dir}/dns.log",
                                evidence={"query": row['query']})

    def _rule_doh_traffic_shape(self, conn_df, ssl_df):
        doh_ips = ["1.1.1.1", "8.8.8.8", "9.9.9.9",
                   "1.0.0.1", "8.8.4.4"]  # 公共 DNS IP地址
        match = conn_df[conn_df['id_resp_h'].isin(
            doh_ips) & (conn_df['id_resp_p'] == 443)]
        for _, row in match.iterrows():
            self._add_primitive("DOH_TRAFFIC_SHAPE", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="conn.log: Connection to known DoH provider",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"resp_h": row['id_resp_h'], "port": row['id_resp_p']})

    def _rule_non_std_port_traffic(self, conn_df):
        # 非标准端口流量
        if conn_df.empty or 'service' not in conn_df.columns:
            return
        match = conn_df[(conn_df['service'] == 'http') & (
            # zeek 识别协议为 HTTP，同时这些服务不运行在标准 HTTP 端口上
            ~conn_df['id_resp_p'].isin([80, 443, 8080]))]
        for _, row in match.iterrows():
            self._add_primitive("NON_STD_PORT_TRAFFIC", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="conn.log: HTTP service on non-standard port",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"port": row['id_resp_p']})

    def _rule_rare_ja3_hash(self, ssl_df):
        if ssl_df.empty or 'ja3' not in ssl_df.columns:
            return
        counts = ssl_df['ja3'].value_counts()
        rare = counts[counts <= 2].index
        match = ssl_df[ssl_df['ja3'].isin(rare)]
        for _, row in match.iterrows():
            self._add_primitive("RARE_JA3_HASH", row['id_orig_h'], ts=row['ts'],
                                rule="ssl.log: Rare JA3 fingerprint",
                                source=f"{self.log_dir}/ssl.log",
                                evidence={"ja3": row['ja3']})

    def _rule_self_signed_cert(self, ssl_df):
        if ssl_df.empty or 'validation_status' not in ssl_df.columns:
            return
        match = ssl_df[ssl_df['validation_status'].str.contains(
            'self signed', na=False, case=False)]
        for _, row in match.iterrows():
            self._add_primitive("SELF_SIGNED_CERT", row['id_orig_h'], ts=row['ts'],
                                rule="ssl.log: Self-signed certificate detected",
                                source=f"{self.log_dir}/ssl.log",
                                evidence={"subject": row.get('subject'), "issuer": row.get('issuer')})

    def _rule_dns_nxdomain_high_rate(self, dns_df):
        if dns_df.empty or 'rcode_name' not in dns_df.columns:
            return
        for src_ip, group in dns_df.set_index('ts').groupby('id_orig_h'):
            for ts, window in group.resample('60s'):
                total = len(window)
                nx = (window['rcode_name'] == 'NXDOMAIN').sum()
                if total > 20 and nx / total > 0.8:
                    self._add_primitive("DNS_NXDOMAIN_HIGH_RATE", src_ip, ts=ts,
                                        rule="dns.log: High NXDOMAIN rate (potential DGA)",
                                        source=f"{self.log_dir}/dns.log",
                                        evidence={"nx_count": int(nx), "total": total})

    def _rule_dns_amp_response(self, dns_df):
        if dns_df.empty or 'resp_bytes' not in dns_df.columns:
            return
        # Large DNS response > 512 bytes
        match = dns_df[dns_df['resp_bytes'] > 512]
        for _, row in match.iterrows():
            self._add_primitive("DNS_AMP_RESPONSE", row['id_orig_h'], ts=row['ts'],
                                rule="dns.log: Large DNS response (potential amplification)",
                                source=f"{self.log_dir}/dns.log",
                                evidence={"size": row['resp_bytes']})

    def _rule_icmp_tunnel(self, conn_df):
        if conn_df.empty:
            return
        # ICMP orig_bytes > 1000
        match = conn_df[(conn_df['proto'] == 'icmp') & (
            conn_df.get('orig_bytes', 0) > 1000)]
        for _, row in match.iterrows():
            self._add_primitive("ICMP_LARGE_PAYLOAD", row['id_orig_h'], ts=row['ts'],
                                rule="conn.log: Large ICMP payload (potential tunnel)",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"bytes": row['orig_bytes']})

    def _rule_c2_destination_reuse(self, conn_df):
        if conn_df.empty:
            return
        stats = conn_df.groupby('id_resp_h')['id_orig_h'].nunique()
        targets = stats[stats > 3].index
        match = conn_df[conn_df['id_resp_h'].isin(targets)]
        for _, row in match.iterrows():
            self._add_primitive("C2_DESTINATION_REUSE", row['id_orig_h'], row['id_resp_h'], ts=row['ts'],
                                rule="conn.log: Shared destination IP across multiple hosts",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"shared_target": row['id_resp_h']})

    def _rule_c2_byte_spike(self, conn_df):
        if conn_df.empty or 'orig_bytes' not in conn_df.columns:
            return
        match = conn_df[conn_df['orig_bytes'] > 50 * 1024 * 1024]
        for _, row in match.iterrows():
            self._add_primitive("C2_BYTE_SPIKE", row['id_orig_h'], ts=row['ts'],
                                rule="conn.log: Abrupt byte spike in flow",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"bytes": row['orig_bytes']})

    def _rule_fixed_size_upload_seq(self, conn_df):
        if conn_df.empty or 'orig_bytes' not in conn_df.columns:
            return
        for (src, dst), group in conn_df.groupby(['id_orig_h', 'id_resp_h']):
            if len(group) > 5:
                std = group['orig_bytes'].std()
                if not pd.isna(std) and std < 5.0:
                    self._add_primitive("FIXED_SIZE_UPLOAD_SEQ", src, dst, ts=group.iloc[0]['ts'],
                                        rule="conn.log: Sequence of fixed-size flows",
                                        source=f"{self.log_dir}/conn.log",
                                        evidence={"std": float(std)})

    def _rule_off_hours_large_upload(self, conn_df):
        if conn_df.empty:
            return
        for _, row in conn_df.iterrows():
            ts = row['ts']
            if (ts.hour >= 20 or ts.hour < 8 or ts.weekday() >= 5) and row.get('orig_bytes', 0) > 100 * 1024 * 1024:
                self._add_primitive("OFF_HOURS_LARGE_UPLOAD", row['id_orig_h'], ts=ts,
                                    rule="conn.log: Large upload during off-hours",
                                    source=f"{self.log_dir}/conn.log",
                                    evidence={"hour": ts.hour, "bytes": row.get('orig_bytes')})

    def _rule_tcp_syn_no_ack(self, conn_df):
        if conn_df.empty:
            return
        match = conn_df[conn_df['history'] == 'S']
        for dst_p, group in match.groupby('id_resp_p'):
            if len(group) > 100:
                self._add_primitive("TCP_SYN_NO_ACK", "Multiple", "Target", ts=group.iloc[0]['ts'],
                                    rule=f"conn.log: SYN Flood on port {dst_p}",
                                    source=f"{self.log_dir}/conn.log",
                                    evidence={"port": int(dst_p), "syn_count": len(group)})

    def _rule_zeek_notice_synflood(self, notice_df):
        if notice_df.empty:
            return
        match = notice_df[notice_df.get('note', '') == 'TCP::SYN_Flood']
        for _, row in match.iterrows():
            self._add_primitive("ZEEK_NOTICE_SYNFLOOD", row.get('id_orig_h', 'Unknown'), ts=row['ts'],
                                rule="notice.log: Zeek SYN Flood notice", source=f"{self.log_dir}/notice.log",
                                evidence={"msg": row.get('msg'), "sub": row.get('sub')})

    def _rule_udp_packet_storm(self, conn_df):
        if conn_df.empty or 'orig_pkts' not in conn_df.columns:
            return
        udp = conn_df[conn_df['proto'] == 'udp']
        match = udp[(udp.get('duration', 0) > 0) & (
            udp['orig_pkts'] / udp['duration'] > 5000)]
        for _, row in match.iterrows():
            self._add_primitive("UDP_PACKET_STORM", row['id_orig_h'], ts=row['ts'],
                                rule="conn.log: High UDP PPS storm", source=f"{self.log_dir}/conn.log",
                                evidence={"pps": row['orig_pkts'] / row['duration'], "dur": row['duration']})

    def _rule_suricata_udp_flood(self, suricata_df):
        if suricata_df.empty:
            return
        for _, row in suricata_df.iterrows():
            alert = row.get('alert', {})
            if "UDP Flood" in alert.get('signature', ''):
                self._add_primitive("SURICATA_UDP_FLOOD", row.get('src_ip'), ts=row.get('timestamp'),
                                    rule=f"eve.json: {alert.get('signature')}", source=f"{self.log_dir}/eve.json",
                                    evidence=alert)

    def _rule_suricata_mining_alert(self, suricata_df):
        if suricata_df.empty:
            return
        for _, row in suricata_df.iterrows():
            alert = row.get('alert', {})
            if "Coin Mining" in alert.get('category', ''):
                self._add_primitive("SURICATA_MINING_ALERT", row.get('src_ip'), ts=row.get('timestamp'),
                                    rule=f"eve.json: {alert.get('signature')}", source=f"{self.log_dir}/eve.json",
                                    evidence=alert)

    def _rule_constant_small_packets(self, conn_df):
        if conn_df.empty or 'orig_pkts' not in conn_df.columns:
            return
        # Simple rule for constant small packets
        match = conn_df[(conn_df.get('duration', 0) > 60) & (conn_df['orig_pkts'] > 100) & (
            conn_df['orig_bytes'] / conn_df['orig_pkts'] < 100)]
        for _, row in match.iterrows():
            self._add_primitive("CONSTANT_SMALL_PACKETS", row['id_orig_h'], ts=row['ts'],
                                rule="conn.log: Constant small packet flow (mining indicator)",
                                source=f"{self.log_dir}/conn.log",
                                evidence={"avg_size": row['orig_bytes'] / row['orig_pkts'], "pkts": row['orig_pkts']})

    def _rule_http_unusual_method(self, http_df):
        if http_df.empty or 'method' not in http_df.columns:
            return
        match = http_df[http_df['method'].isin(['PUT', 'DELETE', 'TRACE'])]
        for _, row in match.iterrows():
            self._add_primitive("HTTP_UNUSUAL_METHOD", row['id_orig_h'], ts=row['ts'],
                                rule="http.log: Unusual HTTP method detected", source=f"{self.log_dir}/http.log",
                                evidence={"method": row['method'], "uri": row.get('uri')})
