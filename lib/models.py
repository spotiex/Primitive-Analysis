import pandas as pd
import ipaddress

COLUMN_MAP = {
    "nfstream.bidirectional_duration_ms": "duration_ms",  # 会话持续时间
    "nfstream.bidirectional_packets": "total_packets",  # 会话总包数量
    "nfstream.bidirectional_bytes": "total_bytes",  # 会话总字节数
    "nfstream.src2dst_packets": "src2dst_packets",  # 源到目的包数
    "nfstream.src2dst_bytes": "src2dst_bytes",  # 源到目的字节数
    "nfstream.dst2src_packets": "dst2src_packets",  # 目的到源包数
    "nfstream.dst2src_bytes": "dst2src_bytes",  # 目的到源字节数
    "nfstream.src2dst_mean_ps": "src2dst_mean_ps",  # 源到目的平均包速率
    "nfstream.src2dst_stddev_ps": "src2dst_stddev_ps",  # 源到目的包速率标准差
    "nfstream.dst2src_mean_ps": "dst2src_mean_ps",  # 目的到源平均包速率
    "nfstream.dst2src_stddev_ps": "dst2src_stddev_ps",  # 目的到源包速率标准差
    "nfstream.bidirectional_mean_ps": "mean_ps",  # 会话平均包速率
    "nfstream.bidirectional_stddev_ps": "stddev_ps",  # 会话包速率标准差
    "nfstream.bidirectional_mean_piat_ms": "mean_piat_ms",  # 会话平均交互时间
    "nfstream.bidirectional_stddev_piat_ms": "stddev_piat_ms",  # 会话交互时间标准差
    "nfstream.bidirectional_max_piat_ms": "max_piat_ms",  # 会话最大交互时间
    "src_ip": "src_ip",  # 源IP
    "dst_ip": "dst_ip",  # 目的IP
    "src_port": "src_port",  # 源端口
    "dst_port": "dst_port",  # 目的端口
    "protocol": "protocol",  # 协议
    "zeekflowmeter.active.max": "active_max",  # 活跃时间
    "zeekflowmeter.idle.max": "idle_max",  # 空闲时间
    "nfstream.application_name": "app_name",  # 应用名称
    "nfstream.application_category": "app_category",  # 应用类别
    "nfstream.application_is_guessed": "app_is_guessed",  # 应用猜测
    "nfstream.application_confidence": "app_confidence",  # 应用置信度
    "nfstream.requested_server_name": "sni",  # SNI / 请求服务器名称
    "nfstream.user_agent": "user_agent",  # 用户代理
    "nfstream.client_fingerprint": "client_fp",  # 客户端指纹
    "nfstream.server_fingerprint": "server_fp",  # 服务端指纹
    "nfstream.splt_ps": "splt_ps",  # SPLT 包序列长度
    "nfstream.splt_direction": "splt_direction",  # SPLT 包序列方向
    "nfstream.splt_piat_ms": "splt_piat_ms",  # SPLT 包序列间隔时间
    "zeek.query": "dns_query",  # DNS 查询内容
    "zeek.qtype_name": "dns_qtype",  # DNS 查询类型
    "zeek.rcode_name": "dns_rcode",  # DNS 响应状态
    "zeek.cipher": "tls_cipher",  # TLS 加密算法
    "zeek.version": "tls_version",  # TLS 版本
    "zeek.cert_chain_fps": "cert_fps",  # 证书链指纹
    "zeek.notice": "zeek_notice",  # Zeek 告警
    "zeekflowmeter.fwd_init_window_size": "fwd_init_win",  # 前向初始窗口大小
    "zeekflowmeter.bwd_init_window_size": "bwd_init_win",  # 后向初始窗口大小
    "zeekflowmeter.fwd_header_size_tot": "fwd_header_size",  # 前向头部总大小
    "zeekflowmeter.bwd_header_size_tot": "bwd_header_size",  # 后向头部总大小
    "nfstream.bidirectional_syn_packets": "syn_pkts",  # SYN包数量
    "nfstream.bidirectional_cwr_packets": "cwr_pkts",  # CWR包数量
    "nfstream.bidirectional_ece_packets": "ece_pkts",  # ECE包数量
    "nfstream.bidirectional_urg_packets": "urg_pkts",  # URG包数量
    "nfstream.bidirectional_ack_packets": "ack_pkts",  # ACK包数量
    "nfstream.bidirectional_psh_packets": "psh_pkts",  # PSH包数量
    "nfstream.bidirectional_rst_packets": "rst_pkts",  # RST包数量
    "nfstream.bidirectional_fin_packets": "fin_pkts",  # FIN包数量
}

PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}  # 协议映射

# 攻击阶段 - 攻击技术 - 子技术 - 基元
ATTACK_MAPPING = [
    # 侦查阶段：寻找目标
    {"phase": "Reconnaissance", "technique": "ActiveScanning", "sub": "IPBlockScan",
        "primitives": ["MANY_PACKETS_SHORT_TIME", "LOW_INTERACTION", "NO_RESPONSE"]},
    {"phase": "Reconnaissance", "technique": "ActiveScanning", "sub": "PortScan", "primitives": [
        "MANY_PACKETS_SHORT_TIME", "PROTOCOL_MISMATCH", "NON_STANDARD_PORT", "NO_RESPONSE"]},
    {"phase": "Reconnaissance", "technique": "ActiveScanning", "sub": "VulnerabilityScan",
        "primitives": ["SMALL_PAYLOAD", "MANY_PACKETS_SHORT_TIME", "SIZE_ALTERNATION"]},
    {"phase": "Reconnaissance", "technique": "ActiveScanning", "sub": "WordlistScanning", "primitives": [
        "MANY_PACKETS_SHORT_TIME", "FAILED_HANDSHAKE", "MANY_RST", "VERY_SLOW_INTERACTION"]},
    {"phase": "Reconnaissance", "technique": "GatherVictimIdentity", "sub": "EmailAddressCrawling",
        "primitives": ["MANY_PACKETS_SHORT_TIME", "SMALL_PAYLOAD", "SERVER_LIKE_BEHAVIOR"]},
    {"phase": "Reconnaissance", "technique": "PhishingForInfo", "sub": "InfoHarvestingViaPhishing",
        "primitives": ["LARGE_PAYLOAD", "RESPONSE_ONLY", "ASYMMETRIC_TRAFFIC", "BYTE_SPIKE"]},
    # 初始访问：尝试进入系统
    {"phase": "Initial Access / Credential Access", "technique": "ExploitPublicFacing",
        "sub": "SQLExploitAttempt", "primitives": ["SMALL_PAYLOAD", "MANY_PACKETS_SHORT_TIME", "SIZE_ALTERNATION"]},
    {"phase": "Initial Access / Credential Access", "technique": "ExploitPublicFacing",
        "sub": "WebAppExploit", "primitives": ["SMALL_PAYLOAD", "MANY_PACKETS_SHORT_TIME", "PROTOCOL_MISMATCH"]},
    {"phase": "Initial Access / Credential Access", "technique": "DriveByCompromise",
        "sub": "MaliciousRedirect", "primitives": ["RESPONSE_ONLY", "ASYMMETRIC_TRAFFIC", "BYTE_SPIKE"]},
    {"phase": "Initial Access / Credential Access", "technique": "Phishing",
        "sub": "MaliciousLinkOrAttachment", "primitives": ["LARGE_PAYLOAD", "BYTE_SPIKE", "SHORT_BURST_FLOW"]},
    {"phase": "Initial Access / Credential Access", "technique": "BruteForce", "sub": "RDP/SSH/Web/Other",
        "primitives": ["MANY_PACKETS_SHORT_TIME", "FAILED_HANDSHAKE", "MANY_RST", "VERY_SLOW_INTERACTION"]},
    # 中间人攻击：窃取数据
    {"phase": "Adversary In The Middle", "technique": "LLMNR/NBTNS", "sub": "Poisoning",
        "primitives": ["SERVER_LIKE_BEHAVIOR", "PROTOCOL_MISMATCH", "MANY_PACKETS_SHORT_TIME"]},
    {"phase": "Adversary In The Middle", "technique": "ARP", "sub": "Poisoning",
        "primitives": ["SERVER_LIKE_BEHAVIOR", "MANY_PACKETS_SHORT_TIME", "ROLE_REVERSAL"]},
    {"phase": "Adversary In The Middle", "technique": "DHCP", "sub": "Spoofing", "primitives": [
        "SERVER_LIKE_BEHAVIOR", "PROTOCOL_MISMATCH", "MANY_PACKETS_SHORT_TIME"]},
    {"phase": "Adversary In The Middle", "technique": "ForcedAuth", "sub": "SMBAuthCoercion",
        "primitives": ["INTERNAL_TO_EXTERNAL_SMB", "MANY_PACKETS_SHORT_TIME", "FAILED_HANDSHAKE"]},
    {"phase": "Lateral Movement", "technique": "RemoteServiceExploit", "sub": "InternalServiceExploit", "primitives": [
        "INTERNAL_TO_EXTERNAL_SMB", "PROTOCOL_MISMATCH", "MANY_PACKETS_SHORT_TIME", "SIZE_ALTERNATION"]},
    # 横向移动：在内部网络中传播
    {"phase": "Lateral Movement", "technique": "LateralToolTransfer", "sub": "AnomalousInternalLogon",
        "primitives": ["ROLE_REVERSAL", "FAILED_HANDSHAKE", "MANY_PACKETS_SHORT_TIME"]},
    {"phase": "Lateral Movement", "technique": "LateralToolTransfer", "sub": "PSTools/FileShare",
        "primitives": ["INTERNAL_TO_EXTERNAL_SMB", "LARGE_PAYLOAD", "BYTE_SPIKE"]},
    {"phase": "Defense Evasion / Persistence", "technique": "TrafficSignaling", "sub": "PortKnocking",
        "primitives": ["NON_STANDARD_PORT", "MANY_PACKETS_SHORT_TIME", "NO_RESPONSE"]},
    {"phase": "Defense Evasion / Persistence", "technique": "ExtRemoteServices", "sub": "ReverseTunnel",
        "primitives": ["LONG_LIVED_FLOW", "ASYMMETRIC_TRAFFIC", "VERY_SLOW_INTERACTION"]},
    # C2：建立远程控制通道
    {"phase": "Command and Control / Exfiltration", "technique": "C2.OverHttp",
        "sub": "Beaconing", "primitives": ["REGULAR_BEACON", "PERIODIC_BEHAVIOR", "SMALL_PAYLOAD"]},
    {"phase": "Command and Control / Exfiltration", "technique": "C2.OverHttp", "sub": "ViaWebServiceAPI",
        "primitives": ["LONG_LIVED_FLOW", "ASYMMETRIC_TRAFFIC", "REGULAR_BEACON"]},
    {"phase": "Command and Control / Exfiltration", "technique": "C2.OverDns", "sub": "Tunneling",
        "primitives": ["DNS_LARGE_PAYLOAD", "DNS_HIGH_ENTROPY", "PERIODIC_BEHAVIOR", "SMALL_PAYLOAD"]},
    {"phase": "Command and Control / Exfiltration", "technique": "C2.OverCustom", "sub": "ProtocolOnNonStandardPort",
        "primitives": ["NON_STANDARD_PORT", "PROTOCOL_MISMATCH", "ENCRYPTED_UNKNOWN"]},
    {"phase": "Command and Control / Exfiltration", "technique": "C2.OverCustom", "sub": "EncryptedChannel.Cert",
        "primitives": ["ENCRYPTED_UNKNOWN", "SELF_SIGNED_STYLE", "LONG_LIVED_FLOW"]},
    {"phase": "Command and Control / Exfiltration", "technique": "DGA", "sub": "DGA_DomainAccess",
        "primitives": ["DNS_HIGH_ENTROPY", "MANY_PACKETS_SHORT_TIME", "FAILED_HANDSHAKE"]},
    {"phase": "Command and Control / Exfiltration", "technique": "Exfil.OverHttp",
        "sub": "DataUploadToWeb", "primitives": ["LARGE_PAYLOAD", "ASYMMETRIC_TRAFFIC", "BYTE_SPIKE"]},
    {"phase": "Command and Control / Exfiltration", "technique": "Exfil.OverDns", "sub": "Exfiltration.OverDns",
        "primitives": ["DNS_LARGE_PAYLOAD", "DNS_HIGH_ENTROPY", "PERIODIC_BEHAVIOR"]},
    {"phase": "Command and Control / Exfiltration", "technique": "Exfil.Protocol", "sub": "IcmpTunneling",
        "primitives": ["ICMP_LARGE_PAYLOAD", "ICMP_SESSION", "ASYMMETRIC_TRAFFIC", "PERIODIC_BEHAVIOR"]},
    {"phase": "Command and Control / Exfiltration", "technique": "ViaC2Channel", "sub": "ViaC2Channel",
        "primitives": ["LONG_LIVED_FLOW", "ASYMMETRIC_TRAFFIC", "REGULAR_BEACON"]},
    {"phase": "Command and Control / Exfiltration", "technique": "Exfil.Evasion", "sub": "DataChunking",
        "primitives": ["SIZE_ALTERNATION", "MANY_SMALL_PACKETS", "PERIODIC_BEHAVIOR"]},
    {"phase": "Command and Control / Exfiltration", "technique": "Exfil.Evasion",
        "sub": "ScheduledTransfer", "primitives": ["PERIODIC_BEHAVIOR", "BYTE_SPIKE", "LONG_SLEEP_INTERVAL"]},
    # 影响和破坏：导致服务不可用或资源滥用
    {"phase": "Impact", "technique": "DenialOfService", "sub": "NetworkFlood.SYN",
        "primitives": ["SYN_ONLY", "PACKET_STORM", "MANY_PACKETS_SHORT_TIME"]},
    {"phase": "Impact", "technique": "DenialOfService", "sub": "NetworkFlood.UDP",
        "primitives": ["PACKET_STORM", "MANY_PACKETS_SHORT_TIME", "LARGE_PAYLOAD"]},
    {"phase": "Impact", "technique": "DenialOfService", "sub": "ReflectionAmplification",
        "primitives": ["BYTE_SPIKE", "ASYMMETRIC_TRAFFIC", "FEW_PACKETS_LONG_TIME"]},
    {"phase": "Impact", "technique": "DenialOfService", "sub": "ApplicationExhaustion",
        "primitives": ["MANY_PACKETS_SHORT_TIME", "SMALL_PAYLOAD", "NO_RESPONSE"]},
    {"phase": "Impact", "technique": "ResourceHijacking", "sub": "CryptominingTraffic",
        "primitives": ["LONG_LIVED_FLOW", "CONSTANT_SMALL_PACKETS", "VERY_SLOW_INTERACTION"]},
    {"phase": "Impact", "technique": "Defacement", "sub": "WebPageTampering",
        "primitives": ["LARGE_PAYLOAD", "SIZE_ALTERNATION", "BYTE_SPIKE"]},
]


def is_private_ip(ip_str):
    # 判断私域 IP
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False
