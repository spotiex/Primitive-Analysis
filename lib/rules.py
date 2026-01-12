import pandas as pd
from .models import is_private_ip


class RuleSet:
    def __init__(self, extractor):
        self.extractor = extractor

    def run_all(self, df: pd.DataFrame):
        self._analyze_interaction(df)  # 交互
        self._analyze_temporal(df)  # 时序
        self._analyze_size(df)  # 大小
        self._analyze_volume(df)  # 流量规模
        self._analyze_protocol(df)  # 协议
        self._analyze_tcp(df)  # TCP 状态
        self._analyze_special_channel(df)  # 特殊通道
        self._analyze_role(df)  # 角色

    def _analyze_interaction(self, df):
        # ONE_WAY_FLOW（单向流）
        match = df[(df['dst2src_packets'] == 0) | (df['src2dst_packets'] == 0)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "ONE_WAY_FLOW",
                                         evidence={
                                             "s2d_pkts": row['src2dst_packets'], "d2s_pkts": row['dst2src_packets']},
                                         rule="Traffic flows only in one direction (packets count is 0 for one side)",
                                         fields="nfstream.src2dst_packets, nfstream.dst2src_packets")

        # NO_RESPONSE（响应方无回复）
        match = df[(df['src2dst_packets'] > 0) & (df['dst2src_packets'] == 0)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "NO_RESPONSE",
                                         evidence={
                                             "s2d_pkts": row['src2dst_packets']},
                                         rule="Source sent packets but received 0 response packets",
                                         fields="nfstream.src2dst_packets, nfstream.dst2src_packets")

        # LOW_INTERACTION（低频交互）
        match = df[df['total_packets'] <= 3]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "LOW_INTERACTION",
                                         evidence={
                                             "total_pkts": row['total_packets']},
                                         rule="Total bidirectional packets <= 3",
                                         fields="nfstream.bidirectional_packets")

        # ASYMMETRIC_TRAFFIC（不对称流量）
        def check_asymmetry(r):
            b1, b2 = r['src2dst_bytes'], r['dst2src_bytes']
            mx, mn = max(b1, b2), min(b1, b2)
            return (mx / (mn + 1)) > 10 if mn > 0 else False

        match = df[df.apply(check_asymmetry, axis=1)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "ASYMMETRIC_TRAFFIC",
                                         evidence={
                                             "s2d_bytes": row['src2dst_bytes'], "d2s_bytes": row['dst2src_bytes']},
                                         rule="Traffic volume ratio between directions > 10:1",
                                         fields="nfstream.src2dst_bytes, nfstream.dst2src_bytes")

        # RESPONSE_ONLY（单向响应）
        match = df[(df['src2dst_packets'] <= 1) & (df['dst2src_packets'] > 5)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "RESPONSE_ONLY",
                                         evidence={
                                             "s2d_pkts": row['src2dst_packets'], "d2s_pkts": row['dst2src_packets']},
                                         rule="Source sent <= 1 packet but received > 5",
                                         fields="nfstream.src2dst_packets, nfstream.dst2src_packets")
    # 时间特征分析

    def _analyze_temporal(self, df):
        # LONG_LIVED_FLOW（长连接）
        match = df[df['duration_ms'] > 300000]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "LONG_LIVED_FLOW",
                                         evidence={
                                             "duration_ms": row['duration_ms']},
                                         rule="Flow duration > 5 minutes",
                                         fields="nfstream.bidirectional_duration_ms")

        # SHORT_BURST_FLOW（短促爆发）
        match = df[(df['duration_ms'] < 3000) & (df['total_packets'] > 5)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "SHORT_BURST_FLOW",
                                         evidence={
                                             "duration_ms": row['duration_ms'], "pkts": row['total_packets']},
                                         rule="Duration < 3s and Packets > 5",
                                         fields="nfstream.bidirectional_duration_ms, nfstream.bidirectional_packets")

        # PERIODIC_BEHAVIOR（周期性行为）
        # PIAT（Packet Inter-Arrival Time）
        match = df[(df['total_packets'] >= 5) & (
            df['stddev_piat_ms'] < df['mean_piat_ms'] * 0.2)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "PERIODIC_BEHAVIOR",
                                         evidence={
                                             "std_piat": row['stddev_piat_ms'], "mean_piat": row['mean_piat_ms']},
                                         rule="Packet Inter-Arrival Time jitter is low",
                                         fields="nfstream.bidirectional_stddev_piat_ms, nfstream.bidirectional_mean_piat_ms")

        # REGULAR_BEACON (规律心跳)
        mean_ps = df['total_bytes'] / (df['total_packets'] + 0.0001)
        is_periodic = (df['total_packets'] >= 5) & (
            df['stddev_piat_ms'] < df['mean_piat_ms'] * 0.2)
        match = df[is_periodic & (mean_ps < 300)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "REGULAR_BEACON",
                                         evidence={
                                             "mean_ps": row['total_bytes']/(row['total_packets']+0.0001)},
                                         rule="Periodic Behavior AND Small Payload",
                                         fields="nfstream.bidirectional_stddev_piat_ms, nfstream.bidirectional_mean_ps")

    # 数据包大小分析
    def _analyze_size(self, df):
        # SMALL_PAYLOAD（小载荷）
        if 'mean_ps' in df.columns:
            match = df[df['mean_ps'] < 300]
            for _, row in match.iterrows():
                self.extractor.add_primitive(row, "SMALL_PAYLOAD", evidence={"mean": row['mean_ps']},
                                             rule="Mean Packet Size < 300 bytes", fields="nfstream.bidirectional_mean_ps")

        # FIXED_PACKET_SIZE（固定包大小）
        if 'stddev_ps' in df.columns:
            match = df[df['stddev_ps'] < 10]
            for _, row in match.iterrows():
                self.extractor.add_primitive(row, "FIXED_PACKET_SIZE", evidence={"stddev": row['stddev_ps']},
                                             rule="Packet Size Stddev < 10", fields="nfstream.bidirectional_stddev_ps")
    # 流量规模分析

    def _analyze_volume(self, df):
        # MANY_PACKETS_SHORT_TIME（短时大量包）
        match = df[(df['total_packets'] > 100) & (df['duration_ms'] < 10000)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "MANY_PACKETS_SHORT_TIME",
                                         evidence={
                                             "pkts": row['total_packets'], "dur": row['duration_ms']},
                                         rule="Packets > 100 AND Duration < 10s", fields="nfstream.bidirectional_packets, nfstream.bidirectional_duration_ms")

    # 应用协议分析
    def _analyze_protocol(self, df):
        # PROTOCOL_MISMATCH（NFStream 无法确定的协议）
        if 'app_is_guessed' in df.columns:
            match = df[df['app_is_guessed'] == 1]
            for _, row in match.iterrows():
                self.extractor.add_primitive(row, "PROTOCOL_MISMATCH",
                                             evidence={"app": row.get(
                                                 'app_name'), "conf": row.get('app_confidence')},
                                             rule="Application Protocol is Guessed", fields="nfstream.application_is_guessed")

        # NON_STANDARD_PORT（非标准端口）
        if 'app_confidence' in df.columns:
            match = df[df['app_confidence'] < 3]
            for _, row in match.iterrows():
                self.extractor.add_primitive(row, "NON_STANDARD_PORT",
                                             evidence={"app": row.get(
                                                 'app_name'), "conf": row.get('app_confidence')},
                                             rule="Application Confidence Low (< 3)", fields="nfstream.application_confidence")

    # TCP 状态分析
    def _analyze_tcp(self, df):
        tcp_df = df[df['protocol'] == 6]
        if tcp_df.empty:
            return

        # SYN_ONLY（仅SYN包）
        if 'syn_pkts' in df.columns and 'ack_pkts' in df.columns:
            match = tcp_df[(tcp_df['syn_pkts'] > 0) &
                           (tcp_df['ack_pkts'] == 0)]
            for _, row in match.iterrows():
                self.extractor.add_primitive(row, "SYN_ONLY", evidence={"syn": row['syn_pkts']},
                                             rule="SYN > 0 AND ACK == 0", fields="nfstream.bidirectional_syn_packets, nfstream.bidirectional_ack_packets")

    # 特殊通道分析
    def _analyze_special_channel(self, df):
        # ICMP_SESSION（ICMP 会话）
        icmp_mask = df['protocol'].isin([1, 58])
        match = df[icmp_mask & (df['total_packets'] > 5)]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "ICMP_SESSION", evidence={"pkts": row['total_packets']},
                                         rule="ICMP Traffic AND Packets > 5", fields="protocol, nfstream.bidirectional_packets")

    def _analyze_role(self, df):
        # SERVER_LIKE_BEHAVIOR（服务器回传）
        match = df[df['dst2src_packets'] > df['src2dst_packets'] * 3]
        for _, row in match.iterrows():
            self.extractor.add_primitive(row, "SERVER_LIKE_BEHAVIOR",
                                         evidence={
                                             "s2d": row['src2dst_packets'], "d2s": row['dst2src_packets']},
                                         rule="Responder packets > Initiator * 3", fields="nfstream.src2dst_packets, nfstream.dst2src_packets")
