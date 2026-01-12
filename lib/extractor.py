import pandas as pd
import json
import os
from datetime import datetime
from .models import COLUMN_MAP, ATTACK_MAPPING, PROTO_MAP
from .rules import RuleSet


class PrimitiveExtractor:
    def __init__(self, data_path: str):
        self.data_path = data_path
        self.df = self._load_data()
        self.primitives = []
        self.rules = RuleSet(self)

    def _load_data(self) -> pd.DataFrame:
        with open(self.data_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        df = pd.DataFrame(data)
        df = df.rename(
            # 重命名列
            columns={k: v for k, v in COLUMN_MAP.items() if k in df.columns})

        num_cols = ["src2dst_packets", "dst2src_packets", "total_packets", "src2dst_bytes",
                    "dst2src_bytes", "total_bytes", "duration_ms", "mean_piat_ms", "stddev_piat_ms", "max_piat_ms"]  # 数值列
        for col in num_cols:
            # 填充缺失值
            if col in df.columns:
                df[col] = df[col].fillna(0).astype(float)
            else:
                df[col] = 0.0
        return df

    def add_primitive(self, row, p_type: str, evidence: dict, rule: str, fields: str):
        # 回调方法
        meta_fields = ["app_name", "app_category", "sni", "user_agent", "client_fp",
                       "server_fp", "dns_query", "dns_qtype", "tls_cipher", "tls_version"]
        metadata = {f: row[f]
                    for f in meta_fields if f in row and pd.notna(row[f])}

        self.primitives.append({
            "type": p_type,
            "src_ip": row.get('src_ip'),
            "dst_ip": row.get('dst_ip'),
            "src_port": row.get('src_port'),
            "dst_port": row.get('dst_port'),
            "protocol": row.get('protocol'),
            "rule": rule,
            "source": fields,
            "evidence": evidence,
            "metadata": metadata
        })

    def run_analysis(self, filter_subtech: str = None):
        self.primitives = []
        self.rules.run_all(self.df)
        if filter_subtech:
            # 对应子技术名称
            allowed_prims = set()
            for m in ATTACK_MAPPING:
                if m['sub'].lower() == filter_subtech.lower():
                    allowed_prims.update(m['primitives'])

            # 过滤提取出的基元
            self.primitives = [
                p for p in self.primitives if p['type'] in allowed_prims]
        return self.primitives

    def save_results(self, output_dir: str):
        os.makedirs(output_dir, exist_ok=True)

        # JSON 输出
        json_path = os.path.join(output_dir, "results.json")
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(self.primitives, f, indent=2, ensure_ascii=False)

        # TXT 输出
        txt_path = os.path.join(output_dir, "report.txt")
        self._write_txt_report(txt_path)

        return json_path, txt_path

    def _write_txt_report(self, path: str):
        reverse_stage_map = {}
        for m in ATTACK_MAPPING:
            key = m['sub']  # 键为子技术名称
            reverse_stage_map[key] = m['primitives']

        with open(path, 'w', encoding='utf-8') as f:
            f.write("# Primitives V2 Analysis Report\n")
            f.write("==============================\n\n")

            for p in self.primitives:
                p_type = p['type']  # 基元类型
                proto_num = int(float(p.get('protocol', 0)))  # 协议号
                proto_name = PROTO_MAP.get(proto_num, "Unknown")  # 协议名称

                f.write(f"- [{p_type}] \n")
                f.write(
                    # 源IP和端口 -> 目的IP和端口
                    f"  - src -> dst: {p['src_ip']}:{p['src_port']} -> {p['dst_ip']}:{p['dst_port']} \n")
                f.write(f"  - Proto: {proto_num}（{proto_name}）\n")  # 协议号和协议名称
                f.write(f"  - Rule: {p['rule']}\n")  # 规则
                f.write(f"  - Data Field: {p['source']}\n")  # 数据字段
                f.write(f"  - Evidence: {json.dumps(p['evidence'])}\n")  # 证据

                matches = []
                for mapping in ATTACK_MAPPING:
                    if p_type in mapping['primitives']:
                        sub_name = mapping['sub']  # 加载子技术名称
                        all_prims = reverse_stage_map[sub_name]  # 加载子技术基元
                        prim_parts = [f"{pr}(hit)" if pr ==
                                      p_type else pr for pr in all_prims]  # 如果基元类型在子技术中，标记为hit
                        # 子技术名称和基元
                        stage_str = f"{sub_name}: [{'、'.join(prim_parts)}]"
                        matches.append(stage_str)

                if matches:
                    f.write(f"  - Potential Stages:\n")
                    for s in matches:
                        f.write(f"    - {s}\n")
                f.write("\n")
