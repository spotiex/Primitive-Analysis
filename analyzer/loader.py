# analyzer/loader.py

import pandas as pd
import json
from pathlib import Path


class LogLoader:
    def __init__(self, log_dir="data/raw"):
        self.log_dir = Path(log_dir)

    def load_zeek_log(self, log_name: str) -> pd.DataFrame:
        """
        读取 Zeek JSON 日志并转换为 DataFrame
        log_name: 如 'conn', 'http', 'dns'
        """
        file_path = self.log_dir / f"{log_name}.log"
        if not file_path.exists():
            # 某些协议日志不存在是正常现象，不再打印警告，直接返回空结果
            return pd.DataFrame()

        try:
            # Zeek 的 JSON 每行是一个独立的 JSON 对象
            with open(file_path, 'r') as f:
                data = [json.loads(line) for line in f]

            df = pd.DataFrame(data)

            # 标准化处理：将 ts 转换为 datetime 格式
            if 'ts' in df.columns:
                df['ts'] = pd.to_datetime(df['ts'], unit='s')

            # 标准化处理：统一点分字段名，方便后续 primitives 调用
            # 某些环境下的字段名可能是 id_orig_h 而非 id.orig_h
            df.columns = [c.replace('.', '_') for c in df.columns]

            return df
        except Exception as e:
            print(f"[-] Error loading {log_name}.log: {e}")
            return pd.DataFrame()

    def load_suricata_alerts(self) -> pd.DataFrame:
        """
        读取 Suricata 的 eve.json 并筛选出告警日志
        """
        file_path = self.log_dir / "eve.json"
        if not file_path.exists():
            return pd.DataFrame()

        alerts = []
        with open(file_path, 'r') as f:
            for line in f:
                record = json.loads(line)
                if record.get('event_type') == 'alert':
                    alerts.append(record)

        return pd.DataFrame(alerts)
