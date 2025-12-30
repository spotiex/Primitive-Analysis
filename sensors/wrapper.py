# sensors/wrapper.py
# 调用 zeek 和 suricata 进行流量分析
import subprocess
import os
import shutil
from pathlib import Path


class TrafficEngineWrapper:
    def __init__(self, output_dir="data/raw"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def run_zeek(self, pcap_path: str):
        """
        调用 Zeek 分析 PCAP 并强制输出 JSON 格式
        """
        pcap_path = str(Path(pcap_path).absolute())
        # 命令解释：-r 读取文件，local 加载本地配置，后接脚本参数改为 JSON
        cmd = [
            "zeek", "-r", pcap_path,
            "tuning/json-logs"
        ]

        try:
            # Zeek 默认在当前工作目录生成日志，我们需要切到输出目录运行
            subprocess.run(cmd, cwd=self.output_dir,
                           check=True, capture_output=True)
            print(f"[+] Zeek logs generated in {self.output_dir}")
        except subprocess.CalledProcessError as e:
            print(f"[-] Zeek Execution Error: {e.stderr.decode()}")
            raise

    def run_suricata(self, pcap_path: str):
        """
        调用 Suricata 分析 PCAP
        """
        pcap_path = str(Path(pcap_path).absolute())
        # -r: 读取 pcap, -l: 日志输出目录
        cmd = [
            "suricata", "-r", pcap_path,
            "-l", str(self.output_dir)
        ]

        try:
            subprocess.run(cmd, check=True, capture_output=True)
            print(f"[+] Suricata eve.json generated in {self.output_dir}")
        except subprocess.CalledProcessError as e:
            print(f"[-] Suricata Execution Error: {e.stderr.decode()}")
            raise

    def cleanup_raw_logs(self):
        """清理生成的日志文件"""
        if self.output_dir.exists():
            shutil.rmtree(self.output_dir)
