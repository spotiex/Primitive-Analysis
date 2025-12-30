# 命令行工具
# python preprocess.py --pcap <path_to_pcap> --out <output_dir>
# 输出经过 Zeek 和 Suricata 处理后的日志文件到指定目录
import argparse
import sys
from pathlib import Path
import json
from sensors.wrapper import TrafficEngineWrapper
from analyzer.loader import LogLoader
from analyzer.primitives import PrimitiveExtractor


def main():
    parser = argparse.ArgumentParser(
        description="Traffic Analysis Data Preprocessing")
    parser.add_argument("--pcap", type=str, required=True,
                        help="Path to input PCAP file")
    parser.add_argument("--out", type=str, default="data/raw",
                        help="Output directory for logs")

    args = parser.parse_args()

    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"[-] Error: PCAP file not found at {pcap_path}")
        sys.exit(1)

    output_dir = Path(args.out)

    print(f"[*] Starting preprocessing for {pcap_path.name}...")
    print(f"[*] Output directory: {output_dir}")

    engine = TrafficEngineWrapper(output_dir=str(output_dir))

    # Run Zeek
    try:
        print("[*] Running Zeek...")
        engine.run_zeek(str(pcap_path))
    except Exception as e:
        print(f"[-] Zeek failed: {e}")
        # Continue to try Suricata even if Zeek fails?
        # Usually it's better to try both.

    # Run Suricata
    try:
        print("[*] Running Suricata...")
        engine.run_suricata(str(pcap_path))
    except Exception as e:
        print(f"[-] Suricata failed: {e}")

    # Verify outputs
    expected_logs = ["conn.log", "eve.json"]
    found_logs = []
    if output_dir.exists():
        for f in output_dir.iterdir():
            if f.name in expected_logs or f.suffix == ".log" or f.name == "eve.json":
                found_logs.append(f.name)

    if found_logs:
        print(
            f"[+] Preprocessing complete. Logs generated: {', '.join(found_logs)}")
        
        # --- 基元提取 (Primitive Extraction) ---
        print("[*] Extracting behavior primitives...")
        loader = LogLoader(log_dir=str(output_dir))
        extractor = PrimitiveExtractor(loader)
        primitives = extractor.extract_all()
        
        out_file = output_dir / "primitives.json"
        with open(out_file, "w") as f:
            json.dump(primitives, f, indent=2, ensure_ascii=False)
        
        print(f"[+] Extraction complete. {len(primitives)} primitive instances saved to {out_file}")
    else:
        print("[-] Warning: No logs found in output directory.")


if __name__ == "__main__":
    main()
