import argparse
import sys
import os
import json
import shutil
from datetime import datetime
from pathlib import Path
from sensors.wrapper import TrafficEngineWrapper
from analyzer.loader import LogLoader
from analyzer.primitives import PrimitiveExtractor

def generate_report(primitives, filtered_type, output_dir):
    """
    生成行为分析简报
    """
    report_path = output_dir / "report.txt"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("==========================================\n")
        f.write("          Behavior Analysis Report        \n")
        f.write("==========================================\n")
        f.write(f"Generated Time: {timestamp}\n")
        f.write(f"Filtered Type: {filtered_type if filtered_type else 'All'}\n")
        f.write(f"Total Hit Instances: {len(primitives)}\n")
        f.write("------------------------------------------\n\n")
        
        if not primitives:
            f.write("Result: No matching behavior primitives detected.\n")
        else:
            for i, p in enumerate(primitives, 1):
                f.write(f"{i}. [{p['type']}]\n")
                f.write(f"   - Src IP: {p['src_ip']}\n")
                if p.get('dst_ip'):
                    f.write(f"   - Dst IP: {p['dst_ip']}\n")
                f.write(f"   - Timestamp: {p['timestamp']}\n")
                f.write(f"   - Decision Rule: {p['rule']}\n")
                f.write(f"   - Data Source: {p['source']}\n")
                f.write(f"   - Evidence Summary: {json.dumps(p['evidence'], ensure_ascii=False)}\n\n")
        
        f.write("==========================================\n")
    
    return report_path

def main():
    # 构建详细的帮助信息
    stages_desc = "\nSupported Attack Stages and their Primitives:\n"
    for stage, r_list in PrimitiveExtractor.STAGE_MAP.items():
        stages_desc += f"  - {stage}: {', '.join(r_list[:5])}...\n"
    
    parser = argparse.ArgumentParser(
        description="One-click Traffic Behavior Primitive Analysis Tool",
        formatter_class=argparse.RawTextHelpFormatter) # 保留换行格式
    parser.add_argument("--pcap", type=str, required=True,
                        help="Path to input PCAP file")
    parser.add_argument("--type", type=str,
                        help=f"Filter by Stage or Primitive type.{stages_desc}")
    parser.add_argument("--out_base", type=str, default="data/logs",
                        help="Output root directory (default: data/logs)")
    
    args = parser.parse_args()
    
    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"[-] Error: PCAP file not found at {pcap_path}")
        sys.exit(1)
        
    # 1. 规范化 PCAP 存储 (可选：如果不在 data/pcaps 下，可以考虑拷贝过去)
    pcap_store_dir = Path("data/pcaps")
    pcap_store_dir.mkdir(parents=True, exist_ok=True)
    if pcap_path.parent != pcap_store_dir:
        target_pcap = pcap_store_dir / pcap_path.name
        if not target_pcap.exists():
            print(f"[*] Copying PCAP to {target_pcap}...")
            shutil.copy(pcap_path, target_pcap)
        pcap_path = target_pcap

    # 2. 创建本次分析的独立目录 (时间戳 + 文件名)
    timestamp_folder = datetime.now().strftime("%Y%m%d-%H%M") + "-" + pcap_path.stem
    output_dir = Path(args.out_base) / timestamp_folder
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"[*] Analysis started. Output directory: {output_dir}")
    
    # 3. 运行流量引擎 (Zeek, Suricata)
    engine = TrafficEngineWrapper(output_dir=str(output_dir))
    try:
        print("[*] Running Zeek...")
        engine.run_zeek(str(pcap_path))
    except Exception as e:
        print(f"[!] Zeek execution failed: {e}")

    try:
        print("[*] Running Suricata...")
        engine.run_suricata(str(pcap_path))
    except Exception as e:
        print(f"[!] Suricata execution failed: {e}")

    # 4. 提取行为基元
    print("[*] Extracting behavior primitives...")
    loader = LogLoader(log_dir=str(output_dir))
    extractor = PrimitiveExtractor(loader)
    # 直接在提取阶段进行过滤，以降低日志加载和计算开销
    filtered_primitives = extractor.extract_all(filter_type=args.type)
        
    # 保存 JSON 结果
    json_out = output_dir / "primitives.json"
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(filtered_primitives, f, indent=2, ensure_ascii=False)
        
    # 5. 生成报告
    report_file = generate_report(filtered_primitives, args.type, output_dir)
    
    print(f"[+] Analysis complete!")
    print(f"    - Primitives JSON: {json_out}")
    print(f"    - Analysis Report: {report_file}")
    
    if args.type and not filtered_primitives:
        print(f"[!] Warning: No primitives of type '{args.type}' were matched.")

if __name__ == "__main__":
    main()
