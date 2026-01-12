import argparse
import os
import sys
from datetime import datetime
from lib.extractor import PrimitiveExtractor


def main():
    parser = argparse.ArgumentParser(description="Primitives V2 Analysis Tool")
    parser.add_argument("feature_file", help="Path to input JSON feature file")
    parser.add_argument(
        "--subtech", help="Filter by attack sub-technique (e.g. PortScan)", default=None)
    parser.add_argument(
        "--out-dir", help="Results root directory", default="data/results")

    args = parser.parse_args()

    if not os.path.exists(args.feature_file):
        print(f"[-] Error: File {args.feature_file} not found.")
        sys.exit(1)

    print(f"[*] Loading features from: {args.feature_file}")
    extractor = PrimitiveExtractor(args.feature_file)

    print(f"[*] Running analysis...")
    results = extractor.run_analysis(filter_subtech=args.subtech)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(args.out_dir, timestamp)

    json_path, txt_path = extractor.save_results(out_path)

    print(f"[+] Found {len(results)} primitives.")
    print(f"[+] Results saved to: {out_path}")
    print(f"    - JSON: {json_path}")
    print(f"    - TXT:  {txt_path}")


if __name__ == "__main__":
    main()
