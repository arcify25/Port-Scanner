from __future__ import annotations
import argparse
import socket
import concurrent.futures
import itertools
import re
from typing import List, Iterable, Tuple

socket.setdefaulttimeout(1.0)  


def parse_ports(spec: str) -> List[int]:

    ports: List[int] = []
    for part in spec.split(','):
        if '-' in part:
            start, end = part.split('-')
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    unique_sorted = sorted(set(port for port in ports if 1 <= port <= 65535))
    if not unique_sorted:
        raise ValueError("No valid ports parsed from specification")
    return unique_sorted


def check_port(host: str, port: int) -> Tuple[int, bool]:

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        result = sock.connect_ex((host, port))  
        return port, result == 0


def scan_host(host: str, ports: Iterable[int], threads: int = 100) -> List[int]:
    
    open_ports: List[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_port = {executor.submit(check_port, host, p): p for p in ports}
        for future in concurrent.futures.as_completed(future_to_port):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def main() -> None:
    parser = argparse.ArgumentParser(description="Port Scanner🔍")
    parser.add_argument("--host", required=True, help="Target hostname or IP address")
    parser.add_argument("--ports", default="1-1024", help="Port(s) to scan, e.g. 22,80,8000-8100")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of concurrent threads (default: 100)")
    parser.add_argument("-o", "--output", help="Save results to a file")
    args = parser.parse_args()

    try:
        ports_to_scan = parse_ports(args.ports)
    except ValueError as e:
        parser.error(str(e))

    print(f"Scanning {args.host} on {len(ports_to_scan)} port(s)...")
    try:
        open_ports = scan_host(args.host, ports_to_scan, threads=args.threads)
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
        return

    if open_ports:
        print(f"\nOpen ports on {args.host}:")
        for port in open_ports:
            print(f"  • {port}")
    else:
        print("\nNo open ports found in the specified range.")

    if args.output:
        try:
            with open(args.output, "w", encoding="utf‑8") as f:
                for port in open_ports:
                    f.write(f"{port}\n")
            print(f"\nResults saved to {args.output}")
        except IOError as e:
            print(f"Error saving results: {e}")


if __name__ == "__main__":
    main()
