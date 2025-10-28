#!/usr/bin/env python3
"""
High-Speed IP Port Scanner
Uses masscan for fast discovery and parallel nmap verification
"""

import subprocess
import os
import sys
import json
import argparse
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Set, Tuple
import re
import shutil

try:
    from tqdm import tqdm
except ImportError:
    print("Error: tqdm module not found. Install it with: pip install tqdm")
    sys.exit(1)


class IPScanner:
    def __init__(self, cidr_file: str, output_dir: str = "scan_results", 
                 max_workers: int = 500, masscan_rate: int = 10000):
        self.cidr_file = cidr_file
        self.output_dir = Path(output_dir)
        self.max_workers = max_workers
        self.masscan_rate = masscan_rate
        
        # Port definitions (TCP and UDP)
        self.tcp_ports = [80, 443, 554, 10554, 8000, 8080, 9010, 9900, 37777]
        self.udp_ports = [37778]
        
        # Setup directories and logging
        self.setup_environment()
        
    def setup_environment(self):
        """Setup output directory and logging"""
        self.output_dir.mkdir(exist_ok=True)
        
        # Setup logging
        log_file = self.output_dir / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        
    def check_dependencies(self) -> bool:
        """Check if masscan and nmap are installed"""
        self.logger.info("Checking dependencies...")
        
        dependencies = {'masscan': False, 'nmap': False}
        
        for tool in dependencies.keys():
            if shutil.which(tool):
                dependencies[tool] = True
                version_cmd = subprocess.run([tool, '--version'], 
                                           capture_output=True, text=True)
                version = version_cmd.stdout.split('\n')[0] if version_cmd.stdout else "unknown"
                self.logger.info(f"✓ {tool} found: {version}")
            else:
                self.logger.error(f"✗ {tool} not found!")
                
        if not all(dependencies.values()):
            self.logger.error("Missing required tools. Please install:")
            if not dependencies['masscan']:
                self.logger.error("  - masscan: https://github.com/robertdavidgraham/masscan")
            if not dependencies['nmap']:
                self.logger.error("  - nmap: https://nmap.org/download.html")
            return False
            
        # Check if running as root (required for masscan)
        if os.geteuid() != 0:
            self.logger.warning("⚠ Not running as root. Masscan requires root privileges.")
            self.logger.warning("  Please run with: sudo python3 script.py")
            return False
            
        return True
    
    def read_cidr_ranges(self) -> List[str]:
        """Read CIDR ranges from input file"""
        self.logger.info(f"Reading CIDR ranges from {self.cidr_file}")
        
        try:
            with open(self.cidr_file, 'r') as f:
                cidrs = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            
            self.logger.info(f"Loaded {len(cidrs)} CIDR range(s)")
            return cidrs
        except FileNotFoundError:
            self.logger.error(f"CIDR file not found: {self.cidr_file}")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Error reading CIDR file: {e}")
            sys.exit(1)
    
    def run_masscan(self, cidrs: List[str]) -> str:
        """Run masscan for fast port discovery"""
        self.logger.info("Starting masscan discovery phase...")
        
        # Prepare port string
        tcp_ports_str = ','.join(map(str, self.tcp_ports))
        udp_ports_str = ','.join(map(str, self.udp_ports))
        
        # Output file for masscan results
        masscan_output = self.output_dir / "masscan_results.json"
        
        # Build masscan command
        cmd = [
            'masscan',
            '-p', f'{tcp_ports_str},U:{udp_ports_str}',
            '--rate', str(self.masscan_rate),
            '--wait', '0',
            '--open',
            '-oJ', str(masscan_output)
        ]
        cmd.extend(cidrs)
        
        self.logger.info(f"Masscan command: {' '.join(cmd)}")
        self.logger.info(f"Scanning with rate: {self.masscan_rate} packets/sec")
        
        try:
            print("\n[*] Running masscan discovery...")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            
            if result.returncode != 0:
                self.logger.error(f"Masscan failed: {result.stderr}")
                sys.exit(1)
                
            self.logger.info("Masscan discovery completed")
            return str(masscan_output)
            
        except subprocess.TimeoutExpired:
            self.logger.error("Masscan timeout exceeded (1 hour)")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Error running masscan: {e}")
            sys.exit(1)
    
    def parse_masscan_results(self, masscan_file: str) -> Dict[int, Set[Tuple[str, str]]]:
        """Parse masscan JSON output and organize by port"""
        self.logger.info("Parsing masscan results...")
        
        port_targets = {}
        for port in self.tcp_ports + self.udp_ports:
            port_targets[port] = set()
        
        try:
            with open(masscan_file, 'r') as f:
                content = f.read()
                
            # Masscan JSON has multiple objects, not a valid JSON array
            # Parse line by line
            for line in content.split('\n'):
                line = line.strip()
                if line.startswith('{') and '"ip"' in line:
                    try:
                        entry = json.loads(line.rstrip(','))
                        
                        if 'ports' in entry and 'ip' in entry:
                            ip = entry['ip']
                            for port_info in entry['ports']:
                                port = port_info['port']
                                proto = port_info.get('proto', 'tcp')
                                
                                if port in port_targets:
                                    port_targets[port].add((ip, proto))
                                    
                    except json.JSONDecodeError:
                        continue
            
            total_targets = sum(len(targets) for targets in port_targets.values())
            self.logger.info(f"Found {total_targets} potential targets across all ports")
            
            for port, targets in port_targets.items():
                if targets:
                    self.logger.info(f"  Port {port}: {len(targets)} targets")
                    
            return port_targets
            
        except FileNotFoundError:
            self.logger.error(f"Masscan results file not found: {masscan_file}")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Error parsing masscan results: {e}")
            sys.exit(1)
    
    def verify_with_nmap(self, ip: str, port: int, proto: str) -> Dict:
        """Verify single target with nmap"""
        try:
            # Build nmap command
            proto_flag = '-sU' if proto == 'udp' else '-sT'
            cmd = [
                'nmap',
                '-Pn',  # Skip host discovery
                proto_flag,
                '-p', str(port),
                '-sV',  # Service version detection
                '--version-intensity', '2',  # Balanced speed/accuracy
                '-T4',  # Aggressive timing
                '--host-timeout', '30s',
                '--max-retries', '1',
                ip
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            
            if result.returncode != 0:
                return None
            
            # Parse nmap output
            output = result.stdout
            
            # Check if port is open
            port_line_pattern = f"{port}/{proto}\\s+(open|filtered|closed)"
            match = re.search(port_line_pattern, output, re.IGNORECASE)
            
            if match and 'open' in match.group(1).lower():
                # Extract service name
                service = "unknown"
                service_pattern = f"{port}/{proto}\\s+open\\s+(\\S+)"
                service_match = re.search(service_pattern, output, re.IGNORECASE)
                if service_match:
                    service = service_match.group(1)
                
                return {
                    'ip': ip,
                    'port': port,
                    'proto': proto,
                    'service': service,
                    'status': 'open'
                }
            
            return None
            
        except subprocess.TimeoutExpired:
            self.logger.debug(f"Timeout verifying {ip}:{port}")
            return None
        except Exception as e:
            self.logger.debug(f"Error verifying {ip}:{port} - {e}")
            return None
    
    def parallel_verification(self, port_targets: Dict[int, Set[Tuple[str, str]]]) -> Dict[int, List[Dict]]:
        """Verify all targets in parallel using thread pool"""
        self.logger.info(f"Starting parallel verification with {self.max_workers} workers...")
        
        verified_results = {port: [] for port in port_targets.keys()}
        
        # Prepare all tasks
        all_tasks = []
        for port, targets in port_targets.items():
            for ip, proto in targets:
                all_tasks.append((ip, port, proto))
        
        total_tasks = len(all_tasks)
        
        if total_tasks == 0:
            self.logger.warning("No targets to verify")
            return verified_results
        
        self.logger.info(f"Verifying {total_tasks} targets...")
        
        print(f"\n[*] Verifying {total_tasks} targets with nmap...")
        
        # Execute verification in parallel with progress bar
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all tasks
            future_to_task = {
                executor.submit(self.verify_with_nmap, ip, port, proto): (ip, port, proto)
                for ip, port, proto in all_tasks
            }
            
            # Process results with progress bar
            with tqdm(total=total_tasks, desc="Nmap Verification", unit="host") as pbar:
                for future in as_completed(future_to_task):
                    ip, port, proto = future_to_task[future]
                    try:
                        result = future.result()
                        if result:
                            verified_results[port].append(result)
                            pbar.set_postfix({'verified': sum(len(v) for v in verified_results.values())})
                    except Exception as e:
                        self.logger.debug(f"Exception verifying {ip}:{port} - {e}")
                    finally:
                        pbar.update(1)
        
        # Log verification summary
        total_verified = sum(len(results) for results in verified_results.values())
        self.logger.info(f"Verification complete: {total_verified}/{total_tasks} targets confirmed")
        
        for port, results in verified_results.items():
            if results:
                self.logger.info(f"  Port {port}: {len(results)} verified")
        
        return verified_results
    
    def write_results(self, verified_results: Dict[int, List[Dict]]):
        """Write results to port-specific files"""
        self.logger.info("Writing results to files...")
        
        for port, results in verified_results.items():
            if not results:
                continue
            
            output_file = self.output_dir / f"{port}_ports.txt"
            
            try:
                with open(output_file, 'w') as f:
                    for result in sorted(results, key=lambda x: x['ip']):
                        line = f"{result['ip']}:{result['port']} [{result['service']}]\n"
                        f.write(line)
                
                self.logger.info(f"✓ Wrote {len(results)} results to {output_file}")
                
            except Exception as e:
                self.logger.error(f"Error writing to {output_file}: {e}")
    
    def run_scan(self):
        """Execute complete scanning workflow"""
        print("=" * 70)
        print("  High-Speed IP Port Scanner")
        print("=" * 70)
        
        # Check dependencies
        if not self.check_dependencies():
            sys.exit(1)
        
        print()
        
        # Read CIDR ranges
        cidrs = self.read_cidr_ranges()
        
        # Run masscan discovery
        masscan_output = self.run_masscan(cidrs)
        
        # Parse masscan results
        port_targets = self.parse_masscan_results(masscan_output)
        
        # Verify with nmap in parallel
        verified_results = self.parallel_verification(port_targets)
        
        # Write results
        self.write_results(verified_results)
        
        # Final summary
        print("\n" + "=" * 70)
        print("  SCAN COMPLETE")
        print("=" * 70)
        total_verified = sum(len(results) for results in verified_results.values())
        print(f"\nTotal verified targets: {total_verified}")
        print(f"\nResults saved to: {self.output_dir}/")
        
        for port in sorted(verified_results.keys()):
            if verified_results[port]:
                print(f"  - {port}_ports.txt ({len(verified_results[port])} hosts)")
        
        self.logger.info("Scan completed successfully")


def main():
    parser = argparse.ArgumentParser(
        description='High-Speed IP Port Scanner using masscan and nmap',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 scanner.py -i cidrs.txt
  sudo python3 scanner.py -i cidrs.txt -w 1000 -r 15000
  sudo python3 scanner.py -i cidrs.txt -o results -w 800

Note: This script requires root/sudo privileges to run masscan.
        """
    )
    
    parser.add_argument('-i', '--input', required=True,
                       help='Input file containing CIDR ranges (one per line)')
    parser.add_argument('-o', '--output', default='scan_results',
                       help='Output directory for results (default: scan_results)')
    parser.add_argument('-w', '--workers', type=int, default=500,
                       help='Number of concurrent nmap workers (default: 500)')
    parser.add_argument('-r', '--rate', type=int, default=10000,
                       help='Masscan packet rate per second (default: 10000)')
    
    args = parser.parse_args()
    
    # Validate workers count
    if args.workers < 1 or args.workers > 2000:
        print("Error: Workers must be between 1 and 2000")
        sys.exit(1)
    
    # Create scanner instance
    scanner = IPScanner(
        cidr_file=args.input,
        output_dir=args.output,
        max_workers=args.workers,
        masscan_rate=args.rate
    )
    
    # Run scan
    try:
        scanner.run_scan()
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user")
        logging.info("Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        logging.error(f"Unexpected error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == '__main__':
    main()
