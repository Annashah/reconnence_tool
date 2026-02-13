#!/usr/bin/env python3
"""
ReconKit - Modular Reconnaissance Tool
Main entry point and CLI interface
"""

import argparse
import sys
from datetime import datetime

from modules import (
    whois_lookup, dns_enum, subdomain_enum, port_scanner,
    banner_grabber, tech_detector
)
from reporting import report_generator
from utils import logger


def main():
    parser = argparse.ArgumentParser(
        description='ReconKit - Modular Reconnaissance Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('-t', '--target', required=True, help='Target domain or IP')
    
    # Passive recon
    parser.add_argument('--whois', action='store_true', help='WHOIS lookup')
    parser.add_argument('--dns', action='store_true', help='DNS enumeration')
    parser.add_argument('--subdomains', action='store_true', 
                        help='Subdomain enumeration')
    
    # Active recon
    parser.add_argument('--portscan', action='store_true', help='Port scanning')
    parser.add_argument('--banner', action='store_true', help='Banner grabbing')
    parser.add_argument('--tech', action='store_true',
                        help='Technology detection')
    parser.add_argument('--ports', default='1-1000', help='Port range (default: 1-1000)')
    
    # Output
    parser.add_argument('--format', choices=['txt', 'html'], default='txt'
                        ,help='Report format')
    parser.add_argument('-o', '--output', help='Output file')
    parser.add_argument('--all', action='store_true',
                        help='Run all modules')
    parser.add_argument('-v', '--verbose', 
                        action='store_true', 
                        help='Verbose output')
    
    args = parser.parse_args()
    
    # Setup logging
    log = logger.setup_logger(args.verbose)
    
    # Banner
    print("""
╔═══════════════════════════════════════════════════════════╗
║              ReconKit - Reconnaissance Tool               ║
║                   Version 1.0.0                           ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    results = {
        'target': args.target,
        'timestamp': datetime.now().isoformat(),
        'passive': {},
        'active': {}
    }
    
    # Run modules
    try:
        if args.all or args.whois:
            log.info(f"[*] Running WHOIS lookup on {args.target}")
            results['passive']['whois'] = whois_lookup.lookup(args.target, log)
        
        if args.all or args.dns:
            log.info(f"[*] Performing DNS enumeration on {args.target}")
            results['passive']['dns'] = dns_enum.enumerate(args.target, log)
        
        if args.all or args.subdomains:
            log.info(f"[*] Enumerating subdomains for {args.target}")
            results['passive']['subdomains'] = subdomain_enum.enumerate(args.target, log)
        
        if args.all or args.portscan:
            log.info(f"[*] Scanning ports on {args.target}")
            results['active']['ports'] = port_scanner.scan(args.target, args.ports, log)
        
        if args.all or args.banner:
            if results['active'].get('ports'):
                log.info(f"[*] Grabbing banners")
                open_ports = [p['port'] for p in results['active']['ports'] if p['state'] == 'open']
                results['active']['banners'] = banner_grabber.grab(args.target, open_ports[:10], log)
        
        if args.all or args.tech:
            log.info(f"[*] Detecting technologies")
            results['active']['technologies'] = tech_detector.detect(args.target, log)
        
        # Generate report
        output_file = report_generator.generate(results, args.format, args.output)
        print(f"\n[+] Report saved to: {output_file}")
        
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()