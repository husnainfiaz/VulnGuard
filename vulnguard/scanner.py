"""Bounded, non-exploitative service inventory of explicitly allowed lab hosts."""
import ipaddress
import re
import shutil
import subprocess
from defusedxml import ElementTree as ET

LAB_NETS = tuple(ipaddress.ip_network(n) for n in ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
PROFILES = {'quick': ['--top-ports', '20'], 'standard': ['--top-ports', '100']}


def validate_target(raw, allowed):
    try:
        ip = ipaddress.IPv4Address(raw.strip())
    except (ValueError, AttributeError) as exc:
        raise ValueError('Enter one literal IPv4 address, not a URL, hostname or range.') from exc
    if not any(ip in net for net in LAB_NETS) or str(ip) not in allowed:
        raise ValueError('Target must be a private/loopback IPv4 address explicitly listed in VULNGUARD_ALLOWED_HOSTS.')
    return str(ip)


def normalized_cpe(raw):
    # Deliberately reject complex escaped / packed CPE names instead of guessing.
    if not raw.startswith('cpe:/a:'):
        return None
    parts = raw[5:].split(':')
    if not 4 <= len(parts) <= 7 or any(not re.fullmatch(r'[A-Za-z0-9_.-]+', p) for p in parts):
        return None
    if parts[3] in ('-', '*'):
        return None
    return 'cpe:2.3:' + ':'.join(parts + ['*'] * (11 - len(parts)))


def parse_xml(xml):
    root = ET.fromstring(xml)
    if root.tag != 'nmaprun':
        raise ValueError('Unexpected Nmap XML root.')
    services = []
    for host in root.findall('host'):
        address = host.find("address[@addrtype='ipv4']")
        if address is None:
            continue
        for port in host.findall('ports/port'):
            state = port.find('state')
            if state is None or state.get('state') != 'open':
                continue
            service = port.find('service')
            attrs = service.attrib if service is not None else {}
            cpes = []
            if service is not None and attrs.get('method') == 'probed':
                cpes = sorted({c for node in service.findall('cpe') if (c := normalized_cpe(node.text or ''))})
            services.append(dict(host=address.get('addr'), port=int(port.get('portid')), protocol=port.get('protocol'),
                                 name=attrs.get('name', 'unknown'), product=attrs.get('product', ''), version=attrs.get('version', ''),
                                 confidence=attrs.get('conf', '0'), cpes=cpes, lookup='not requested'))
    return services


def scan(target, profile, allowed):
    target = validate_target(target, allowed)
    if profile not in PROFILES:
        raise ValueError('Unknown scan profile.')
    binary = shutil.which('nmap')
    if not binary:
        raise RuntimeError('Nmap is not installed. Install it using your package manager.')
    command = [binary, '-sT', '-sV', '--version-light', '-n', '-T2', '--max-retries', '1',
               '--host-timeout', '150s', *PROFILES[profile], '-oX', '-', target]
    try:
        result = subprocess.run(command, capture_output=True, timeout=180, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('Nmap exceeded its time budget; no complete result was saved.') from exc
    if result.returncode != 0:
        raise RuntimeError('Nmap returned an error. Check installation, permissions and lab connectivity.')
    root = ET.fromstring(result.stdout)
    finished = root.find('runstats/finished')
    if finished is None or finished.get('exit') != 'success':
        raise RuntimeError('Nmap did not report successful completion.')
    hosts = root.findall('host')
    if not any(h.find("status[@state='up']") is not None for h in hosts):
        raise RuntimeError('Host was not reported up. Check lab connectivity; no clean result is inferred.')
    if any(h.get('timedout') == 'true' for h in hosts):
        raise RuntimeError('Host scan timed out; results are incomplete.')
    return [s for s in parse_xml(result.stdout) if s['host'] == target]
