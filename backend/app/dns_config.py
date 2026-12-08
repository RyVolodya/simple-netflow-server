"""Validate configured upstream DNS and preserve Docker service discovery."""
import ipaddress
import os
import subprocess
import sys

FIELDS = {'ipv4_primary': 4, 'ipv4_secondary': 4, 'ipv6_primary': 6, 'ipv6_secondary': 6}

def configuration(env=None):
    env = os.environ if env is None else env
    result = {}
    for key, version in FIELDS.items():
        value = env.get('BACKEND_DNS_' + key.upper(), '').strip()
        if value:
            address = ipaddress.ip_address(value)
            if address.version != version or '%' in value:
                raise ValueError(f'Invalid BACKEND_DNS_{key.upper()}: {value}')
            result[key] = str(address)
        else:
            result[key] = None
    if not any(result.values()):
        legacy = env.get('BACKEND_DNS', '').strip()
        if legacy:
            address = ipaddress.ip_address(legacy)
            if '%' in legacy:
                raise ValueError('Scoped DNS addresses are not supported')
            result[f'ipv{address.version}_primary'] = str(address)
    return result

def start():
    config = configuration()
    servers = list(dict.fromkeys(v for v in config.values() if v))
    if servers:
        # Forward Docker service names to embedded DNS; all other queries use
        # configured upstreams. A local forwarder avoids libc's three-server limit.
        args = ['dnsmasq', '--conf-file=/dev/null', '--no-resolv', '--no-hosts',
                '--listen-address=127.0.0.1', '--bind-interfaces', '--strict-order',
                '--pid-file=/tmp/netflow-dnsmasq.pid', '--cache-size=0']
        args += ['--server=//127.0.0.11']
        args += ['--server=' + server for server in servers]
        subprocess.run(args + ['--test'], check=True)
        subprocess.run(args, check=True)
        with open('/etc/resolv.conf', 'w') as f:
            f.write('nameserver 127.0.0.1\noptions ndots:0\n')
    os.execvp(sys.argv[1], sys.argv[1:])

if __name__ == '__main__':
    start()
