"""NVD CPE correlation; candidates are not verified vulnerabilities."""
import os
import time
import re
import requests

ENDPOINT = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'None', 'Unknown')


def severity(score):
    if score is None or not 0 <= score <= 10:
        return 'Unknown'
    if score >= 9: return 'Critical'
    if score >= 7: return 'High'
    if score >= 4: return 'Medium'
    if score > 0: return 'Low'
    return 'None'


def parse_cve(item):
    cve = item.get('cve', {})
    ident = cve.get('id', '')
    if not re.fullmatch(r'CVE-\d{4}-\d{4,}', ident) or cve.get('vulnStatus') == 'Rejected':
        return None
    score, vector = None, ''
    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30'):
        metrics = cve.get('metrics', {}).get(key, [])
        if metrics:
            metric = next((m for m in metrics if m.get('type') == 'Primary'), metrics[0])
            data = metric.get('cvssData', {})
            value = data.get('baseScore')
            if isinstance(value, (int, float)) and 0 <= value <= 10:
                score, vector = value, data.get('vectorString', '')
                break
    description = next((d.get('value', '') for d in cve.get('descriptions', []) if d.get('lang') == 'en'), '')
    return dict(id=ident, score=score, severity=severity(score), vector=vector,
                description=description[:1800], source='https://nvd.nist.gov/vuln/detail/' + ident,
                remediation='Confirm affected package and configuration with the vendor. Apply supported security updates and retest.')


class NVD:
    def __init__(self, store, session=None):
        self.store = store
        self.session = session or requests.Session()
        self.last_request = None

    def lookup(self, cpe):
        cached = self.store.cache_get(cpe, int(time.time()))
        if cached is not None:
            return cached
        if self.last_request is not None:
            time.sleep(max(0, 6 - (time.monotonic() - self.last_request)))
        self.last_request = time.monotonic()
        headers = {'apiKey': os.environ['NVD_API_KEY']} if os.getenv('NVD_API_KEY') else {}
        response = self.session.get(ENDPOINT, params={'cpeName': cpe, 'isVulnerable': '', 'noRejected': '', 'resultsPerPage': 50},
                                    headers=headers, timeout=(5, 20), allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError('NVD returned HTTP ' + str(response.status_code))
        payload = response.json()
        if 'vulnerabilities' not in payload or 'totalResults' not in payload:
            raise ValueError('Unexpected NVD response.')
        findings = [f for item in payload['vulnerabilities'] if (f := parse_cve(item))]
        result = {'findings': findings, 'truncated': payload['totalResults'] > len(payload['vulnerabilities'])}
        self.store.cache_set(cpe, int(time.time()), result)
        return result


def correlate(services, client=None):
    findings, lookups, notes = [], {}, []
    for service in services:
        if client is None:
            service['lookup'] = 'disabled'
            continue
        if not service['cpes']:
            service['lookup'] = 'no exact application CPE'
            continue
        states = []
        seen = set()
        for cpe in service['cpes']:
            if cpe not in lookups:
                if len(lookups) >= 8:
                    states.append('lookup budget reached')
                    continue
                try:
                    lookups[cpe] = client.lookup(cpe)
                except (requests.RequestException, RuntimeError, ValueError, KeyError, TypeError):
                    lookups[cpe] = None
                    notes.append('NVD lookup unavailable for ' + cpe)
            result = lookups[cpe]
            if result is None:
                states.append('lookup failed')
                continue
            states.append('partial (50 record limit)' if result['truncated'] else 'queried')
            for finding in result['findings']:
                if finding['id'] not in seen:
                    seen.add(finding['id'])
                    findings.append({**finding, 'host': service['host'], 'port': service['port'], 'protocol': service['protocol'], 'cpe': cpe})
        service['lookup'] = '; '.join(sorted(set(states)))
    return {'services': services, 'findings': sorted(findings, key=lambda f: -(f['score'] if f['score'] is not None else -1)), 'notes': notes}


def counts(findings):
    return {level: sum(f['severity'] == level for f in findings) for level in SEVERITIES}
