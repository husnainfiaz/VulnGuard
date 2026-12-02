"""Entirely fictional demonstration data; no network access."""
from .intelligence import severity


def demo_result():
    services = [dict(host='192.0.2.10', port=p, protocol='tcp', name=n, product=product, version='demo', confidence='10', cpes=[], lookup='synthetic')
                for p,n,product in [(22,'ssh','Example SSH'),(80,'http','Example Web'),(443,'https','Example TLS'),(5432,'postgresql','Example Database')]]
    findings = []
    for i, (port, score, desc, fix) in enumerate([
        (80, 9.8, 'Illustrative outdated web component.', 'Upgrade the web component and verify vendor guidance.'),
        (22, 8.1, 'Illustrative unsupported SSH package.', 'Upgrade the package and review access policy.'),
        (5432, 7.5, 'Illustrative database software issue.', 'Apply supported updates and restrict database access.'),
        (443, 5.3, 'Illustrative TLS component issue.', 'Review supported TLS configuration and update.'),
        (80, 3.1, 'Illustrative information exposure.', 'Review server configuration and minimize disclosed metadata.')], 1):
        findings.append(dict(id=f'DEMO-{i:03}', score=score, severity=severity(score), vector='', description=desc,
                             remediation=fix, source='', host='192.0.2.10', port=port, protocol='tcp', cpe='synthetic'))
    return dict(services=services, findings=findings, notes=['Synthetic demonstration only. No hosts contacted and no real CVEs claimed.'])
