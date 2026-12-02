import pytest
from vulnguard.scanner import validate_target, parse_xml, normalized_cpe, scan
from vulnguard.intelligence import severity, parse_cve, correlate, NVD, counts
from vulnguard.store import Store
from vulnguard.demo import demo_result
from vulnguard.reports import pdf_report

@pytest.mark.parametrize('target',['8.8.8.8','192.168.1.1','127.0.0.1/24','localhost','-oX','http://127.0.0.1','169.254.1.1'])
def test_scope(target):
    with pytest.raises(ValueError): validate_target(target,{'127.0.0.1','8.8.8.8'})

def test_allowlist():
    assert validate_target('127.0.0.1',{'127.0.0.1'})=='127.0.0.1'
    assert validate_target('192.168.1.5',{'192.168.1.5'})=='192.168.1.5'

@pytest.mark.parametrize('score,level',[(None,'Unknown'),(0,'None'),(0.1,'Low'),(3.9,'Low'),(4,'Medium'),(7,'High'),(9,'Critical'),(10,'Critical'),(11,'Unknown')])
def test_severity(score,level): assert severity(score)==level

XML=b'''<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Example" version="1.2" method="probed" conf="10"><cpe>cpe:/a:example:web:1.2</cpe></service></port><port protocol="tcp" portid="23"><state state="closed"/></port><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"><cpe>cpe:/a:example:ssh:1.0</cpe></service></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'''

def test_xml():
    services=parse_xml(XML)
    assert [s['port'] for s in services]==[80,22]
    assert services[0]['cpes']==['cpe:2.3:a:example:web:1.2:*:*:*:*:*:*:*']
    assert services[1]['cpes']==[]
    assert normalized_cpe('cpe:/a:example:web') is None
    assert normalized_cpe('cpe:/a:example:web:-') is None

def test_xml_entity_rejected():
    with pytest.raises(Exception): parse_xml(b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun>&e;</nmaprun>')

def test_scan_command(monkeypatch):
    from types import SimpleNamespace
    import vulnguard.scanner as scanner
    monkeypatch.setattr(scanner.shutil,'which',lambda _: '/usr/bin/nmap')
    def run(command,**kwargs):
        assert command[-1]=='127.0.0.1' and '-sT' in command and '--script' not in command
        assert kwargs['timeout']==180 and 'shell' not in kwargs
        return SimpleNamespace(returncode=0,stdout=XML)
    monkeypatch.setattr(scanner.subprocess,'run',run)
    assert len(scan('127.0.0.1','quick',{'127.0.0.1'}))==2

CVE={'cve':{'id':'CVE-2099-9999','descriptions':[{'lang':'en','value':'Mock record'}],'metrics':{'cvssMetricV31':[{'type':'Primary','cvssData':{'baseScore':8.2}}]}}}

def test_cve():
    assert parse_cve(CVE)['severity']=='High'
    assert parse_cve({'cve':{'id':'CVE-2099-9999'}})['score'] is None
    assert parse_cve({'cve':{'id':'invalid'}}) is None

def test_cache_and_correlation(tmp_path):
    from unittest.mock import Mock
    db=Store(tmp_path/'db.sqlite'); sess=Mock(); sess.get.return_value.status_code=200
    sess.get.return_value.json.return_value={'vulnerabilities':[CVE], 'totalResults':51}
    client=NVD(db,sess); services=parse_xml(XML); result=correlate(services,client)
    assert len(result['findings'])==1 and 'partial' in services[0]['lookup']
    assert 'no exact' in services[1]['lookup']
    correlate(parse_xml(XML),client); assert sess.get.call_count==1
    assert sess.get.call_args.kwargs['params']['isVulnerable']==''

def test_lookup_failure():
    from unittest.mock import Mock
    client=Mock(); client.lookup.side_effect=RuntimeError('offline')
    result=correlate(parse_xml(XML),client)
    assert not result['findings'] and result['notes'] and result['services'][0]['lookup']=='lookup failed'

def test_store_report(tmp_path):
    db=Store(tmp_path/'db.sqlite'); ident=db.create('192.0.2.10','demo','demo')
    db.finish(ident,demo_result()); row=db.get(ident)
    assert row['status']=='complete' and counts(row['result']['findings'])['High']==2
    assert pdf_report(row).startswith(b'%PDF')
    abandoned=db.create('127.0.0.1','quick','live'); db.recover(); assert db.get(abandoned)['status']=='failed'
