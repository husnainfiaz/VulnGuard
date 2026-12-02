import pytest
pytest.importorskip('flask')
from vulnguard.app import create_app

@pytest.fixture
def client(tmp_path):
    app=create_app({'TESTING':True,'SCAN_INLINE':True,'DATABASE':str(tmp_path/'test.sqlite')})
    return app.test_client()

def token(client):
    assert client.get('/').status_code==200
    with client.session_transaction() as s: return s['csrf']

def test_demo_and_exports(client):
    response=client.post('/scans',data={'csrf':token(client),'mode':'demo'},follow_redirects=True)
    assert response.status_code==200 and b'DEMO-001' in response.data
    assert client.get('/scans/1/report.pdf').data.startswith(b'%PDF')
    assert b'DEMO-001' in client.get('/scans/1/export.csv').data
    assert client.get('/scans/1/export.json').json['mode']=='demo'
    assert client.get('/scans/1/status').json['status']=='complete'

def test_csrf_and_scope(client):
    assert client.post('/scans',data={'mode':'demo'}).status_code==400
    csrf=token(client)
    assert client.post('/scans',data={'csrf':csrf,'mode':'live','target':'8.8.8.8','authorized':'yes'}).status_code==302
    assert client.get('/scans/1').status_code==404
    assert client.get('/',environ_overrides={'REMOTE_ADDR':'192.168.1.2'}).status_code==403
    assert client.get('/',headers={'Host':'evil.example'}).status_code==400
