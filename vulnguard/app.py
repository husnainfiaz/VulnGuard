import csv
import io
import os
import secrets
import threading
from pathlib import Path
from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for, jsonify
from .scanner import scan, validate_target, PROFILES
from .store import Store
from .intelligence import NVD, correlate, counts
from .demo import demo_result
from .reports import pdf_report


def create_app(config=None):
    app = Flask(__name__, instance_path=str(Path.cwd() / 'instance'))
    app.config.update(SECRET_KEY=secrets.token_hex(32), DATABASE=str(Path(app.instance_path) / 'vulnguard.sqlite'),
                      TRUSTED_HOSTS=['127.0.0.1','localhost'], SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict',
                      MAX_CONTENT_LENGTH=8192, ALLOWED_HOSTS={s.strip() for s in os.getenv('VULNGUARD_ALLOWED_HOSTS','127.0.0.1').split(',') if s.strip()},
                      SCAN_INLINE=False)
    if config: app.config.update(config)
    store = Store(app.config['DATABASE']); store.recover(); lock = threading.Lock()
    nvd = NVD(store)
    app.extensions['vg_store'] = store

    @app.before_request
    def local_only():
        if request.remote_addr not in ('127.0.0.1','::1'):
            abort(403)
        if request.method == 'POST':
            if not session.get('csrf') or not secrets.compare_digest(session['csrf'], request.form.get('csrf','')):
                abort(400, 'Invalid form token.')

    @app.after_request
    def headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.context_processor
    def helpers():
        if 'csrf' not in session: session['csrf'] = secrets.token_hex(32)
        return {'csrf': session['csrf'], 'counts': counts}

    def execute(scan_id, target, profile, mode, enrich):
        try:
            result = demo_result() if mode == 'demo' else correlate(scan(target, profile, app.config['ALLOWED_HOSTS']), nvd if enrich else None)
            store.finish(scan_id, result)
        except Exception as exc:
            app.logger.exception('Assessment failed')
            message = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else 'Assessment failed. See local console logs.'
            store.finish(scan_id, error=message[:300])
        finally:
            lock.release()

    @app.get('/')
    def dashboard():
        history = store.history()
        latest = next((s for s in history if s['status']=='complete'), None)
        return render_template('dashboard.html', history=history, latest=latest, allowed=sorted(app.config['ALLOWED_HOSTS']))

    @app.post('/scans')
    def start():
        mode = request.form.get('mode')
        if mode not in ('demo','live'): abort(400)
        profile = request.form.get('profile','quick') if mode=='live' else 'demo'
        try:
            if mode == 'live':
                if request.form.get('authorized') != 'yes': raise ValueError('Confirm written authorization before scanning.')
                target = validate_target(request.form.get('target',''), app.config['ALLOWED_HOSTS'])
                if profile not in PROFILES: raise ValueError('Invalid scan profile.')
            else: target = '192.0.2.10'
        except ValueError as exc:
            flash(str(exc)); return redirect(url_for('dashboard'))
        if not lock.acquire(blocking=False):
            flash('An assessment is already running. Open it from the history.'); return redirect(url_for('dashboard'))
        try:
            scan_id = store.create(target,profile,mode)
            args = (scan_id,target,profile,mode,request.form.get('enrich')=='yes')
            if app.config['SCAN_INLINE']: execute(*args)
            else: threading.Thread(target=execute,args=args,daemon=True).start()
        except Exception:
            lock.release(); raise
        return redirect(url_for('detail',scan_id=scan_id))

    def get(scan_id, complete=False):
        item = store.get(scan_id)
        if not item: abort(404)
        if complete and item['status']!='complete': abort(409)
        return item

    @app.get('/scans/<int:scan_id>')
    def detail(scan_id): return render_template('detail.html', scan=get(scan_id))

    @app.get('/scans/<int:scan_id>/status')
    def status(scan_id): return jsonify(status=get(scan_id)['status'])

    @app.get('/scans/<int:scan_id>/report.pdf')
    def report(scan_id):
        item = get(scan_id,True)
        return send_file(io.BytesIO(pdf_report(item)),mimetype='application/pdf',as_attachment=True,download_name=f'vulnguard-{scan_id}.pdf')

    @app.get('/scans/<int:scan_id>/export.json')
    def export_json(scan_id):
        response = jsonify(get(scan_id,True)); response.headers['Content-Disposition']=f'attachment; filename=vulnguard-{scan_id}.json'; return response

    @app.get('/scans/<int:scan_id>/export.csv')
    def export_csv(scan_id):
        item = get(scan_id,True); buffer=io.StringIO(); writer=csv.writer(buffer)
        writer.writerow(['mode','host','port','protocol','id','severity','cvss','description','remediation','source'])
        def safe(v):
            s = '' if v is None else str(v)
            return "'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\t','\r','\n')) else s
        for f in item['result']['findings']:
            writer.writerow([safe(v) for v in [item['mode'], *[f[k] for k in ('host','port','protocol','id','severity','score','description','remediation','source')]]])
        return send_file(io.BytesIO(buffer.getvalue().encode('utf-8-sig')),mimetype='text/csv',as_attachment=True,download_name=f'vulnguard-{scan_id}.csv')

    return app
