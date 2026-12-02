from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from .intelligence import counts


def pdf_report(scan):
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=55, bottomMargin=48,
                            title=f"VulnGuard Assessment {scan['id']}", author='VulnGuard')
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='VGTitle', fontName='Helvetica-Bold', fontSize=28, leading=32, textColor=colors.HexColor('#12253D'), spaceAfter=10))
    styles.add(ParagraphStyle(name='VGBody', fontName='Helvetica', fontSize=9, leading=13, textColor=colors.HexColor('#25354A'), spaceAfter=5, splitLongWords=True))
    styles.add(ParagraphStyle(name='VGSection', fontName='Helvetica-Bold', fontSize=15, leading=19, textColor=colors.HexColor('#12253D'), spaceBefore=13, spaceAfter=8))
    styles.add(ParagraphStyle(name='VGWhite', parent=styles['VGBody'], textColor=colors.white, fontName='Helvetica-Bold'))
    def p(value, style='VGBody'):
        clean = ''.join(c if ord(c) >= 32 or c in '\n\t' else ' ' for c in str(value))
        return Paragraph(escape(clean).replace('\n','<br/>'), styles[style])
    def table(rows, widths):
        data = [[p(x, 'VGWhite' if i == 0 else 'VGBody') for x in r] for i,r in enumerate(rows)]
        t = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#12253D')),
                               ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.HexColor('#F1F5F9'),colors.white]),
                               ('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),8),('RIGHTPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7)]))
        return t
    r = scan['result']; services = r.get('services', []); findings = r.get('findings', [])
    demo = scan['mode'] == 'demo'
    story = [p('VULNGUARD / SECURITY ASSESSMENT'), p('Vulnerability assessment', 'VGTitle'),
             p(f"Assessment #{scan['id']}  |  {scan['created']}  |  {scan['mode'].upper()}"),
             p(f"Target: {scan['target']}  |  Profile: {scan['profile']}"),
             p('DEMONSTRATION: all findings are fictional.' if demo else 'Scope: authorized host only. Findings are unverified CPE-based candidates.'),
             p('01 / Executive summary','VGSection'), p(f'{len(services)} open services observed; {len(findings)} candidate findings.'),
             table([list(counts(findings)),list(counts(findings).values())], [doc.width/6]*6),
             p('Severity reflects CVSS base score, not business risk. No finding or failed lookup is not evidence of safety.'),
             p('02 / Service inventory','VGSection'),
             table([['Port','Service','Product / version','CVE lookup']]+[[f"{s['port']}/{s['protocol']}",s['name'],f"{s['product']} {s['version']}",s['lookup']] for s in services], [63,78,170,doc.width-311]),
             p('03 / Findings & remediation','VGSection')]
    if not findings: story.append(p('No candidate records were returned or lookup was unavailable. Review service coverage.'))
    for f in findings:
        story += [p(f"{f['id']}  |  {f['severity']}  |  CVSS {f['score'] if f['score'] is not None else 'unscored'}", 'VGSection'),
                  p(f"Service: {f['port']}/{f['protocol']}  |  {f['cpe']}"),p(f['description']),p('Recommended action: '+f['remediation'])]
        if f['source']: story.append(p(f['source']))
    story += [p('04 / Coverage & limitations','VGSection'),p('TCP only; selected common ports; banner and CPE inference can be wrong. No exploit validation, authenticated patch inventory, or configuration analysis. Vendor backports may invalidate a match. NVD queries are bounded and cached for 24 hours.')]
    story += [p(n) for n in r.get('notes', [])]
    story.append(p('NVD notice: This product uses data from the NVD API but is not endorsed or certified by the NVD.'))
    def page(canvas, d):
        w,h=A4; canvas.setStrokeColor(colors.HexColor('#0D9488')); canvas.setLineWidth(3); canvas.line(40,h-30,w-40,h-30)
        canvas.setFont('Helvetica',8); canvas.setFillColor(colors.HexColor('#52647A')); canvas.drawString(40,27,'VULNGUARD  /  CONFIDENTIAL' + ('  /  DEMO' if demo else '')); canvas.drawRightString(w-40,27,f'PAGE {d.page}')
    doc.build(story,onFirstPage=page,onLaterPages=page)
    return output.getvalue()
