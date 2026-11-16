"""Render captured terminal output as an SVG terminal window (assets/demo.svg).

    GWSADMIN_DEMO=1 go test -count=1 -run TestDemo -v . > demo.txt
    python3 scripts/termshot.py demo.txt assets/demo.svg \
        "gwsadmin offboard ana@example.com luis@example.com --dir ana__luis"

The third argument is the command shown at the prompt; it must be the one TestDemo runs.
"""
import sys, html, re
src, dst, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
lines = []
for raw in open(src, encoding='utf-8', newline='\n').read().split('\n'):
    if raw.startswith(('=== RUN', '--- PASS', 'PASS', 'ok  ')):
        continue
    lines.append(raw.split('\r')[-1])   # a terminal overwrites the line on \r
while lines and not lines[-1].strip():
    lines.pop()
FS, LH, CW, PAD, BAR = 13, 19, 8.15, 22, 38
cols = max(len(cmd) + 2, max(len(l) for l in lines))
W = int(PAD * 2 + cols * CW)
H = BAR + PAD + (len(lines) + 2) * LH + PAD - 6
C = dict(bg='#0d1117', bar='#161b22', fg='#c9d1d9', dim='#8b949e', ok='#3fb950', head='#58a6ff', warn='#d29922', border='#30363d')
def span(text, color=None, bold=False):
    a = ''
    if color: a += ' fill="%s"' % color
    if bold: a += ' font-weight="700"'
    return '<tspan%s>%s</tspan>' % (a, html.escape(text).replace(' ', '\u00a0'))
def paint(line):
    if re.match(r'^\[(\d+|plan)\] ', line):
        return span(line, C['head'], True)
    m = re.match(r'^(  \S+\s+\S+\s+)(PASS)(.*)$', line)
    if m:
        return span(m.group(1)) + span('PASS', C['ok'], True) + span(m.group(3), C['dim'])
    if re.match(r'^(Source|Target|Mode):', line):
        k, v = line.split(':', 1)
        return span(k + ':', C['dim']) + span(v, None, True)
    if 'forwards mail' in line or 'delegate of the source' in line or line.strip().startswith('aliases of'):
        return span(line, C['warn'])
    if line.startswith('Nothing was changed') or line.startswith('Plan written'):
        return span(line, C['ok'])
    return span(line)
out = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-label="Terminal: %s">' % (W, H, W, H, html.escape(cmd, quote=True)),
       '<rect x="0.5" y="0.5" width="%d" height="%d" rx="10" fill="%s" stroke="%s"/>' % (W - 1, H - 1, C['bg'], C['border']),
       '<path d="M0.5 %d V10.5 a10 10 0 0 1 10 -10 H%.1f a10 10 0 0 1 10 10 V%d Z" fill="%s" stroke="%s"/>' % (BAR, W - 10.5, BAR, C['bar'], C['border'])]
for i, col in enumerate(['#ff5f57', '#febc2e', '#28c840']):
    out.append('<circle cx="%d" cy="%d" r="6" fill="%s"/>' % (20 + i * 20, BAR // 2, col))
out.append('<text x="%d" y="%d" text-anchor="middle" font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif" font-size="12" fill="%s">gwsadmin</text>' % (W // 2, BAR // 2 + 4, C['dim']))
out.append('<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,Liberation Mono,monospace" font-size="%d" fill="%s" xml:space="preserve">' % (FS, C['fg']))
y = BAR + PAD + 4
out.append('<text x="%d" y="%d">%s%s</text>' % (PAD, y, span('$ ', C['ok'], True), span(cmd, None, True)))
y += LH
for l in lines:
    y += LH
    if l.strip():
        out.append('<text x="%d" y="%d">%s</text>' % (PAD, y, paint(l)))
out.append('</g></svg>')
open(dst, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
print(W, H, len(lines))
