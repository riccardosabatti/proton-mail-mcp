"""Who writes to this Proton address directly (not via a forward), last 12 months:
one line per sender domain with count, last date and last subject. Read-only."""
import imaplib, ssl, json, os, re, collections, email, email.utils, email.header
cfg = json.load(open(os.path.expanduser('~/.config/proton-mcp/config.json')))
ctx = ssl.create_default_context()
if cfg.get('tls_cert_path'): ctx.load_verify_locations(cafile=cfg['tls_cert_path'])
else: ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # Bridge loopback self-signed, as in server.py
c = imaplib.IMAP4(cfg['imap_host'], cfg['imap_port'], timeout=300); c.starttls(ssl_context=ctx); c.login(cfg['email'], cfg['bridge_password'])
# Addresses to count (default: the account login): extra ones as arguments.
import sys
WATCH = [a.lower() for a in ([cfg['email']] + sys.argv[1:])]
c.select('"All Mail"', readonly=True)
typ, d = c.uid('search', None, 'SINCE', '18-Dec-2025'); uids = d[0].split()
dom = collections.defaultdict(lambda: {'n': 0, 'last': '', 'names': collections.Counter(), 'subj': ''})
for i in range(0, len(uids), 500):
    typ, r = c.uid('fetch', b','.join(uids[i:i+500]).decode(), '(BODY.PEEK[HEADER.FIELDS (FROM TO DELIVERED-TO X-FORWARDED-FOR DATE SUBJECT)])')
    for x in r:
        if not isinstance(x, tuple): continue
        h = email.message_from_bytes(x[1])
        if h.get('X-Forwarded-For'): continue
        rcpt = ((h.get('Delivered-To') or '') + ' ' + (h.get('To') or '')).lower()
        if not any(a in rcpt for a in WATCH): continue
        name, addr = email.utils.parseaddr(str(email.header.make_header(email.header.decode_header(h.get('From') or ''))))
        dm = addr.split('@')[-1].lower()
        parts = dm.split('.'); base = '.'.join(parts[-3:]) if len(parts) > 2 and parts[-2] in ('co', 'com') else '.'.join(parts[-2:])
        try: dt = email.utils.parsedate_to_datetime(h.get('Date')).strftime('%Y-%m-%d')
        except Exception: dt = ''
        e = dom[base]; e['n'] += 1; e['names'][name or addr] += 1
        if dt >= e['last']:
            e['last'] = dt
            try: e['subj'] = str(email.header.make_header(email.header.decode_header(h.get('Subject') or '')))[:70]
            except Exception: e['subj'] = (h.get('Subject') or '')[:70]
rows = sorted(dom.items(), key=lambda kv: -kv[1]['n'])
print(len(uids), 'messages scanned;', sum(v['n'] for v in dom.values()), 'addressed to the proton.me address;', len(rows), 'sender domains')
for k, v in rows:
    print(f"{v['n']:5d}  {v['last']}  {k:32s}  {v['names'].most_common(1)[0][0][:30]:30s}  {v['subj']}")
