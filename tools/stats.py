"""Mailbox inventory through Bridge: messages per folder, All Mail size, and which
address or forward the last two months of mail came in through. Read-only."""
import imaplib, ssl, json, os, re, sys, collections, email.utils
cfg = json.load(open(os.path.expanduser('~/.config/proton-mcp/config.json')))
ctx = ssl.create_default_context()
if cfg.get('tls_cert_path'): ctx.load_verify_locations(cafile=cfg['tls_cert_path'])
else: ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
c = imaplib.IMAP4(cfg['imap_host'], cfg['imap_port'], timeout=120); c.starttls(ssl_context=ctx)
c.login(cfg['email'], cfg['bridge_password'])
folders = ['INBOX','Archive','Sent','Drafts','Spam','Trash','Folders/FlyItalyAdsb','Labels/Notes','Starred','All Mail']
for f in folders:
    typ, d = c.status(f'"{f}"', '(MESSAGES)')
    print(f, d[0].decode())
# total size of All Mail
c.select('"All Mail"', readonly=True)
typ, d = c.uid('search', None, 'ALL'); uids = d[0].split()
tot = 0
for i in range(0, len(uids), 2000):
    typ, r = c.uid('fetch', b','.join(uids[i:i+2000]).decode(), '(RFC822.SIZE)')
    for x in r:
        if isinstance(x, bytes):
            m = re.search(rb'RFC822\.SIZE (\d+)', x)
            if m: tot += int(m.group(1))
print('All Mail messages', len(uids), 'size GB', round(tot/1e9, 2))
# who the last 60 days were addressed to / forwarded for
typ, d = c.uid('search', None, 'SINCE', '18-Oct-2026'); recent = d[0].split()
cnt = collections.Counter()
for i in range(0, len(recent), 500):
    typ, r = c.uid('fetch', b','.join(recent[i:i+500]).decode(), '(BODY.PEEK[HEADER.FIELDS (TO DELIVERED-TO X-FORWARDED-FOR X-FORWARDED-TO X-ORIGINAL-TO)])')
    for x in r:
        if isinstance(x, tuple):
            h = x[1].decode(errors='replace').lower()
            fwd = re.search(r'x-forwarded-for:\s*([^\s]+)', h)
            if fwd: key = 'fwd:' + fwd.group(1).split('@')[-1]
            else:
                dt = re.search(r'delivered-to:\s*([^\s]+)', h)
                to = dt.group(1) if dt else (re.search(r'to:.*?([\w.+-]+@[\w.-]+)', h) or [None,'?'])[1]
                key = 'to:' + to.split('@')[-1]
            cnt[key] += 1
print('since 18/10:', len(recent))
for k, v in cnt.most_common(25): print(' ', v, k)
c.logout()
