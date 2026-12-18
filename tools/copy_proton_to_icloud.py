"""Copy the Proton mailbox (via Bridge) into iCloud Mail. Read-only on Proton.
Idempotent: a message already in the destination folder (same Message-ID, or same
date+subject+size fingerprint when it has none) is skipped, so it can be re-run any
time (before and after the MX switch) to pick up new mail.

Folder map: Proton folder -> iCloud folder. Messages that sit only in Proton's
"All Mail" (in no real folder) go to "Archive". Proton Trash/Spam are copied too
(into "Proton - Cestino" / "Proton - Spam") so nothing is lost; nothing is deleted.
Usage: copy_proton_to_icloud.py [--dry-run] [--limit N]
"""
import imaplib, ssl, json, os, re, sys, time, email, email.utils, hashlib, argparse
ap = argparse.ArgumentParser(); ap.add_argument('--dry-run', action='store_true'); ap.add_argument('--limit', type=int, default=0)
ap.add_argument('--only', default='')
ap.add_argument('--src-login', default='', help='Bridge split mode: copy this address mailbox instead of the account login')
ap.add_argument('--shard', default='0/1', help='i/n: this worker copies the uids with uid %% n == i')
args = ap.parse_args()
SHARD_I, SHARD_N = map(int, args.shard.split('/'))
SRC = json.load(open(os.path.expanduser('~/.config/proton-mcp/config.json')))
DST_PATH = os.path.expanduser('~/.config/proton-mcp/config-icloud.json')
MAP = [  # (proton, icloud)
    ('INBOX', 'INBOX'),
    ('Sent', 'Sent Messages'),
    ('Archive', 'Archive'),
    ('Drafts', 'Drafts'),
    ('Folders/FlyItalyAdsb', 'FlyItalyAdsb'),
    ('Trash', 'Proton - Cestino'),
    ('Spam', 'Proton - Spam'),
]
ORPHANS_TO = 'Archive'
BATCH = 50
DST = None  # live destination connection, replaced on reconnect
FAILED = []
TOOBIG = []  # iCloud refuses them (size limit): kept on Proton, listed in logs/toobig-*.tsv

def log(*a):
    print(time.strftime('%d/%m %H:%M:%S'), f'[{args.shard}]', *a, flush=True)

def src_conn():
    ctx = ssl.create_default_context()
    if SRC.get('tls_cert_path'): ctx.load_verify_locations(cafile=SRC['tls_cert_path'])
    else: ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    c = imaplib.IMAP4(SRC['imap_host'], SRC['imap_port'], timeout=300); c.starttls(ssl_context=ctx)
    c.login(args.src_login or SRC['email'], SRC['bridge_password']); return c

def dst_conn():
    d = json.load(open(DST_PATH))
    c = imaplib.IMAP4_SSL(d['imap_host'], d['imap_port'], ssl_context=ssl.create_default_context(), timeout=300)
    c.login(d['email'], d['bridge_password']); return c

def q(name): return '"' + name.replace('\\', '\\\\').replace('"', '\\"') + '"'

HDR = '(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT)])'

def keys_of(conn, folder):
    """uid -> (key, flags, internaldate) for every message in folder."""
    typ, _ = conn.select(q(folder), readonly=True)
    if typ != 'OK': return {}
    typ, d = conn.uid('search', None, 'ALL')
    uids = d[0].split() if d and d[0] else []
    out = {}
    for i in range(0, len(uids), 500):
        typ, r = conn.uid('fetch', b','.join(uids[i:i+500]).decode(), HDR)
        for x in r:
            if not isinstance(x, tuple): continue
            meta = x[0].decode(errors='replace')
            uid = re.search(r'UID (\d+)', meta).group(1)
            flags = re.search(r'FLAGS \(([^)]*)\)', meta); flags = flags.group(1) if flags else ''
            idate = re.search(r'INTERNALDATE "([^"]+)"', meta); idate = idate.group(1) if idate else None
            size = re.search(r'RFC822\.SIZE (\d+)', meta); size = size.group(1) if size else '0'
            h = email.message_from_bytes(x[1])
            mid = (h.get('Message-ID') or '').strip().lower()
            key = 'mid:' + mid if mid else 'fp:' + hashlib.sha1(((h.get('Date') or '') + '|' + (h.get('Subject') or '') + '|' + size).encode(errors='replace')).hexdigest()
            out[uid] = (key, flags, idate)
    return out

def ensure_folder(dst, name):
    if name in ('INBOX',): return
    typ, d = dst.list()
    names = set()
    for l in d or []:
        m = re.match(rb'^\(([^)]*)\)\s+"([^"]*)"\s+"?(.*?)"?$', l)
        if m: names.add(m.group(3).decode())
    if name not in names:
        log('create folder', name)
        if not args.dry_run: dst.create(q(name))

def keep_flags(flags):
    return ' '.join(f for f in flags.split() if f in ('\\Seen', '\\Answered', '\\Flagged', '\\Draft'))

def copy(src, sfolder, dfolder, uids_keys, already):
    global DST, SRCC
    todo = [(u, k, fl, dt) for u, (k, fl, dt) in uids_keys.items() if k not in already and int(u) % SHARD_N == SHARD_I]
    log(f'{sfolder} -> {dfolder}: {len(uids_keys)} source, {len(todo)} to copy')
    if args.dry_run or not todo: return 0
    ensure_folder(DST, dfolder)
    SRCC.select(q(sfolder), readonly=True)
    done = 0
    for i in range(0, len(todo), BATCH):
        chunk = todo[i:i+BATCH]
        # Bridge drops connections (resync, restart of its IMAP server): reconnect and
        # re-select; uids stay valid within the same Bridge vault.
        for attempt in range(8):
            try:
                typ, r = SRCC.uid('fetch', ','.join(u for u, *_ in chunk), '(UID BODY.PEEK[])')
                break
            except (imaplib.IMAP4.abort, imaplib.IMAP4.error, OSError, ssl.SSLError) as e:
                log('  source reconnect after', type(e).__name__, str(e)[:100]); time.sleep(20 * (attempt + 1))
                try:
                    SRCC = src_conn(); SRCC.select(q(sfolder), readonly=True)
                except Exception as e2:
                    log('  source reconnect failed', type(e2).__name__)
        else:
            raise RuntimeError('source unreachable after 8 attempts')
        bodies = {}
        for x in r:
            if isinstance(x, tuple):
                bodies[re.search(rb'UID (\d+)', x[0]).group(1).decode()] = x[1]
        for u, k, fl, dt in chunk:
            raw = bodies.get(u)
            if raw is None: log('  missing body uid', u); continue
            ok = False
            for attempt in range(4):
                try:
                    fl2 = keep_flags(fl)
                    typ, resp = DST.append(q(dfolder), f'({fl2})' if fl2 else None, f'"{dt}"' if dt else None, raw)
                    if typ == 'OK': ok = True; break
                    log('  append not OK', sfolder, u, len(raw), resp)
                    break
                except (imaplib.IMAP4.abort, imaplib.IMAP4.error, OSError, ssl.SSLError) as e:
                    if 'TOOBIG' in str(e):
                        TOOBIG.append((sfolder, u, len(raw), k)); log('  too big for iCloud', sfolder, u, len(raw)); break
                    log('  reconnect after', type(e).__name__, str(e)[:120]); time.sleep(10 * (attempt + 1))
                    try: DST = dst_conn()
                    except Exception as e2: log('  reconnect failed', type(e2).__name__)
            if ok: already.add(k); done += 1
            elif not (TOOBIG and TOOBIG[-1][1] == u and TOOBIG[-1][0] == sfolder): FAILED.append((sfolder, u, len(raw)))
        log(f'  {dfolder}: {min(i+BATCH, len(todo))}/{len(todo)}')
        if args.limit and done >= args.limit: break
    return done

src = SRCC = src_conn()
DST = None if args.dry_run and not os.path.exists(DST_PATH) else dst_conn()
seen_in_folders = set(); total = 0
for sfolder, dfolder in MAP:
    if args.only and sfolder != args.only: continue
    sk = keys_of(SRCC, sfolder)
    seen_in_folders |= {k for k, *_ in sk.values()}
    already = {k for k, *_ in keys_of(DST, dfolder).values()} if DST else set()
    total += copy(src, sfolder, dfolder, sk, already)
if not args.only:
    allk = keys_of(SRCC, 'All Mail')
    orphans = {u: v for u, v in allk.items() if v[0] not in seen_in_folders}
    already = {k for k, *_ in keys_of(DST, ORPHANS_TO).values()} if DST else set()
    log(f'only in All Mail: {len(orphans)}')
    total += copy(src, 'All Mail', ORPHANS_TO, orphans, already)
log('copied this run:', total, '| failed:', len(FAILED))
for f in FAILED: log('  FAILED', *f)
if TOOBIG:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs', f"toobig-{(args.src_login or SRC['email']).replace('@', '_')}-{args.shard.replace('/', 'of')}.tsv"), 'w') as f:
        for t in TOOBIG: f.write('\t'.join(map(str, t)) + '\n')
    log('too big for iCloud (kept on Proton):', len(TOOBIG))
sys.exit(3 if FAILED else 0)
