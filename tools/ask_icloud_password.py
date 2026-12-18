"""Ask the owner for the iCloud app-specific password in a hidden macOS dialog and
write ~/.config/proton-mcp/config-icloud.json (chmod 600). Never prints the value."""
import json, os, subprocess, sys
path = os.path.expanduser('~/.config/proton-mcp/config-icloud.json')
script = ('display dialog "Migrazione mail Proton → iCloud\n\nIncolla qui la password specifica per app '
          'creata su account.apple.com (nome: claude-mail).\nNon la scrivere in chat." '
          'default answer "" with hidden answer with title "Claude: password iCloud" '
          'buttons {"Annulla", "Salva"} default button "Salva" giving up after 7200')
r = subprocess.run(['osascript', '-e', script], capture_output=True, text=True)
out = r.stdout.strip()
if r.returncode != 0 or 'gave up:true' in out:
    print('NO_PASSWORD', r.returncode, 'gave up' if 'gave up:true' in out else r.stderr.strip()[:200]); sys.exit(1)
pw = out.split('text returned:', 1)[1].split(', gave up:')[0].strip().replace(' ', '')
if len(pw) != 19 or pw.count('-') != 3:
    print('UNEXPECTED_FORMAT len', len(pw)); sys.exit(2)
cfg = json.load(open(path)) if os.path.exists(path) else {}
cfg.update({
    'server_name': 'mail-icloud',
    'imap_host': 'imap.mail.me.com', 'imap_port': 993, 'imap_ssl': True,
    'smtp_host': 'smtp.mail.me.com', 'smtp_port': 587, 'smtp_starttls': True,
    'tls_verify': True,
    'bridge_password': pw,
})
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, 'w') as f: json.dump(cfg, f, indent=2)
os.chmod(path, 0o600)
print('SAVED', path)
