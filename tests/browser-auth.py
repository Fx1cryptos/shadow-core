"""Run manually with the task's shared cloud Chromium and a completed dist build."""
import hashlib, json, os, pathlib, re, secrets, socket, subprocess, tempfile, time, urllib.request
root=pathlib.Path(__file__).resolve().parents[1]
tmp=pathlib.Path(tempfile.mkdtemp(prefix="fx1-browser-"))
data=tmp/'data';data.mkdir(mode=0o700);(tmp/'dist').symlink_to(root/'dist')
pw=secrets.token_hex(20);salt=secrets.token_hex(16)
digest=salt+':'+hashlib.scrypt(pw.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=64).hex()
now='2026-01-01T00:00:00Z'
for name,body in [('state.json',json.dumps({'version':1,'operators':[{'id':'ui-fixture','role':'admin','username':'ui-fixture','passwordHash':digest,'createdAt':now}],'settings':{'airGapForced':True}})),('audit.jsonl',json.dumps({'action':'fixture','timestamp':now,'id':'prior'})+'\n')]:
    f=data/name;f.write_text(body);f.chmod(0o600)
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
url=f'http://localhost:{port}'
proc=subprocess.Popen(['node',str(root/'server.ts')],cwd=tmp,env=dict(PATH=os.environ['PATH'],NODE_ENV='production',PORT=str(port),FX1_OWNER_ID='ui-fixture',FX1_SESSION_SECRET=secrets.token_hex(32),FX1_DATA_DIR=str(data)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def browser(*args):
    r=subprocess.run(['coderabbit-agent-browser',*args],capture_output=True,text=True)
    assert r.returncode==0,'Browser action failed: '+args[0]
    return r.stdout
def wait_for(text):
    for _ in range(40):
        snap=browser('snapshot')
        if text in snap:return snap
        time.sleep(.1)
    raise AssertionError('Missing expected UI: '+text)
try:
    for _ in range(50):
        try:urllib.request.urlopen(url+'/livez',timeout=.5);break
        except OSError:time.sleep(.1)
    browser('open',url);wait_for('Operator Username');browser('fill','input[type=text]','ui-fixture');browser('fill','input[type=password]',pw);browser('click','button[type=submit]')
    wait_for('ui-fixture');assert '/admin/dashboard' in browser('get','url')
    browser('reload');wait_for('ui-fixture')
    for width in [390,768,1440]:
        browser('set','viewport',str(width),'900');wait_for('Administrator dashboard')
        assert 'true' in browser('eval','document.documentElement.scrollWidth<=innerWidth')
    snap=wait_for('Sign out');ref=re.search(r'button "Sign out".*?ref=(e\d+)',snap).group(1)
    browser('click','@'+ref);wait_for('Operator Username')
    browser('open',url+'/admin/dashboard');wait_for('Operator Username');assert '/login' in browser('get','url')
    print('Synthetic browser login, refresh, three viewport widths, logout and direct-navigation denial passed.')
finally:
    proc.terminate();proc.wait();browser('open','about:blank')
