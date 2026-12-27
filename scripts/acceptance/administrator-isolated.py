#!/usr/bin/env python3
"""Root peer in a private lab network. Exercise a non-enforcing daemon only."""
import argparse,shutil,hashlib,json,os,socket,sqlite3,stat,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
if not __debug__ or os.geteuid()!=0 or not os.environ.get('FLOWGATE_PARENT_NETNS') or os.environ['FLOWGATE_PARENT_NETNS']==os.readlink('/proc/self/ns/net'):
 raise SystemExit('Run with assertions enabled in the isolated root lab')
if not shutil.which('nft'):raise SystemExit('Install nft in the private guest before this test')
parser=argparse.ArgumentParser()
parser.add_argument('--binary',type=Path)
options=parser.parse_args()
binary=options.binary or ROOT/'build/flowgate'
if not options.binary and not binary.exists():
 binary=ROOT/'.workspace/flowgate'
binary=binary.resolve(strict=True)
assert binary.is_relative_to(ROOT) and binary.is_file() and os.access(binary,os.X_OK),binary
digest=hashlib.sha256(binary.read_bytes()).hexdigest()
if 'FLOWGATE_FIXTURE_SHA256' in os.environ:
 assert digest==os.environ['FLOWGATE_FIXTURE_SHA256'],(binary,digest,'wrong fixture binary')
run=Path(tempfile.mkdtemp(prefix='administrator-',dir=ROOT/'.workspace'))
api=run/'api';api.mkdir(mode=0o711);data=run/'data';data.mkdir(mode=0o700)
if len(os.fsencode(api/'other.monitor'))>=108:raise SystemExit('Shorter path needed for the administrator AF_UNIX sockets')
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(4)
principal=json.loads(subprocess.check_output([str(binary),'process',str(os.getpid())],timeout=5))
rule={'schema':2,'id':'service-fixture','version':1,'action':'allow','priority':100,'created':'2026-10-17T00:00:00Z','expires':'0001-01-01T00:00:00Z','disabled':False,'executable':principal['executable'],'filter':{'application':principal['application']['key'],'revision':principal['application']['revision'],'uid':0,'direction':'incoming','protocol':'tcp','local_port':listener.getsockname()[1],'remote_address':'127.0.0.1'}}
with sqlite3.connect(data/'rules.db')as db:
 db.execute('CREATE TABLE rules(id TEXT PRIMARY KEY,document TEXT NOT NULL CHECK(length(document)<=16384))');db.execute('PRAGMA user_version=1');db.execute('INSERT INTO rules VALUES(?,?)',(rule['id'],json.dumps(rule)))
db.close()
os.chmod(data/'rules.db',0o600)
def nft():return subprocess.check_output(['nft','-j','list','ruleset'],timeout=5)
before=nft();daemon=None
args=[str(binary),'serve','--database',str(data/'rules.db'),'--uid','0','--administrator','--socket']
def call(operation='list',suffix='',**kw):
 with socket.socket(socket.AF_UNIX) as c:
  c.settimeout(4);c.connect(str(api/('s'+suffix)));c.sendall((json.dumps({'version':1,'operation':operation,**kw})+'\n').encode());raw=b''
  while b'\n' not in raw:
   chunk=c.recv(65536);assert chunk;raw+=chunk;assert len(raw)<4*1024*1024
 return json.loads(raw)
def check_monitor(state,readonly):
 assert not state.get('error'),state.get('error')
 assert state['mode']==('host-monitor' if readonly else 'daemon-monitor') and state['backend_mode']=='daemon-monitor'
 assert state['read_only'] is readonly and state['generation']==gen
 assert state['enforcement']['state']==state['evaluation']['state']=='stopped'
 assert state['build']['executable_sha256']==digest,state['build']
 required={'explicit-administrator-v1','conditional-rule-delete-v1','conditional-rule-mutation-v1',
           'monitor-stop-v1','daemon-udp-monitor-v1','daemon-evaluation-v1'}
 caps=set(state['capabilities'])
 assert required<=caps and 'continuous-firewall-v1' not in caps,(required-caps,caps)
 # Root can operate the installed controllers. Neither endpoint can decide in monitoring.
 expected=dict(role='administrator',observation_scope='machine',policy_scope='machine',
               can_manage_rules=not readonly,can_manage_machine_rules=not readonly,
               can_view_measurements=True,can_control_traffic=not readonly,
               can_control_evaluation=not readonly,can_control_protection=False,can_decide=False)
 assert state['permissions']==expected,(state['permissions'],expected)
def monitor_snapshot():
 primary=call();companion=call(suffix='.monitor')
 check_monitor(primary,False);check_monitor(companion,True)
 for state in (primary,companion):
  assert not state.get('events'),state.get('events')
 assert (primary.get('rules') or [])==(companion.get('rules') or [])
 assert nft()==before,'monitoring refusal changed firewall'
 return primary.get('rules') or []
def refused(operation,code,**kw):
 prior=monitor_snapshot()
 reply=call(operation,**kw)
 assert reply.get('error_code')==code and reply.get('error'),(operation,code,reply.get('error_code'),reply.get('error'))
 assert not any(reply.get(k) for k in ('saved_rule','deleted_rule','decision','stopping')),operation
 assert daemon.poll() is None and monitor_snapshot()==prior,operation
 print('REFUSED',operation,kw.get('suffix') or 'primary',code,'unchanged',[(r['id'],r['version']) for r in prior],flush=True)
try:
 with (run/'daemon.log').open('w') as log:daemon=subprocess.Popen([*args,str(api/'s')],stdout=log,stderr=log)
 end=time.monotonic()+12
 while True:
  assert daemon.poll() is None,(run/'daemon.log').read_text()
  try:
   state=call()
   activity=state.get('activity') or {}
   if activity.get('rows') and any(p['uid']==0 and p['pid']==os.getpid() for p in (activity.get('processes') or {}).values()):
    ro=call(suffix='.monitor')
    break
  except (FileNotFoundError,ConnectionRefusedError):pass
  assert time.monotonic()<end,('administrator listener not observed',(run/'daemon.log').read_text())
  time.sleep(.05)
 gen=state['generation'];assert gen
 check_monitor(state,False);check_monitor(ro,True)
 print('READY',json.dumps(dict(binary=str(binary),sha256=digest,generation=gen,primary=state['permissions'],companion=ro['permissions'])),flush=True)
 for name in ('s','s.monitor'):
  status=(api/name).lstat()
  assert stat.S_ISSOCK(status.st_mode) and stat.S_IMODE(status.st_mode)==0o600 and status.st_uid==0,(name,status)
 initial=state['rules']
 assert len(initial)==1 and initial[0]['id']==rule['id'] and initial[0]['version']==1 and initial[0]['action']=='allow',initial
 for suffix in ('','.monitor'):
  refused('decide','unavailable',suffix=suffix,generation=gen,id='no-packet',action='allow',scope='once')
 change=dict(generation=gen,id=rule['id'],expected_version=1)
 proposed=dict(rule,action='block')
 refused('rule-delete','read_only',suffix='.monitor',**change)
 refused('rule-save','read_only',suffix='.monitor',rule=proposed,**change)
 assert call()['rules']==initial
 saved=call('rule-save',rule=proposed,**change);assert not saved.get('error'),saved
 block=saved['saved_rule']
 assert block['filter']['uid']==0 and block['version']==2 and block['action']=='block'
 assert block['id']==rule['id'] and block['filter']==initial[0]['filter']
 refused('rule-save','version_conflict',rule=rule,**change)
 refused('rule-delete','version_conflict',**change)
 current=call();check_monitor(current,False);assert current['rules']==[block]
 # This separate sender must reach the actual listener while the stored Block is inactive.
 marker=os.urandom(24)
 sender='import socket,sys\nwith socket.create_connection(("127.0.0.1",int(sys.argv[1])),timeout=3) as c:c.sendall(sys.stdin.buffer.read())'
 subprocess.run([sys.executable,'-I','-B','-c',sender,str(listener.getsockname()[1])],input=marker,check=True,timeout=5)
 accepted,peer=listener.accept()
 with accepted:
  accepted.settimeout(3)
  with accepted.makefile('rb') as stream:observed=stream.read(len(marker)+1)
 assert observed==marker and peer[0]=='127.0.0.1',(peer,observed)
 print('RECEIVED',json.dumps(dict(rule=block['id'],version=block['version'],mode=current['mode'],sender=marker.hex(),receiver=observed.hex())),flush=True)
 assert monitor_snapshot()==[block]
 second=subprocess.run([*args,str(api/'other')],capture_output=True,text=True,timeout=5)
 assert second.returncode and 'another daemon owns' in second.stderr,(second.returncode,second.stderr)
 assert not (api/'other').exists() and not (api/'other.monitor').exists()
 assert monitor_snapshot()==[block]
 deleted=call('rule-delete',generation=gen,id=rule['id'],expected_version=2)
 assert not deleted.get('error') and deleted['deleted_rule']==dict(id=rule['id'],version=2),deleted
 assert not call().get('rules')
 assert nft()==before,'root monitoring startup changed firewall'
 refused('monitor-stop','generation_conflict',generation='old')
 check_monitor(call(suffix='.monitor'),True)
 refused('monitor-stop','read_only',suffix='.monitor',generation=gen)
 stopped=call('monitor-stop',generation=gen);assert stopped['stopping']
 assert daemon.wait(6)==0
 assert not (api/'s').exists() and not (api/'s.monitor').exists()
 assert nft()==before,'monitor shutdown changed firewall'
 print('PASS root namespace daemon: machine-visible UID0, exact controller permissions, rule editing and conditional deletion, independent TCP receiver under stored Block in monitoring, private sockets, single writer, generation-scoped Stop, companion refusal and unchanged nft',flush=True)
 print('NOTE The actual API peer was UID0 in the lab. Non-root delegation and cross-UID authorization require separate evidence.',flush=True)
 print('EVIDENCE',run,flush=True)
finally:
 if daemon and daemon.poll()is None:daemon.terminate();daemon.wait(6)
 listener.close()
