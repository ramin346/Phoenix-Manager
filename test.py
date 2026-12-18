"""Loopback integration tests; no privileges or Internet required."""
import tempfile,subprocess as sp,os,socket,time,contextlib,ssl,struct
from pathlib import Path

def listener():
 s=socket.socket()
 s.bind(('127.0.0.1',0))
 s.listen()
 s.settimeout(5)
 return s
def port():
 with listener() as s:return s.getsockname()[1]
def connect(p):
 return socket.create_connection(('127.0.0.1',p),3)
def start(role,**env):
 proc=sp.Popen([exe],cwd=root/role,env=dict(os.environ,ROLE=role,**env))
 stack.callback(proc.wait)
 stack.callback(proc.terminate)
 time.sleep(.25)
 assert proc.poll() is None
 return proc
def exchange(mode='off'):
 with connect(front) as client:
  client.sendall(b'ping')
  with backend.accept()[0] as server:
   server.settimeout(3)
   ip,src=client.getsockname()
   dest,_=client.getpeername()
   if mode=='v1':
    header=f'PROXY TCP4 {ip} {dest} {src} {front}\r\n'.encode()
   if mode=='v2':
    header=b'\r\n\r\n\0\r\nQUIT\n'+struct.pack('!BBH4s4sHH',33,17,12,socket.inet_aton(ip),socket.inet_aton(dest),src,front)
   if mode!='off':
    assert server.recv(len(header),socket.MSG_WAITALL)==header
   assert server.recv(4,socket.MSG_WAITALL)==b'ping'
   server.sendall(b'pong')
   assert client.recv(4,socket.MSG_WAITALL)==b'pong'

with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
 root=Path(tmp)
 exe=root/'core'
 sp.run(['go','build','-buildvcs=false','-o',exe,'.'],check=True)
 for role in ('entry','exit','invalid'):
  (root/role).mkdir()
  sp.run('openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -x509 -days 1 -subj /CN=phoenix.local -addext subjectAltName=DNS:phoenix.local -addext basicConstraints=critical,CA:FALSE -keyout key.pem -out cert.pem'.split(),cwd=root/role,check=True)
 pair=Path('pair.py').resolve()
 hostport=port()
 with sp.Popen(['python3',pair,'exit',str(hostport),'29985 30000'],cwd=root/'exit',stdout=sp.PIPE,text=True) as offer:
  try:
   offer.stdout.readline()
   code=offer.stdout.readline().strip()
   assert code.startswith("PHX-")
   bad=code[:30]+('a' if code[30]!='a' else 'b')+code[31:]
   sp.run(['python3',pair,'entry',str(hostport),'127.0.0.1'],cwd=root/'entry',
          input=f'invalid\n{bad}\n{code}{code}\n',text=True,timeout=8,check=True)
   assert offer.wait(timeout=3)==0
  finally:
   if offer.poll() is None: offer.kill()
 for a,b in [('entry','exit'),('exit','entry')]:
  temp=root/a/'peer.tmp'
  assert temp.read_bytes()==(root/b/'cert.pem').read_bytes()
  temp.rename(root/a/'peer.pem')
 assert (root/'entry/ports.tmp').read_text()=='29985 30000'
 print('PASS pairing, bad token rejection and duplicate paste')
 backend=stack.enter_context(listener())
 front=backend.getsockname()[1]
 # Entry uses another loopback address to emulate separate hosts.
 p1,p2=port(),port()
 def relay(p):return start('exit',LISTEN=f'127.0.0.1:{p}',PORTS=str(front))
 first=relay(p1)
 env=dict(PORTS=str(front),BIND='127.0.0.2',PATHS=f'127.0.0.1:{p1} 127.0.0.1:{p2}')
 entry=start('entry',**env)
 def connect(p):return socket.create_connection(('127.0.0.2',p),3)
 exchange()
 second=relay(p2)
 first.terminate();first.wait()
 exchange()
 print('PASS primary and fallback',flush=True)
 sp.run([exe,'bench'],cwd=root/'entry',env=dict(os.environ,ROLE='entry',**env),timeout=10,check=True)
 for who,p in [('invalid',front),('entry',1)]:
  ctx=ssl.create_default_context(cafile=str(root/'exit/cert.pem'))
  ctx.load_cert_chain(root/who/'cert.pem',root/who/'key.pem')
  with socket.create_connection(('127.0.0.1',p2),3) as raw:
   try:
    with ctx.wrap_socket(raw,server_hostname='phoenix.local') as s:
     s.sendall(struct.pack('!H',p))
     assert not s.recv(1)
   except (ssl.SSLError,ConnectionResetError):
    if who=='entry':raise
 print('PASS reject unknown peer and disallowed port')

 for mode in ('v1','v2','off'):
  entry.terminate();entry.wait()
  entry=start('entry',**env,**{f'PROXY_{front}':mode})
  exchange(mode)
  print('PASS PROXY',mode,'with payload and reply')
