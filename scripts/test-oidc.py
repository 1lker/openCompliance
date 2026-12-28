import hashlib, http.cookiejar, json, os, secrets, shutil, socket, subprocess, sys, tempfile, time, uuid
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

project=Path(os.environ.get('OPEN_COMPLIANCE_OIDC_TEST_REPO', Path(__file__).resolve().parent.parent)).resolve()
binary=Path(os.environ.get('OPEN_COMPLIANCE_OIDC_TEST_BINARY',project/'target/debug/open-compliance-api')).resolve()
app_port=int(os.environ.get('OPEN_COMPLIANCE_OIDC_TEST_APP_PORT','4346'))
idp_port=int(os.environ.get('OPEN_COMPLIANCE_OIDC_TEST_IDP_PORT','4347'))
db_port=int(os.environ.get('OPEN_COMPLIANCE_OIDC_TEST_DB_PORT','4349'))
image='quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3'
postgres='postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93'
lab='open-compliance-ian22-'+secrets.token_hex(4)
pg,pidp=lab+'-db',lab+'-idp'
origin=f'http://127.0.0.1:{app_port}'
provider=f'http://localhost:{idp_port}'
issuer=provider+'/realms/oidc-lab'
other_issuer=provider+'/realms/oidc-policy-lab'
client='local-open-compliance'
other_client='local-open-compliance-policy'
acr='2'
secret=secrets.token_urlsafe(48)
pgpw=secrets.token_hex(16)
user_keys=[f'{mode}-{membership}' for mode in ('chromium','webkit') for membership in ('member','unlinked')]
user_keys += [f'{mode}-wrong-verifier-member' for mode in ('chromium', 'webkit')]
user_keys+=['replacement-member','issuer-policy-member','client-policy-member']
users={key:dict(subject=str(uuid.uuid4()),username=key,password=secrets.token_urlsafe(32),otp=secrets.token_hex(20))
       for key in user_keys}

class LabFailure(Exception): pass

def need(ok,message):
    if not ok: raise LabFailure(message)
def docker(*args, **kw):
    return subprocess.run(['docker',*args],capture_output=True,check=True,**kw)
def cleanup(name): subprocess.run(['docker','rm','-f','-v',name],capture_output=True)
def poll(operation, label):
    for _ in range(150):
        try:
            if operation():return
        except OSError:pass
        time.sleep(.5)
    raise LabFailure(label)
def opener(cookies=None):
    return build_opener(ProxyHandler({}),HTTPCookieProcessor(
        http.cookiejar.CookieJar() if cookies is None else cookies))
def request(http,url,payload=None,headers=None):
    fields={} if headers is None else dict(headers)
    if payload is not None: fields.update({'Origin':origin,'Content-Type':'application/json'})
    req=Request(url,data=json.dumps(payload).encode() if payload is not None else None,headers=fields)
    try: response=http.open(req,timeout=3)
    except HTTPError as exc: response=exc
    with response as r: return r.status, r.read()
def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=6)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()

def flow_execution(auth, requirement='REQUIRED', priority=10, **extra):
    return {'authenticator':auth,'authenticatorFlow':False,'requirement':requirement,'priority':priority,**extra}

stage='initialization'
try:
  ports=(app_port,idp_port,db_port)
  need(len(set(ports))==3 and all(1024<=port<=65535 for port in ports),'three distinct non-privileged port numbers are required')
  for port in ports:
    with socket.socket() as s: need(s.connect_ex(('127.0.0.1',port))!=0,f'loopback port {port} is already in use')
  with ExitStack() as lab_cleanup:
    scratch=Path(lab_cleanup.enter_context(tempfile.TemporaryDirectory(prefix='oc-ian22-fixture-')))
    frozen_binary=scratch/'open-compliance-api'
    shutil.copy2(binary,frozen_binary)
    binary=str(frozen_binary)
    dist=shutil.copytree(Path(project,'apps/web/dist'),scratch/'web')
    head=subprocess.check_output(['git','-C',project,'rev-parse','HEAD'],text=True).strip()
    source_names=subprocess.check_output(['git','-C',project,'ls-files','-c','-o','--exclude-standard','--',
        'apps/api','apps/web/src','apps/web/public','Cargo.toml','Cargo.lock'],text=True).splitlines()
    digest=lambda paths,root: hashlib.sha256(b''.join(
        str(file.relative_to(root)).encode()+b'\0'+hashlib.sha256(file.read_bytes()).digest()
        for file in sorted(paths) if file.is_file())).hexdigest()
    print('Frozen native SHA256:',hashlib.sha256(frozen_binary.read_bytes()).hexdigest(),flush=True)
    print('Frozen web SHA256:',digest(dist.rglob('*'),dist),flush=True)
    print('Source HEAD:',head,'working tree source SHA256:',digest({Path(project,item) for item in source_names},Path(project)),flush=True)
    imports=scratch/'import';imports.mkdir();imports.chmod(0o755)
    imported=[]
    for key, user in users.items():
      imported.append({'id':user['subject'],'username':user['username'],'enabled':True,'firstName':'Lab','lastName':'Fixture',
        'email':key+'@example.invalid','emailVerified':True,'credentials':[{'type':'password','value':user['password'],'temporary':False},
          {'type':'otp','userLabel':'Local TOTP','secretData':json.dumps({'value':user['otp']}),
           'credentialData':json.dumps({'subType':'totp','digits':6,'counter':0,'period':30,'algorithm':'HmacSHA1'})}]})
    realm={
      'realm':'oidc-lab','enabled':True,'sslRequired':'none','browserFlow':'Lab Browser',
      'otpPolicyType':'totp','otpPolicyAlgorithm':'HmacSHA1','otpPolicyDigits':6,'otpPolicyPeriod':30,'otpPolicyLookAheadWindow':1,
      'authenticatorConfig':[{'alias':'Lab Level Two','config':{'loa-condition-level':'2','loa-max-age':'0','loa-store-in-user-session':'true'}}],
      'authenticationFlows':[
        {'alias':'Lab Browser','providerId':'basic-flow','topLevel':True,'builtIn':False,'authenticationExecutions':[
          flow_execution('auth-username-password-form'),
          {'authenticatorFlow':True,'flowAlias':'Lab OTP','requirement':'CONDITIONAL','priority':20},
        ]},
        {'alias':'Lab OTP','providerId':'basic-flow','topLevel':False,'builtIn':False,'authenticationExecutions':[
          flow_execution('conditional-level-of-authentication',authenticatorConfig='Lab Level Two'),
          flow_execution('auth-otp-form',priority=20),
        ]},
      ],
      'clients':[{'clientId':client_id,'secret':secret,'clientAuthenticatorType':'client-secret','enabled':True,
        'protocol':'openid-connect','publicClient':False,'standardFlowEnabled':True,'directAccessGrantsEnabled':False,
        'redirectUris':[origin+'/api/oidc/callback'],'attributes':{'pkce.code.challenge.method':'S256'}}
        for client_id in (client,other_client)],
      'users':imported,
    }
    fixture=imports/'oidc-lab-realm.json';fixture.write_text(json.dumps(realm));fixture.chmod(0o644)
    alternate=imports/'oidc-policy-lab-realm.json'
    alternate.write_text(json.dumps({**realm,'realm':'oidc-policy-lab','users':[]}));alternate.chmod(0o644)
    stage='Docker services startup'
    docker('run','-d','--rm','--name',pg,'-p',f'127.0.0.1:{db_port}:5432','-e','POSTGRES_USER=oidclab',
      '-e','POSTGRES_PASSWORD','-e','POSTGRES_DB=oidclab',postgres,env={**os.environ,'POSTGRES_PASSWORD':pgpw});lab_cleanup.callback(cleanup,pg)
    docker('run','-d','--rm','--name',pidp,'--memory','1g','--cpus','2','-p',f'127.0.0.1:{idp_port}:8080',
      '--mount',f'type=bind,source={imports.resolve()},target=/opt/keycloak/data/import,readonly','-e','JAVA_OPTS_KC_HEAP=-Xms128m -Xmx512m',
      image,'start-dev','--import-realm',f'--hostname={provider}');lab_cleanup.callback(cleanup,pidp)
    poll(lambda: subprocess.run(['docker','exec',pg,'pg_isready','-h','127.0.0.1','-U','oidclab'],capture_output=True).returncode==0,'postgres readiness')
    base_env={k:v for k,v in os.environ.items()
      if not k.startswith('OPEN_COMPLIANCE_OIDC_') and k!='OPEN_COMPLIANCE_AUTH_MODE'}
    base_env.update(APP_BIND=f'127.0.0.1:{app_port}',APP_ORIGIN=origin,DATABASE_URL=f'postgres://oidclab:{pgpw}@127.0.0.1:{db_port}/oidclab',
      WEB_DIST=str(dist),DEMO_DATA='false',PUBLIC_DEMO='false')
    auth_env={**base_env,'OPEN_COMPLIANCE_AUTH_MODE':'oidc','OPEN_COMPLIANCE_OIDC_ISSUER':issuer,'OPEN_COMPLIANCE_OIDC_CLIENT_ID':client,
      'OPEN_COMPLIANCE_OIDC_CLIENT_SECRET':secret,'OPEN_COMPLIANCE_OIDC_REQUIRED_ACR':acr,'OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP':'true'}
    def cli(env,*args): return subprocess.run([binary,*args],env=env,capture_output=True,check=True,text=True).stdout.strip()
    def app(env):
      proc=subprocess.Popen([binary],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
      lab_cleanup.callback(stop,proc)
      def healthy():
        need(proc.poll() is None,'native application exited')
        return request(opener(),origin+'/api/health')[0]==200
      poll(healthy,'app health')
      return proc
    def refuse_start(env,message):
      proc=subprocess.run([binary],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=15)
      need(proc.returncode!=0 and message in proc.stderr,'startup did not refuse the expected authentication configuration')
    def options():
      status, body = request(opener(),origin+'/api/authentication')
      need(status==200,'authentication option status')
      return json.loads(body)
    def browser_session(user=None):
      receipt, sender = os.pipe()
      try:
        try:
          result=subprocess.run(['node',str(Path(__file__).with_name('test-oidc-browser.mjs'))],text=True,
            pass_fds=(sender,), input=json.dumps({'project':str(project),'origin':origin,'issuer':issuer,
                'assurance':acr,'users':users,'sessionFd':sender,'sessionUser':user}))
        finally:
          os.close(sender)
        need(result.returncode==0,'browser flow checks did not all pass')
        cookie=os.read(receipt,1024).decode('ascii')
      finally:
        os.close(receipt)
      need(cookie.startswith('oc_loopback_session='),'browser did not return a local test session')
      return cookie
    def assert_session(cookie, expected, message):
      need(request(opener(),origin+'/api/check-summaries',headers={'Cookie':cookie})[0]==expected,message)

    stage='authentication startup configuration'
    refuse_start({**base_env,'OPEN_COMPLIANCE_AUTH_MODE':'oidc'},
      'OIDC requires issuer, client ID, client secret, and required ACR settings')
    refuse_start({**base_env,'APP_ORIGIN':'https://127.0.0.1'},'set OPEN_COMPLIANCE_AUTH_MODE explicitly')
    print('Missing explicit OIDC settings and implicit HTTPS preview were refused',flush=True)
    stage='provisioning a genuine preview code and preview session'
    legacy=cli(base_env,'issue-access','default','legacy-preview-session','operator')
    still_valid=cli(base_env,'issue-access','default','unused-preview-code','operator')
    docker('exec','-i',pg,'psql','-X','-U','oidclab','-d','oidclab','-v','ON_ERROR_STOP=1',input=b"INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule) VALUES ('default','oidc-fixture','OIDC fixture check','Synthetic evidence','sample/local','2026-01-01T00:00:00Z','passed','Sign-in test');")
    preview=app(base_env)
    preview_cookies=http.cookiejar.CookieJar()
    previous=opener(preview_cookies)
    need(request(previous,origin+'/api/session',{'code':legacy})[0]==204,'preview setup requires a valid consumed code')
    preview_cookie=next((f'{entry.name}={entry.value}' for entry in preview_cookies if entry.name=='oc_loopback_session'),None)
    need(preview_cookie is not None,'preview setup must issue a local session')
    assert_session(preview_cookie,200,'preview setup requires a live old session')
    stop(preview)
    stage='matching native Keycloak discovery'
    poll(lambda:request(opener(),issuer+'/.well-known/openid-configuration')[0]==200,'Keycloak readiness')
    poll(lambda:request(opener(),other_issuer+'/.well-known/openid-configuration')[0]==200,'alternate Keycloak realm readiness')
    discovery=json.loads(request(opener(),issuer+'/.well-known/openid-configuration')[1])
    need(discovery['issuer']==issuer and 'S256' in discovery['code_challenge_methods_supported'],'Keycloak issuer and S256')
    stage='linking opted-in synthetic identities'
    for key,user in users.items():
      if key.endswith('-member'): cli(auth_env,'link-oidc-identity','default','fixture-'+key,user['subject'],'operator')
    stage='starting OIDC application and verifying preview bypass boundaries'
    oidc_app=app(auth_env)
    need(options()=={'oidc':True,'workspaceId':'default'},'OIDC auth options')
    assert_session(preview_cookie,401,'old preview session unexpectedly granted access')
    need(request(opener(),origin+'/api/session',{'code':still_valid})[0]==404,'preview code unexpectedly accepted under OIDC')
    print('OIDC options, valid preview-code rejection and preexisting session rejection passed',flush=True)
    stage='synthetic OIDC browser flow'
    cookie=browser_session()
    assert_session(cookie,200,'browser receipt must be valid before policy tests')
    stage='stored OIDC policy survives isolated public demo startup'
    stop(oidc_app)
    refuse_start(base_env,'explicit authentication mode is required')
    demo=app({**base_env,'DEMO_DATA':'true','PUBLIC_DEMO':'true'})
    need(options()=={'oidc':False,'workspaceId':None},'demo must expose only its public mode')
    status, data=request(opener(),origin+'/api/check-summaries',headers={'Cookie':cookie})
    evidence=json.loads(data)
    need(status==200 and evidence.get('access') is None and all(
      check['id']!='oidc-fixture' for check in evidence['checks']),'public demo must stay within synthetic evidence')
    stop(demo)
    oidc_app=app(auth_env)
    assert_session(cookie,200,'demo startup changed the stored OIDC policy')
    print('Stored OIDC policy refused implicit preview and survived public demo startup',flush=True)

    for name, setting, value, user in (
      ('required ACR','OPEN_COMPLIANCE_OIDC_REQUIRED_ACR','1',None),
      ('issuer','OPEN_COMPLIANCE_OIDC_ISSUER',other_issuer,'issuer-policy-member'),
      ('client ID','OPEN_COMPLIANCE_OIDC_CLIENT_ID',other_client,'client-policy-member'),
    ):
      stage=f'policy generation change for {name}'
      if user is not None: cookie=browser_session(user)
      assert_session(cookie,200,'the original-policy session must be valid before the change')
      stop(oidc_app)
      alternate_app=app({**auth_env,setting:value})
      need(options()=={'oidc':True,'workspaceId':'default'},'changed policy must still use OIDC')
      assert_session(cookie,401,'the old OIDC session survived the policy change')
      stop(alternate_app)
      oidc_app=app(auth_env)
      need(options()=={'oidc':True,'workspaceId':'default'},'restored policy must still use OIDC')
      assert_session(cookie,401,'restoring earlier settings revived the old session')
      print(f'Changing and restoring {name} kept the existing OIDC session invalid',flush=True)

    stage='explicit preview transition retires original preview credentials'
    stop(oidc_app)
    preview_env={**base_env,'OPEN_COMPLIANCE_AUTH_MODE':'preview'}
    app(preview_env)
    need(options()=={'oidc':False,'workspaceId':None},'explicit preview must expose its access-code mode')
    assert_session(preview_cookie,401,'return to preview revived the original preview session')
    need(request(opener(),origin+'/api/session',{'code':still_valid})[0]==401,
         'return to preview revived the original unused code')
    replacement=cli(preview_env,'issue-access','default','new-preview-session','operator')
    session=opener()
    need(request(session,origin+'/api/session',{'code':replacement})[0]==204,
         'a code issued after the explicit preview transition must sign in')
    need(request(session,origin+'/api/check-summaries')[0]==200,'the new preview session must grant scoped evidence access')
    print('Returning explicitly to preview retired old credentials and accepted a newly issued code',flush=True)
except LabFailure as exc:
  print(f'{stage}: {exc}',flush=True);sys.exit(1)
except Exception as exc:
  print(f'{stage} failed ({type(exc).__name__})',flush=True);sys.exit(1)
