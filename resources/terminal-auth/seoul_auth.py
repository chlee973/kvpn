"""Seoul Ivanti + Cube portal HTTP adapter. No browser, token logging or enrollment.
Protocol mirrors Seoul portal RedirectPage/AuthPush/AuthMobileApp and axios headers.
Uses upstream kvpn only for Ivanti form handling and opt-in macOS Keychain storage.
"""
import base64
import getpass
import hashlib
import hmac
import html as html_lib
import http.cookiejar
import json
import re
import select
import ssl
import sys
import time
import urllib.parse as U
import urllib.request as R
from pathlib import Path

import terminal_ui as ui

PORTAL = 'https://kaistotp.kaist.ac.kr'
GATEWAY = 'https://kvpns.kaist.ac.kr'
CLIENT = 'rLHS3p0KM3yTaPar'
_BUNDLED_CA = Path(__file__).resolve().parent.parent / 'ca-bundle.pem'
CA = str(_BUNDLED_CA) if _BUNDLED_CA.is_file() else None
UA = ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36')

class AuthError(Exception):
    """Messages contain stage names only, never server URLs or response bodies."""


def packed(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def check_url(url, origin):
    p = U.urlsplit(url)
    if p.scheme != 'https' or p.hostname != U.urlsplit(origin).hostname or p.port not in (None,443) or p.username or p.password:
        raise AuthError('인증 서버 주소 검증 실패')
    return url

class Guard(R.BaseHandler):
    handler_order = 100
    def __init__(self, origin): self.origin = origin
    def https_request(self, req):
        check_url(req.full_url,self.origin)
        return req
    def http_request(self, req): raise AuthError('보안 연결이 필요합니다')

class Raw(R.HTTPErrorProcessor):
    def http_response(self, request, response): return response
    https_response = http_response


def opener(origin, raw=False):
    jar = http.cookiejar.CookieJar()
    handlers = [Guard(origin),R.HTTPCookieProcessor(jar),R.HTTPSHandler(context=ssl.create_default_context(cafile=CA))]
    if raw: handlers.append(Raw())
    op = R.build_opener(*handlers)
    op.addheaders = [('User-Agent', UA)]
    return op,jar


def gateway_error(text, secrets=()):
    m = re.search(r'<p\b[^>]*color\s*:\s*#?(?:ff0000|red)\b[^>]*>(.*?)</p>', text or '', re.I | re.S)
    if not m:
        return None
    msg = re.sub(r'\s+', ' ', html_lib.unescape(re.sub(r'<[^>]+>', ' ', m.group(1)))).strip()
    if not msg:
        return None
    for secret in secrets:
        if secret and secret in msg:
            return None
    # A gateway can echo other identifiers too. Show only recognized public text.
    return msg if msg in ('OTP 계정을 찾을수가 없습니다.',) else None

class Portal:
    def __init__(self):
        self.http,self.cookies = opener(PORTAL,True)
        self.storage = {'locale':'ko'}
        self.page = 'e'
        self.oauth = None
        self.push_id = None

    def headers(self, body=None):
        token = self.storage.get('challenge','')
        if body is not None:
            stamp = int(time.time()*1000)
            key = (token+format(stamp//30,'X')).encode()
            token += '.'+hmac.new(key,body,hashlib.sha256).hexdigest()+'.'+str(stamp)
        encoded = U.quote(packed(self.storage),safe="~()*!.'-_")
        return {'X-Challenge-Token':token+':'+self.page,
                'X-Session-Storage':base64.b64encode(encoded.encode()).decode()}

    def request(self, path, method='GET', value=None, api=True):
        url = check_url(U.urljoin(PORTAL,path),PORTAL)
        body = packed(value).encode() if value is not None else None
        headers = self.headers(body) if api else {}
        if body is not None: headers['Content-Type']='application/json'
        req = R.Request(url,data=body,headers=headers,method=method)
        with self.http.open(req,timeout=20) as res:
            status, hdr, text = res.status,res.headers,res.read(2_000_001).decode('utf-8')
        if len(text)>2_000_000: raise AuthError('인증 응답 크기 초과')
        if api:
            if hdr.get('X-Redirect-Page') == 'error': raise AuthError('인증 세션이 만료되었습니다')
            token = hdr.get('X-Challenge-Token')
            if token:
                parts=token.split('.')
                if len(parts)==3:
                    key=(parts[0]+format(int(parts[2])//30,'X')).encode()
                    wanted=hmac.new(key,text.encode(),hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(wanted,parts[1]): raise AuthError('인증 응답 검증 실패')
                    if parts[0]: self.storage['challenge']=parts[0]
                elif len(parts)==1: self.storage['challenge']=token
                else: raise AuthError('인증 응답 형식 변경')
        if not 200<=status<400: raise AuthError('인증 서버 오류 (HTTP %d)'%status)
        return status,hdr,text

    def api(self,path,method='GET',value=None):
        status,_,text=self.request(path,method,value)
        if status!=200: raise AuthError('인증 API 응답 변경')
        try: return json.loads(text)
        except ValueError: raise AuthError('인증 API 응답 형식 변경') from None

    def walk(self,url):
        for _ in range(12):
            check_url(url,PORTAL)
            status,hdr,body=self.request(url,api=False)
            if status in (301,302,303,307,308):
                if not hdr.get('Location'): raise AuthError('인증 이동 응답 누락')
                url=U.urljoin(url,hdr['Location'])
                continue
            return url,body
        raise AuthError('인증 이동 횟수 초과')

    def prepare(self,gateway,username,password,kvpn):
        self.username=username
        self.storage['ip']=str(self.api('/domain/client')['client'])
        activation=self.api('/v7/portal.do?'+U.urlencode({'cmd':'AuthPortal.redirect','user_name':username}),'POST')
        if activation.get('success')!='true': raise AuthError('서울 VPN 계정 확인 실패')
        token=activation.get('activation_code','')
        if not token.startswith('Tn2Xf8|'): raise AuthError('서울 VPN 초기 인증 형식 변경')
        # This first submission validates the password and primes the portal correlation.
        post_url,post_html=kvpn.http_post(gateway.opener,gateway.login_url,{'tz_offset':'540','username':username,
            'password':password,'realm':kvpn.REALMS[0],'password#2':token},referer=gateway.welcome_url)
        self.storage={}
        domain=self.api('/domain/portal')['url'].rstrip('/')
        check_url(domain,PORTAL)
        ok=self.api('/v7/portal.do?'+U.urlencode({'cmd':'AuthPortal.onepassCheck','user_name':username,'code':token.split('|')[1]}),'POST')
        if ok.get('success')!='true':
            reason=U.parse_qs(U.urlsplit(post_url).query).get('p',[''])[0]
            gw_msg=gateway_error(post_html,secrets=(username,password,token))
            detail=gw_msg or (reason if reason in ('failed','locked','expired') else None)
            if detail:
                raise AuthError('아이디·비밀번호 또는 서울 VPN 등록 상태를 확인하세요 ('+detail+')')
            raise AuthError('아이디·비밀번호 또는 서울 VPN 등록 상태를 확인하세요')
        redirect=domain+'/vpn/'+CLIENT
        self.setup(username,gateway.welcome_url,redirect)
        url,_=self.walk(self.oauth)
        query={k:v[0] for k,v in U.parse_qs(U.urlsplit(url).query).items()}
        if query.get('page')=='auth':
            nonce={k:query.get(v,'') for k,v in {'hash':'hash','clientId':'client_id','userId':'user_name','serverNonce':'nonce','redirectTime':'redirect_time'}.items()}
            result=self.api('/oauth/nonce/check','POST',nonce)
            if str(result.get('status'))!='200': raise AuthError('인증 요청 확인 실패')
            if query.get('client_id')!=CLIENT or query.get('user_name')!=username: raise AuthError('인증 요청 계정 불일치')
            redirect=query['redirect_uri'];check_url(redirect,PORTAL)
            self.setup(username,gateway.welcome_url,redirect)
        elif query.get('page')!='login':
            raise AuthError('서울 인증 포털 시작 절차가 변경되었습니다')
        self.api('/challenge?'+U.urlencode({'userId':username}),'POST',{'sauth':False,'pauth':False})
        result=self.api('/v7/portal.do?'+U.urlencode({'cmd':'AuthPortal.thirdPartyStart','user_name':username,'client_id':CLIENT,'app_name':'vpn2auth'}),'POST')
        if result.get('success')!='true': raise AuthError('cube login 등록 상태를 확인하세요')
        self.api('/challenge?'+U.urlencode({'userId':username}),'POST',{'sauth':False,'pauth':result.get('provisionAuth_used')=='Y'})
        self.api('/api/setting/auth/default/'+U.quote(username,safe=''))
        self.page='s'

    def setup(self,username,parent,redirect):
        self.storage={'type':'auth','userId':username,'clientId':CLIENT,'appName':'vpn2auth','parent':parent,'redirect':redirect}
        self.oauth=PORTAL+'/oauth/authorize?'+U.urlencode({'client_id':CLIENT,'redirect_uri':redirect,'response_type':'code','scope':'qr','app_name':'vpn2auth','user_name':username,'parent':parent})
        self.storage['oauth']=self.oauth

    def cancel_push(self):
        if self.push_id:
            try: self.api('/api/mobileapp/push/cancle/'+U.quote(self.push_id,safe=''))
            except Exception: pass
            self.push_id=None

    def result_token(self, url, text):
        check_url(url, PORTAL)
        query=U.parse_qs(U.urlsplit(url).query)
        if U.urlsplit(url).path=='/authenticated' and query.get('otp'):
            return query['otp'][0]
        m=re.search(r"var\s+message\s*=\s*[\"']([^\"']+)[\"']",text)
        if m: return m.group(1)
        return None

    def authenticate(self,code,kind):
        self.storage['otpFlag']=str(kind)
        endpoint='/authenticate?'+U.urlencode({'username':self.username,'code':code,'otp_flag':kind})
        status,headers,body=self.request(endpoint,'POST')
        # Axios follows the successful POST's 302 before exposing status 200.
        # urllib's raw opener intentionally does not: follow it explicitly, with origin checks.
        if status in (301,302,303,307,308):
            location=headers.get('Location')
            if not location: raise AuthError('인증 이동 응답 누락')
            url,text=self.walk(U.urljoin(PORTAL+endpoint,location))
            token=self.result_token(url,text)
            if token: return token
        elif status!=200:
            raise AuthError('인증 승인이 완료되지 않았습니다')
        url,text=self.walk(self.oauth)
        token=self.result_token(url,text)
        if token: return token
        raise AuthError('인증 완료 응답을 확인하지 못했습니다. 인증번호 또는 세션 만료를 확인하세요')

    def push(self):
        self.storage['otpFlag']='10'
        response=self.api('/mobileapp/push/'+U.quote(self.username,safe='')+'?appName=vpn2auth')
        if str(response.get('status'))!='200' or not response.get('pushId'): return None
        self.push_id=str(response['pushId'])
        chars = self.push_id[0:13:4]
        if not re.fullmatch(r'[A-Za-z0-9]{4}', chars):
            self.cancel_push()
            return None
        ui.push_card(chars)
        end=time.monotonic()+45
        try:
            while time.monotonic()<end:
                if select.select([sys.stdin],[],[],1)[0]:
                    sys.stdin.readline()
                    return None
                result=self.api('/api/mobileapp/push/check/'+U.quote(self.push_id,safe=''))
                if str(result.get('status'))!='200': return None
                if result.get('check')=='A':
                    self.push_id=None
                    code=self.api('/v7/portal.do?'+U.urlencode({'cmd':'AuthPortal.requestCode','user_name':self.username,'otp_type':10}),'POST')
                    if code.get('success')!='true' or not code.get('code'): raise AuthError('푸시 승인 확인 실패')
                    return self.authenticate(code['code'],10)
                if result.get('check') not in ('X',None): return None
            return None
        finally: self.cancel_push()


def finish_gateway(gateway,username,password,realm,token):
    # Capture the session cookie before a post-login redirect can leave the VPN host.
    http=R.build_opener(Guard(GATEWAY),R.HTTPCookieProcessor(gateway.cj),
                       R.HTTPSHandler(context=ssl.create_default_context(cafile=CA)),Raw())
    http.addheaders=[('User-Agent',UA)]
    url=gateway.login_url
    fields={'tz_offset':'540','username':username,'password':password,'realm':realm,'password#2':token}
    body=U.urlencode(fields).encode()
    confirmation=False
    for _ in range(12):
        check_url(url,GATEWAY)
        request=R.Request(url,data=body,headers={'Referer':gateway.welcome_url})
        with http.open(request,timeout=20) as res:
            status,headers,html=res.status,res.headers,res.read(2_000_000).decode('utf-8','replace')
        for c in gateway.cj:
            if (c.name=='DSID' and c.domain.lstrip('.')=='kvpns.kaist.ac.kr'
                and c.secure and not c.is_expired() and re.fullmatch(r'[A-Za-z0-9+/=_-]{1,4091}',c.value)):
                return c.value
        location=U.urljoin(url,headers.get('Location',''))
        parameters=U.parse_qs(U.urlsplit(location).query)
        reason=parameters.get('p',[''])[0]
        if reason in ('failed','locked','expired'):
            raise AuthError('VPN 서버가 최종 로그인을 거절했습니다 ('+reason+')')
        if 'name="frmConfirmation"' in html or "name='frmConfirmation'" in html:
            if confirmation: raise AuthError('기존 VPN 세션 확인이 반복되었습니다')
            if input(ui.prompt('기존 VPN 세션을 종료하고 계속할까요? [y/N]', ui.AMBER)).strip().lower() not in ('y','yes'):
                raise AuthError('기존 세션 전환 취소')
            from html.parser import HTMLParser
            class Form(HTMLParser):
                def __init__(self): super().__init__();self.fields={};self.action=gateway.login_url;self.inside=False
                def handle_starttag(self,tag,attrs):
                    attrs=dict(attrs)
                    if tag=='form':
                        self.inside=attrs.get('name')=='frmConfirmation'
                        if self.inside:self.action=U.urljoin(url,attrs.get('action',gateway.login_url))
                    if tag=='input' and self.inside and attrs.get('name') and (attrs.get('type','').lower()=='hidden' or attrs['name'].lower()=='btncontinue'):
                        self.fields[attrs['name']]=attrs.get('value','')
                def handle_endtag(self,tag):
                    if tag=='form':self.inside=False
            form=Form();form.feed(html);form.fields.setdefault('btnContinue','Continue the session')
            url=check_url(form.action,GATEWAY);body=U.urlencode(form.fields).encode();confirmation=True
            continue
        if status in (301,302,303,307,308) and headers.get('Location'):
            url=location
            if status not in (307,308):body=None
            continue
        gw_msg=gateway_error(html,secrets=(username,password,token))
        if gw_msg:
            raise AuthError('VPN 서버가 최종 로그인을 거절했습니다 ('+gw_msg+')')
        # Only fixed diagnostic labels are shown: no body, cookie, username, token or URL.
        dsids=[c for c in gateway.cj if c.name=='DSID']
        if dsids:
            c=dsids[0]
            why=[]
            if c.domain.lstrip('.')!='kvpns.kaist.ac.kr': why.append('domain')
            if not c.secure: why.append('insecure')
            if c.is_expired(): why.append('expired')
            if not re.fullmatch(r'[A-Za-z0-9+/=_-]{1,4091}',c.value): why.append('format')
            dsid_label='있음('+(','.join(why) or '검증실패')+')'
        else:
            dsid_label='없음'
        raise AuthError('VPN 세션 미발급: HTTP %d, DSID %s, 확인 페이지 %s' %
                        (status,dsid_label,'있음' if 'frmConfirmation' in html else '없음'))
    raise AuthError('VPN 로그인 이동 횟수 초과')


def configure(kvpn):
    kvpn.IVANTI=GATEWAY
    kvpn.REALMS=['KAIST_Seoul_Realm_']
    kvpn.KEYCHAIN_SERVICE='kvpns'
    kvpn.config_path=lambda: str(Path.home()/'.config/kvpns/config.json')
    kvpn.new_session=lambda: opener(GATEWAY)
    def cookie_value(jar,name):
        for c in jar:
            if c.name==name and c.domain.lstrip('.')=='kvpns.kaist.ac.kr' and not c.is_expired() and c.secure:
                return c.value
        return None
    kvpn.cookie_value=cookie_value


def main(kvpn):
    stage='계정 입력'
    portal=None
    try:
        saved=kvpn.load_credentials()
        if saved:
            username,password,realm=saved
            ui.note('저장된 서울 계정으로 로그인합니다.', '✓', ui.MINT)
        else:
            username=input(ui.prompt('서울 VPN ID')).strip().lower()
            password=getpass.getpass(ui.prompt('비밀번호'))
            realm=kvpn.REALMS[0]
        if not username or not password: raise AuthError('아이디와 비밀번호를 입력해주세요')
        stage='학교 로그인'
        ui.note('학교 로그인을 준비하고 있습니다.')
        gateway=kvpn.Ivanti();gateway.begin()
        check_url(gateway.login_url,GATEWAY)
        portal=Portal();portal.prepare(gateway,username,password,kvpn)
        stage='푸시/OTP 인증'
        token=portal.push()
        if token is None:
            code=getpass.getpass(ui.prompt('cube login OTP 입력 · 취소하려면 Ctrl+C')).strip()
            if not re.fullmatch(r'[0-9]{6,8}',code): raise AuthError('OTP 번호 형식을 확인하세요')
            token=portal.authenticate(code,8)
        stage='VPN 세션 발급'
        dsid=finish_gateway(gateway,username,password,realm,token)
        if not saved: kvpn.offer_to_save(username,password,realm)
        return kvpn.launch_tunnel(dsid)
    except (KeyboardInterrupt,EOFError): raise
    except AuthError:
        raise
    except Exception:
        raise AuthError(stage+' 단계에서 응답을 처리하지 못했습니다.') from None
    finally:
        if portal: portal.cancel_push()
