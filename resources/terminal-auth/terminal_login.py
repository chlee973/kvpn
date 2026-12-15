"""Thin terminal adapter for unmodified predict-woo/kaist-openconnect.
Uses Ghostty when installed, and automatically falls back to macOS Terminal.app.
No credentials or cookies in argv, AppleScript, files, or menu logs.
"""
import os
import sys
import json
import signal
import socket
import tempfile
import subprocess
import shlex
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
BUNDLED_CA = BASE.parent / 'ca-bundle.pem'
# Isolated Python excludes the entry-point directory from sys.path.
sys.path.insert(0, str(BASE))
import terminal_ui as ui


class KeychainUnavailable(Exception):
    pass


def valid_cookie(s):
    import re
    return isinstance(s, str) and re.fullmatch(r'DSID=[A-Za-z0-9+/=_-]{1,4091}', s) is not None


TERMINAL_BUNDLES = {
    'ghostty': 'Ghostty.app',
    'iterm2': 'iTerm.app',
    'wezterm': 'WezTerm.app',
    'kitty': 'kitty.app',
    'alacritty': 'Alacritty.app',
}


def find_app(bundle_name):
    for root in (Path('/Applications'), Path.home() / 'Applications'):
        candidate = root / bundle_name
        if candidate.is_dir():
            return str(candidate)
    return None


def resolve_terminal():
    preferred = os.environ.get('KVPN_TERMINAL', '').strip().lower()
    if preferred == 'terminal':
        return 'terminal', None
    if preferred in TERMINAL_BUNDLES:
        app_path = find_app(TERMINAL_BUNDLES[preferred])
        if app_path:
            return preferred, app_path
    for name in ('ghostty', 'iterm2', 'wezterm', 'kitty', 'alacritty'):
        app_path = find_app(TERMINAL_BUNDLES[name])
        if app_path:
            return name, app_path
    return 'terminal', None


def worker(path, forget=False, seoul=False):
    sys.path.insert(0, str(BASE / 'upstream'))
    import kvpn
    if seoul:
        import seoul_auth
        seoul_auth.configure(kvpn)
    label = "서울" if seoul else "대전"
    os.environ.pop('KVPN_DEBUG', None)
    os.environ['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin'
    if BUNDLED_CA.is_file():
        os.environ['SSL_CERT_FILE'] = str(BUNDLED_CA)
    conn = socket.socket(socket.AF_UNIX)
    conn.connect(path)

    def cancelled(signum, frame):
        raise KeyboardInterrupt()

    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, cancelled)

    def tunnel(dsid):
        value = 'DSID=' + dsid
        if not valid_cookie(value):
            raise RuntimeError('Invalid session cookie')
        conn.sendall((json.dumps({'cookie': value}) + '\n').encode())
        ui.note('학교 인증이 완료되었습니다. 메뉴 막대 KVPN에서 터널을 연결합니다.', '✓', ui.MINT)
        return 0

    kvpn.launch_tunnel = tunnel

    # Upstream includes account names and raw gateway notices in these lines.
    def display_upstream(message, *args, **kwargs):
        if message.startswith('Using stored credentials for '):
            ui.note('저장된 대전 계정으로 로그인합니다.')
        elif message == 'No stored credentials found.':
            ui.note('이 Mac에 저장된 계정이 없습니다.')
        elif not message.startswith(('=== KAIST VPN', 'Authenticated. DSID', 'Removed ',
                                     '\nVPN gateway notice:')):
            print(message, *args, **kwargs)

    kvpn.print = display_upstream
    try:
        if forget:
            ui.header('계정 관리', '이 Mac에 저장된 ' + label + ' 캠퍼스 VPN 계정을 관리합니다.')
        else:
            ui.header(label + ' 캠퍼스', '인증이 완료되면 이 창은 자동으로 닫힙니다.')
        # Never use upstream's non-macOS plaintext fallback.
        if not kvpn.keychain_available():
            raise KeychainUnavailable()
        if forget:
            if input(ui.prompt('저장된 ' + label + ' VPN 계정을 삭제할까요? [y/N]', ui.AMBER)).strip().lower() not in ('y', 'yes'):
                conn.sendall(b'{"cancel":true}\n')
                return
            kvpn.main(['--forget'])
            conn.sendall(b'{"forgot":true}\n')
        elif seoul:
            seoul_auth.main(kvpn)
        else:
            kvpn.main([])
    except SystemExit as e:
        if e.code not in (0, None):
            conn.sendall(b'{"error":true}\n')
    except (KeyboardInterrupt, EOFError):
        conn.sendall(b'{"cancel":true}\n')
    except Exception as error:
        if isinstance(error, KeychainUnavailable):
            reason = 'macOS 키체인을 사용할 수 없습니다.'
        elif seoul and isinstance(error, seoul_auth.AuthError):
            reason = str(error)
        else:
            reason = '잠시 후 다시 시도해 주세요.' if forget else '계정과 인증번호를 확인해 주세요.'
        ui.card('✕  계정 삭제 실패' if forget else '✕  학교 인증 실패', reason, ui.PINK)
        print('  ' + ui.style('저장된 계정은 메뉴 막대 KVPN에서 삭제할 수 있습니다.', ui.GRAY, '2;'))
        try:
            input(ui.prompt('Enter를 누르면 창을 닫습니다'))
        except (EOFError, KeyboardInterrupt):
            pass
        conn.sendall(b'{"error":true}\n')
    finally:
        conn.close()


def launch(forget=False, seoul=False):
    child_pid = None
    terminal = None
    applescript_app = None
    terminal_window_id = None
    python_exec = sys.executable or '/usr/bin/python3'

    def cancel(signum, frame):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, cancel)
    with tempfile.TemporaryDirectory(prefix='kvpn-login-', dir='/tmp') as folder:
        path = folder + '/auth.sock'
        server = socket.socket(socket.AF_UNIX)
        server.bind(path)
        os.chmod(path, 0o600)
        server.listen(1)
        server.settimeout(1)
        term_kind, app_path = resolve_terminal()
        title = 'KVPN · ' + ('서울' if seoul else '대전') + ' VPN'
        worker_argv = [python_exec, '-I', '-B', str(Path(__file__).resolve()), '--worker', path]
        if seoul:
            worker_argv.append('--seoul')
        if forget:
            worker_argv.append('--forget')
        try:
            if term_kind == 'ghostty':
                command = [
                    '/usr/bin/open', '-W', '-n', '-a', app_path, '--args',
                    '--title=' + title,
                    '--window-width=100', '--window-height=30',
                    '--font-size=16', '--window-padding-x=24', '--window-padding-y=20',
                    '--window-save-state=never', '--quit-after-last-window-closed=true',
                    '--wait-after-command=false', '--abnormal-command-exit-runtime=0',
                    '-e', *worker_argv,
                ]
                terminal = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif term_kind == 'wezterm':
                command = [app_path + '/Contents/MacOS/wezterm', 'start', '--always-new-process', '--', *worker_argv]
                terminal = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif term_kind == 'kitty':
                command = [app_path + '/Contents/MacOS/kitty', '--title', title, '--', *worker_argv]
                terminal = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif term_kind == 'alacritty':
                command = [app_path + '/Contents/MacOS/alacritty', '--title', title, '-e', *worker_argv]
                terminal = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif term_kind == 'iterm2':
                applescript_app = 'iTerm'
                worker_cmd = ' '.join(shlex.quote(arg) for arg in worker_argv)
                script = (
                    'tell application "iTerm"\n'
                    'set authWindow to (create window with default profile command ' + json.dumps(worker_cmd) + ')\n'
                    'set wid to id of authWindow\n'
                    'activate\n'
                    'return wid\n'
                    'end tell'
                )
                r = subprocess.run(['/usr/bin/osascript', '-e', script], capture_output=True, text=True, timeout=30)
                if r.returncode or not r.stdout.strip().isdigit():
                    raise RuntimeError('iTerm automation failed')
                terminal_window_id = int(r.stdout.strip())
            else:
                applescript_app = 'Terminal'
                worker_cmd = ' exec ' + ' '.join(shlex.quote(arg) for arg in worker_argv)
                # Reuse the blank startup window only if Terminal was not already running.
                script = (
                    'set wasRunning to application "Terminal" is running\n'
                    'tell application "Terminal"\n'
                    'if (not wasRunning) and (count of windows) > 0 then\n'
                    'set authTab to do script ' + json.dumps(worker_cmd) + ' in first tab of front window\n'
                    'else\n'
                    'set authTab to do script ' + json.dumps(worker_cmd) + '\n'
                    'end if\n'
                    'set authWindow to first window whose selected tab is authTab\n'
                    'set wid to id of authWindow\n'
                    'activate\n'
                    'return wid\n'
                    'end tell'
                )
                r = subprocess.run(['/usr/bin/osascript', '-e', script], capture_output=True, text=True, timeout=30)
                if r.returncode or not r.stdout.strip().isdigit():
                    raise RuntimeError('Terminal automation failed')
                terminal_window_id = int(r.stdout.strip())

            deadline = time.monotonic() + 900
            while time.monotonic() < deadline:
                try:
                    conn, _ = server.accept()
                    break
                except socket.timeout:
                    if terminal is not None:
                        if terminal.poll() is not None:
                            raise RuntimeError('Login window closed')
                    elif terminal_window_id is not None and applescript_app is not None:
                        check = subprocess.run(
                            ['/usr/bin/osascript', '-e',
                             'tell application "%s" to exists window id %d' % (applescript_app, terminal_window_id)],
                            capture_output=True, text=True, timeout=5
                        )
                        if check.stdout.strip() != 'true':
                            raise RuntimeError('Login window closed')
            else:
                raise TimeoutError()

            with conn:
                import struct
                child_pid = struct.unpack('i', conn.getsockopt(0, 2, 4))[0]
                conn.settimeout(max(1, deadline - time.monotonic()))
                data = b''
                while not data.endswith(b'\n') and len(data) <= 8192:
                    part = conn.recv(8192)
                    if not part:
                        break
                    data += part
                msg = json.loads(data)
                if valid_cookie(msg.get('cookie')):
                    sys.stdout.write(msg['cookie'] + '\n')
                    sys.stdout.flush()
                elif msg.get('forgot'):
                    return 0
                else:
                    if msg.get('error'):
                        print('학교 인증 실패', file=sys.stderr)
                    return 1
            return 0
        except (Exception, KeyboardInterrupt):
            print('로그인이 취소되었거나 터미널 창을 실행하지 못했습니다.', file=sys.stderr)
            return 1
        finally:
            server.close()
            if child_pid:
                for _ in range(20):
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        child_pid = None
                        break
                    time.sleep(0.05)
            if child_pid:
                try:
                    os.kill(child_pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            if terminal:
                try:
                    terminal.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    terminal.terminate()
            if terminal_window_id is not None and applescript_app is not None:
                if applescript_app == 'Terminal':
                    close_script = (
                        'tell application "Terminal"\n'
                        'if exists window id %d then\nclose window id %d saving no\nend if\nend tell'
                        % (terminal_window_id, terminal_window_id)
                    )
                else:
                    close_script = (
                        'tell application "iTerm"\n'
                        'if exists window id %d then\nclose window id %d\nend if\nend tell'
                        % (terminal_window_id, terminal_window_id)
                    )
                subprocess.run(
                    ['/usr/bin/osascript', '-e', close_script],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10
                )


if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == '--worker':
        worker(sys.argv[2], '--forget' in sys.argv, '--seoul' in sys.argv)
    else:
        sys.exit(launch('--forget' in sys.argv, '--seoul' in sys.argv))
