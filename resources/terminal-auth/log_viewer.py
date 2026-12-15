"""Read-only, bounded log snapshot viewer; never controls the VPN process."""
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import terminal_ui as ui


def clean(text):
    # OpenConnect output is data, not terminal escape commands.
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]', '', text)


def follow(path):
    last_status = None
    last_text = ''
    ui.header('실시간 상태 · 로그', '창을 닫거나 Ctrl+C를 눌러도 VPN 연결은 유지됩니다.')
    while True:
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            time.sleep(.5)
            continue
        try:
            os.kill(int(data['pid']), 0)
        except ProcessLookupError:
            return
        status = clean(data['status'])
        text = clean(data['text'])
        if status != last_status:
            ui.status_line(status)
            last_status = status
        if text != last_text:
            new = text[len(last_text):] if text.startswith(last_text) else '\n[로그 갱신]\n' + text
            print(new, end='', flush=True)
            last_text = text
        time.sleep(.5)


if __name__ == '__main__':
    try:
        follow(Path(sys.argv[1]))
    except KeyboardInterrupt:
        pass
