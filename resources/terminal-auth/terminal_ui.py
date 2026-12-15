"""Shared presentation for the interactive KVPN windows."""
import base64
import fcntl
import math
import os
import shutil
import struct
import sys
import termios
import unicodedata
from pathlib import Path

BANNER = Path(__file__).with_name('nubjuk-banner.png')
SKY = ('94;184;255', 33)
CYAN = ('56;189;248', 31)
PINK = ('255;107;138', 197)
MINT = ('52;211;153', 29)
AMBER = ('251;191;36', 172)
GRAY = ('148;163;184', 244)


def _supports_kitty_graphics():
    tp = os.environ.get('TERM_PROGRAM', '').lower()
    if tp in ('apple_terminal', 'iterm.app', 'alacritty'):
        return False
    if tp in ('ghostty', 'wezterm'):
        return True
    return 'KITTY_WINDOW_ID' in os.environ or (not tp and 'GHOSTTY_RESOURCES_DIR' in os.environ)


def _supports_truecolor():
    tp = os.environ.get('TERM_PROGRAM', '').lower()
    if tp == 'apple_terminal':
        return False
    if tp in ('ghostty', 'wezterm', 'iterm.app'):
        return True
    if os.environ.get('COLORTERM', '').lower() in ('truecolor', '24bit'):
        return True
    return 'KITTY_WINDOW_ID' in os.environ or (not tp and 'GHOSTTY_RESOURCES_DIR' in os.environ)


def style(text, color, weight=''):
    if not sys.stdout.isatty():
        return text
    rgb, code256 = color
    if _supports_truecolor():
        return f'\033[{weight}38;2;{rgb}m{text}\033[0m'
    return f'\033[{weight}38;5;{code256}m{text}\033[0m'


def width(text):
    return sum(2 if unicodedata.east_asian_width(c) in ('W', 'F') else 1 for c in text)


def rule():
    length = max(1, min(72, shutil.get_terminal_size().columns - 4))
    print('  ' + style('─' * length, GRAY, '2;'), flush=True)


def banner_columns():
    try:
        size = fcntl.ioctl(sys.stdout.fileno(), termios.TIOCGWINSZ, bytes(8))
        rows, cols, xpixel, ypixel = struct.unpack('4H', size)
    except (OSError, ValueError):
        return 10
    if not all((rows, cols, xpixel, ypixel)):
        return 10
    return math.ceil(4 * ypixel * cols / (rows * xpixel))


def kitty_banner():
    try:
        data = base64.b64encode(BANNER.read_bytes()).decode('ascii')
    except OSError:
        return ''
    chunks = []
    for offset in range(0, len(data), 4096):
        # Keep the cursor at the image origin for the adjacent text.
        options = 'a=T,f=100,r=4,q=2,C=1,' if offset == 0 else ''
        more = int(offset + 4096 < len(data))
        chunks.append(f'\033_G{options}m={more};{data[offset:offset+4096]}\033\\')
    return ''.join(chunks)


def header(badge, subtitle):
    title = style('KVPN', SKY, '1;') + '  ' + style(f'〔{badge}〕', CYAN)
    if not sys.stdout.isatty():
        print(f'KVPN · {badge}\n{subtitle}\n', flush=True)
        return
    sys.stdout.write('\033[3J\033[2J\033[H')
    sys.stdout.flush()
    columns = shutil.get_terminal_size().columns
    image = kitty_banner() if _supports_kitty_graphics() else ''
    art = [
        style('  ╭───╮', SKY),
        style(' ╭╯• •╰╮', SKY),
        style(' ╰─ ▿ ─╯', SKY),
        style('  ╰─', SKY) + style('♥', PINK) + style('─╯', SKY),
    ]
    img_cols = banner_columns() if image else 9
    text_col = 2 + img_cols + 3
    beside = text_col - 1 + width(f'KVPN  〔{badge}〕') <= columns
    inline_subtitle = beside and text_col - 1 + width(subtitle) <= columns
    for row in range(4):
        left = (image if row == 0 else '') if image else art[row]
        right = ''
        if beside and row == 1:
            right = title
        elif inline_subtitle and row == 2:
            right = subtitle
        print('  ' + left + (f'\033[{text_col}G' + right if right else ''))
    if not beside:
        print('  ' + title)
    if not inline_subtitle:
        print('  ' + subtitle)
    rule()


def note(text, mark='●', color=CYAN):
    print('  ' + style(mark, color, '1;') + '  ' + text, flush=True)


def prompt(text, color=CYAN):
    return '  ' + text + style(' › ', color, '1;')


def card(label, value, color):
    inside = max(width(label), width(value)) + 4
    if not sys.stdout.isatty() or inside + 4 >= shutil.get_terminal_size().columns:
        print(f'  {label}\n  {value}', flush=True)
        return
    print('  ' + style('╭' + '─' * inside + '╮', color))
    for line, weight in ((label, ''), (value, '1;')):
        print('  ' + style('│', color) + '  ' + style(line, color, weight)
              + ' ' * (inside - width(line) - 2) + style('│', color))
    print('  ' + style('╰' + '─' * inside + '╯', color), flush=True)


def push_card(chars):
    card('요청 확인 문자', '  '.join(chars), SKY)
    note('휴대폰 cube login 앱에서 승인해 주세요 · OTP로 전환하려면 Enter', '›')


def status_line(status):
    color = GRAY
    if '오류' in status or '실패' in status:
        color = PINK
    elif '연결됨' in status:
        color = MINT
    elif '중' in status:
        color = SKY
    print()
    note(style(status, color, '1;'), color=color)
    rule()

