#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XiaoZhi Dedicated Music Server (Server Nhạc Chuyên Dụng Cho ESP32 XiaoZhi)
Hỗ trợ chế độ kết hợp Online-first -> Fallback Local & Tìm bản chuẩn trước Remix/Cover:
  1. Tìm kiếm 2 vòng thông minh:
     - Vòng 1: Quét toàn bộ các nguồn Online theo thứ tự ưu tiên để tìm BẢN CHUẨN (gốc)
     - Vòng 2: Nếu không nguồn nào có bản chuẩn mới fallback sang bản Remix / Cover / Acoustic
  2. Đa nguồn nhạc trực tuyến miễn phí không cần cookie:
     - Upstream Online Server (/stream_pcm bên ngoài nếu cấu hình)
     - JioSaavn (Nhạc Quốc tế / US-UK bản chuẩn, giải mã DES-ECB thuần Python)
     - Zing MP3 (Nhạc Việt miễn phí không VIP qua ac.mp3.zing.vn + yt-dlp)
     - Nhạc Của Tui - NCT (Nhạc Việt & Quốc tế qua yt-dlp + XML fallback)
     - SoundCloud (Miễn phí, tự lọc bỏ bản DRM Go+)
     - YouTube / YouTube Music (yt-dlp trực tiếp với android_vr/tv hoặc Cookies tùy chọn)
  3. Kho nhạc cục bộ fallback (thư mục ./music, tự transcode M4A/MP4/WAV/OGG sang MP3)
  4. Lời bài hát đồng bộ miễn phí từ LRCLib (https://lrclib.net) + cache RAM/đĩa
  5. Cơ chế DNS Fallback (Google DNS 8.8.8.8, Cloudflare 1.1.1.1, DoH) chống lỗi [Errno 11004]
"""

import os
import sys
import json
import base64
import html as html_lib
import socket
import urllib.parse
import urllib.request
import unicodedata
import mimetypes
import re
import time
import hmac
import hashlib
import subprocess
import shutil
import tempfile
import http.cookiejar
import collections
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

# -------------------------------------------------------------
# 0. Khởi tạo Static-FFmpeg nếu có
# -------------------------------------------------------------
try:
    import static_ffmpeg
    static_ffmpeg.add_paths()
    print("[FFmpeg] Đã nạp thành công static-ffmpeg vào hệ thống.")
except Exception:
    pass

FFMPEG_BIN = shutil.which("ffmpeg") or "ffmpeg"

# -------------------------------------------------------------
# 1. DNS Patch: Khắc phục triệt để lỗi [Errno 11004 / 11001] getaddrinfo failed trên Windows
# -------------------------------------------------------------
_ORIG_GETADDRINFO = socket.getaddrinfo
_DNS_CACHE = {}

def _resolve_dns_udp(domain, dns_ip="8.8.8.8", timeout=1.5):
    """Phân giải tên miền qua UDP DNS trực tiếp (8.8.8.8 hoặc 1.1.1.1)"""
    try:
        import struct
        query_id = 0x5a6b
        header = struct.pack('!HHHHHH', query_id, 0x0100, 1, 0, 0, 0)
        qname = b''
        for part in domain.split('.'):
            qname += struct.pack('!B', len(part)) + part.encode('ascii')
        qname += b'\x00'
        qtype_qclass = struct.pack('!HH', 1, 1)  # Type A, Class IN
        packet = header + qname + qtype_qclass

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(packet, (dns_ip, 53))
        data, _ = s.recvfrom(1024)
        s.close()

        if len(data) < 12:
            return None
        ancount = struct.unpack('!H', data[6:8])[0]
        if ancount == 0:
            return None
        idx = 12
        while idx < len(data) and data[idx] != 0:
            if (data[idx] & 0xc0) == 0xc0:
                idx += 2
                break
            idx += data[idx] + 1
        else:
            idx += 1
        idx += 4
        for _ in range(ancount):
            if idx >= len(data):
                break
            if (data[idx] & 0xc0) == 0xc0:
                idx += 2
            else:
                while idx < len(data) and data[idx] != 0:
                    idx += data[idx] + 1
                idx += 1
            rtype, rclass, ttl, rdlen = struct.unpack('!HHIH', data[idx:idx+10])
            idx += 10
            if rtype == 1 and rdlen == 4:
                ip = '.'.join(str(b) for b in data[idx:idx+4])
                return ip
            idx += rdlen
    except Exception:
        pass
    return None

def _resolve_dns_doh(domain, timeout=2.0):
    """Phân giải tên miền qua Cloudflare DoH (DNS over HTTPS) bằng IP thuần 1.1.1.1"""
    try:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        url = f"https://1.1.1.1/dns-query?name={domain}&type=A"
        req = urllib.request.Request(url, headers={'Accept': 'application/dns-json'})
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            data = json.loads(resp.read().decode('utf-8'))
            for ans in data.get("Answer", []):
                if ans.get("type") == 1:
                    return ans.get("data")
    except Exception:
        pass
    return None

def resolve_domain(domain):
    if domain in _DNS_CACHE:
        return _DNS_CACHE[domain]
    ip = _resolve_dns_udp(domain, "8.8.8.8") or _resolve_dns_udp(domain, "1.1.1.1") or _resolve_dns_doh(domain)
    if ip:
        _DNS_CACHE[domain] = ip
        print(f"[DNS Patch] Phân giải thành công tên miền: {domain} -> {ip}")
    return ip

def patched_getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
    target_family = socket.AF_INET if family == 0 else family
    try:
        return _ORIG_GETADDRINFO(host, port, target_family, socktype, proto, flags)
    except socket.gaierror as e:
        if isinstance(host, str) and not re.match(r'^\d+\.\d+\.\d+\.\d+$', host):
            ip = resolve_domain(host)
            if ip:
                return _ORIG_GETADDRINFO(ip, port, socket.AF_INET, socktype, proto, flags)
        raise e

socket.getaddrinfo = patched_getaddrinfo


# -------------------------------------------------------------
# 2. Cấu hình Thư viện mở rộng & Đường dẫn
# -------------------------------------------------------------
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import yt_dlp
    YTDLP_AVAILABLE = True
except ImportError:
    YTDLP_AVAILABLE = False

PORT = int(os.environ.get("PORT", 5005))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MUSIC_DIR = os.path.join(BASE_DIR, "music")
LYRICS_DIR = os.path.join(BASE_DIR, "lyrics")
CONFIG_FILE = os.path.join(BASE_DIR, "server_config.json")
LOCAL_AUDIO_EXTENSIONS = ('.mp3', '.wav', '.ogg', '.m4a', '.flac', '.aac', '.webm', '.opus')
ALL_ONLINE_SOURCES = ["upstream", "jiosaavn", "zingmp3", "nct", "soundcloud", "youtube"]

os.makedirs(MUSIC_DIR, exist_ok=True)
os.makedirs(LYRICS_DIR, exist_ok=True)


def _parse_source_list(raw_val, fallback):
    if isinstance(raw_val, str):
        items = [x.strip().lower() for x in raw_val.split(",") if x.strip()]
    elif isinstance(raw_val, list):
        items = [str(x).strip().lower() for x in raw_val if str(x).strip()]
    else:
        items = list(fallback)
    cleaned = []
    for item in items:
        if item in ALL_ONLINE_SOURCES and item not in cleaned:
            cleaned.append(item)
    for item in ALL_ONLINE_SOURCES:
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


def _parse_disabled_sources(raw_val):
    if isinstance(raw_val, str):
        items = [x.strip().lower() for x in raw_val.split(",") if x.strip()]
    elif isinstance(raw_val, list):
        items = [str(x).strip().lower() for x in raw_val if str(x).strip()]
    else:
        items = []
    return [x for x in dict.fromkeys(items) if x in ALL_ONLINE_SOURCES]


SERVER_CONFIG = {
    "online_server_url": os.environ.get("ONLINE_MUSIC_SERVER_URL", "").strip().rstrip("/"),
    "search_priority": os.environ.get("MUSIC_SEARCH_PRIORITY", "online_first").strip().lower(),
    "source_order": _parse_source_list(os.environ.get("MUSIC_SOURCE_ORDER", ""), ALL_ONLINE_SOURCES),
    "disabled_sources": _parse_disabled_sources(os.environ.get("MUSIC_DISABLED_SOURCES", "")),
    "enable_cache": os.environ.get("ENABLE_MUSIC_CACHE", "0").strip().lower() in ("1", "true", "yes"),
    "enable_lyrics": os.environ.get("ENABLE_MUSIC_LYRICS", "0").strip().lower() in ("1", "true", "yes"),
}

FFMPEG_SAMPLE_RATE = str(os.environ.get("FFMPEG_SAMPLE_RATE", "24000")).strip() or "24000"
FFMPEG_CHANNELS = str(os.environ.get("FFMPEG_CHANNELS", "1")).strip() or "1"
FFMPEG_BITRATE = str(os.environ.get("FFMPEG_BITRATE", "64k")).strip() or "64k"

_LRC_MEM_CACHE = collections.OrderedDict()
_LRC_LOCK = threading.Lock()
_LRC_MEM_MAX = 32
_STREAM_HEADERS_CACHE = collections.OrderedDict()
_STREAM_HEADERS_LOCK = threading.Lock()
_FFMPEG_READRATE_CAPABLE = None


def remember_stream_headers(url, headers):
    """Lưu User-Agent / HTTP headers từ yt-dlp để FFmpeg dùng khi tải stream"""
    if not url or not isinstance(headers, dict) or not headers:
        return
    clean_hdrs = {str(k): str(v) for k, v in headers.items() if k and v}
    if not clean_hdrs:
        return
    with _STREAM_HEADERS_LOCK:
        _STREAM_HEADERS_CACHE[url] = clean_hdrs
        _STREAM_HEADERS_CACHE.move_to_end(url)
        while len(_STREAM_HEADERS_CACHE) > 64:
            _STREAM_HEADERS_CACHE.popitem(last=False)


def get_stream_headers(url):
    """Lấy lại HTTP headers (User-Agent) đã lưu cho stream URL"""
    if not url:
        return {}
    with _STREAM_HEADERS_LOCK:
        return dict(_STREAM_HEADERS_CACHE.get(url) or {})


def load_server_config():
    """Nạp cấu hình ưu tiên Online/Local, thứ tự nguồn và server /stream_pcm trực tuyến từ server_config.json"""
    if not os.path.exists(CONFIG_FILE):
        return
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            if "online_server_url" in data and not os.environ.get("ONLINE_MUSIC_SERVER_URL"):
                SERVER_CONFIG["online_server_url"] = str(data["online_server_url"] or "").strip().rstrip("/")
            if data.get("search_priority") in ("online_first", "local_first") and not os.environ.get("MUSIC_SEARCH_PRIORITY"):
                SERVER_CONFIG["search_priority"] = data["search_priority"]
            if "source_order" in data and not os.environ.get("MUSIC_SOURCE_ORDER"):
                SERVER_CONFIG["source_order"] = _parse_source_list(data["source_order"], ALL_ONLINE_SOURCES)
            if "disabled_sources" in data and not os.environ.get("MUSIC_DISABLED_SOURCES"):
                SERVER_CONFIG["disabled_sources"] = _parse_disabled_sources(data["disabled_sources"])
            if "enable_cache" in data and not os.environ.get("ENABLE_MUSIC_CACHE"):
                SERVER_CONFIG["enable_cache"] = bool(data["enable_cache"])
            if "enable_lyrics" in data and not os.environ.get("ENABLE_MUSIC_LYRICS"):
                SERVER_CONFIG["enable_lyrics"] = bool(data["enable_lyrics"])
    except Exception as e:
        print(f"[Config] Không thể đọc server_config.json: {e}")


def save_server_config():
    """Lưu cấu hình Online/Local ra server_config.json"""
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(SERVER_CONFIG, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[Config] Không thể ghi server_config.json: {e}")


load_server_config()


def get_ffmpeg_bin():
    """Tìm đường dẫn thực thi FFmpeg (kể cả khi vừa được static_ffmpeg nạp)"""
    return shutil.which("ffmpeg") or (FFMPEG_BIN if os.path.isabs(FFMPEG_BIN) and os.path.exists(FFMPEG_BIN) else None)


def get_ffmpeg_readrate_args(ffmpeg_bin):
    """Kiểm tra FFmpeg có hỗ trợ -readrate hay không và trả về cờ điều tiết luồng"""
    global _FFMPEG_READRATE_CAPABLE
    rate_str = os.environ.get("FFMPEG_READRATE", "1.5").strip()
    if rate_str in ("", "0", "off", "false"):
        return []
    if _FFMPEG_READRATE_CAPABLE is None:
        try:
            help_out = subprocess.check_output(
                [ffmpeg_bin, "-h", "full"], stderr=subprocess.STDOUT, text=True, errors="ignore", timeout=5
            )
            _FFMPEG_READRATE_CAPABLE = "-readrate " in help_out
        except Exception:
            _FFMPEG_READRATE_CAPABLE = False
    if _FFMPEG_READRATE_CAPABLE:
        return ["-readrate", rate_str, "-readrate_initial_burst", "2"]
    return []


# -------------------------------------------------------------
# 2B. Quản lý YouTube Cookies (Hỗ trợ cả Netscape lẫn Cookie Header, nạp qua Env / File / Web UI)
# -------------------------------------------------------------
_YT_AUTH_COOKIE_NAMES = {"LOGIN_INFO", "SID", "SAPISID", "__Secure-3PSID", "__Secure-1PSID"}
_RUNTIME_YT_COOKIES_FILE = os.path.join(tempfile.gettempdir(), "xiaozhi_yt_cookies.txt")


def _normalize_cookies_to_netscape(raw_str):
    """
    Chuẩn hóa chuỗi cookie sang định dạng Netscape 7 cột chuẩn của yt-dlp:
      - Nếu đã là Netscape (có dấu Tab >= 6 cột): giữ nguyên
      - Nếu là chuỗi Cookie header thô từ trình duyệt (k1=v1; k2=v2): tự chuyển đổi
    """
    if not raw_str or not raw_str.strip():
        return ""
    has_netscape_tabs = any(
        not ln.strip().startswith("#") and ln.count("\t") >= 6
        for ln in raw_str.splitlines() if ln.strip()
    )
    if has_netscape_tabs:
        return raw_str.strip() + "\n"

    joined = "; ".join(ln.strip() for ln in raw_str.splitlines() if ln.strip())
    if joined.lower().startswith("cookie:"):
        joined = joined[7:].strip()

    lines = ["# Netscape HTTP Cookie File"]
    for part in joined.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        name, val = part.split("=", 1)
        name, val = name.strip(), val.strip()
        if name:
            lines.append(f".youtube.com\tTRUE\t/\tTRUE\t2147483647\t{name}\t{val}")
    return "\n".join(lines) + "\n"


def _inspect_cookie_file(file_path):
    """Kiểm tra file cookie Netscape có hợp lệ và có chứa token đăng nhập Google/YouTube không"""
    try:
        cj = http.cookiejar.MozillaCookieJar(file_path)
        cj.load(ignore_discard=True, ignore_expires=True)
        names = {c.name for c in cj}
        if not names:
            return False, False, 0
        has_auth = bool(names & _YT_AUTH_COOKIE_NAMES)
        return True, has_auth, len(names)
    except Exception:
        return False, False, 0


def save_youtube_cookies(raw_cookies_text):
    """
    Lưu cookie YouTube từ Web Dashboard vào file tạm hệ thống (không ghi vào server_config.json)
    và reset bộ đếm tạm nghỉ YouTube ngay lập tức.
    """
    global _YT_BOT_BLOCKED_UNTIL
    netscape_txt = _normalize_cookies_to_netscape(raw_cookies_text)
    if not netscape_txt:
        return False, "Nội dung cookie trống."
    try:
        with open(_RUNTIME_YT_COOKIES_FILE, "w", encoding="utf-8") as f:
            f.write(netscape_txt)
        valid, has_auth, count = _inspect_cookie_file(_RUNTIME_YT_COOKIES_FILE)
        if not valid:
            try:
                os.remove(_RUNTIME_YT_COOKIES_FILE)
            except Exception:
                pass
            return False, "Định dạng cookie không hợp lệ (cần Netscape cookies.txt hoặc chuỗi Cookie header)."
        _YT_BOT_BLOCKED_UNTIL = 0.0
        auth_note = "có token đăng nhập đầy đủ" if has_auth else "chỉ có cookie khách (nên xuất bằng Get cookies.txt LOCALLY sau khi đăng nhập)"
        return True, f"Đã nạp {count} cookie ({auth_note})."
    except Exception as e:
        return False, f"Lỗi lưu cookie: {e}"


def clear_youtube_cookies():
    """Xóa cookie tạm đã nạp qua Web Dashboard"""
    global _YT_BOT_BLOCKED_UNTIL
    _YT_BOT_BLOCKED_UNTIL = 0.0
    if os.path.exists(_RUNTIME_YT_COOKIES_FILE):
        try:
            os.remove(_RUNTIME_YT_COOKIES_FILE)
        except Exception:
            pass


def get_youtube_cookie_status():
    """
    Trả về (cookie_file_path_or_None, status_label, has_auth_tokens) theo thứ tự ưu tiên:
      1. Cookie nạp trực tiếp trên Web Dashboard (_RUNTIME_YT_COOKIES_FILE)
      2. Biến môi trường YTDLP_COOKIES_DATA (dùng trên Render/Docker)
      3. File cục bộ qua YTDLP_COOKIES_FILE hoặc ./cookies.txt
    """
    if os.path.isfile(_RUNTIME_YT_COOKIES_FILE):
        valid, has_auth, count = _inspect_cookie_file(_RUNTIME_YT_COOKIES_FILE)
        if valid:
            tag = "Web UI - Đầy đủ Auth" if has_auth else "Web UI - Chỉ Cookie khách"
            return _RUNTIME_YT_COOKIES_FILE, f"{tag} ({count} mục)", has_auth

    env_data = os.environ.get("YTDLP_COOKIES_DATA", "").strip()
    if env_data:
        env_tmp = os.path.join(tempfile.gettempdir(), "xiaozhi_env_yt_cookies.txt")
        try:
            netscape_txt = _normalize_cookies_to_netscape(env_data)
            with open(env_tmp, "w", encoding="utf-8") as f:
                f.write(netscape_txt)
            valid, has_auth, count = _inspect_cookie_file(env_tmp)
            if valid:
                tag = "Env - Đầy đủ Auth" if has_auth else "Env - Chỉ Cookie khách"
                return env_tmp, f"{tag} ({count} mục)", has_auth
        except Exception:
            pass

    cookies_path = os.environ.get("YTDLP_COOKIES_FILE", "").strip()
    if not cookies_path:
        default_cookies = os.path.join(BASE_DIR, "cookies.txt")
        if os.path.isfile(default_cookies):
            cookies_path = default_cookies
    if cookies_path and os.path.isfile(cookies_path):
        valid, has_auth, count = _inspect_cookie_file(cookies_path)
        if valid:
            tag = "File - Đầy đủ Auth" if has_auth else "File - Chỉ Cookie khách"
            return cookies_path, f"{tag} ({count} mục)", has_auth

    return None, "", False


def apply_ydl_cookies(ydl_opts):
    """Nạp cookiefile vào ydl_opts nếu có cấu hình"""
    cookie_path, _, _ = get_youtube_cookie_status()
    if cookie_path:
        ydl_opts["cookiefile"] = cookie_path
    return ydl_opts


def _parse_mp3_frame_header(hdr_bytes):
    """Kiểm tra 4 byte header MPEG Layer 3; trả về (version, srate_idx, frame_len) hoặc None"""
    if len(hdr_bytes) < 4:
        return None
    val = int.from_bytes(hdr_bytes[:4], 'big')
    if (val >> 21) != 0x7FF:
        return None
    ver = (val >> 19) & 3
    layer = (val >> 17) & 3
    br_idx = (val >> 12) & 0xF
    sr_idx = (val >> 10) & 3
    pad = (val >> 9) & 1
    if ver == 1 or layer != 1 or br_idx == 0 or br_idx == 15 or sr_idx == 3:
        return None
    bitrate_v1 = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0)
    bitrate_v2 = (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0)
    srate_map = {
        3: (44100, 48000, 32000),
        2: (22050, 24000, 16000),
        0: (11025, 12000, 8000),
    }
    br = (bitrate_v1 if ver == 3 else bitrate_v2)[br_idx]
    sr = srate_map[ver][sr_idx]
    frame_len = ((144000 if ver == 3 else 72000) * br // sr) + pad
    if frame_len < 16:
        return None
    return ver, sr_idx, frame_len


def is_valid_mp3_file(file_path):
    """Xác minh file thực sự là MP3 Layer 3 (bỏ qua ID3v2 mọi kích thước, loại trừ MP4/DASH/M4A/WAV/OGG)"""
    try:
        file_size = os.path.getsize(file_path)
        if file_size < 128:
            return False
        with open(file_path, 'rb') as f:
            head = f.read(12)
            if len(head) < 12:
                return False
            if head[:4] in (b'RIFF', b'OggS', b'fLaC', b'\x1a\x45\xdf\xa3') or head[4:8] == b'ftyp':
                return False

            offset = 0
            while offset + 10 < file_size:
                f.seek(offset)
                tag_hdr = f.read(10)
                if len(tag_hdr) < 10:
                    return False
                if (
                    tag_hdr[:3] == b'ID3'
                    and tag_hdr[3] < 0xFF
                    and tag_hdr[4] < 0xFF
                    and all((b & 0x80) == 0 for b in tag_hdr[6:10])
                ):
                    tag_size = (
                        ((tag_hdr[6] & 0x7F) << 21)
                        | ((tag_hdr[7] & 0x7F) << 14)
                        | ((tag_hdr[8] & 0x7F) << 7)
                        | (tag_hdr[9] & 0x7F)
                    )
                    footer_size = 10 if (tag_hdr[5] & 0x10) else 0
                    offset += 10 + tag_size + footer_size
                else:
                    break

            if offset + 32 >= file_size:
                return False

            f.seek(offset)
            buf = f.read(8192)
            for pos in range(0, len(buf) - 4):
                parsed = _parse_mp3_frame_header(buf[pos:pos + 4])
                if not parsed:
                    continue
                ver, sr_idx, frame_len = parsed
                next_pos = offset + pos + frame_len
                if next_pos + 4 > file_size:
                    continue
                f.seek(next_pos)
                next_parsed = _parse_mp3_frame_header(f.read(4))
                if next_parsed and next_parsed[0] == ver and next_parsed[1] == sr_idx:
                    return True
    except Exception:
        return False
    return False


def probe_audio_duration(file_path):
    """Ước lượng thời lượng (giây) của file nhạc local nhanh qua ffprobe hoặc MP3 frame bitrate"""
    if not file_path or not os.path.isfile(file_path):
        return 0
    ffmpeg_bin = get_ffmpeg_bin()
    if ffmpeg_bin:
        ffprobe_bin = os.path.join(os.path.dirname(ffmpeg_bin), "ffprobe" + (".exe" if os.name == "nt" else ""))
        if os.path.isfile(ffprobe_bin):
            try:
                out = subprocess.check_output(
                    [
                        ffprobe_bin,
                        "-v",
                        "error",
                        "-show_entries",
                        "format=duration",
                        "-of",
                        "default=noprint_wrappers=1:nokey=1",
                        file_path,
                    ],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=3,
                ).strip()
                dur_val = int(float(out))
                if dur_val > 0:
                    return dur_val
            except Exception:
                pass

    # Fallback thuần Python cho file MP3 CBR: đọc bitrate tại frame MP3 đầu tiên
    try:
        file_size = os.path.getsize(file_path)
        with open(file_path, 'rb') as f:
            offset = 0
            while offset + 10 < file_size:
                f.seek(offset)
                tag_hdr = f.read(10)
                if (
                    len(tag_hdr) == 10
                    and tag_hdr[:3] == b'ID3'
                    and tag_hdr[3] < 0xFF
                    and tag_hdr[4] < 0xFF
                    and all((b & 0x80) == 0 for b in tag_hdr[6:10])
                ):
                    tag_size = (
                        ((tag_hdr[6] & 0x7F) << 21)
                        | ((tag_hdr[7] & 0x7F) << 14)
                        | ((tag_hdr[8] & 0x7F) << 7)
                        | (tag_hdr[9] & 0x7F)
                    )
                    offset += 10 + tag_size + (10 if (tag_hdr[5] & 0x10) else 0)
                else:
                    break
            f.seek(offset)
            buf = f.read(8192)
            for pos in range(0, max(0, len(buf) - 4)):
                parsed = _parse_mp3_frame_header(buf[pos:pos + 4])
                if not parsed:
                    continue
                hdr_bytes = buf[pos:pos + 4]
                val = int.from_bytes(hdr_bytes, 'big')
                ver = (val >> 19) & 3
                br_idx = (val >> 12) & 15
                bitrate_v1 = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0)
                bitrate_v2 = (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0)
                br_kbps = (bitrate_v1 if ver == 3 else bitrate_v2)[br_idx]
                audio_bytes = max(0, file_size - offset - pos)
                if br_kbps > 0 and audio_bytes > 0:
                    return max(1, int((audio_bytes * 8) / (br_kbps * 1000)))
    except Exception:
        pass
    return 0


def get_local_ip():
    """Lấy địa chỉ IP nội mạng LAN của máy tính đang chạy server"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def remove_accents(input_str):
    """Chuẩn hóa chuỗi tiếng Việt thành không dấu để so khớp tìm kiếm"""
    if not input_str:
        return ""
    nfkd_form = unicodedata.normalize('NFKD', input_str)
    no_accents = ''.join([c for c in nfkd_form if not unicodedata.combining(c)])
    no_accents = no_accents.replace('đ', 'd').replace('Đ', 'D')
    return no_accents.lower().strip()


def sanitize_filename(name):
    """Tạo tên file an toàn trên Windows/Linux"""
    return "".join(c for c in name if c.isalnum() or c in (' ', '-', '_', '.')).strip()


# -------------------------------------------------------------
# 3. Nhận diện Phiên bản Chuẩn vs Bản Remix / Cover / Phối lại
# -------------------------------------------------------------
_DERIVATIVE_SINGLE_WORDS = (
    "remix", "remake", "rework", "cover", "mashup", "nightcore", "speedup",
    "slowed", "reverb", "karaoke", "instrumental", "beat", "acapella",
    "acoustic", "lofi", "bootleg", "megamix", "nonstop", "vinahouse",
    "dj", "mix", "parody", "reaction", "teaser", "trailer", "ringtone"
)

_DERIVATIVE_PHRASES = (
    "speed up", "sped up", "slow down", "pitched up", "pitched down", "lo fi",
    "8d audio", "bass boosted", "live version", "live session", "live stage",
    "fanmade", "fan made", "piano version", "guitar version", "violin version",
    "orchestra version", "hat lai", "phoi lai", "lam lai", "nhac che",
    "nhac song", "nhac chuong", "lien khuc"
)


def is_derivative_version(query_song, query_artist, candidate_title):
    """
    Trả về True nếu candidate_title là bản remix/cover/speedup/live/karaoke/beat...
    (trừ khi chính người dùng đã gõ từ khóa đó trong câu yêu cầu).
    """
    cand_norm = remove_accents(candidate_title)
    if not cand_norm:
        return False
    req_norm = remove_accents(f"{query_song} {query_artist}")

    for word in _DERIVATIVE_SINGLE_WORDS:
        if re.search(rf'\b{re.escape(word)}\b', cand_norm):
            if not re.search(rf'\b{re.escape(word)}\b', req_norm):
                return True

    for phrase in _DERIVATIVE_PHRASES:
        if phrase in cand_norm and phrase not in req_norm:
            return True

    if re.search(r'(?:[\(\[\-\|]\s*live\b|\blive\s*(?:at|in|from|on|performance|concert)\b)', cand_norm):
        if not re.search(r'\blive\b', req_norm):
            return True

    return False


# -------------------------------------------------------------
# 4. Tìm kiếm Kho nhạc Cục bộ (Local MP3)
# -------------------------------------------------------------
def search_local_music(song_name, artist_name=""):
    """Tìm kiếm bài hát trong thư mục local music/ (ưu tiên bản chuẩn trước remix/cover)"""
    song_norm = remove_accents(song_name)
    artist_norm = remove_accents(artist_name)

    candidates = []
    for f in os.listdir(MUSIC_DIR):
        if not f.lower().endswith(LOCAL_AUDIO_EXTENSIONS):
            continue
        stem = os.path.splitext(f)[0]
        f_norm = remove_accents(stem)
        score = 0

        if song_norm and song_norm in f_norm:
            score += 10
        if artist_norm and artist_norm in f_norm:
            score += 5

        words = song_norm.split()
        matched_words = sum(1 for w in words if len(w) > 1 and w in f_norm)
        score += matched_words

        if score > 0:
            is_deriv = is_derivative_version(song_name, artist_name, stem)
            if not is_deriv:
                score += 20
            candidates.append((score, f))

    if candidates:
        candidates.sort(key=lambda x: x[0], reverse=True)
        return candidates[0][1]
    return None


# -------------------------------------------------------------
# 5. Chuẩn hóa tên bài hát, Lyrics Online (LRCLib) & Upstream Server
# -------------------------------------------------------------
class _QuietYdlLogger:
    """Bộ lọc log yt-dlp: ẩn thông báo VIP ồn ào nhưng giữ lại lỗi cuối để chẩn đoán"""
    def __init__(self):
        self.last_error = ""

    def debug(self, msg):
        pass

    def warning(self, msg):
        pass

    def error(self, msg):
        if msg:
            self.last_error = str(msg).strip()


def is_title_match(query_song, candidate_title):
    """Kiểm tra tên bài hát khớp tương đối (không dấu) để tránh nhận nhầm kết quả"""
    q_norm = remove_accents(query_song)
    c_norm = remove_accents(candidate_title)
    if not q_norm or not c_norm:
        return False
    if q_norm in c_norm or c_norm in q_norm:
        return True
    words = [w for w in re.split(r'\W+', q_norm) if len(w) >= 2]
    if not words:
        return q_norm in c_norm
    return all(re.search(rf'\b{re.escape(w)}\b', c_norm) for w in words)


def find_local_lrc_for_song(song_name, cache_key=""):
    """Tìm file .lrc đã có trong thư mục lyrics/"""
    candidates = []
    if cache_key:
        stem = os.path.splitext(cache_key)[0]
        candidates.extend([f"{stem}.lrc", f"{sanitize_filename(stem)}.lrc"])
    if song_name:
        candidates.append(f"{sanitize_filename(song_name)}.lrc")

    for cand in candidates:
        if cand and os.path.exists(os.path.join(LYRICS_DIR, cand)):
            return cand

    song_norm = remove_accents(song_name)
    if not song_norm:
        return None
    for f in os.listdir(LYRICS_DIR):
        if not f.lower().endswith(".lrc"):
            continue
        f_norm = remove_accents(os.path.splitext(f)[0])
        if song_norm == f_norm or is_title_match(song_name, os.path.splitext(f)[0]):
            return f
    return None


def fetch_online_lyrics(song_name, artist_name="", cache_key="", base_url=""):
    """Tìm lời bài hát đồng bộ (.lrc) miễn phí qua LRCLib (cache RAM giới hạn 32 bài, chỉ ghi đĩa nếu bật cache)"""
    local_lrc = find_local_lrc_for_song(song_name, cache_key)
    if local_lrc:
        return f"{base_url}/lyrics/{urllib.parse.quote(local_lrc)}"

    lrc_stem = sanitize_filename(os.path.splitext(cache_key or song_name)[0]) or sanitize_filename(song_name)
    if lrc_stem:
        mem_key = f"{lrc_stem}.lrc"
        with _LRC_LOCK:
            if mem_key in _LRC_MEM_CACHE:
                _LRC_MEM_CACHE.move_to_end(mem_key)
                return f"{base_url}/lyrics/{urllib.parse.quote(mem_key)}"

    if not REQUESTS_AVAILABLE or not song_name:
        return ""

    generic_artists = {"", "local library", "online v-pop", "youtube", "soundcloud", "zing mp3", "jiosaavn", "nhaccuatui", "nct"}
    clean_artist = "" if artist_name.lower() in generic_artists else artist_name.strip()
    queries = []
    if clean_artist:
        queries.append(f"{song_name} {clean_artist}".strip())
    queries.append(song_name.strip())

    artist_norm = remove_accents(clean_artist)
    for q in queries:
        try:
            resp = requests.get("https://lrclib.net/api/search", params={"q": q}, timeout=4)
            if resp.status_code != 200:
                continue
            items = resp.json()
            if not isinstance(items, list):
                continue

            best_lrc = None
            for item in items:
                synced = item.get("syncedLyrics") or ""
                track = item.get("trackName") or item.get("name") or ""
                if not synced or not is_title_match(song_name, track):
                    continue
                item_artist = remove_accents(item.get("artistName") or "")
                if artist_norm and artist_norm in item_artist:
                    best_lrc = synced
                    break
                if best_lrc is None:
                    best_lrc = synced

            if best_lrc and lrc_stem:
                lrc_filename = f"{lrc_stem}.lrc"
                if SERVER_CONFIG.get("enable_cache"):
                    with open(os.path.join(LYRICS_DIR, lrc_filename), "w", encoding="utf-8") as f:
                        f.write(best_lrc)
                    print(f"[Lyrics] Đã tải và lưu lời bài hát vào lyrics/: {lrc_filename}")
                else:
                    with _LRC_LOCK:
                        _LRC_MEM_CACHE[lrc_filename] = best_lrc
                        _LRC_MEM_CACHE.move_to_end(lrc_filename)
                        while len(_LRC_MEM_CACHE) > _LRC_MEM_MAX:
                            _LRC_MEM_CACHE.popitem(last=False)
                    print(f"[Lyrics] Đã tải lời bài hát vào RAM (không lưu đĩa): {lrc_filename}")
                return f"{base_url}/lyrics/{urllib.parse.quote(lrc_filename)}"
        except Exception as e:
            print(f"[Lyrics] Lỗi truy vấn LRCLib: {e}")
    return ""


def resolve_upstream_url(base_url, url_or_path):
    """Chuyển đường dẫn tương đối từ server upstream thành URL đầy đủ"""
    if not url_or_path:
        return ""
    if url_or_path.startswith(("http://", "https://")):
        return url_or_path
    clean_base = base_url.rstrip("/")
    clean_path = url_or_path if url_or_path.startswith("/") else "/" + url_or_path
    return clean_base + clean_path


def search_upstream_server(song, artist="", source="auto"):
    """Thử truy vấn một Music Server /stream_pcm trực tuyến bên ngoài (nếu người dùng cấu hình)"""
    upstream_url = SERVER_CONFIG.get("online_server_url", "").strip().rstrip("/")
    if not upstream_url or not REQUESTS_AVAILABLE:
        return None

    try:
        parsed = urllib.parse.urlparse(upstream_url)
        up_host = (parsed.hostname or "").lower()
        up_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if up_host in ("localhost", "127.0.0.1", "0.0.0.0", get_local_ip().lower()) and up_port == PORT:
            print(f"[Upstream] Bỏ qua {upstream_url} vì trỏ về chính server này (tránh vòng lặp).")
            return None

        params = {
            "song": song,
            "artist": artist,
            "source": source,
            "prefer_language": "vietnamese",
            "language_priority": "vi,en,zh",
        }
        print(f"[Upstream] Đang tìm trên server trực tuyến: {upstream_url}/stream_pcm?song={song}")
        resp = requests.get(
            f"{upstream_url}/stream_pcm",
            params=params,
            headers={"X-XiaoZhi-HOP": "1", "Accept": "application/json"},
            timeout=6,
        )
        if resp.status_code == 200:
            data = resp.json()
            raw_audio = (data.get("audio_url") or "").strip()
            if raw_audio:
                raw_lyric = (data.get("lyric_url") or "").strip()
                try:
                    up_dur = int(float(data.get("duration") or 0))
                except (TypeError, ValueError):
                    up_dur = 0
                if up_dur <= 0:
                    try:
                        up_dur = int(float(data.get("duration_ms") or 0) // 1000)
                    except (TypeError, ValueError):
                        up_dur = 0
                return {
                    "audio_url": resolve_upstream_url(upstream_url, raw_audio),
                    "lyric_url": resolve_upstream_url(upstream_url, raw_lyric) if raw_lyric else "",
                    "song_name": data.get("song_name") or song,
                    "artist_name": data.get("artist_name") or artist or "Online Server",
                    "source": data.get("source") or "upstream_online",
                    "duration": up_dur,
                }
        else:
            print(f"[Upstream] Server trực tuyến trả về HTTP {resp.status_code}, chuyển sang nguồn khác...")
    except Exception as e:
        print(f"[Upstream] Lỗi kết nối server trực tuyến '{upstream_url}': {e}")
    return None


# -------------------------------------------------------------
# 6A. Giải mã DES-ECB thuần Python & Tìm kiếm JioSaavn (Nhạc Quốc tế bản chuẩn)
# -------------------------------------------------------------
_DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_DES_FP = (
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
)
_DES_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_DES_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_DES_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_DES_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_DES_SBOX = (
    ((14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7), (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
     (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0), (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13)),
    ((15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10), (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
     (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15), (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9)),
    ((10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8), (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
     (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7), (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12)),
    ((7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15), (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
     (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4), (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14)),
    ((2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9), (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
     (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14), (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3)),
    ((12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11), (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
     (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6), (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13)),
    ((4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1), (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
     (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2), (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12)),
    ((13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7), (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
     (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8), (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11)),
)


def _des_permute(val, table, in_bits):
    res = 0
    for pos in table:
        res = (res << 1) | ((val >> (in_bits - pos)) & 1)
    return res


def _des_subkeys(key_bytes):
    k64 = int.from_bytes(key_bytes[:8], "big")
    k56 = _des_permute(k64, _DES_PC1, 64)
    c = (k56 >> 28) & 0x0FFFFFFF
    d = k56 & 0x0FFFFFFF
    subkeys = []
    for s in _DES_SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0x0FFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0x0FFFFFFF
        subkeys.append(_des_permute((c << 28) | d, _DES_PC2, 56))
    return subkeys


def _des_decrypt_block(block8, rev_subkeys):
    b64 = int.from_bytes(block8, "big")
    perm = _des_permute(b64, _DES_IP, 64)
    l = (perm >> 32) & 0xFFFFFFFF
    r = perm & 0xFFFFFFFF
    for sk in rev_subkeys:
        exp_r = _des_permute(r, _DES_E, 32) ^ sk
        s_out = 0
        for i in range(8):
            chunk = (exp_r >> (42 - i * 6)) & 0x3F
            row = ((chunk >> 4) & 2) | (chunk & 1)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_SBOX[i][row][col]
        f_val = _des_permute(s_out, _DES_P, 32)
        l, r = r, l ^ f_val
    pre_out = (r << 32) | l
    return _des_permute(pre_out, _DES_FP, 64).to_bytes(8, "big")


def _decrypt_jiosaavn_url(encrypted_media_url, is_320kbps=False):
    """Giải mã encrypted_media_url của JioSaavn bằng DES-ECB key '38346591'"""
    if not encrypted_media_url:
        return ""
    try:
        cipher = base64.b64decode(encrypted_media_url.strip())
        if len(cipher) == 0 or len(cipher) % 8 != 0:
            return ""
        rev_sk = list(reversed(_des_subkeys(b"38346591")))
        plain = b"".join(_des_decrypt_block(cipher[i:i + 8], rev_sk) for i in range(0, len(cipher), 8))
        pad = plain[-1]
        if 1 <= pad <= 8 and plain[-pad:] == bytes([pad] * pad):
            plain = plain[:-pad]
        url = plain.decode("utf-8", errors="ignore").strip()
        if not url.startswith(("http://", "https://")):
            return ""
        target_suffix = "_320.mp4" if is_320kbps else "_160.mp4"
        url = url.replace("_96.mp4", target_suffix)
        return url
    except Exception:
        return ""


def search_jiosaavn_split(query, artist=""):
    """
    Tìm kiếm bài hát trên JioSaavn API công khai (rất mạnh với nhạc Quốc tế / US-UK bản chuẩn)
    và tách kết quả thành (standard_result, derivative_result).
    """
    if not REQUESTS_AVAILABLE:
        return None, None

    search_query = f"{query} {artist}".strip()
    print(f"[JioSaavn] Đang tìm kiếm trên JioSaavn: '{search_query}'...")

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
        "Accept": "application/json, text/plain, */*",
        "Referer": "https://www.jiosaavn.com/",
    }
    api_url = (
        "https://www.jiosaavn.com/api.php?__call=search.getResults"
        "&_format=json&_marker=0&api_version=4&ctx=web6dot0&p=1&n=8"
        f"&q={urllib.parse.quote(search_query)}"
    )

    standard_entries = []
    derivative_entries = []

    try:
        resp = requests.get(api_url, headers=headers, timeout=6)
        if resp.status_code != 200:
            return None, None
        data = resp.json() or {}
        results = data.get("results") or []

        for item in results:
            if not isinstance(item, dict):
                continue
            more = item.get("more_info") or {}
            enc_url = (more.get("encrypted_media_url") or item.get("encrypted_media_url") or "").strip()
            if not enc_url:
                continue
            is_320 = str(more.get("320kbps") or item.get("320kbps") or "").lower() == "true"
            media_url = _decrypt_jiosaavn_url(enc_url, is_320kbps=is_320)
            if not media_url:
                continue

            raw_title = html_lib.unescape(str(item.get("title") or item.get("song") or query)).strip()
            artist_map = more.get("artistMap") or {}
            primary_artists = artist_map.get("primary_artists") or []
            if primary_artists and isinstance(primary_artists, list):
                singer = ", ".join(
                    html_lib.unescape(str(a.get("name", ""))).strip()
                    for a in primary_artists if isinstance(a, dict) and a.get("name")
                )
            else:
                singer = html_lib.unescape(str(item.get("subtitle") or more.get("singers") or artist or "JioSaavn")).strip()
                if " - " in singer:
                    singer = singer.split(" - ")[0].strip()

            try:
                dur = int(float(more.get("duration") or item.get("duration") or 0))
            except (TypeError, ValueError):
                dur = 0

            entry = {
                "audio_url": media_url,
                "title": raw_title,
                "safe_title": sanitize_filename(f"{raw_title} - {singer}" if singer else raw_title),
                "artist": singer or artist or "JioSaavn",
                "duration": dur,
            }
            if is_derivative_version(query, artist, raw_title):
                derivative_entries.append(entry)
            else:
                standard_entries.append(entry)
    except Exception as e:
        print(f"[JioSaavn] Lỗi tìm kiếm: {e}")

    std_res = _pick_best_entry(standard_entries, query)
    deriv_res = _pick_best_entry(derivative_entries, query)

    if std_res:
        remember_stream_headers(std_res["audio_url"], {"User-Agent": headers["User-Agent"]})
        print(f"[JioSaavn] Tìm thấy bản chuẩn: {std_res['title']} ({std_res['artist']})")
    elif deriv_res:
        remember_stream_headers(deriv_res["audio_url"], {"User-Agent": headers["User-Agent"]})
        print(f"[JioSaavn] Chỉ thấy bản remix/cover: {deriv_res['title']} (giữ dự phòng vòng 2)")

    return std_res, deriv_res


# -------------------------------------------------------------
# 6B. Tìm kiếm Nhạc Online Miễn Phí (Zing MP3, Nhạc Của Tui, SoundCloud, YouTube)
# -------------------------------------------------------------
def search_zing_candidates(query, artist=""):
    """Lấy danh sách gợi ý bài hát từ Zing MP3 và phân tách thành (bản_chuẩn, bản_remix_cover)"""
    if not REQUESTS_AVAILABLE or not YTDLP_AVAILABLE:
        print("[ZingMP3] Bỏ qua Zing MP3 (thiếu thư viện requests hoặc yt-dlp).")
        return [], []

    search_query = f"{query} {artist}".strip()
    print(f"[ZingMP3] Đang tìm kiếm trên Zing MP3: '{search_query}'...")

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Referer': 'https://zingmp3.vn/'
    }

    # ac.mp3.zing.vn thường trả rỗng nếu ghép cả tên bài + ca sĩ dài, nên thử cả query gốc nếu cần
    queries_to_try = [search_query]
    if artist and query.strip() and query.strip().lower() != search_query.lower():
        queries_to_try.append(query.strip())

    song_list = []
    for q_try in queries_to_try:
        for scheme in ("http", "https"):
            try:
                url = f"{scheme}://ac.mp3.zing.vn/complete?type=song&num=10&query={urllib.parse.quote(q_try)}"
                resp = requests.get(url, headers=headers, timeout=5)
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict) and data.get('data') and len(data['data']) > 0:
                        found = data['data'][0].get('song') or []
                        if found:
                            song_list = found
                            break
            except Exception as e:
                print(f"[ZingMP3] Lỗi gọi API gợi ý ({scheme}): {e}")
        if song_list:
            break

    if not song_list:
        print(f"[ZingMP3] Không tìm thấy gợi ý nào cho '{search_query}'.")
        return [], []

    artist_norm = remove_accents(artist)
    if artist_norm:
        song_list = sorted(
            song_list,
            key=lambda s: 1 if artist_norm in remove_accents(str(s.get('artist', ''))) else 0,
            reverse=True,
        )

    standard_list = []
    derivative_list = []
    for song in song_list:
        if not song.get('id'):
            continue
        title = song.get('name', query)
        if is_derivative_version(query, artist, title):
            derivative_list.append(song)
        else:
            standard_list.append(song)

    print(f"[ZingMP3] Tìm thấy {len(standard_list)} bản chuẩn, {len(derivative_list)} bản remix/cover.")
    return standard_list, derivative_list


def resolve_zing_song_list(song_list, query, artist=""):
    """Thử trích xuất stream miễn phí (non-VIP) từ danh sách ứng viên Zing MP3"""
    if not song_list or not YTDLP_AVAILABLE:
        return None
    ydl_opts = {
        'format': 'bestaudio/best',
        'noplaylist': True,
        'quiet': True,
        'no_warnings': True,
        'logger': _QuietYdlLogger(),
        'socket_timeout': 8,
    }
    for song in song_list[:4]:
        song_id = song.get('id')
        song_title = song.get('name', query)
        song_artist = song.get('artist', artist or 'V-Pop')
        print(f"[ZingMP3] Kiểm tra bài hát: '{song_title}' - {song_artist} (ID: {song_id})")
        try:
            with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                info = ydl.extract_info(f"https://zingmp3.vn/bai-hat/{song_id}.html", download=False)
            stream_url = info.get('url') if info else None
            if stream_url:
                ext = (info.get('ext') or '').lower()
                try:
                    dur = int(float((info or {}).get('duration') or song.get('duration') or 0))
                except (TypeError, ValueError):
                    dur = 0
                print(f"[ZingMP3] Lấy thành công stream miễn phí ({ext or 'audio'}, {dur}s)!")
                return {
                    "stream_url": stream_url,
                    "song_name": song_title,
                    "artist_name": song_artist,
                    "ext": ext,
                    "duration": dur,
                }
        except Exception:
            print(f"[ZingMP3] '{song_title}' yêu cầu VIP hoặc bị giới hạn, thử bài kế tiếp...")
    print("[ZingMP3] Không lấy được luồng miễn phí (các kết quả đều yêu cầu VIP hoặc bị chặn).")
    return None


def _parse_nct_search_html(page_html, query, artist=""):
    """Trích xuất danh sách bài hát từ HTML/JSON tìm kiếm Nhạc Của Tui (hỗ trợ cả link tương đối /bai-hat/...)"""
    standard_list = []
    derivative_list = []
    seen_urls = set()

    def _add_candidate(raw_href, raw_label, raw_artist=""):
        if not raw_href:
            return
        href = raw_href.strip()
        if href.startswith("/"):
            full_url = "https://www.nhaccuatui.com" + href
        elif href.startswith(("http://", "https://")):
            full_url = re.sub(r'^https?://(?:www\.|m\.)?nhaccuatui\.com/', 'https://www.nhaccuatui.com/', href, flags=re.IGNORECASE)
        else:
            return
        full_url = full_url.split("?")[0].split("#")[0]
        if full_url in seen_urls or "/bai-hat/" not in full_url:
            return

        label = html_lib.unescape(re.sub(r'\s+', ' ', raw_label or "")).strip()
        if not label or len(label) < 2:
            return

        if raw_artist:
            song_title = label
            song_artist = html_lib.unescape(raw_artist).strip()
        elif " - " in label:
            song_title, song_artist = label.split(" - ", 1)
        else:
            song_title, song_artist = label, artist or "NhacCuaTui"

        song_title = song_title.strip()
        song_artist = song_artist.strip() or artist or "NhacCuaTui"
        if not is_title_match(query, song_title):
            return

        seen_urls.add(full_url)
        item = {
            "url": full_url,
            "name": song_title,
            "artist": song_artist,
        }
        if is_derivative_version(query, artist, song_title):
            derivative_list.append(item)
        else:
            standard_list.append(item)

    # 1. Quét thẻ <a> chứa link bài hát (cả dạng tuyệt đối https://www.nhaccuatui.com/bai-hat/... lẫn tương đối /bai-hat/...)
    pattern = re.compile(
        r'<a[^>]+href=["\']((?:https?://(?:www\.|m\.)?nhaccuatui\.com)?/bai-hat/[^"\'\s<>]+\.html)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    for m in pattern.finditer(page_html or ""):
        raw_href = m.group(1)
        inner = re.sub(r'<[^>]+>', ' ', m.group(2))
        inner = html_lib.unescape(re.sub(r'\s+', ' ', inner)).strip()
        title_attr_m = re.search(r'title=["\']([^"\']+)["\']', m.group(0), re.IGNORECASE)
        full_label = html_lib.unescape(title_attr_m.group(1)).strip() if title_attr_m else inner
        _add_candidate(raw_href, full_label)

    # 2. Quét thêm dữ liệu JSON nhúng trong trang (nếu NCT render danh sách qua script)
    if not standard_list and not derivative_list and page_html:
        json_link_pat = re.compile(
            r'["\']((?:https?:\\?/\\?/(?:www\.|m\.)?nhaccuatui\.com)?\\?/bai-hat\\?/[^"\'\\]+\.html)["\']',
            re.IGNORECASE,
        )
        for jm in json_link_pat.finditer(page_html):
            clean_href = jm.group(1).replace("\\/", "/")
            slug = clean_href.rsplit("/", 1)[-1].split(".")[0].replace("-", " ")
            _add_candidate(clean_href, slug)

    artist_norm = remove_accents(artist)
    if artist_norm:
        standard_list.sort(key=lambda x: 1 if artist_norm in remove_accents(x["artist"]) else 0, reverse=True)
        derivative_list.sort(key=lambda x: 1 if artist_norm in remove_accents(x["artist"]) else 0, reverse=True)

    return standard_list, derivative_list


def search_nct_candidates(query, artist=""):
    """Tìm danh sách bài hát trên Nhạc Của Tui (NCT) và phân tách (bản_chuẩn, bản_remix_cover)"""
    if not REQUESTS_AVAILABLE:
        print("[NCT] Bỏ qua Nhạc Của Tui (thiếu thư viện requests).")
        return [], []

    search_query = f"{query} {artist}".strip()
    print(f"[NCT] Đang tìm kiếm trên Nhạc Của Tui: '{search_query}'...")

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Referer": "https://www.nhaccuatui.com/",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
    }

    queries_to_try = [search_query]
    if artist and query.strip() and query.strip().lower() != search_query.lower():
        queries_to_try.append(query.strip())

    # Chỉ dùng www.nhaccuatui.com (tránh m.nhaccuatui.com vì chứng chỉ SSL bị lỗi Hostname mismatch)
    for q_try in queries_to_try:
        s_url = f"https://www.nhaccuatui.com/tim-kiem/bai-hat?q={urllib.parse.quote(q_try)}"
        try:
            resp = requests.get(s_url, headers=headers, timeout=6)
            if resp.status_code == 200 and resp.text:
                std_list, deriv_list = _parse_nct_search_html(resp.text, query, artist)
                if std_list or deriv_list:
                    print(f"[NCT] Tìm thấy {len(std_list)} bản chuẩn, {len(deriv_list)} bản remix/cover.")
                    return std_list, deriv_list
        except Exception as e:
            print(f"[NCT] Lỗi tìm kiếm ({s_url}): {e}")

    print(f"[NCT] Không tìm thấy bài hát phù hợp cho '{search_query}'.")
    return [], []


def _extract_nct_direct_xml(song_url, headers):
    """Dự phòng trích xuất link MP3 từ xmlURL trong trang bài hát Nhạc Của Tui"""
    try:
        page_resp = requests.get(song_url, headers=headers, timeout=6)
        if page_resp.status_code != 200:
            return None
        xml_m = re.search(r'player\.peConfig\.xmlURL\s*=\s*["\']([^"\']+)["\']', page_resp.text)
        if not xml_m:
            return None
        xml_url = xml_m.group(1).strip()
        xml_resp = requests.get(xml_url, headers=headers, timeout=6)
        if xml_resp.status_code != 200:
            return None
        loc_m = re.search(r'<location>\s*(?:<!\[CDATA\[)?(https?://[^\]<\s]+)', xml_resp.text)
        if loc_m:
            return loc_m.group(1).strip()
    except Exception:
        pass
    return None


def resolve_nct_song_list(song_list, query, artist=""):
    """Trích xuất luồng âm thanh từ danh sách ứng viên Nhạc Của Tui (yt-dlp + fallback xmlURL)"""
    if not song_list:
        return None

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Referer": "https://www.nhaccuatui.com/",
    }
    ydl_opts = {
        'format': 'bestaudio/best',
        'noplaylist': True,
        'quiet': True,
        'no_warnings': True,
        'logger': _QuietYdlLogger(),
        'socket_timeout': 8,
    }

    for song in song_list[:4]:
        song_url = song.get("url")
        song_title = song.get("name") or query
        song_artist = song.get("artist") or artist or "NhacCuaTui"
        if not song_url:
            continue

        print(f"[NCT] Kiểm tra bài hát: '{song_title}' - {song_artist}")
        stream_url = None
        ext = "mp3"

        if YTDLP_AVAILABLE:
            try:
                with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                    info = ydl.extract_info(song_url, download=False)
                if isinstance(info, dict) and info.get("url"):
                    stream_url = info.get("url")
                    ext = (info.get("ext") or "mp3").lower()
            except Exception:
                stream_url = None

        if not stream_url and REQUESTS_AVAILABLE:
            stream_url = _extract_nct_direct_xml(song_url, headers)
            if stream_url:
                ext = "mp3" if ".mp3" in stream_url.lower() else "m4a"

        if stream_url:
            remember_stream_headers(stream_url, headers)
            try:
                dur = int(float((info or {}).get("duration") or 0)) if YTDLP_AVAILABLE else 0
            except (TypeError, ValueError):
                dur = 0
            print(f"[NCT] Lấy thành công stream ({ext}, {dur}s): '{song_title}'")
            return {
                "stream_url": stream_url,
                "song_name": song_title,
                "artist_name": song_artist,
                "ext": ext,
                "duration": dur,
            }
        print(f"[NCT] '{song_title}' yêu cầu VIP hoặc chưa có luồng miễn phí, thử bài kế tiếp...")

    print("[NCT] Không lấy được luồng miễn phí từ các kết quả Nhạc Của Tui.")
    return None


def _pick_best_entry(entries, query):
    """Chọn entry tốt nhất: ưu tiên khớp tên bài + thời lượng >= 45s (tránh preview 30s / Shorts)"""
    if not entries:
        return None
    for e in entries:
        if is_title_match(query, e.get('title', '')) and (e.get('duration') or 0) >= 45:
            return e
    for e in entries:
        if (e.get('duration') or 0) >= 45:
            return e
    return entries[0]


def search_soundcloud_split(query, artist=""):
    """
    Tìm trên SoundCloud (tự lọc bỏ DRM Go+) và tách kết quả thành:
      (standard_result, derivative_result)
    """
    if not YTDLP_AVAILABLE:
        return None, None

    search_query = f"{query} {artist}".strip()
    print(f"[SoundCloud] Đang tìm kiếm trên SoundCloud: '{search_query}'...")

    ydl_opts = {
        'format': 'bestaudio/best',
        'noplaylist': True,
        'quiet': True,
        'no_warnings': True,
        'ignoreerrors': True,
        'logger': _QuietYdlLogger(),
        'extract_flat': False,
        'socket_timeout': 12,
    }

    standard_entries = []
    derivative_entries = []

    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(f"scsearch10:{search_query}", download=False)
        entries = [
            e for e in ((info or {}).get('entries') or [])
            if isinstance(e, dict) and e.get('url') and not e.get('drm')
        ]
        for e in entries:
            title = e.get('title') or ''
            if is_derivative_version(query, artist, title):
                derivative_entries.append(e)
            else:
                standard_entries.append(e)
    except Exception as e:
        print(f"[SoundCloud] Lỗi tìm kiếm: {e}")

    def format_sc(entry):
        if not entry:
            return None
        stream_u = entry.get('url')
        remember_stream_headers(stream_u, entry.get('http_headers'))
        title = entry.get('title') or query
        uploader = entry.get('uploader') or artist or "SoundCloud"
        try:
            dur = int(float(entry.get('duration') or 0))
        except (TypeError, ValueError):
            dur = 0
        return {
            "audio_url": stream_u,
            "title": title,
            "safe_title": sanitize_filename(title),
            "artist": uploader,
            "duration": dur,
        }

    std_res = format_sc(_pick_best_entry(standard_entries, query))
    deriv_res = format_sc(_pick_best_entry(derivative_entries, query))

    if std_res:
        print(f"[SoundCloud] Tìm thấy bản chuẩn: {std_res['title']} ({std_res['artist']})")
    elif deriv_res:
        print(f"[SoundCloud] Chỉ thấy bản remix/cover: {deriv_res['title']} (giữ dự phòng vòng 2)")

    return std_res, deriv_res


def search_soundcloud_cover_fallback(query, artist=""):
    """Tìm bổ sung bản cover trên SoundCloud ở vòng 2 nếu vòng 1 chưa có kết quả nào"""
    if not YTDLP_AVAILABLE or artist:
        return None
    search_query = f"{query} cover".strip()
    print(f"[SoundCloud] Vòng 2 tìm bản cover dự phòng: '{search_query}'...")
    ydl_opts = {
        'format': 'bestaudio/best',
        'noplaylist': True,
        'quiet': True,
        'no_warnings': True,
        'ignoreerrors': True,
        'logger': _QuietYdlLogger(),
        'extract_flat': False,
        'socket_timeout': 12,
    }
    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(f"scsearch5:{search_query}", download=False)
        entries = [
            e for e in ((info or {}).get('entries') or [])
            if isinstance(e, dict) and e.get('url') and not e.get('drm')
        ]
        chosen = _pick_best_entry(entries, query)
        if chosen:
            title = chosen.get('title') or query
            uploader = chosen.get('uploader') or "SoundCloud"
            try:
                dur = int(float(chosen.get('duration') or 0))
            except (TypeError, ValueError):
                dur = 0
            print(f"[SoundCloud] Tìm thấy bản cover: {title} ({uploader}, {dur}s)")
            return {
                "audio_url": chosen.get('url'),
                "title": title,
                "safe_title": sanitize_filename(title),
                "artist": uploader,
                "duration": dur,
            }
    except Exception as e:
        print(f"[SoundCloud] Lỗi tìm bản cover: {e}")
    return None


# -------------------------------------------------------------
# 6C. Tìm kiếm YouTube trực tiếp qua yt-dlp (Hỗ trợ cả không cookie lẫn Cookies)
# -------------------------------------------------------------
_YT_BOT_BLOCKED_UNTIL = 0.0


def search_youtube_split(query, artist=""):
    """
    Tìm kiếm YouTube trực tiếp bằng yt-dlp theo 2 bước siêu nhẹ:
      - Khi chưa nạp cookies: ưu tiên player_client ['android_vr', 'tv', 'web'] (chạy tốt trên IP gia đình/Windows)
      - Khi đã nạp cookies (qua Web UI, YTDLP_COOKIES_DATA hoặc cookies.txt):
        chuyển player_client sang ['web', 'tv'] để yt-dlp gửi kèm cookie xác thực chính xác.
    """
    global _YT_BOT_BLOCKED_UNTIL
    if not YTDLP_AVAILABLE:
        print("[YouTube] yt-dlp chưa được cài đặt.")
        return None, None

    cookie_path, _, _ = get_youtube_cookie_status()
    yt_proxy = os.environ.get("YT_PROXY_URL", "").strip()

    if not cookie_path and not yt_proxy and time.monotonic() < _YT_BOT_BLOCKED_UNTIL:
        print("[YouTube] Đang tạm bỏ qua YouTube (IP cloud bị chặn bot, chưa nạp cookies) -> chuyển nguồn kế tiếp...")
        return None, None

    player_clients = ['web', 'tv'] if cookie_path else ['android_vr', 'tv', 'web']
    ydl_logger = _QuietYdlLogger()
    base_opts = {
        'format': 'bestaudio[ext=m4a]/bestaudio/best/18/b',
        'noplaylist': True,
        'quiet': True,
        'no_warnings': True,
        'ignoreerrors': True,
        'logger': ydl_logger,
        'socket_timeout': 6,
        'extractor_args': {
            'youtube': {
                'player_client': player_clients,
            }
        },
    }
    if cookie_path:
        base_opts["cookiefile"] = cookie_path
    if yt_proxy:
        base_opts["proxy"] = yt_proxy

    search_query = f"{query} {artist}".strip()
    print(f"[YouTube] Đang tìm kiếm trên YouTube: '{search_query}' (cookies={'CÓ' if cookie_path else 'KHÔNG'})...")

    # Bước 1: Lấy danh sách metadata nhẹ bằng extract_flat
    flat_opts = dict(base_opts)
    flat_opts['extract_flat'] = 'in_playlist'

    standard_candidates = []
    derivative_candidates = []

    try:
        with yt_dlp.YoutubeDL(flat_opts) as ydl:
            info = ydl.extract_info(f"ytsearch5:{search_query}", download=False)
        raw_entries = [
            e for e in ((info or {}).get('entries') or [])
            if isinstance(e, dict) and e.get('id')
        ]
        for e in raw_entries:
            title = e.get('title') or ''
            if is_derivative_version(query, artist, title):
                derivative_candidates.append(e)
            else:
                standard_candidates.append(e)
    except Exception as e:
        print(f"[YouTube] Lỗi tìm danh sách video: {e}")

    if not standard_candidates and not derivative_candidates:
        reason = ydl_logger.last_error or "Không có kết quả trả về"
        print(f"[YouTube] Không tìm thấy video phù hợp ({reason})")
        return None, None

    # Bước 2: Giải mã stream audio trực tiếp cho tối đa 2 ứng viên tốt nhất
    resolve_opts = dict(base_opts)
    resolve_opts['extract_flat'] = False

    def resolve_one_yt(candidate):
        if not candidate:
            return None
        vid = candidate.get('id')
        watch_url = f"https://www.youtube.com/watch?v={vid}" if vid else candidate.get('url')
        if not watch_url:
            return None
        ydl_logger.last_error = ""
        try:
            with yt_dlp.YoutubeDL(resolve_opts) as ydl:
                detail = ydl.extract_info(watch_url, download=False)
            if isinstance(detail, dict) and detail.get('url'):
                stream_u = detail.get('url')
                remember_stream_headers(stream_u, detail.get('http_headers'))
                title = detail.get('title') or candidate.get('title') or query
                uploader = detail.get('uploader') or candidate.get('uploader') or artist or "YouTube"
                try:
                    dur = int(float(detail.get('duration') or candidate.get('duration') or 0))
                except (TypeError, ValueError):
                    dur = 0
                return {
                    "audio_url": stream_u,
                    "title": title,
                    "safe_title": sanitize_filename(title),
                    "artist": uploader,
                    "duration": dur,
                }
        except Exception as e:
            ydl_logger.last_error = str(e)

        err_msg = ydl_logger.last_error or "Không trích xuất được luồng audio"
        if "not a bot" in err_msg or "Sign in to confirm" in err_msg:
            _YT_BOT_BLOCKED_UNTIL = time.monotonic() + 1800.0
            if not cookie_path:
                print("[YouTube] IP bị YouTube chặn bot (thiếu cookies) -> tạm bỏ qua YouTube 30 phút.")
            else:
                print("[YouTube] Cookies hiện tại đã hết hạn hoặc bị YouTube từ chối -> tạm bỏ qua YouTube 30 phút.")
            return "YT_BLOCKED"
        if "Requested format is not available" in err_msg and not cookie_path and not yt_proxy:
            _YT_BOT_BLOCKED_UNTIL = time.monotonic() + 1800.0
            print("[YouTube] IP bị YouTube ẩn luồng audio (cần cookies hoặc IP gia đình) -> tạm bỏ qua YouTube 30 phút.")
            return "YT_BLOCKED"
        print(f"[YouTube] Bỏ qua video '{candidate.get('title', '')}': {err_msg}")
        return None

    ordered_std = sorted(
        standard_candidates,
        key=lambda e: (
            1 if (is_title_match(query, e.get('title', '')) and (e.get('duration') or 0) >= 45) else 0,
            1 if (e.get('duration') or 0) >= 45 else 0,
        ),
        reverse=True,
    )
    for cand in ordered_std[:2]:
        std_res = resolve_one_yt(cand)
        if std_res == "YT_BLOCKED":
            return None, None
        if isinstance(std_res, dict):
            print(f"[YouTube] Tìm thấy bản chuẩn: {std_res['title']}")
            return std_res, None

    if not ordered_std and derivative_candidates:
        deriv_pick = _pick_best_entry(derivative_candidates, query)
        deriv_res = resolve_one_yt(deriv_pick)
        if isinstance(deriv_res, dict):
            print(f"[YouTube] Chỉ thấy bản remix/cover: {deriv_res['title']} (giữ dự phòng vòng 2)")
            return None, deriv_res

    return None, None


# -------------------------------------------------------------
# 7. HTTP Server Handler
# -------------------------------------------------------------
class MusicServerHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        sys.stdout.write("[%s] %s\n" % (self.log_date_time_string(), format % args))

    def _get_base_url(self):
        host_header = (self.headers.get("Host") or "").strip()
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip() or "http"
        if host_header:
            return f"{proto}://{host_header}"
        return f"http://{get_local_ip()}:{PORT}"

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/status":
            self.send_dashboard()
            return

        if path == "/config":
            _, cookie_label, _ = get_youtube_cookie_status()
            self.send_json({
                "success": True,
                "config": SERVER_CONFIG,
                "youtube_cookies_status": cookie_label or "Chưa nạp",
            })
            return

        if path == "/stream_pcm":
            self.handle_stream_pcm(query)
            return

        if path.startswith("/audio/"):
            filename = urllib.parse.unquote(path[7:])
            self.handle_local_audio(filename)
            return

        if path.startswith("/lyrics/"):
            filename = urllib.parse.unquote(path[8:])
            with _LRC_LOCK:
                mem_lrc = _LRC_MEM_CACHE.get(filename)
            if mem_lrc is not None:
                body = mem_lrc.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)
                return
            self.serve_file(os.path.join(LYRICS_DIR, filename), "text/plain")
            return

        if path == "/proxy_stream":
            self.handle_proxy_stream(query)
            return

        if path == "/gemini_ask":
            self.handle_gemini_ask(query)
            return

        self.send_error(404, "Endpoint not found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/config":
            self.send_error(404, "Endpoint not found")
            return

        try:
            content_len = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(content_len, 65536))
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception as e:
            self.send_json({"success": False, "message": f"Invalid JSON: {e}"}, status_code=400)
            return

        if data.get("clear_youtube_cookies"):
            clear_youtube_cookies()
            print("[Cookies] Đã xóa YouTube cookies tạm.")
            self.send_json({"success": True, "message": "Đã xóa YouTube cookies.", "config": SERVER_CONFIG})
            return

        if "youtube_cookies" in data:
            ok, msg = save_youtube_cookies(str(data.get("youtube_cookies") or ""))
            print(f"[Cookies] {msg}")
            self.send_json({"success": ok, "message": msg, "config": SERVER_CONFIG}, status_code=(200 if ok else 400))
            return

        if "online_server_url" in data:
            SERVER_CONFIG["online_server_url"] = str(data["online_server_url"] or "").strip().rstrip("/")
        if data.get("search_priority") in ("online_first", "local_first"):
            SERVER_CONFIG["search_priority"] = data["search_priority"]
        if "source_order" in data:
            SERVER_CONFIG["source_order"] = _parse_source_list(data["source_order"], ALL_ONLINE_SOURCES)
        if "disabled_sources" in data:
            SERVER_CONFIG["disabled_sources"] = _parse_disabled_sources(data["disabled_sources"])
        if "enable_cache" in data:
            SERVER_CONFIG["enable_cache"] = bool(data["enable_cache"])
        if "enable_lyrics" in data:
            SERVER_CONFIG["enable_lyrics"] = bool(data["enable_lyrics"])

        save_server_config()
        print(
            f"[Config] Đã cập nhật: priority={SERVER_CONFIG['search_priority']}, "
            f"order={SERVER_CONFIG['source_order']}, disabled={SERVER_CONFIG['disabled_sources']}, "
            f"cache={SERVER_CONFIG['enable_cache']}, lyrics={SERVER_CONFIG['enable_lyrics']}"
        )
        self.send_json({"success": True, "config": SERVER_CONFIG})

    def handle_gemini_ask(self, query):
        q = query.get("q", [""])[0].strip()
        model = query.get("model", ["gemini-2.5-flash"])[0].strip()
        if not q:
            self.send_json({"success": False, "message": "Missing question 'q'"}, 400)
            return

        api_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if not api_key:
            self.send_json({"success": False, "message": "GEMINI_API_KEY chưa được cấu hình"}, 500)
            return

        print(f"\n[Gemini AI] Nhận câu hỏi: '{q}' (Model: {model})")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        payload = {
            "contents": [{"parts": [{"text": q}]}],
            "generationConfig": {"temperature": 0.7, "maxOutputTokens": 800}
        }
        try:
            req_data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(url, data=req_data, headers={"Content-Type": "application/json"})
            resp = urllib.request.urlopen(req, timeout=15)
            data = json.loads(resp.read().decode("utf-8"))
            answer = data["candidates"][0]["content"]["parts"][0]["text"]
            print(f"[Gemini AI] Trả lời thành công: '{answer[:80]}...'")
            self.send_json({"success": True, "answer": answer, "source": f"Google {model}"})
        except Exception as e:
            print(f"[Gemini AI] Lỗi truy vấn: {e}")
            self.send_json({"success": False, "message": str(e)}, 500)

    def handle_stream_pcm(self, query):
        song = query.get("song", [""])[0].strip()
        artist = query.get("artist", [""])[0].strip()
        source = query.get("source", ["auto"])[0].lower()
        default_prefer = SERVER_CONFIG.get("search_priority", "online_first")
        prefer = query.get("prefer", [default_prefer])[0].lower()
        lyrics_param = query.get("lyrics", [""])[0].strip().lower()
        include_lyrics = (
            lyrics_param in ("1", "true", "yes")
            if lyrics_param
            else bool(SERVER_CONFIG.get("enable_lyrics", False))
        )

        if not song:
            self.send_json({"status": 400, "audio_url": "", "lyric_url": "", "message": "Missing 'song' parameter"}, status_code=400)
            return

        base_url = self._get_base_url()
        configured_order = _parse_source_list(SERVER_CONFIG.get("source_order"), ALL_ONLINE_SOURCES)
        disabled = set(SERVER_CONFIG.get("disabled_sources") or [])
        active_sources = [s for s in configured_order if s not in disabled]

        if source in ALL_ONLINE_SOURCES:
            active_sources = [source] + [s for s in active_sources if s != source]

        print(
            f"\n[Request] Yêu cầu: '{song}' - Ca sĩ: '{artist}' "
            f"(Ưu tiên: {prefer}, Thứ tự nguồn: {active_sources}, Lyrics: {'BẬT' if include_lyrics else 'TẮT'})"
        )

        def resolve_lyrics(title_q, artist_q, key_q):
            if not include_lyrics:
                return ""
            return fetch_online_lyrics(title_q, artist_q, key_q, base_url)

        def try_local():
            local_file = search_local_music(song, artist)
            if not local_file:
                return False
            local_path = os.path.join(MUSIC_DIR, local_file)
            dur_sec = probe_audio_duration(local_path)
            print(f"[Local] Đã tìm thấy bài hát local: {local_file} ({dur_sec}s)")
            audio_url = f"{base_url}/audio/{urllib.parse.quote(local_file)}"
            local_stem = os.path.splitext(local_file)[0]
            lyric_url = resolve_lyrics(song or local_stem, artist, local_file)
            self.send_json({
                "status": 200,
                "audio_url": audio_url,
                "lyric_url": lyric_url,
                "language": "vietnamese",
                "source": "local",
                "song_name": local_stem,
                "artist_name": artist or "Local Library",
                "duration": dur_sec,
            })
            return True

        def try_online():
            deferred_payloads = {}
            zing_deferred_candidates = []
            nct_deferred_candidates = []

            def send_track_payload(payload):
                self.send_json(payload)
                return True

            # -------------------------------------------------
            # VÒNG 1: Tìm BẢN CHUẨN (gốc) trên TẤT CẢ các nguồn theo thứ tự ưu tiên
            # -------------------------------------------------
            print("[Search Pass 1] Quét các nguồn theo thứ tự ưu tiên để tìm BẢN CHUẨN...")
            for src in active_sources:
                if src == "upstream":
                    if not self.headers.get("X-XiaoZhi-HOP") and SERVER_CONFIG.get("online_server_url"):
                        up = search_upstream_server(song, artist, source)
                        if up:
                            lyric_url = up.get("lyric_url", "") if include_lyrics else ""
                            if include_lyrics and not lyric_url:
                                lyric_url = resolve_lyrics(up["song_name"], up["artist_name"], up["song_name"])
                            payload = {
                                "status": 200,
                                "audio_url": up["audio_url"],
                                "lyric_url": lyric_url,
                                "language": "vietnamese",
                                "source": up["source"],
                                "song_name": up["song_name"],
                                "artist_name": up["artist_name"],
                                "duration": int(up.get("duration") or 0),
                            }
                            if not is_derivative_version(song, artist, up["song_name"]):
                                return send_track_payload(payload)
                            print(f"[Upstream] Chỉ thấy bản remix/cover '{up['song_name']}' -> giữ dự phòng vòng 2")
                            deferred_payloads["upstream"] = payload

                elif src == "jiosaavn":
                    js_std, js_deriv = search_jiosaavn_split(song, artist)
                    if js_std:
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(js_std['audio_url'])}&title={urllib.parse.quote(js_std['safe_title'] or js_std['title'] or song)}&transcode=mp3"
                        lyric_url = resolve_lyrics(song or js_std['title'], js_std['artist'] or artist, js_std['safe_title'] or js_std['title'] or song)
                        return send_track_payload({
                            "status": 200,
                            "audio_url": proxy_audio_url,
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "jiosaavn",
                            "song_name": js_std['title'] or song,
                            "artist_name": js_std['artist'] or artist or "JioSaavn",
                            "duration": int(js_std.get("duration") or 0),
                        })
                    if js_deriv:
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(js_deriv['audio_url'])}&title={urllib.parse.quote(js_deriv['safe_title'] or js_deriv['title'] or song)}&transcode=mp3"
                        deferred_payloads["jiosaavn"] = {
                            "audio_url": proxy_audio_url,
                            "song_name": js_deriv['title'] or song,
                            "artist_name": js_deriv['artist'] or artist or "JioSaavn",
                            "cache_key": js_deriv['safe_title'] or js_deriv['title'] or song,
                            "duration": int(js_deriv.get("duration") or 0),
                        }

                elif src == "zingmp3":
                    std_list, deriv_list = search_zing_candidates(song, artist)
                    zing_deferred_candidates = deriv_list
                    zing_hit = resolve_zing_song_list(std_list, song, artist)
                    if zing_hit:
                        zing_url = zing_hit["stream_url"]
                        zing_ext = zing_hit["ext"]
                        song_title = zing_hit["song_name"]
                        song_artist = zing_hit["artist_name"]
                        need_tc = (zing_ext and zing_ext != "mp3") or (".m3u8" in zing_url.lower())
                        tc_suffix = "&transcode=mp3" if need_tc else ""
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(zing_url)}&title={urllib.parse.quote(song_title or song)}{tc_suffix}"
                        lyric_url = resolve_lyrics(song_title or song, song_artist or artist, song_title or song)
                        return send_track_payload({
                            "status": 200,
                            "audio_url": proxy_audio_url,
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "zingmp3",
                            "song_name": song_title or song,
                            "artist_name": song_artist or artist or "Online V-Pop",
                            "duration": int(zing_hit.get("duration") or 0),
                        })

                elif src == "nct":
                    std_list, deriv_list = search_nct_candidates(song, artist)
                    nct_deferred_candidates = deriv_list
                    nct_hit = resolve_nct_song_list(std_list, song, artist)
                    if nct_hit:
                        nct_url = nct_hit["stream_url"]
                        nct_ext = nct_hit["ext"]
                        song_title = nct_hit["song_name"]
                        song_artist = nct_hit["artist_name"]
                        need_tc = (nct_ext and nct_ext != "mp3") or (".m3u8" in nct_url.lower())
                        tc_suffix = "&transcode=mp3" if need_tc else ""
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(nct_url)}&title={urllib.parse.quote(song_title or song)}{tc_suffix}"
                        lyric_url = resolve_lyrics(song_title or song, song_artist or artist, song_title or song)
                        return send_track_payload({
                            "status": 200,
                            "audio_url": proxy_audio_url,
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "nct",
                            "song_name": song_title or song,
                            "artist_name": song_artist or artist or "NhacCuaTui",
                            "duration": int(nct_hit.get("duration") or 0),
                        })

                elif src == "soundcloud":
                    if YTDLP_AVAILABLE:
                        sc_std, sc_deriv = search_soundcloud_split(song, artist)
                        if sc_std:
                            proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(sc_std['audio_url'])}&title={urllib.parse.quote(sc_std['safe_title'] or sc_std['title'] or song)}&transcode=mp3"
                            lyric_url = resolve_lyrics(song or sc_std['title'], sc_std['artist'] or artist, sc_std['safe_title'] or sc_std['title'] or song)
                            return send_track_payload({
                                "status": 200,
                                "audio_url": proxy_audio_url,
                                "lyric_url": lyric_url,
                                "language": "vietnamese",
                                "source": "soundcloud",
                                "song_name": sc_std['title'] or song,
                                "artist_name": sc_std['artist'] or artist or "SoundCloud",
                                "duration": int(sc_std.get("duration") or 0),
                            })
                        if sc_deriv:
                            proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(sc_deriv['audio_url'])}&title={urllib.parse.quote(sc_deriv['safe_title'] or sc_deriv['title'] or song)}&transcode=mp3"
                            deferred_payloads["soundcloud"] = {
                                "audio_url": proxy_audio_url,
                                "song_name": sc_deriv['title'] or song,
                                "artist_name": sc_deriv['artist'] or artist or "SoundCloud",
                                "cache_key": sc_deriv['safe_title'] or sc_deriv['title'] or song,
                                "duration": int(sc_deriv.get("duration") or 0),
                            }

                elif src == "youtube":
                    if YTDLP_AVAILABLE:
                        yt_std, yt_deriv = search_youtube_split(song, artist)
                        if yt_std:
                            proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(yt_std['audio_url'])}&title={urllib.parse.quote(yt_std['safe_title'] or yt_std['title'] or song)}&transcode=mp3"
                            lyric_url = resolve_lyrics(song or yt_std['title'], yt_std['artist'] or artist, yt_std['safe_title'] or yt_std['title'] or song)
                            return send_track_payload({
                                "status": 200,
                                "audio_url": proxy_audio_url,
                                "lyric_url": lyric_url,
                                "language": "vietnamese",
                                "source": "youtube",
                                "song_name": yt_std['title'] or song,
                                "artist_name": yt_std['artist'] or artist or "YouTube",
                                "duration": int(yt_std.get("duration") or 0),
                            })
                        if yt_deriv:
                            proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(yt_deriv['audio_url'])}&title={urllib.parse.quote(yt_deriv['safe_title'] or yt_deriv['title'] or song)}&transcode=mp3"
                            deferred_payloads["youtube"] = {
                                "audio_url": proxy_audio_url,
                                "song_name": yt_deriv['title'] or song,
                                "artist_name": yt_deriv['artist'] or artist or "YouTube",
                                "cache_key": yt_deriv['safe_title'] or yt_deriv['title'] or song,
                                "duration": int(yt_deriv.get("duration") or 0),
                            }

            # -------------------------------------------------
            # VÒNG 2: Không nguồn nào có bản chuẩn -> Fallback sang bản Remix / Cover
            # -------------------------------------------------
            print("[Search Pass 2] Không có bản chuẩn ở các nguồn -> chuyển sang tìm bản Remix / Cover...")
            for src in active_sources:
                if src == "upstream" and "upstream" in deferred_payloads:
                    return send_track_payload(deferred_payloads["upstream"])

                elif src == "jiosaavn" and "jiosaavn" in deferred_payloads:
                    item = deferred_payloads["jiosaavn"]
                    lyric_url = resolve_lyrics(song or item["song_name"], item["artist_name"], item["cache_key"])
                    return send_track_payload({
                        "status": 200,
                        "audio_url": item["audio_url"],
                        "lyric_url": lyric_url,
                        "language": "vietnamese",
                        "source": "jiosaavn",
                        "song_name": item["song_name"],
                        "artist_name": item["artist_name"],
                        "duration": int(item.get("duration") or 0),
                    })

                elif src == "zingmp3" and zing_deferred_candidates:
                    zing_hit = resolve_zing_song_list(zing_deferred_candidates, song, artist)
                    if zing_hit:
                        zing_url = zing_hit["stream_url"]
                        zing_ext = zing_hit["ext"]
                        song_title = zing_hit["song_name"]
                        song_artist = zing_hit["artist_name"]
                        need_tc = (zing_ext and zing_ext != "mp3") or (".m3u8" in zing_url.lower())
                        tc_suffix = "&transcode=mp3" if need_tc else ""
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(zing_url)}&title={urllib.parse.quote(song_title or song)}{tc_suffix}"
                        lyric_url = resolve_lyrics(song_title or song, song_artist or artist, song_title or song)
                        return send_track_payload({
                            "status": 200,
                            "audio_url": proxy_audio_url,
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "zingmp3",
                            "song_name": song_title or song,
                            "artist_name": song_artist or artist or "Online V-Pop",
                            "duration": int(zing_hit.get("duration") or 0),
                        })

                elif src == "nct" and nct_deferred_candidates:
                    nct_hit = resolve_nct_song_list(nct_deferred_candidates, song, artist)
                    if nct_hit:
                        nct_url = nct_hit["stream_url"]
                        nct_ext = nct_hit["ext"]
                        song_title = nct_hit["song_name"]
                        song_artist = nct_hit["artist_name"]
                        need_tc = (nct_ext and nct_ext != "mp3") or (".m3u8" in nct_url.lower())
                        tc_suffix = "&transcode=mp3" if need_tc else ""
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(nct_url)}&title={urllib.parse.quote(song_title or song)}{tc_suffix}"
                        lyric_url = resolve_lyrics(song_title or song, song_artist or artist, song_title or song)
                        return send_track_payload({
                            "status": 200,
                            "audio_url": proxy_audio_url,
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "nct",
                            "song_name": song_title or song,
                            "artist_name": song_artist or artist or "NhacCuaTui",
                            "duration": int(nct_hit.get("duration") or 0),
                        })

                elif src == "soundcloud":
                    if "soundcloud" in deferred_payloads:
                        item = deferred_payloads["soundcloud"]
                        lyric_url = resolve_lyrics(song or item["song_name"], item["artist_name"], item["cache_key"])
                        return send_track_payload({
                            "status": 200,
                            "audio_url": item["audio_url"],
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "soundcloud",
                            "song_name": item["song_name"],
                            "artist_name": item["artist_name"],
                            "duration": int(item.get("duration") or 0),
                        })
                    sc_cov = search_soundcloud_cover_fallback(song, artist)
                    if sc_cov:
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(sc_cov['audio_url'])}&title={urllib.parse.quote(sc_cov['safe_title'] or sc_cov['title'] or song)}&transcode=mp3"
                        lyric_url = resolve_lyrics(song or sc_cov['title'], sc_cov['artist'], sc_cov['safe_title'] or sc_cov['title'] or song)
                        return send_track_payload({
                            "status": 200,
                            "audio_url": proxy_audio_url,
                            "lyric_url": lyric_url,
                            "language": "vietnamese",
                            "source": "soundcloud",
                            "song_name": sc_cov['title'] or song,
                            "artist_name": sc_cov['artist'],
                            "duration": int(sc_cov.get("duration") or 0),
                        })

                elif src == "youtube" and "youtube" in deferred_payloads:
                    item = deferred_payloads["youtube"]
                    lyric_url = resolve_lyrics(song or item["song_name"], item["artist_name"], item["cache_key"])
                    return send_track_payload({
                        "status": 200,
                        "audio_url": item["audio_url"],
                        "lyric_url": lyric_url,
                        "language": "vietnamese",
                        "source": "youtube",
                        "song_name": item["song_name"],
                        "artist_name": item["artist_name"],
                        "duration": int(item.get("duration") or 0),
                    })

            return False

        if source == "local":
            if try_local():
                return
        elif prefer == "local_first":
            if try_local():
                return
            print(f"[Fallback Online] Không thấy '{song}' ở Local -> thử các nguồn trực tuyến...")
            if try_online():
                return
        else:
            if try_online():
                return
            print(f"[Fallback Local] Không tìm thấy '{song}' ở nguồn trực tuyến -> chuyển sang kho Local...")
            if try_local():
                return

        print(f"[Error] Không tìm thấy bài hát: '{song}'")
        self.send_json({
            "status": 404,
            "audio_url": "",
            "lyric_url": "",
            "message": f"Không tìm thấy bài hát '{song}' trên các nguồn trực tuyến lẫn kho Local"
        }, status_code=404)

    def handle_proxy_stream(self, query):
        """Truyền luồng âm thanh cho ESP32 kèm transcode sang MP3 và auto-cache"""
        target_url = query.get("url", [""])[0]
        title = query.get("title", [""])[0]
        transcode = query.get("transcode", [""])[0].lower()

        if not target_url:
            self.send_error(400, "Missing url parameter")
            return

        lower_url = target_url.lower()
        needs_transcode = (
            ("googlevideo.com" in lower_url)
            or ("youtube.com" in lower_url)
            or ("soundcloud.com" in lower_url)
            or ("sndcdn.com" in lower_url)
            or ("saavncdn.com" in lower_url)
            or (".m3u8" in lower_url)
            or (".mp4" in lower_url)
            or (".m4a" in lower_url)
            or (transcode == "mp3")
        )

        if needs_transcode:
            self.stream_via_ffmpeg_transcode(target_url, title)
        else:
            self.stream_direct_mp3(target_url, title)

    def handle_local_audio(self, filename):
        """Phục vụ file nhạc local; tự động transcode bằng FFmpeg nếu không phải MP3 chuẩn"""
        real_music_dir = os.path.realpath(MUSIC_DIR)
        file_path = os.path.realpath(os.path.join(MUSIC_DIR, filename))
        if not file_path.startswith(real_music_dir + os.sep) or not os.path.isfile(file_path):
            self.send_error(404, "File Not Found")
            return

        if is_valid_mp3_file(file_path):
            self.serve_file(file_path, "audio/mpeg")
            return

        print(f"[Local Audio] '{filename}' không phải định dạng MP3 chuẩn -> transcode trực tiếp sang MP3 cho ESP32")
        self.stream_via_ffmpeg_transcode(file_path, title="", enable_cache=False)

    def _throttle_stream(self, start_time, total_sent, burst_bytes=24576):
        """Điều tiết tốc độ gửi MP3 (~24KB/s sau 24KB đầu) để không làm đầy TCP/SSL chunk trên ESP32"""
        try:
            pace_kbps = float(os.environ.get("STREAM_PACE_KBPS", "24"))
        except ValueError:
            pace_kbps = 24.0
        if pace_kbps <= 0 or total_sent <= burst_bytes:
            return
        expected_elapsed = (total_sent - burst_bytes) / (pace_kbps * 1024.0)
        delay = expected_elapsed - (time.monotonic() - start_time)
        if delay > 0.005:
            time.sleep(min(delay, 0.5))

    def stream_via_ffmpeg_transcode(self, target_url, title, enable_cache=None):
        """Dùng FFmpeg chuyển đổi luồng âm thanh sang MP3 nhẹ tối đa cho ESP32 (mặc định 24kHz mono 64kbps)"""
        ffmpeg_bin = get_ffmpeg_bin()
        if not ffmpeg_bin:
            print("[FFmpeg Transcode] Không tìm thấy FFmpeg! Hãy chạy server bằng start_server.bat hoặc cài static-ffmpeg.")
            self.send_error(500, "FFmpeg binary not available for transcoding")
            return

        should_cache = SERVER_CONFIG.get("enable_cache", False) if enable_cache is None else bool(enable_cache)
        safe_title = sanitize_filename(title) if (should_cache and title) else ""
        cache_path = os.path.join(MUSIC_DIR, f"{safe_title}.mp3") if safe_title else None
        cache_tmp = (cache_path + ".part") if cache_path else None

        print(f"[FFmpeg Transcode] Phát MP3 ({FFMPEG_SAMPLE_RATE}Hz {FFMPEG_CHANNELS}ch {FFMPEG_BITRATE}): {title or os.path.basename(target_url)}")

        is_remote = target_url.startswith(("http://", "https://"))
        saved_hdrs = get_stream_headers(target_url) if is_remote else {}
        ua = saved_hdrs.get("User-Agent", "")
        if not ua and "googlevideo.com" in target_url.lower():
            ua = "com.google.android.apps.youtube.vr.oculus/1.56.21 (Linux; U; Android 12; en_US; Quest 3; Build/SQ3A.220605.009.A1) gzip"

        cmd = [ffmpeg_bin]
        if is_remote:
            if ua:
                cmd.extend(["-user_agent", ua])
            extra_lines = []
            for hk in ("Referer", "Origin", "Cookie"):
                if saved_hdrs.get(hk):
                    extra_lines.append(f"{hk}: {saved_hdrs[hk]}")
            if extra_lines:
                cmd.extend(["-headers", "\r\n".join(extra_lines) + "\r\n"])
            cmd.extend(["-reconnect", "1", "-reconnect_streamed", "1", "-reconnect_delay_max", "5"])
        cmd.extend(get_ffmpeg_readrate_args(ffmpeg_bin))
        cmd.extend([
            "-loglevel", "error",
            "-i", target_url,
            "-vn",
            "-acodec", "libmp3lame",
            "-ar", FFMPEG_SAMPLE_RATE,
            "-ac", FFMPEG_CHANNELS,
            "-b:a", FFMPEG_BITRATE,
            "-write_xing", "0",
            "-id3v2_version", "0",
            "-f", "mp3",
            "pipe:1"
        ])

        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except Exception as e:
            print(f"[FFmpeg Transcode] Lỗi khởi chạy FFmpeg: {e}")
            self.send_error(500, f"FFmpeg execution failed: {e}")
            return

        self.send_response(200)
        self.send_header("Content-Type", "audio/mpeg")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        cache_file = None
        if cache_tmp and not os.path.exists(cache_path):
            try:
                cache_file = open(cache_tmp, "wb")
            except Exception:
                cache_file = None

        total_sent = 0
        eof_clean = False
        start_time = time.monotonic()
        try:
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    eof_clean = True
                    break
                try:
                    self.wfile.write(chunk)
                    total_sent += len(chunk)
                    if cache_file:
                        cache_file.write(chunk)
                    self._throttle_stream(start_time, total_sent)
                except ConnectionError:
                    print("[FFmpeg Transcode] ESP32 đã ngắt kết nối (dừng phát bài hoặc chuyển bài).")
                    break
        finally:
            err_text = ""
            try:
                if eof_clean:
                    proc.wait(timeout=3)
                else:
                    proc.kill()
                if proc.stderr:
                    err_text = proc.stderr.read().decode("utf-8", errors="ignore").strip()
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            if total_sent == 0 and err_text:
                print(f"[FFmpeg Error] {err_text}")
            if cache_file:
                cache_file.close()
                if eof_clean and proc.returncode == 0 and total_sent > 100 * 1024:
                    os.replace(cache_tmp, cache_path)
                    print(f"[Cache] Đã lưu trọn vẹn bài hát vào music/: {safe_title}.mp3 ({total_sent} bytes)")
                else:
                    try:
                        os.remove(cache_tmp)
                    except Exception:
                        pass

        print(f"[FFmpeg Transcode] Hoàn tất truyền {total_sent} bytes MP3 cho ESP32.")

    def stream_direct_mp3(self, target_url, title, enable_cache=None):
        """Stream trực tiếp MP3 gốc từ CDN (Zing MP3 / NCT) về ESP32"""
        if not REQUESTS_AVAILABLE:
            self.send_error(500, "Requests library not available")
            return

        should_cache = SERVER_CONFIG.get("enable_cache", False) if enable_cache is None else bool(enable_cache)
        print(f"[Direct Proxy] Bắt đầu truyền luồng MP3 cho ESP32: {title}")

        lower_u = target_url.lower()
        referer = "https://www.nhaccuatui.com/" if ("nhaccuatui.com" in lower_u or "nixcdn.com" in lower_u) else "https://zingmp3.vn/"
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
            'Referer': referer,
            'Accept': '*/*'
        }
        if 'Range' in self.headers:
            headers['Range'] = self.headers['Range']

        try:
            resp = requests.get(target_url, headers=headers, stream=True, allow_redirects=True, timeout=20)
            status_code = resp.status_code

            if status_code in (200, 206):
                self.send_response(status_code)
                self.send_header("Content-Type", "audio/mpeg")
                if 'Content-Length' in resp.headers:
                    self.send_header("Content-Length", resp.headers['Content-Length'])
                if 'Accept-Ranges' in resp.headers:
                    self.send_header("Accept-Ranges", resp.headers['Accept-Ranges'])
                if 'Content-Range' in resp.headers:
                    self.send_header("Content-Range", resp.headers['Content-Range'])
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()

                safe_title = sanitize_filename(title) if (should_cache and title) else ""
                cache_path = os.path.join(MUSIC_DIR, f"{safe_title}.mp3") if safe_title else None
                cache_tmp = (cache_path + ".part") if cache_path else None
                cache_file = None
                if cache_tmp and not os.path.exists(cache_path):
                    try:
                        cache_file = open(cache_tmp, "wb")
                    except Exception:
                        cache_file = None

                total_sent = 0
                eof_clean = False
                start_time = time.monotonic()
                for chunk in resp.iter_content(chunk_size=4096):
                    if not chunk:
                        continue
                    try:
                        self.wfile.write(chunk)
                        total_sent += len(chunk)
                        if cache_file:
                            cache_file.write(chunk)
                        self._throttle_stream(start_time, total_sent)
                    except ConnectionError:
                        print("[Direct Proxy] ESP32 đã ngắt kết nối (dừng phát bài hoặc chuyển bài).")
                        break
                else:
                    eof_clean = True

                if cache_file:
                    cache_file.close()
                    if eof_clean and total_sent > 100 * 1024:
                        os.replace(cache_tmp, cache_path)
                        print(f"[Cache] Đã lưu trọn vẹn bài hát vào music/: {safe_title}.mp3 ({total_sent} bytes)")
                    else:
                        try:
                            os.remove(cache_tmp)
                        except Exception:
                            pass

                print(f"[Direct Proxy] Hoàn tất truyền {total_sent} bytes cho ESP32.")
            else:
                print(f"[Direct Proxy] Máy chủ upstream trả về status {status_code}")
                self.send_error(status_code, f"Upstream error {status_code}")
        except Exception as e:
            print(f"[Direct Proxy] Lỗi streaming: {e}")

    def serve_file(self, file_path, content_type="application/octet-stream"):
        """Phục vụ file tĩnh kèm hỗ trợ Range Header (cho MP3 streaming)"""
        if not os.path.exists(file_path):
            self.send_error(404, "File Not Found")
            return

        file_size = os.path.getsize(file_path)
        range_header = self.headers.get('Range')

        start = 0
        end = file_size - 1

        if range_header:
            m = re.search(r'bytes=(\d+)-(\d*)', range_header)
            if m:
                start = int(m.group(1))
                if m.group(2):
                    end = int(m.group(2))
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
        else:
            self.send_response(200)

        length = end - start + 1
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        try:
            with open(file_path, 'rb') as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    read_size = min(remaining, 8192)
                    data = f.read(read_size)
                    if not data:
                        break
                    self.wfile.write(data)
                    remaining -= len(data)
        except ConnectionError:
            pass

    def send_json(self, data, status_code=200):
        body = json.dumps(data, ensure_ascii=False, indent=2).encode('utf-8')
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            print("[Server] Client đã đóng kết nối trước khi nhận phản hồi JSON.")

    def send_dashboard(self):
        local_ip = get_local_ip()
        songs = [f for f in os.listdir(MUSIC_DIR) if f.lower().endswith(LOCAL_AUDIO_EXTENSIONS)]
        ffmpeg_ready = bool(get_ffmpeg_bin())
        cfg_json = json.dumps(SERVER_CONFIG, ensure_ascii=False)
        upstream_display = SERVER_CONFIG.get("online_server_url") or "(Chưa cài - dùng nguồn miễn phí tích hợp)"
        priority_display = "Ưu tiên Online trước → Fallback Local" if SERVER_CONFIG.get("search_priority") != "local_first" else "Ưu tiên Local trước → Fallback Online"
        cache_enabled = bool(SERVER_CONFIG.get("enable_cache", False))
        lyrics_enabled = bool(SERVER_CONFIG.get("enable_lyrics", False))
        cookie_path, cookie_status_label, _ = get_youtube_cookie_status()

        html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <title>XiaoZhi Dedicated Music Server</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
        .container {{ max-width: 820px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 24px; box-shadow: 0 4px 20px rgba(0,0,0,0.5); }}
        h1 {{ color: #38bdf8; margin-top: 0; }}
        .status-badge {{ display: inline-block; padding: 6px 14px; background: #22c55e; color: #000; font-weight: bold; border-radius: 20px; font-size: 14px; }}
        .info-card {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin: 16px 0; }}
        code {{ background: #334155; padding: 3px 6px; border-radius: 4px; color: #38bdf8; font-size: 14px; }}
        ul {{ padding-left: 20px; }}
        li {{ margin-bottom: 6px; }}
        .feature-tag {{ display: inline-block; font-size: 12px; padding: 2px 8px; border-radius: 4px; margin-left: 8px; font-weight: bold; }}
        .tag-active {{ background: #0284c7; color: white; }}
        .tag-inactive {{ background: #64748b; color: #cbd5e1; }}
        input[type=text], select, textarea {{ padding: 10px; width: 68%; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: white; font-size: 14px; margin-bottom: 8px; font-family: inherit; }}
        textarea {{ width: 95%; font-family: monospace; font-size: 12px; resize: vertical; }}
        button {{ padding: 10px 18px; border-radius: 6px; border: none; background: #38bdf8; color: #000; font-weight: bold; cursor: pointer; }}
        button:hover {{ background: #7dd3fc; }}
        button.btn-secondary {{ background: #475569; color: #f8fafc; margin-left: 6px; }}
        button.btn-secondary:hover {{ background: #64748b; }}
        .order-list {{ list-style: none; padding: 0; margin: 8px 0 12px 0; max-width: 580px; }}
        .order-item {{ display: flex; align-items: center; justify-content: space-between; background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 8px 12px; margin-bottom: 6px; }}
        .order-item.disabled {{ opacity: 0.55; }}
        .order-left {{ display: flex; align-items: center; gap: 10px; }}
        .order-rank {{ display: inline-block; width: 22px; height: 22px; line-height: 22px; text-align: center; border-radius: 50%; background: #0284c7; color: #fff; font-size: 12px; font-weight: bold; }}
        .order-btns button {{ padding: 4px 10px; font-size: 12px; margin-left: 4px; background: #334155; color: #f8fafc; }}
        .order-btns button:hover:not(:disabled) {{ background: #475569; }}
        .order-btns button:disabled {{ opacity: 0.35; cursor: not-allowed; }}
        details {{ margin-top: 12px; background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 10px 12px; }}
        summary {{ cursor: pointer; font-weight: bold; color: #38bdf8; }}
        #testResult, #cfgStatus, #cookieStatus {{ margin-top: 10px; background: #1e293b; padding: 10px; border-radius: 6px; font-family: monospace; white-space: pre-wrap; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🎵 XiaoZhi Dedicated Music Server (Online + Local)</h1>
        <p><span class="status-badge">● ĐANG HOẠT ĐỘNG</span> Port: <code>{PORT}</code> | Chế độ: <code>{priority_display}</code></p>
        
        <div class="info-card">
            <h3>📡 Địa chỉ cấu hình cho ESP32 XiaoZhi:</h3>
            <p>Server trực tuyến trên ESP32 (tùy chọn): <code>self.music.set_online_server("https://...")</code></p>
            <p>Server máy tính LAN / Dự phòng: <code>self.music.set_server("http://{local_ip}:{PORT}")</code></p>
        </div>

        <div class="info-card">
            <h3>🌐 Cấu hình nguồn Trực tuyến, Thứ tự ưu tiên &amp; Cache:</h3>
            <label>Upstream Online Music Server (/stream_pcm bên ngoài - tùy chọn):</label><br>
            <input type="text" id="onlineUrlInput" placeholder="https://your-music-server.onrender.com (bỏ trống nếu dùng nguồn miễn phí tích hợp)">
            <br>
            <label>Chế độ ưu tiên Online / Local:</label><br>
            <select id="prioritySelect">
                <option value="online_first">Ưu tiên Online trước → Fallback Local</option>
                <option value="local_first">Ưu tiên Local trước → Fallback Online</option>
            </select>
            <br>
            <label>Thứ tự ưu tiên các nguồn Online (luôn tìm hết <b>Bản Chuẩn</b> trước khi tìm Remix/Cover):</label>
            <ul id="sourceOrderList" class="order-list"></ul>
            <label style="display:inline-flex;align-items:center;gap:8px;margin:6px 0 10px 0;cursor:pointer;">
                <input type="checkbox" id="enableCacheCheck">
                <span>Lưu cache file nhạc &amp; lyrics xuống ổ đĩa (tắt để tránh đầy bộ nhớ)</span>
            </label>
            <br>
            <button onclick="saveConfig()">Lưu cấu hình</button>
            <div id="cfgStatus">Upstream hiện tại: {upstream_display} | Auto-Cache: {'BẬT' if cache_enabled else 'TẮT (Stream thẳng)'}</div>

            <details>
                <summary>🍪 Nạp YouTube Cookies trực tiếp (Tùy chọn - dùng sau này khi chạy Cloud)</summary>
                <p style="font-size:13px;color:#cbd5e1;margin:8px 0;">
                    Hỗ trợ cả định dạng <b>Netscape cookies.txt</b> (xuất từ tiện ích <i>Get cookies.txt LOCALLY</i>) lẫn chuỗi <b>Cookie header</b> từ trình duyệt.
                    Cookie được lưu tạm trên RAM/ổ tạm của server, không ghi vào file cấu hình công khai.
                </p>
                <textarea id="ytCookiesInput" rows="4" placeholder="# Netscape HTTP Cookie File&#10;.youtube.com&#9;TRUE&#9;/&#9;TRUE&#9;2147483647&#9;..."></textarea><br>
                <button type="button" onclick="saveCookies()">Nạp Cookies YouTube</button>
                <button type="button" class="btn-secondary" onclick="clearCookies()">Xóa Cookies</button>
                <div id="cookieStatus">Trạng thái Cookies hiện tại: {cookie_status_label if cookie_path else 'Chưa nạp (dùng player_client android_vr/tv mặc định)'}</div>
            </details>
        </div>

        <div class="info-card">
            <h3>⚙️ Trạng thái dịch vụ nguồn nhạc:</h3>
            <ul>
                <li>Chế độ lọc phiên bản:
                    <span class="feature-tag tag-active">Tìm Bản Chuẩn trước → Remix/Cover sau</span>
                </li>
                <li>JioSaavn (Nhạc Quốc tế / US-UK bản chuẩn):
                    <span class="feature-tag {'tag-active' if REQUESTS_AVAILABLE else 'tag-inactive'}">{'ĐÃ BẬT' if REQUESTS_AVAILABLE else 'CHƯA CÀI'}</span>
                </li>
                <li>Zing MP3 (Nhạc Việt miễn phí không VIP):
                    <span class="feature-tag {'tag-active' if (REQUESTS_AVAILABLE and YTDLP_AVAILABLE) else 'tag-inactive'}">{'ĐÃ BẬT' if (REQUESTS_AVAILABLE and YTDLP_AVAILABLE) else 'CHƯA CÀI'}</span>
                </li>
                <li>Nhạc Của Tui - NCT (Nhạc Việt &amp; Quốc tế MP3):
                    <span class="feature-tag {'tag-active' if REQUESTS_AVAILABLE else 'tag-inactive'}">{'ĐÃ BẬT' if REQUESTS_AVAILABLE else 'CHƯA CÀI'}</span>
                </li>
                <li>SoundCloud Miễn phí (yt-dlp + Tự lọc bỏ DRM Go+):
                    <span class="feature-tag {'tag-active' if YTDLP_AVAILABLE else 'tag-inactive'}">{'ĐÃ BẬT' if YTDLP_AVAILABLE else 'CHƯA CÀI'}</span>
                </li>
                <li>YouTube / YouTube Music (yt-dlp trực tiếp):
                    <span class="feature-tag {'tag-active' if YTDLP_AVAILABLE else 'tag-inactive'}">{('ĐÃ BẬT (' + cookie_status_label + ')') if (YTDLP_AVAILABLE and cookie_path) else ('ĐÃ BẬT (Không Cookies - android_vr/tv)' if YTDLP_AVAILABLE else 'CHƯA CÀI')}</span>
                </li>
                <li>Lời bài hát đồng bộ LRCLib (https://lrclib.net):
                    <span class="feature-tag {'tag-active' if (REQUESTS_AVAILABLE and lyrics_enabled) else 'tag-inactive'}">{'ĐÃ BẬT' if (REQUESTS_AVAILABLE and lyrics_enabled) else 'TẮT (Tối ưu RAM ESP32)'}</span>
                </li>
                <li>Auto-Cache MP3/LRC xuống đĩa:
                    <span class="feature-tag {'tag-active' if cache_enabled else 'tag-inactive'}">{'BẬT' if cache_enabled else 'TẮT (Stream thẳng - không tràn đĩa)'}</span>
                </li>
                <li>Kho nhạc cục bộ (Local Fallback):
                    <span class="feature-tag tag-active">{len(songs)} bài hát</span>
                    (Thư mục: <code>{MUSIC_DIR}</code>)
                </li>
                <li>Bộ chuyển đổi âm thanh FFmpeg:
                    <span class="feature-tag {'tag-active' if ffmpeg_ready else 'tag-inactive'}">{'SẴN SÀNG' if ffmpeg_ready else 'CHƯA TÌM THẤY (Chạy start_server.bat)'}</span>
                </li>
            </ul>
        </div>

        <div class="info-card">
            <h3>🔍 Thử nghiệm tìm kiếm bài hát:</h3>
            <input type="text" id="songInput" placeholder="Nhập tên bài hát (VD: Memories, Cắt Đôi Nỗi Sầu, Lạc Trôi)...">
            <button onclick="testSearch()">Tìm kiếm</button>
            <div id="testResult">Kết quả kiểm tra API sẽ hiển thị ở đây...</div>
        </div>

        <div class="info-card">
            <h3>📁 Danh sách bài hát trong thư mục Local ({len(songs)} bài):</h3>
            {'<ul>' + ''.join(f'<li>{s}</li>' for s in songs) + '</ul>' if songs else '<p><i>Chưa có bài hát nào trong thư mục <code>music/</code>. Bạn có thể copy các file .mp3/.m4a/.wav yêu thích vào đây để dự phòng offline!</i></p>'}
        </div>
    </div>

    <script>
        const initCfg = {cfg_json};
        const SOURCE_LABELS = {{
            upstream: 'Upstream Server (/stream_pcm ngoài)',
            jiosaavn: 'JioSaavn (Nhạc Quốc tế / US-UK bản chuẩn)',
            zingmp3: 'Zing MP3 (Nhạc Việt miễn phí không VIP)',
            nct: 'Nhạc Của Tui - NCT (Nhạc Việt & Quốc tế MP3)',
            soundcloud: 'SoundCloud (Miễn phí, lọc bỏ DRM Go+)',
            youtube: 'YouTube / YouTube Music (yt-dlp trực tiếp)'
        }};

        const DEFAULT_ORDER = ['upstream', 'jiosaavn', 'zingmp3', 'nct', 'soundcloud', 'youtube'];
        let currentOrder = Array.isArray(initCfg.source_order) && initCfg.source_order.length
            ? [...initCfg.source_order]
            : [...DEFAULT_ORDER];
        DEFAULT_ORDER.forEach(s => {{
            if (!currentOrder.includes(s)) currentOrder.push(s);
        }});
        let disabledSet = new Set(Array.isArray(initCfg.disabled_sources) ? initCfg.disabled_sources : []);

        document.getElementById('onlineUrlInput').value = initCfg.online_server_url || '';
        document.getElementById('prioritySelect').value = initCfg.search_priority || 'online_first';
        document.getElementById('enableCacheCheck').checked = Boolean(initCfg.enable_cache);

        function renderSourceOrder() {{
            const ul = document.getElementById('sourceOrderList');
            ul.innerHTML = '';
            currentOrder.forEach((src, idx) => {{
                const isEnabled = !disabledSet.has(src);
                const li = document.createElement('li');
                li.className = 'order-item' + (isEnabled ? '' : ' disabled');
                li.innerHTML = `
                    <div class="order-left">
                        <span class="order-rank">${{idx + 1}}</span>
                        <input type="checkbox" ${{isEnabled ? 'checked' : ''}} onchange="toggleSource('${{src}}', this.checked)">
                        <span>${{SOURCE_LABELS[src] || src}}</span>
                    </div>
                    <div class="order-btns">
                        <button type="button" onclick="moveSource(${{idx}}, -1)" ${{idx === 0 ? 'disabled' : ''}}>▲</button>
                        <button type="button" onclick="moveSource(${{idx}}, 1)" ${{idx === currentOrder.length - 1 ? 'disabled' : ''}}>▼</button>
                    </div>
                `;
                ul.appendChild(li);
            }});
        }}

        function moveSource(index, delta) {{
            const target = index + delta;
            if (target < 0 || target >= currentOrder.length) return;
            const tmp = currentOrder[index];
            currentOrder[index] = currentOrder[target];
            currentOrder[target] = tmp;
            renderSourceOrder();
        }}

        function toggleSource(src, checked) {{
            if (checked) {{
                disabledSet.delete(src);
            }} else {{
                disabledSet.add(src);
            }}
            renderSourceOrder();
        }}

        renderSourceOrder();

        function saveConfig() {{
            const online_server_url = document.getElementById('onlineUrlInput').value.trim();
            const search_priority = document.getElementById('prioritySelect').value;
            const enable_cache = document.getElementById('enableCacheCheck').checked;
            const source_order = currentOrder;
            const disabled_sources = Array.from(disabledSet);
            const cfgDiv = document.getElementById('cfgStatus');
            cfgDiv.innerText = 'Đang lưu cấu hình...';
            fetch('/config', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ online_server_url, search_priority, source_order, disabled_sources, enable_cache }})
            }})
                .then(r => r.json())
                .then(data => {{
                    cfgDiv.innerText = 'Đã lưu: ' + JSON.stringify(data.config, null, 2);
                }})
                .catch(err => {{
                    cfgDiv.innerText = 'Lỗi lưu cấu hình: ' + err;
                }});
        }}

        function saveCookies() {{
            const youtube_cookies = document.getElementById('ytCookiesInput').value.trim();
            const statusDiv = document.getElementById('cookieStatus');
            if (!youtube_cookies) {{
                statusDiv.innerText = 'Vui lòng dán nội dung cookies trước khi bấm Nạp.';
                return;
            }}
            statusDiv.innerText = 'Đang kiểm tra và nạp cookies...';
            fetch('/config', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ youtube_cookies }})
            }})
                .then(r => r.json())
                .then(data => {{
                    statusDiv.innerText = data.message || JSON.stringify(data);
                    if (data.success) document.getElementById('ytCookiesInput').value = '';
                }})
                .catch(err => {{
                    statusDiv.innerText = 'Lỗi nạp cookies: ' + err;
                }});
        }}

        function clearCookies() {{
            const statusDiv = document.getElementById('cookieStatus');
            fetch('/config', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ clear_youtube_cookies: true }})
            }})
                .then(r => r.json())
                .then(data => {{
                    statusDiv.innerText = data.message || 'Đã xóa cookies.';
                }})
                .catch(err => {{
                    statusDiv.innerText = 'Lỗi xóa cookies: ' + err;
                }});
        }}

        function testSearch() {{
            const song = document.getElementById('songInput').value;
            if (!song) return;
            const resDiv = document.getElementById('testResult');
            resDiv.innerText = 'Đang tìm kiếm...';
            fetch('/stream_pcm?song=' + encodeURIComponent(song))
                .then(r => r.json())
                .then(data => {{
                    resDiv.innerText = JSON.stringify(data, null, 2);
                }})
                .catch(err => {{
                    resDiv.innerText = 'Lỗi kết nối: ' + err;
                }});
        }}
    </script>
</body>
</html>"""
        body = html.encode('utf-8')
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    local_ip = get_local_ip()
    _, cookie_label, _ = get_youtube_cookie_status()
    print("=" * 65)
    print("   XIAOZHI DEDICATED MUSIC SERVER (ONLINE + LOCAL FALLBACK)")
    print("=" * 65)
    print(f"[*] Server đang chạy tại : http://{local_ip}:{PORT}")
    print(f"[*] Thư mục nhạc Local   : {MUSIC_DIR}")
    print(f"[*] Thứ tự ưu tiên tìm   : {SERVER_CONFIG.get('search_priority')}")
    print(f"[*] Thứ tự nguồn Online  : {SERVER_CONFIG.get('source_order')} (Tắt: {SERVER_CONFIG.get('disabled_sources')})")
    print(f"[*] Auto-Cache xuống đĩa : {'BẬT' if SERVER_CONFIG.get('enable_cache') else 'TẮT (Stream trực tiếp)'}")
    print(f"[*] Upstream Online URL  : {SERVER_CONFIG.get('online_server_url') or '(không dùng)'}")
    print(f"[*] JioSaavn (US-UK/QT)  : {'BẬT (API + DES-ECB)' if REQUESTS_AVAILABLE else 'TẮT'}")
    print(f"[*] Zing MP3 / NCT       : {'BẬT' if REQUESTS_AVAILABLE else 'TẮT'}")
    print(f"[*] SoundCloud / YouTube : {'BẬT (yt-dlp, cookies=' + (cookie_label or 'không') + ')' if YTDLP_AVAILABLE else 'TẮT'}")
    print(f"[*] Lyrics LRCLib        : {'BẬT (lrclib.net)' if (REQUESTS_AVAILABLE and SERVER_CONFIG.get('enable_lyrics')) else 'TẮT mặc định (tối ưu RAM ESP32)'}")
    ffmpeg_bin = get_ffmpeg_bin()
    print(f"[*] FFmpeg Transcoder    : {'SẴN SÀNG (' + ffmpeg_bin + f', {FFMPEG_SAMPLE_RATE}Hz {FFMPEG_CHANNELS}ch {FFMPEG_BITRATE})' if ffmpeg_bin else 'CHƯA CÓ (cần chạy start_server.bat)'}")
    print("-" * 65)
    print(f"[*] CÂU LỆNH CÀI ĐẶT TRÊN ESP32:")
    print(f"    self.music.set_server(\"http://{local_ip}:{PORT}\")")
    print("=" * 65)
    print("[*] Sẵn sàng phục vụ yêu cầu từ ESP32... Nhấn Ctrl+C để dừng.")

    server = ThreadingHTTPServer(('0.0.0.0', PORT), MusicServerHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Đang dừng Music Server...")
        server.server_close()


if __name__ == "__main__":
    main()