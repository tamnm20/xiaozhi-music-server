#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XiaoZhi Dedicated Music Server (Server Nhạc Chuyên Dụng Cho ESP32 XiaoZhi)
Hỗ trợ chế độ kết hợp Online-first -> Fallback Local & Tìm bản chuẩn trước Remix/Cover:
  1. Tìm kiếm 2 vòng thông minh:
     - Vòng 1: Quét toàn bộ các nguồn Online theo thứ tự ưu tiên để tìm BẢN CHUẨN (gốc)
     - Vòng 2: Nếu không nguồn nào có bản chuẩn mới fallback sang bản Remix / Cover / Acoustic
  2. Cho phép sắp xếp thứ tự ưu tiên & bật/tắt từng nguồn Online trực tiếp trên Web Dashboard
  3. Hỗ trợ Upstream Online Server, Zing MP3 (non-VIP), SoundCloud (lọc bỏ DRM Go+), YouTube (Cookies Env)
  4. Kho nhạc cục bộ fallback (thư mục ./music, tự transcode M4A/MP4/WAV/OGG sang MP3)
  5. Lời bài hát đồng bộ miễn phí từ LRCLib (https://lrclib.net) + cache RAM/đĩa
  6. Cơ chế DNS Fallback (Google DNS 8.8.8.8, Cloudflare 1.1.1.1, DoH) chống lỗi [Errno 11004]
"""

import os
import sys
import json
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
ALL_ONLINE_SOURCES = ["upstream", "zingmp3", "soundcloud", "youtube"]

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
    """Lưu User-Agent / HTTP headers từ yt-dlp để FFmpeg dùng khi tải googlevideo.com"""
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


def _normalize_cookies_to_netscape(raw_str):
    """Chuyển đổi chuỗi Cookie header thô (k1=v1; k2=v2) sang chuẩn Netscape 7 cột nếu cần"""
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


def apply_ydl_cookies(ydl_opts):
    """Nạp và kiểm tra cookies YouTube từ biến môi trường YTDLP_COOKIES_DATA hoặc file cookies.txt"""
    cookies_data = os.environ.get("YTDLP_COOKIES_DATA", "").strip()
    if cookies_data:
        tmp_cookies = os.path.join(tempfile.gettempdir(), "yt_cookies.txt")
        try:
            netscape_content = _normalize_cookies_to_netscape(cookies_data)
            with open(tmp_cookies, "w", encoding="utf-8") as f:
                f.write(netscape_content)
            cj = http.cookiejar.MozillaCookieJar(tmp_cookies)
            cj.load(ignore_discard=True, ignore_expires=True)
            if len(cj) > 0:
                ydl_opts["cookiefile"] = tmp_cookies
                return ydl_opts
            print("[Cookies] Cảnh báo: YTDLP_COOKIES_DATA không chứa cookie hợp lệ nào.")
        except Exception as e:
            print(f"[Cookies] Lỗi nạp YTDLP_COOKIES_DATA: {e}")

    cookies_path = os.environ.get("YTDLP_COOKIES_FILE", "").strip()
    if not cookies_path:
        default_cookies = os.path.join(BASE_DIR, "cookies.txt")
        if os.path.isfile(default_cookies):
            cookies_path = default_cookies
    if cookies_path and os.path.isfile(cookies_path):
        ydl_opts["cookiefile"] = cookies_path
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

    # Nhận diện tag "(Live)" hoặc "[Live]" hoặc "- Live" mà không bắt nhầm từ tiếng Anh như "Live Your Life"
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
            # Ưu tiên bản chuẩn (+20 điểm) trước bản remix/cover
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

    generic_artists = {"", "local library", "online v-pop", "youtube", "soundcloud", "zing mp3"}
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
                return {
                    "audio_url": resolve_upstream_url(upstream_url, raw_audio),
                    "lyric_url": resolve_upstream_url(upstream_url, raw_lyric) if raw_lyric else "",
                    "song_name": data.get("song_name") or song,
                    "artist_name": data.get("artist_name") or artist or "Online Server",
                    "source": data.get("source") or "upstream_online",
                }
        else:
            print(f"[Upstream] Server trực tuyến trả về HTTP {resp.status_code}, chuyển sang nguồn khác...")
    except Exception as e:
        print(f"[Upstream] Lỗi kết nối server trực tuyến '{upstream_url}': {e}")
    return None


# -------------------------------------------------------------
# 6. Tìm kiếm Nhạc Online Miễn Phí (Tách riêng bản chuẩn & bản remix/cover)
# -------------------------------------------------------------
def search_zing_candidates(query, artist=""):
    """Lấy danh sách gợi ý bài hát từ Zing MP3 và phân tách thành (bản_chuẩn, bản_remix_cover)"""
    if not REQUESTS_AVAILABLE or not YTDLP_AVAILABLE:
        return [], []

    search_query = f"{query} {artist}".strip()
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
            'Referer': 'https://zingmp3.vn/'
        }
        url = f"http://ac.mp3.zing.vn/complete?type=song&num=8&query={urllib.parse.quote(search_query)}"
        resp = requests.get(url, headers=headers, timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            if data.get('data') and len(data['data']) > 0:
                song_list = data['data'][0].get('song', [])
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
                return standard_list, derivative_list
    except Exception as e:
        print(f"[ZingMP3] Lỗi tìm kiếm gợi ý: {e}")
    return [], []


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
                print(f"[ZingMP3] Lấy thành công stream miễn phí ({ext or 'audio'})!")
                return {
                    "stream_url": stream_url,
                    "song_name": song_title,
                    "artist_name": song_artist,
                    "ext": ext,
                }
        except Exception:
            print(f"[ZingMP3] '{song_title}' yêu cầu VIP hoặc bị giới hạn, thử bài kế tiếp...")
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
        return {
            "audio_url": stream_u,
            "title": title,
            "safe_title": sanitize_filename(title),
            "artist": uploader,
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
            print(f"[SoundCloud] Tìm thấy bản cover: {title} ({uploader})")
            return {
                "audio_url": chosen.get('url'),
                "title": title,
                "safe_title": sanitize_filename(title),
                "artist": uploader,
            }
    except Exception as e:
        print(f"[SoundCloud] Lỗi tìm bản cover: {e}")
    return None


_PIPED_INSTANCES = [
    "https://pipedapi.kavin.rocks",
    "https://pipedapi.tokhmi.xyz",
    "https://pipedapi.moomoo.me",
    "https://piped-api.garudalinux.org",
]

_INVIDIOUS_INSTANCES = [
    "https://inv.nadeko.net",
    "https://invidious.nerdvpn.de",
    "https://invidious.privacyredirect.com",
    "https://yt.artemislena.eu",
]


def _resolve_single_yt_via_public_apis(vid, fallback_title="", fallback_uploader="YouTube"):
    """
    Lấy trực tiếp URL audio stream cho DUY NHẤT 1 videoId qua Piped / Invidious API công khai
    (không cần cookie, không quét cả danh sách dài để tránh cộng dồn timeout).
    """
    if not REQUESTS_AVAILABLE or not vid:
        return None

    custom_piped = os.environ.get("PIPED_API_URL", "").strip().rstrip("/")
    custom_inv = os.environ.get("INVIDIOUS_API_URL", "").strip().rstrip("/")
    piped_list = ([custom_piped] if custom_piped else []) + _PIPED_INSTANCES
    inv_list = ([custom_inv] if custom_inv else []) + _INVIDIOUS_INSTANCES

    ua_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
        "Accept": "application/json",
    }

    # 1. Thử Piped API cho 1 videoId
    for base in piped_list[:4]:
        try:
            sr = requests.get(f"{base}/streams/{vid}", headers=ua_headers, timeout=3.0)
            if sr.status_code != 200:
                continue
            sdata = sr.json() or {}
            astreams = [
                a for a in (sdata.get("audioStreams") or [])
                if isinstance(a, dict) and a.get("url") and not a.get("videoOnly")
            ]
            if not astreams:
                continue
            astreams.sort(
                key=lambda a: (1 if "mp4" in str(a.get("mimeType", "")) else 0, a.get("bitrate") or 0),
                reverse=True,
            )
            stream_u = astreams[0]["url"]
            remember_stream_headers(stream_u, {"User-Agent": ua_headers["User-Agent"]})
            title = sdata.get("title") or fallback_title
            uploader = sdata.get("uploader") or fallback_uploader
            print(f"[YouTube/Piped] Lấy thành công stream: {title}")
            return {
                "audio_url": stream_u,
                "title": title,
                "safe_title": sanitize_filename(title),
                "artist": uploader,
            }
        except Exception:
            continue

    # 2. Thử Invidious API cho 1 videoId
    for base in inv_list[:4]:
        try:
            vr = requests.get(f"{base}/api/v1/videos/{vid}", headers=ua_headers, timeout=3.0)
            if vr.status_code != 200:
                continue
            vdata = vr.json() or {}
            afmts = [
                f for f in (vdata.get("adaptiveFormats") or [])
                if isinstance(f, dict) and str(f.get("type", "")).startswith("audio/") and f.get("url")
            ]
            if not afmts:
                continue
            afmts.sort(
                key=lambda f: (1 if "audio/mp4" in str(f.get("type", "")) else 0, int(f.get("bitrate") or 0)),
                reverse=True,
            )
            stream_u = afmts[0]["url"]
            remember_stream_headers(stream_u, {"User-Agent": ua_headers["User-Agent"]})
            title = vdata.get("title") or fallback_title
            uploader = vdata.get("author") or fallback_uploader
            print(f"[YouTube/Invidious] Lấy thành công stream: {title}")
            return {
                "audio_url": stream_u,
                "title": title,
                "safe_title": sanitize_filename(title),
                "artist": uploader,
            }
        except Exception:
            continue

    print(f"[YouTube] Không lấy được luồng cho videoId={vid} từ Piped/Invidious -> chuyển sang nguồn kế tiếp.")
    return None


def _search_youtube_api_fallback(query, artist=""):
    """Dự phòng tìm kiếm bằng Piped/Invidious nếu yt-dlp không lấy được danh sách videoId"""
    if not REQUESTS_AVAILABLE:
        return None, None

    custom_piped = os.environ.get("PIPED_API_URL", "").strip().rstrip("/")
    piped_list = ([custom_piped] if custom_piped else []) + _PIPED_INSTANCES
    search_query = f"{query} {artist}".strip()
    ua_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
        "Accept": "application/json",
    }

    for base in piped_list[:3]:
        try:
            r = requests.get(
                f"{base}/search",
                params={"q": search_query, "filter": "music_songs"},
                headers=ua_headers,
                timeout=3.0,
            )
            if r.status_code != 200:
                continue
            items = (r.json() or {}).get("items") or []
            std_first = None
            deriv_first = None
            for it in items:
                if not isinstance(it, dict):
                    continue
                url_part = it.get("url") or ""
                if "/watch?v=" not in url_part:
                    continue
                vid = url_part.split("v=")[-1].split("&")[0]
                title = it.get("title") or query
                uploader = it.get("uploaderName") or artist or "YouTube"
                if is_derivative_version(query, artist, title):
                    if deriv_first is None:
                        deriv_first = (vid, title, uploader)
                else:
                    std_first = (vid, title, uploader)
                    break

            if std_first:
                res = _resolve_single_yt_via_public_apis(*std_first)
                return (res, None) if res else (None, None)
            if deriv_first:
                res = _resolve_single_yt_via_public_apis(*deriv_first)
                return (None, res) if res else (None, None)
        except Exception:
            continue
    return None, None


def search_youtube_split(query, artist=""):
    """
    Tìm danh sách metadata nhẹ (extract_flat) trong ~0.5s, chọn ngay 1 bài chuẩn đầu tiên
    (hoặc 1 bài remix/cover đầu tiên nếu không có bản chuẩn) và chuyển thẳng sang Piped/Invidious.
    """
    search_query = f"{query} {artist}".strip()

    if not YTDLP_AVAILABLE:
        return _search_youtube_api_fallback(query, artist)

    ydl_logger = _QuietYdlLogger()
    flat_opts = apply_ydl_cookies({
        'noplaylist': True,
        'quiet': True,
        'no_warnings': True,
        'ignoreerrors': True,
        'extract_flat': 'in_playlist',
        'logger': ydl_logger,
        'socket_timeout': 5,
    })

    print(f"[YouTube] Đang tìm kiếm trên YouTube: '{search_query}'...")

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
        return _search_youtube_api_fallback(query, artist)

    # Chọn ngay 1 bài chuẩn tốt nhất đầu tiên (ưu tiên khớp tên & thời lượng >= 45s)
    best_std = _pick_best_entry(standard_candidates, query)
    if best_std and best_std.get('id'):
        vid = best_std['id']
        title = best_std.get('title') or query
        uploader = best_std.get('uploader') or artist or "YouTube"
        print(f"[YouTube] Chọn bài chuẩn đầu tiên: '{title}' (id={vid}) -> lấy link qua Piped/Invidious...")
        res = _resolve_single_yt_via_public_apis(vid, fallback_title=title, fallback_uploader=uploader)
        return (res, None) if res else (None, None)

    # Nếu hoàn toàn không có bản chuẩn, chọn 1 bài remix/cover đầu tiên làm dự phòng vòng 2
    best_deriv = _pick_best_entry(derivative_candidates, query)
    if best_deriv and best_deriv.get('id'):
        vid = best_deriv['id']
        title = best_deriv.get('title') or query
        uploader = best_deriv.get('uploader') or artist or "YouTube"
        print(f"[YouTube] Chỉ thấy bản remix/cover đầu tiên: '{title}' (id={vid}) -> giữ dự phòng vòng 2...")
        res = _resolve_single_yt_via_public_apis(vid, fallback_title=title, fallback_uploader=uploader)
        return (None, res) if res else (None, None)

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
            self.send_json({"success": True, "config": SERVER_CONFIG})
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
            raw = self.rfile.read(min(content_len, 4096))
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception as e:
            self.send_json({"success": False, "message": f"Invalid JSON: {e}"}, status_code=400)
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

        # Nếu client chỉ định rõ ?source=youtube / soundcloud / zingmp3 / upstream -> ưu tiên nguồn đó lên đầu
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
            print(f"[Local] Đã tìm thấy bài hát local: {local_file}")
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
            })
            return True

        def try_online():
            # Bộ đệm giữ các bản remix/cover tìm thấy ở Vòng 1 để dùng ở Vòng 2 mà không phải gọi lại API
            deferred_payloads = {}
            zing_deferred_candidates = []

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
                            }
                            if not is_derivative_version(song, artist, up["song_name"]):
                                return send_track_payload(payload)
                            print(f"[Upstream] Chỉ thấy bản remix/cover '{up['song_name']}' -> giữ dự phòng vòng 2")
                            deferred_payloads["upstream"] = payload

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
                            })
                        if sc_deriv:
                            proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(sc_deriv['audio_url'])}&title={urllib.parse.quote(sc_deriv['safe_title'] or sc_deriv['title'] or song)}&transcode=mp3"
                            deferred_payloads["soundcloud"] = {
                                "audio_url": proxy_audio_url,
                                "song_name": sc_deriv['title'] or song,
                                "artist_name": sc_deriv['artist'] or artist or "SoundCloud",
                                "cache_key": sc_deriv['safe_title'] or sc_deriv['title'] or song,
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
                            })
                        if yt_deriv:
                            proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(yt_deriv['audio_url'])}&title={urllib.parse.quote(yt_deriv['safe_title'] or yt_deriv['title'] or song)}&transcode=mp3"
                            deferred_payloads["youtube"] = {
                                "audio_url": proxy_audio_url,
                                "song_name": yt_deriv['title'] or song,
                                "artist_name": yt_deriv['artist'] or artist or "YouTube",
                                "cache_key": yt_deriv['safe_title'] or yt_deriv['title'] or song,
                            }

            # -------------------------------------------------
            # VÒNG 2: Không nguồn nào có bản chuẩn -> Fallback sang bản Remix / Cover
            # -------------------------------------------------
            print("[Search Pass 2] Không có bản chuẩn ở các nguồn -> chuyển sang tìm bản Remix / Cover...")
            for src in active_sources:
                if src == "upstream" and "upstream" in deferred_payloads:
                    return send_track_payload(deferred_payloads["upstream"])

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
            or (".m3u8" in lower_url)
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
        """Stream trực tiếp MP3 gốc từ CDN về ESP32 (mặc định không lưu cache đĩa)"""
        if not REQUESTS_AVAILABLE:
            self.send_error(500, "Requests library not available")
            return

        should_cache = SERVER_CONFIG.get("enable_cache", False) if enable_cache is None else bool(enable_cache)
        print(f"[Direct Proxy] Bắt đầu truyền luồng MP3 cho ESP32: {title}")

        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
            'Referer': 'https://zingmp3.vn/',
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
        yt_cookies_ready = bool(os.environ.get("YTDLP_COOKIES_DATA", "").strip() or os.path.isfile(os.path.join(BASE_DIR, "cookies.txt")))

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
        input[type=text], select {{ padding: 10px; width: 65%; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: white; font-size: 14px; margin-bottom: 8px; }}
        button {{ padding: 10px 18px; border-radius: 6px; border: none; background: #38bdf8; color: #000; font-weight: bold; cursor: pointer; }}
        button:hover {{ background: #7dd3fc; }}
        .order-list {{ list-style: none; padding: 0; margin: 8px 0 12px 0; max-width: 560px; }}
        .order-item {{ display: flex; align-items: center; justify-content: space-between; background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 8px 12px; margin-bottom: 6px; }}
        .order-item.disabled {{ opacity: 0.55; }}
        .order-left {{ display: flex; align-items: center; gap: 10px; }}
        .order-rank {{ display: inline-block; width: 22px; height: 22px; line-height: 22px; text-align: center; border-radius: 50%; background: #0284c7; color: #fff; font-size: 12px; font-weight: bold; }}
        .order-btns button {{ padding: 4px 10px; font-size: 12px; margin-left: 4px; background: #334155; color: #f8fafc; }}
        .order-btns button:hover:not(:disabled) {{ background: #475569; }}
        .order-btns button:disabled {{ opacity: 0.35; cursor: not-allowed; }}
        #testResult, #cfgStatus {{ margin-top: 10px; background: #1e293b; padding: 10px; border-radius: 6px; font-family: monospace; white-space: pre-wrap; }}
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
        </div>

        <div class="info-card">
            <h3>⚙️ Trạng thái dịch vụ nguồn nhạc:</h3>
            <ul>
                <li>Chế độ lọc phiên bản:
                    <span class="feature-tag tag-active">Tìm Bản Chuẩn trước → Remix/Cover sau</span>
                </li>
                <li>SoundCloud Miễn phí (yt-dlp + Tự lọc bỏ DRM Go+):
                    <span class="feature-tag {'tag-active' if YTDLP_AVAILABLE else 'tag-inactive'}">{'ĐÃ BẬT' if YTDLP_AVAILABLE else 'CHƯA CÀI'}</span>
                </li>
                <li>YouTube / YouTube Music (yt-dlp + Cookies Env):
                    <span class="feature-tag {'tag-active' if YTDLP_AVAILABLE else 'tag-inactive'}">{'ĐÃ BẬT (Có Cookies)' if yt_cookies_ready else ('ĐÃ BẬT (Chưa nạp Cookies)' if YTDLP_AVAILABLE else 'CHƯA CÀI')}</span>
                </li>
                <li>Zing MP3 (bài miễn phí không VIP qua yt-dlp):
                    <span class="feature-tag {'tag-active' if (REQUESTS_AVAILABLE and YTDLP_AVAILABLE) else 'tag-inactive'}">{'ĐÃ BẬT' if (REQUESTS_AVAILABLE and YTDLP_AVAILABLE) else 'CHƯA CÀI'}</span>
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
            <input type="text" id="songInput" placeholder="Nhập tên bài hát (VD: Cắt Đôi Nỗi Sầu, Memories)...">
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
            zingmp3: 'Zing MP3 (Nhạc Việt miễn phí không VIP)',
            soundcloud: 'SoundCloud (Miễn phí, lọc bỏ DRM Go+)',
            youtube: 'YouTube / YouTube Music'
        }};

        let currentOrder = Array.isArray(initCfg.source_order) && initCfg.source_order.length
            ? [...initCfg.source_order]
            : ['upstream', 'zingmp3', 'soundcloud', 'youtube'];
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
    print("=" * 65)
    print("   XIAOZHI DEDICATED MUSIC SERVER (ONLINE + LOCAL FALLBACK)")
    print("=" * 65)
    print(f"[*] Server đang chạy tại : http://{local_ip}:{PORT}")
    print(f"[*] Thư mục nhạc Local   : {MUSIC_DIR}")
    print(f"[*] Thứ tự ưu tiên tìm   : {SERVER_CONFIG.get('search_priority')}")
    print(f"[*] Thứ tự nguồn Online  : {SERVER_CONFIG.get('source_order')} (Tắt: {SERVER_CONFIG.get('disabled_sources')})")
    print(f"[*] Auto-Cache xuống đĩa : {'BẬT' if SERVER_CONFIG.get('enable_cache') else 'TẮT (Stream trực tiếp)'}")
    print(f"[*] Upstream Online URL  : {SERVER_CONFIG.get('online_server_url') or '(không dùng)'}")
    print(f"[*] SoundCloud / YouTube : {'BẬT (yt-dlp)' if YTDLP_AVAILABLE else 'TẮT'}")
    print(f"[*] Zing MP3 (non-VIP)   : {'BẬT (yt-dlp + ac.mp3.zing.vn)' if (REQUESTS_AVAILABLE and YTDLP_AVAILABLE) else 'TẮT'}")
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