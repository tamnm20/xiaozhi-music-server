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
ALL_AI_PROVIDERS = [
    "gemini",
    "groq",
    "openrouter",
    "cerebras",
    "mistral",
    "sambanova",
    "nvidia",
    "pollinations",
    "custom",
]

AI_SYSTEM_PROMPT = (
    "Bạn là trợ lý giọng nói XiaoZhi. Hãy trả lời chính xác, tự nhiên bằng tiếng Việt, ngắn gọn "
    "(2-5 câu trừ khi người dùng hỏi chi tiết), tránh ký hiệu markdown rườm rà như bảng hoặc dấu ** "
    "để đọc thành tiếng dễ nghe."
)

AI_PROVIDER_SPECS = {
    "gemini": {
        "label": "Google Gemini",
        "env_var": "GEMINI_API_KEY",
        "default_model": "gemini-3.5-flash-lite",
        "models": [
            "gemini-3.5-flash-lite",
            "gemini-3.6-flash",
            "gemini-3.8-flash",
            "gemini-4-hydrogen",
            "gemma-4",
            "gemini-2.5-flash-lite",
        ],
        "requires_key": True,
        "signup_url": "https://aistudio.google.com/apikey",
        "note": "Miễn phí, không cần thẻ tín dụng (Gemini 3.5 Flash Lite / 3.6 Flash / Gemini 4 Hydrogen).",
    },
    "groq": {
        "label": "Groq Cloud",
        "env_var": "GROQ_API_KEY",
        "endpoint": "https://api.groq.com/openai/v1/chat/completions",
        "default_model": "openai/gpt-oss-120b",
        "models": [
            "openai/gpt-oss-120b",
            "openai/gpt-oss-20b",
            "qwen/qwen3.8-27b",
            "llama-3.3-70b-versatile",
        ],
        "requires_key": True,
        "signup_url": "https://console.groq.com/keys",
        "note": "Siêu nhanh, Free Tier không cần thẻ.",
    },
    "openrouter": {
        "label": "OpenRouter (:free)",
        "env_var": "OPENROUTER_API_KEY",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "default_model": "openrouter/free",
        "models": [
            "openrouter/free",
            "deepseek/deepseek-r1:free",
            "google/gemma-3-27b-it:free",
            "meta-llama/llama-3.3-70b-instruct:free",
        ],
        "requires_key": True,
        "signup_url": "https://openrouter.ai/keys",
        "note": "1 API Key dùng nhiều model :free (openrouter/free, deepseek-r1:free).",
    },
    "cerebras": {
        "label": "Cerebras Cloud",
        "env_var": "CEREBRAS_API_KEY",
        "endpoint": "https://api.cerebras.ai/v1/chat/completions",
        "default_model": "gpt-oss-120b",
        "models": ["gpt-oss-120b", "qwen-3.8-27b"],
        "requires_key": True,
        "signup_url": "https://cloud.cerebras.ai",
        "note": "Free Tier ~1M tokens/ngày, không cần thẻ tín dụng.",
    },
    "mistral": {
        "label": "Mistral AI",
        "env_var": "MISTRAL_API_KEY",
        "endpoint": "https://api.mistral.ai/v1/chat/completions",
        "default_model": "mistral-small-latest",
        "models": ["mistral-small-latest", "open-mistral-nemo"],
        "requires_key": True,
        "signup_url": "https://console.mistral.ai/api-keys/",
        "note": "Free Mode không cần thẻ tín dụng (mistral-small-latest).",
    },
    "sambanova": {
        "label": "SambaNova Cloud",
        "env_var": "SAMBANOVA_API_KEY",
        "endpoint": "https://api.sambanova.ai/v1/chat/completions",
        "default_model": "gpt-oss-120b",
        "models": ["gpt-oss-120b", "Meta-Llama-3.3-70B-Instruct"],
        "requires_key": True,
        "signup_url": "https://cloud.sambanova.ai",
        "note": "Free Tier tốc độ cao (~20 RPM), không cần thẻ.",
    },
    "nvidia": {
        "label": "NVIDIA NIM",
        "env_var": "NVIDIA_API_KEY",
        "endpoint": "https://integrate.api.nvidia.com/v1/chat/completions",
        "default_model": "meta/llama-3.3-70b-instruct",
        "models": ["meta/llama-3.3-70b-instruct", "qwen/qwen2.5-72b-instruct"],
        "requires_key": True,
        "signup_url": "https://build.nvidia.com",
        "note": "Free Developer Credits không cần thẻ.",
    },
    "pollinations": {
        "label": "Pollinations AI",
        "env_var": "POLLINATIONS_API_KEY",
        "endpoint": "https://gen.pollinations.ai/v1/chat/completions",
        "default_model": "openai",
        "models": ["openai", "openai-fast", "mistral", "gemini"],
        "requires_key": False,
        "signup_url": "https://enter.pollinations.ai",
        "note": "Miễn phí KHÔNG cần Key (hoặc dùng Key free để bỏ giới hạn IP chung).",
    },
    "custom": {
        "label": "Custom OpenAI URL",
        "env_var": "AI_CUSTOM_KEY",
        "endpoint": "",
        "default_model": "gpt-4o-mini",
        "models": [
            "gpt-4o-mini",
            "@cf/openai/gpt-oss-120b",
            "@cf/zai-org/glm-4.7-flash",
            "llama3.2",
        ],
        "requires_key": False,
        "signup_url": "https://developers.cloudflare.com/workers-ai/",
        "note": "Cloudflare Workers AI (free 10k Neurons/ngày), Hugging Face Router hoặc Ollama LAN.",
    },
}

os.makedirs(MUSIC_DIR, exist_ok=True)
os.makedirs(LYRICS_DIR, exist_ok=True)


def _parse_source_list(raw_val, fallback, allowed=None):
    valid_set = list(allowed if allowed is not None else ALL_ONLINE_SOURCES)
    if isinstance(raw_val, str):
        items = [x.strip().lower() for x in raw_val.split(",") if x.strip()]
    elif isinstance(raw_val, list):
        items = [str(x).strip().lower() for x in raw_val if str(x).strip()]
    else:
        items = list(fallback)
    cleaned = []
    for item in items:
        if item in valid_set and item not in cleaned:
            cleaned.append(item)
    for item in valid_set:
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


def _parse_disabled_sources(raw_val, allowed=None):
    valid_set = allowed if allowed is not None else ALL_ONLINE_SOURCES
    if isinstance(raw_val, str):
        items = [x.strip().lower() for x in raw_val.split(",") if x.strip()]
    elif isinstance(raw_val, list):
        items = [str(x).strip().lower() for x in raw_val if str(x).strip()]
    else:
        items = []
    return [x for x in dict.fromkeys(items) if x in valid_set]


def _normalize_ai_provider(val):
    p = str(val or "auto").strip().lower()
    if p == "auto" or p in AI_PROVIDER_SPECS:
        return p
    return "auto"


SERVER_CONFIG = {
    "online_server_url": os.environ.get("ONLINE_MUSIC_SERVER_URL", "").strip().rstrip("/"),
    "search_priority": os.environ.get("MUSIC_SEARCH_PRIORITY", "online_first").strip().lower(),
    "source_order": _parse_source_list(os.environ.get("MUSIC_SOURCE_ORDER", ""), ALL_ONLINE_SOURCES),
    "disabled_sources": _parse_disabled_sources(os.environ.get("MUSIC_DISABLED_SOURCES", "")),
    "enable_cache": os.environ.get("ENABLE_MUSIC_CACHE", "0").strip().lower() in ("1", "true", "yes"),
    "enable_lyrics": os.environ.get("ENABLE_MUSIC_LYRICS", "0").strip().lower() in ("1", "true", "yes"),
    "ai_provider": _normalize_ai_provider(os.environ.get("AI_PROVIDER", "auto")),
    "ai_fallback_order": _parse_source_list(
        os.environ.get("AI_FALLBACK_ORDER", ""), ALL_AI_PROVIDERS, ALL_AI_PROVIDERS
    ),
    "ai_disabled_providers": _parse_disabled_sources(
        os.environ.get("AI_DISABLED_PROVIDERS", ""), ALL_AI_PROVIDERS
    ),
    "ai_enable_fallback": os.environ.get("AI_ENABLE_FALLBACK", "1").strip().lower() in ("1", "true", "yes"),
    "ai_models": {k: v["default_model"] for k, v in AI_PROVIDER_SPECS.items()},
    "ai_custom_url": os.environ.get("AI_CUSTOM_URL", "").strip().rstrip("/"),
    "ai_keys": {},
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
            if "ai_provider" in data and not os.environ.get("AI_PROVIDER"):
                SERVER_CONFIG["ai_provider"] = _normalize_ai_provider(data["ai_provider"])
            if "ai_fallback_order" in data and not os.environ.get("AI_FALLBACK_ORDER"):
                SERVER_CONFIG["ai_fallback_order"] = _parse_source_list(
                    data["ai_fallback_order"], ALL_AI_PROVIDERS, ALL_AI_PROVIDERS
                )
            if "ai_disabled_providers" in data and not os.environ.get("AI_DISABLED_PROVIDERS"):
                SERVER_CONFIG["ai_disabled_providers"] = _parse_disabled_sources(
                    data["ai_disabled_providers"], ALL_AI_PROVIDERS
                )
            if "ai_enable_fallback" in data and not os.environ.get("AI_ENABLE_FALLBACK"):
                SERVER_CONFIG["ai_enable_fallback"] = bool(data["ai_enable_fallback"])
            if isinstance(data.get("ai_models"), dict):
                for k, v in data["ai_models"].items():
                    if k in AI_PROVIDER_SPECS and isinstance(v, str) and v.strip():
                        clean_m = v.strip()
                        if k == "gemini" and clean_m == "gemini-2.5-flash":
                            clean_m = AI_PROVIDER_SPECS["gemini"]["default_model"]
                        SERVER_CONFIG["ai_models"][k] = clean_m
            if "ai_custom_url" in data and not os.environ.get("AI_CUSTOM_URL"):
                SERVER_CONFIG["ai_custom_url"] = str(data["ai_custom_url"] or "").strip().rstrip("/")
            if isinstance(data.get("ai_keys"), dict):
                for k, v in data["ai_keys"].items():
                    if k in AI_PROVIDER_SPECS and isinstance(v, str) and v.strip():
                        SERVER_CONFIG["ai_keys"][k] = v.strip()
    except Exception as e:
        print(f"[Config] Không thể đọc server_config.json: {e}")


def save_server_config():
    """Lưu cấu hình Online/Local ra server_config.json"""
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(SERVER_CONFIG, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[Config] Không thể ghi server_config.json: {e}")


def _mask_secret(secret):
    s = str(secret or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}...{s[-4:]}"


def _resolve_ai_key(provider):
    spec = AI_PROVIDER_SPECS.get(provider)
    if not spec:
        return "", "none"
    env_name = spec.get("env_var", "")
    env_val = os.environ.get(env_name, "").strip() if env_name else ""
    if env_val:
        return env_val, "env"
    cfg_val = str((SERVER_CONFIG.get("ai_keys") or {}).get(provider, "")).strip()
    if cfg_val:
        return cfg_val, "config"
    return "", "none"


def get_ai_key_status():
    status = {}
    for prov, spec in AI_PROVIDER_SPECS.items():
        val, src = _resolve_ai_key(prov)
        status[prov] = {
            "label": spec["label"],
            "configured": bool(val),
            "requires_key": bool(spec["requires_key"]),
            "source": src,
            "hint": _mask_secret(val) if val else ("Không cần Key" if not spec["requires_key"] else "Chưa cấu hình"),
            "default_model": spec["default_model"],
            "models": list(spec.get("models") or [spec["default_model"]]),
            "signup_url": spec["signup_url"],
            "note": spec["note"],
            "env_var": spec["env_var"],
        }
    return status


def get_public_server_config():
    """Trả bản sao SERVER_CONFIG đã ẩn toàn bộ raw API key để hiển thị công khai an toàn."""
    cfg = {k: v for k, v in SERVER_CONFIG.items() if k != "ai_keys"}
    cfg["ai_key_status"] = get_ai_key_status()
    return cfg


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
_ZING_API_KEY = "88265e20d428a4659db7421a58970c9b"
_ZING_SECRET_KEY = b"2aa2d1c561e809b267f3638c4a307aab"
_ZING_VERSION = "1.6.34"
_ZING_SESSION = None
_ZING_SESSION_TS = 0.0
_ZING_LOCK = threading.Lock()

_NCT_SESSION = None
_NCT_SESSION_TS = 0.0
_NCT_LOCK = threading.Lock()


def _slugify_vi(text):
    """Tạo slug URL chuẩn cho Zing MP3 / Nhạc Của Tui từ chuỗi tiếng Việt"""
    clean = remove_accents(text)
    clean = re.sub(r'[^a-z0-9]+', '-', clean).strip('-')
    return clean or "bai-hat"


def _zing_sign_url(path, extra_params=None, sign_params=None):
    """Tạo URL có chữ ký HMAC-SHA512 chuẩn của Zing MP3 API v2"""
    ctime = str(int(time.time()))
    base_sign = {"ctime": ctime, "version": _ZING_VERSION}
    if sign_params:
        base_sign.update({k: str(v) for k, v in sign_params.items() if v is not None})

    param_str = "".join(f"{k}={base_sign[k]}" for k in sorted(base_sign.keys()))
    sha256_hex = hashlib.sha256(param_str.encode("utf-8")).hexdigest()
    sig = hmac.new(_ZING_SECRET_KEY, (path + sha256_hex).encode("utf-8"), hashlib.sha512).hexdigest()

    query_dict = {}
    if extra_params:
        query_dict.update(extra_params)
    query_dict.update(base_sign)
    query_dict["sig"] = sig
    query_dict["apiKey"] = _ZING_API_KEY
    return f"https://zingmp3.vn{path}?{urllib.parse.urlencode(query_dict)}"


def _get_zing_session():
    """Khởi tạo và giữ session cookie từ trang chủ zingmp3.vn để gọi API v2"""
    global _ZING_SESSION, _ZING_SESSION_TS
    if not REQUESTS_AVAILABLE:
        return None
    with _ZING_LOCK:
        now = time.monotonic()
        if _ZING_SESSION is not None and (now - _ZING_SESSION_TS) < 900:
            return _ZING_SESSION
        sess = requests.Session()
        sess.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
            "Referer": "https://zingmp3.vn/",
            "Origin": "https://zingmp3.vn",
        })
        try:
            sess.get("https://zingmp3.vn/", timeout=5)
        except Exception:
            pass
        _ZING_SESSION = sess
        _ZING_SESSION_TS = now
        return sess


def search_zing_candidates(query, artist=""):
    """
    Tìm bài hát trên Zing MP3 qua API v2 (/api/v2/search/multi) kèm dự phòng http://ac.mp3.zing.vn,
    sau đó phân tách thành (bản_chuẩn, bản_remix_cover).
    """
    if not REQUESTS_AVAILABLE:
        print("[ZingMP3] Bỏ qua Zing MP3 (thiếu thư viện requests).")
        return [], []

    search_query = f"{query} {artist}".strip()
    print(f"[ZingMP3] Đang tìm kiếm trên Zing MP3: '{search_query}'...")

    queries_to_try = [search_query]
    if artist and query.strip() and query.strip().lower() != search_query.lower():
        queries_to_try.append(query.strip())

    raw_songs = []
    sess = _get_zing_session()

    # 1. Thử Zing MP3 API v2 (/api/v2/search/multi)
    if sess is not None:
        for q_try in queries_to_try:
            try:
                api_url = _zing_sign_url("/api/v2/search/multi", extra_params={"q": q_try})
                resp = sess.get(api_url, timeout=6)
                if resp.status_code == 200:
                    payload = resp.json() or {}
                    if payload.get("err") == 0 and isinstance(payload.get("data"), dict):
                        songs = payload["data"].get("songs") or []
                        for s in songs:
                            if not isinstance(s, dict) or not s.get("encodeId"):
                                continue
                            raw_songs.append({
                                "id": s.get("encodeId"),
                                "name": s.get("title") or query,
                                "artist": s.get("artistsNames") or artist or "V-Pop",
                                "link": s.get("link") or "",
                                "streamingStatus": s.get("streamingStatus", 1),
                            })
                        if raw_songs:
                            break
            except Exception:
                pass

    # 2. Dự phòng API gợi ý http://ac.mp3.zing.vn/complete (chỉ dùng HTTP vì ac.mp3.zing.vn không có cert SSL riêng)
    if not raw_songs:
        ac_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
            "Referer": "https://zingmp3.vn/",
        }
        for q_try in queries_to_try:
            try:
                url = f"http://ac.mp3.zing.vn/complete?type=song&num=10&query={urllib.parse.quote(q_try)}"
                resp = requests.get(url, headers=ac_headers, timeout=5)
                if resp.status_code == 200:
                    data = resp.json() or {}
                    if isinstance(data, dict) and data.get("data") and len(data["data"]) > 0:
                        found = data["data"][0].get("song") or []
                        for s in found:
                            if isinstance(s, dict) and s.get("id"):
                                raw_songs.append({
                                    "id": s.get("id"),
                                    "name": s.get("name") or query,
                                    "artist": s.get("artist") or artist or "V-Pop",
                                    "link": "",
                                    "streamingStatus": 1,
                                })
                        if raw_songs:
                            break
            except Exception as e:
                print(f"[ZingMP3] Lỗi gọi API gợi ý: {e}")

    if not raw_songs:
        print(f"[ZingMP3] Không tìm thấy kết quả nào cho '{search_query}'.")
        return [], []

    artist_norm = remove_accents(artist)
    raw_songs.sort(
        key=lambda s: (
            1 if s.get("streamingStatus", 1) == 1 else 0,
            1 if (artist_norm and artist_norm in remove_accents(str(s.get("artist", "")))) else 0,
        ),
        reverse=True,
    )

    standard_list = []
    derivative_list = []
    seen_ids = set()
    for song in raw_songs:
        sid = song.get("id")
        if not sid or sid in seen_ids:
            continue
        seen_ids.add(sid)
        title = song.get("name", query)
        if is_derivative_version(query, artist, title):
            derivative_list.append(song)
        else:
            standard_list.append(song)

    print(f"[ZingMP3] Tìm thấy {len(standard_list)} bản chuẩn, {len(derivative_list)} bản remix/cover.")
    return standard_list, derivative_list


def _shorten_ytdlp_error(err_text, max_len=90):
    """Rút gọn thông báo lỗi dài dòng từ yt-dlp để log ngắn gọn dễ đọc."""
    txt = str(err_text or "").strip()
    if not txt:
        return "VIP hoặc lỗi chữ ký API"
    txt = txt.splitlines()[0].strip()
    txt = re.sub(r'^(?:ERROR|WARNING)\s*:\s*(?:\[[^\]]+\]\s*)?', '', txt, flags=re.IGNORECASE)
    txt = re.sub(r'\s*\(please report.*?\)', '', txt, flags=re.IGNORECASE)
    txt = re.sub(r'\s+', ' ', txt).strip()
    low = txt.lower()
    if "vip" in low:
        return "Yêu cầu tài khoản VIP"
    if "unable to extract" in low or "signature" in low or "sign" in low:
        return "Lỗi chữ ký API / thay đổi giao diện"
    if "403" in low or "forbidden" in low:
        return "Bị từ chối truy cập (403)"
    if len(txt) > max_len:
        return txt[: max_len - 3].rstrip() + "..."
    return txt


def resolve_zing_song_list(song_list, query, artist=""):
    """
    Trích xuất stream miễn phí (non-VIP) từ danh sách ứng viên Zing MP3:
      1) API v2 /api/v2/song/get/streaming (nhận diện sớm lỗi chặn vùng IP nước ngoài)
      2) Mobile JSON API (api.mp3.zing.vn/api/mobile/song/getsonginfo)
      3) Fallback yt-dlp với đường dẫn đầy đủ (/bai-hat/{slug}/{id}.html)
    Thoát sớm ngay sau 2 bài bị khóa VIP / lỗi chữ ký API để chuyển nhanh sang nguồn kế tiếp.
    """
    if not song_list:
        return None

    sess = _get_zing_session()
    ydl_logger = _QuietYdlLogger()
    ydl_opts = {
        "format": "bestaudio/best",
        "noplaylist": True,
        "quiet": True,
        "no_warnings": True,
        "logger": ydl_logger,
        "socket_timeout": 8,
    }

    vip_or_blocked_count = 0

    for song in song_list[:4]:
        song_id = song.get("id")
        song_title = song.get("name") or query
        song_artist = song.get("artist") or artist or "V-Pop"
        if not song_id:
            continue

        if song.get("streamingStatus") == 2:
            vip_or_blocked_count += 1
            print(f"[ZingMP3] Bỏ qua '{song_title}' (gắn nhãn VIP).")
            if vip_or_blocked_count >= 2:
                print("[ZingMP3] Đã gặp 2 bài bị khóa VIP/chữ ký API -> thoát sớm sang nguồn kế tiếp.")
                return None
            continue

        print(f"[ZingMP3] Kiểm tra bài hát: '{song_title}' - {song_artist} (ID: {song_id})")

        # Cách 1: API v2 /api/v2/song/get/streaming
        hit_vip = False
        if sess is not None:
            try:
                stream_api = _zing_sign_url("/api/v2/song/get/streaming", sign_params={"id": song_id})
                resp = sess.get(stream_api, timeout=6)
                if resp.status_code == 200:
                    payload = resp.json() or {}
                    err_code = payload.get("err")
                    err_msg = str(payload.get("msg") or "")
                    if err_code == 0 and isinstance(payload.get("data"), dict):
                        sdata = payload["data"]
                        cand_url = str(sdata.get("128") or sdata.get("320") or "").strip()
                        if cand_url.startswith(("http://", "https://")):
                            remember_stream_headers(cand_url, {
                                "User-Agent": sess.headers.get("User-Agent", ""),
                                "Referer": "https://zingmp3.vn/",
                            })
                            print("[ZingMP3] Lấy thành công stream MP3 128kbps qua API v2!")
                            return {
                                "stream_url": cand_url,
                                "song_name": song_title,
                                "artist_name": song_artist,
                                "ext": "mp3",
                            }
                        if cand_url == "VIP":
                            hit_vip = True
                            vip_or_blocked_count += 1
                            print(f"[ZingMP3] '{song_title}' yêu cầu tài khoản VIP.")
                            if vip_or_blocked_count >= 2:
                                print("[ZingMP3] Đã gặp 2 bài bị khóa VIP/chữ ký API -> thoát sớm sang nguồn kế tiếp.")
                                return None
                    elif err_code in (-1150, -1151) or any(k in err_msg.lower() for k in ("khu vực", "country", "region", "vietnam")):
                        print(f"[ZingMP3] Zing MP3 chặn phát ngoài lãnh thổ Việt Nam ({err_msg or err_code}) -> chuyển nhanh sang nguồn kế tiếp.")
                        return None
            except Exception:
                pass
        if hit_vip:
            continue

        # Cách 2: Mobile JSON API (api.mp3.zing.vn)
        if REQUESTS_AVAILABLE:
            try:
                req_data = json.dumps({"id": song_id}, separators=(",", ":"))
                mob_url = (
                    "http://api.mp3.zing.vn/api/mobile/song/getsonginfo"
                    f"?keycode=fafd463e2131914934b73310aa34a23f&requestdata={urllib.parse.quote(req_data)}"
                )
                mresp = requests.get(
                    mob_url,
                    headers={"User-Agent": "Mozilla/5.0", "Referer": "https://zingmp3.vn/"},
                    timeout=5,
                )
                if mresp.status_code == 200:
                    mdata = mresp.json() or {}
                    src_map = mdata.get("source") if isinstance(mdata.get("source"), dict) else {}
                    cand_url = str(src_map.get("128") or src_map.get("320") or "").strip()
                    if cand_url.startswith("//"):
                        cand_url = "http:" + cand_url
                    if cand_url.startswith(("http://", "https://")):
                        remember_stream_headers(cand_url, {"User-Agent": "Mozilla/5.0", "Referer": "https://zingmp3.vn/"})
                        print("[ZingMP3] Lấy thành công stream MP3 qua Mobile API!")
                        return {
                            "stream_url": cand_url,
                            "song_name": song_title,
                            "artist_name": song_artist,
                            "ext": "mp3",
                        }
            except Exception:
                pass

        # Cách 3: Fallback yt-dlp với đường dẫn chuẩn có slug
        if YTDLP_AVAILABLE:
            raw_link = (song.get("link") or "").strip()
            if raw_link.startswith("/"):
                page_url = f"https://zingmp3.vn{raw_link}"
            elif raw_link.startswith(("http://", "https://")):
                page_url = raw_link
            else:
                slug = _slugify_vi(song_title)
                page_url = f"https://zingmp3.vn/bai-hat/{slug}/{song_id}.html"
            ydl_logger.last_error = ""
            try:
                with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                    info = ydl.extract_info(page_url, download=False)
                stream_url = info.get("url") if isinstance(info, dict) else None
                if stream_url:
                    ext = (info.get("ext") or "mp3").lower()
                    print(f"[ZingMP3] Lấy thành công stream qua yt-dlp ({ext})!")
                    return {
                        "stream_url": stream_url,
                        "song_name": song_title,
                        "artist_name": song_artist,
                        "ext": ext,
                    }
            except Exception as e:
                ydl_logger.last_error = str(e)

            reason = _shorten_ytdlp_error(ydl_logger.last_error)
        else:
            reason = "Không lấy được link miễn phí"

        vip_or_blocked_count += 1
        print(f"[ZingMP3] '{song_title}' thất bại ({reason}).")
        if vip_or_blocked_count >= 2:
            print("[ZingMP3] Đã gặp 2 bài bị khóa VIP/chữ ký API -> thoát sớm sang nguồn kế tiếp.")
            return None

    print("[ZingMP3] Không lấy được luồng miễn phí (các kết quả đều yêu cầu VIP hoặc bị chặn vùng IP).")
    return None


def _get_nct_session():
    """Khởi tạo session cookie từ trang chủ www.nhaccuatui.com"""
    global _NCT_SESSION, _NCT_SESSION_TS
    if not REQUESTS_AVAILABLE:
        return None
    with _NCT_LOCK:
        now = time.monotonic()
        if _NCT_SESSION is not None and (now - _NCT_SESSION_TS) < 900:
            return _NCT_SESSION
        sess = requests.Session()
        sess.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
            "Referer": "https://www.nhaccuatui.com/",
            "Origin": "https://www.nhaccuatui.com",
        })
        try:
            sess.get("https://www.nhaccuatui.com/", timeout=5)
        except Exception:
            pass
        _NCT_SESSION = sess
        _NCT_SESSION_TS = now
        return sess


def _nct_extract_stream_url_from_item(node):
    """Trích xuất stream URL từ JSON object của NCT Graph API / Web JSON (ưu tiên streamUrls 128kbps)."""
    if not isinstance(node, dict):
        return ""
    stream_urls = node.get("streamUrls") or node.get("stream_urls")
    if isinstance(stream_urls, list) and stream_urls:
        chosen_128 = ""
        chosen_320 = ""
        chosen_any = ""
        for entry in stream_urls:
            if isinstance(entry, str) and entry.startswith(("http://", "https://")):
                if not chosen_any:
                    chosen_any = entry.strip()
            elif isinstance(entry, dict):
                su = str(entry.get("streamUrl") or entry.get("url") or entry.get("location") or "").strip()
                if not su.startswith(("http://", "https://")):
                    continue
                q = str(entry.get("quality") or entry.get("type") or "").strip().lower()
                if q in ("128", "128k", "standard") and not chosen_128:
                    chosen_128 = su
                elif q in ("320", "320k", "hq") and not chosen_320:
                    chosen_320 = su
                elif not chosen_any:
                    chosen_any = su
        if chosen_128 or chosen_320 or chosen_any:
            return chosen_128 or chosen_320 or chosen_any

    for sk in ("streamUrl", "stream_url", "location", "locationHQ", "mp3", "file"):
        sv = node.get(sk)
        if isinstance(sv, str) and sv.startswith(("http://", "https://")):
            return sv.strip()
    return ""


def _walk_nct_json_objects(node, add_cb, depth=0):
    """Duyệt đệ quy cây JSON (Graph API / __NEXT_DATA__ / AJAX) để tìm object bài hát NCT."""
    if depth > 14 or node is None:
        return
    if isinstance(node, list):
        for item in node:
            _walk_nct_json_objects(item, add_cb, depth + 1)
        return
    if not isinstance(node, dict):
        return

    song_key = node.get("key") or node.get("songKey") or node.get("encodeId")
    song_title = node.get("title") or node.get("name") or node.get("songName")
    raw_url = node.get("url") or node.get("link") or ""

    if isinstance(song_title, str) and (
        (isinstance(song_key, str) and len(song_key) >= 6)
        or (isinstance(raw_url, str) and "/bai-hat/" in raw_url)
    ):
        artist_val = ""
        artists_field = node.get("artists") or node.get("singers")
        if isinstance(artists_field, list):
            names = [
                str(a.get("name") or a.get("title") or "").strip()
                for a in artists_field if isinstance(a, dict)
            ]
            artist_val = ", ".join(n for n in names if n)
        if not artist_val:
            artist_val = str(node.get("singer") or node.get("artist") or node.get("artistsNames") or "").strip()

        if isinstance(raw_url, str) and "/bai-hat/" in raw_url:
            target_url = raw_url
        else:
            slug = _slugify_vi(f"{song_title}-{artist_val}" if artist_val else song_title)
            target_url = f"https://www.nhaccuatui.com/bai-hat/{slug}.{song_key}.html"

        stream_direct = _nct_extract_stream_url_from_item(node)
        add_cb(target_url, song_title, artist_val, stream_direct, str(song_key or ""))

    for v in node.values():
        if isinstance(v, (dict, list)):
            _walk_nct_json_objects(v, add_cb, depth + 1)


def _extract_nct_song_key(song_url):
    """Trích xuất key bài hát NCT từ URL dạng .../ten-bai.{key}.html"""
    if not song_url:
        return ""
    m = re.search(r'\.([A-Za-z0-9]{6,24})\.html(?:[?#]|$)', str(song_url))
    return m.group(1) if m else ""


def _parse_nct_search_response(raw_text, query, artist=""):
    """
    Trích xuất danh sách bài hát từ phản hồi của Nhạc Của Tui:
      1) JSON từ Graph API (/api/v1/search/song, /api/v2/search/song) hoặc /ajax/search
      2) <script id="__NEXT_DATA__"> trên trang tìm kiếm Next.js
      3) Escaped JSON trong Next.js App Router (self.__next_f.push)
      4) Thẻ <a href=".../bai-hat/..."> truyền thống
    """
    standard_list = []
    derivative_list = []
    seen_urls = set()

    def _add_candidate(raw_href, raw_label, raw_artist="", direct_stream="", raw_key=""):
        if not raw_href:
            return
        href = raw_href.strip()
        if href.startswith("/"):
            full_url = "https://www.nhaccuatui.com" + href
        elif href.startswith(("http://", "https://")):
            full_url = re.sub(
                r'^https?://(?:www\.|m\.)?nhaccuatui\.com/',
                'https://www.nhaccuatui.com/',
                href,
                flags=re.IGNORECASE,
            )
        else:
            return
        full_url = full_url.split("?")[0].split("#")[0]
        if full_url in seen_urls or "/bai-hat/" not in full_url:
            return

        label = html_lib.unescape(re.sub(r'\s+', ' ', raw_label or "")).strip()
        label = re.sub(r'\s*[-|]\s*(?:NhacCuaTui|NCT).*$', '', label, flags=re.IGNORECASE).strip()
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
            "key": raw_key or _extract_nct_song_key(full_url),
            "name": song_title,
            "artist": song_artist,
            "stream_url": direct_stream,
        }
        if is_derivative_version(query, artist, song_title):
            derivative_list.append(item)
        else:
            standard_list.append(item)

    text = (raw_text or "").strip()
    if not text:
        return [], []

    # 1. Phản hồi JSON thuần (/ajax/search)
    if text.startswith("{"):
        try:
            jdata = json.loads(text)
            if isinstance(jdata, dict):
                _walk_nct_json_objects(jdata, _add_candidate)
                if not standard_list and not derivative_list and isinstance(jdata.get("data"), str):
                    text = jdata["data"]
        except Exception:
            pass

    # 2. <script id="__NEXT_DATA__">
    if not standard_list and not derivative_list:
        next_m = re.search(
            r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>',
            text,
            re.IGNORECASE | re.DOTALL,
        )
        if next_m:
            try:
                next_json = json.loads(next_m.group(1))
                _walk_nct_json_objects(next_json, _add_candidate)
            except Exception:
                pass

    # 3. Thẻ <a> chứa link /bai-hat/ (có hoặc không có .html)
    if not standard_list and not derivative_list:
        pattern = re.compile(
            r'<a[^>]+href=["\']((?:https?://(?:www\.|m\.)?nhaccuatui\.com)?/bai-hat/[^"\'\s<>]+)["\'][^>]*>(.*?)</a>',
            re.IGNORECASE | re.DOTALL,
        )
        for m in pattern.finditer(text):
            raw_href = m.group(1)
            inner = re.sub(r'<[^>]+>', ' ', m.group(2))
            inner = html_lib.unescape(re.sub(r'\s+', ' ', inner)).strip()
            title_attr_m = re.search(r'title=["\']([^"\']+)["\']', m.group(0), re.IGNORECASE)
            full_label = html_lib.unescape(title_attr_m.group(1)).strip() if title_attr_m else inner
            _add_candidate(raw_href, full_label)

    # 4. Escaped JSON trong Next.js RSC (cả thứ tự key->title lẫn title->key)
    if not standard_list and not derivative_list:
        unescaped = text.replace('\\"', '"').replace("\\/", "/")
        rsc_pat_1 = re.compile(
            r'"(?:key|songKey)"\s*:\s*"([A-Za-z0-9]{6,20})"[^{}]{0,260}"(?:title|name)"\s*:\s*"([^"]{2,120})"',
        )
        for rm in rsc_pat_1.finditer(unescaped):
            skey, stitle = rm.group(1), rm.group(2)
            _add_candidate(f"https://www.nhaccuatui.com/bai-hat/{_slugify_vi(stitle)}.{skey}.html", stitle)

        rsc_pat_2 = re.compile(
            r'"(?:title|name)"\s*:\s*"([^"]{2,120})"[^{}]{0,260}"(?:key|songKey)"\s*:\s*"([A-Za-z0-9]{6,20})"',
        )
        for rm in rsc_pat_2.finditer(unescaped):
            stitle, skey = rm.group(1), rm.group(2)
            _add_candidate(f"https://www.nhaccuatui.com/bai-hat/{_slugify_vi(stitle)}.{skey}.html", stitle)

        json_link_pat = re.compile(
            r'"((?:https?://(?:www\.|m\.)?nhaccuatui\.com)?/bai-hat/[^"\s]+\.html)"',
            re.IGNORECASE,
        )
        for jm in json_link_pat.finditer(unescaped):
            clean_href = jm.group(1)
            slug = clean_href.rsplit("/", 1)[-1].split(".")[0].replace("-", " ")
            _add_candidate(clean_href, slug)

    artist_norm = remove_accents(artist)
    if artist_norm:
        standard_list.sort(key=lambda x: 1 if artist_norm in remove_accents(x["artist"]) else 0, reverse=True)
        derivative_list.sort(key=lambda x: 1 if artist_norm in remove_accents(x["artist"]) else 0, reverse=True)

    return standard_list, derivative_list


def _decode_search_result_url(raw_href):
    """Giải mã URL redirect của Yahoo Search (RU=...) hoặc Bing Search (u=a1...) về URL NCT thật."""
    href = html_lib.unescape(str(raw_href or "")).strip()
    if not href:
        return ""
    if "r.search.yahoo.com" in href.lower():
        ru_m = re.search(r'/RU=([^/]+)/R[KT]=', href)
        if ru_m:
            href = urllib.parse.unquote(ru_m.group(1))
    elif "bing.com/ck/" in href.lower():
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
        u_val = (qs.get("u") or [""])[0]
        if u_val.startswith("a1") and len(u_val) > 2:
            b64_part = u_val[2:]
            b64_part += "=" * ((4 - len(b64_part) % 4) % 4)
            try:
                decoded = base64.urlsafe_b64decode(b64_part.encode("ascii")).decode("utf-8", errors="ignore")
                if decoded.startswith(("http://", "https://")):
                    href = decoded
            except Exception:
                pass
    return href


def _search_nct_via_web_index(query, artist=""):
    """
    Dự phòng tìm link bài hát Nhạc Của Tui qua Yahoo Search + Bing Search (site:nhaccuatui.com/bai-hat)
    khi API trực tiếp bị giới hạn hoặc trang web NCT render JS phía client.
    """
    if not REQUESTS_AVAILABLE:
        return [], []

    search_query = f"{query} {artist}".strip()
    site_q = f"site:nhaccuatui.com/bai-hat {search_query}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
    }

    standard_list = []
    derivative_list = []
    seen_urls = set()

    def _collect_from_html(html_text):
        for m in re.finditer(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_text, re.IGNORECASE | re.DOTALL):
            href = _decode_search_result_url(m.group(1))
            if "nhaccuatui.com/bai-hat/" not in href.lower():
                continue

            full_url = re.sub(
                r'^https?://(?:www\.|m\.)?nhaccuatui\.com/',
                'https://www.nhaccuatui.com/',
                href.split("?")[0].split("#")[0],
                flags=re.IGNORECASE,
            )
            if not full_url.startswith("https://www.nhaccuatui.com/bai-hat/") or full_url in seen_urls:
                continue

            raw_title = re.sub(r'<[^>]+>', ' ', m.group(2))
            raw_title = html_lib.unescape(re.sub(r'\s+', ' ', raw_title)).strip()
            raw_title = re.sub(r'\s*[-|]\s*(?:NhacCuaTui|NCT).*$', '', raw_title, flags=re.IGNORECASE).strip()
            if not raw_title or len(raw_title) < 2:
                raw_title = full_url.rsplit("/", 1)[-1].split(".")[0].replace("-", " ")

            if " - " in raw_title:
                song_title, song_artist = raw_title.split(" - ", 1)
            else:
                song_title, song_artist = raw_title, artist or "NhacCuaTui"

            song_title = song_title.strip()
            song_artist = song_artist.strip() or artist or "NhacCuaTui"
            if not is_title_match(query, song_title):
                continue

            seen_urls.add(full_url)
            item = {
                "url": full_url,
                "key": _extract_nct_song_key(full_url),
                "name": song_title,
                "artist": song_artist,
                "stream_url": "",
            }
            if is_derivative_version(query, artist, song_title):
                derivative_list.append(item)
            else:
                standard_list.append(item)

    search_engines = [
        ("Yahoo", "https://search.yahoo.com/search", {"p": site_q, "ei": "UTF-8"}),
        ("Bing", "https://www.bing.com/search", {"q": site_q, "setlang": "vi"}),
    ]
    for engine_name, engine_url, params in search_engines:
        try:
            resp = requests.get(engine_url, params=params, headers=headers, timeout=6)
            if resp.status_code == 200 and resp.text:
                _collect_from_html(resp.text)
                if standard_list or derivative_list:
                    print(f"[NCT] Tìm thấy qua {engine_name} Search: {len(standard_list)} bản chuẩn, {len(derivative_list)} bản remix/cover.")
                    return standard_list, derivative_list
        except Exception as e:
            print(f"[NCT] Lỗi tìm kiếm {engine_name}: {e}")

    return standard_list, derivative_list


def search_nct_candidates(query, artist=""):
    """
    Tìm danh sách bài hát trên Nhạc Của Tui (NCT):
      1) Trực tiếp NCT Graph API (graph.nhaccuatui.com/api/v1/search/song & /api/v2/search/song)
      2) Web AJAX & trang tìm kiếm www.nhaccuatui.com
      3) Fallback Yahoo Search + Bing Search (site:nhaccuatui.com/bai-hat)
    """
    if not REQUESTS_AVAILABLE:
        print("[NCT] Bỏ qua Nhạc Của Tui (thiếu thư viện requests).")
        return [], []

    search_query = f"{query} {artist}".strip()
    print(f"[NCT] Đang tìm kiếm trên Nhạc Của Tui: '{search_query}'...")

    sess = _get_nct_session()
    queries_to_try = [search_query]
    if artist and query.strip() and query.strip().lower() != search_query.lower():
        queries_to_try.append(query.strip())

    graph_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "application/json, text/plain, */*",
        "Referer": "https://www.nhaccuatui.com/",
        "Origin": "https://www.nhaccuatui.com",
    }

    last_status = None
    for q_try in queries_to_try:
        q_enc = urllib.parse.quote(q_try)
        endpoints = [
            (
                f"https://graph.nhaccuatui.com/api/v1/search/song?keyword={q_enc}&page=1&size=10",
                graph_headers,
            ),
            (
                f"https://graph.nhaccuatui.com/api/v2/search/song?keyword={q_enc}&page=1&size=10",
                graph_headers,
            ),
            (
                f"https://www.nhaccuatui.com/ajax/search?q={q_enc}",
                {"Accept": "application/json, text/javascript, */*; q=0.01", "X-Requested-With": "XMLHttpRequest"},
            ),
            (
                f"https://www.nhaccuatui.com/tim-kiem/bai-hat?q={q_enc}",
                {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
            ),
            (
                f"https://www.nhaccuatui.com/tim-kiem?q={q_enc}",
                {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
            ),
        ]
        for s_url, extra_hdrs in endpoints:
            try:
                resp = sess.get(s_url, headers=extra_hdrs, timeout=6)
                last_status = resp.status_code
                if resp.status_code == 200 and resp.text:
                    std_list, deriv_list = _parse_nct_search_response(resp.text, query, artist)
                    if std_list or deriv_list:
                        src_tag = "Graph API" if "graph.nhaccuatui.com" in s_url else "NCT Web"
                        print(f"[NCT] Tìm thấy qua {src_tag}: {len(std_list)} bản chuẩn, {len(deriv_list)} bản remix/cover.")
                        return std_list, deriv_list
            except Exception as e:
                print(f"[NCT] Lỗi kết nối ({s_url.split('?')[0]}): {e}")

    # Fallback: Yahoo Search + Bing Search (site:nhaccuatui.com/bai-hat)
    std_list, deriv_list = _search_nct_via_web_index(query, artist)
    if std_list or deriv_list:
        return std_list, deriv_list

    status_note = f" (HTTP {last_status})" if last_status and last_status != 200 else ""
    print(f"[NCT] Không tìm thấy bài hát phù hợp cho '{search_query}'{status_note}.")
    return [], []


def _extract_nct_stream_3_layers(song_url, song_key, headers):
    """
    Tự giải mã luồng âm thanh NCT theo 3 lớp độc lập TRƯỚC KHI dùng yt-dlp:
      Lớp 1: Gọi NCT Graph API (graph.nhaccuatui.com/api/v1/song/{key})
      Lớp 2: Gọi trình phát XML HTML5 (/flash/xml?html5=true&key1={key})
      Lớp 3: Quét trực tiếp URL CDN nixcdn.com (hoặc streamUrl / xmlURL) trong trang bài hát
    Trả về (stream_url, layer_name) hoặc (None, None).
    """
    if not REQUESTS_AVAILABLE:
        return None, None

    sess = _get_nct_session()
    key = (song_key or _extract_nct_song_key(song_url)).strip()

    # Lớp 1: graph.nhaccuatui.com/api/v1/song/{key}
    if key:
        try:
            g_resp = sess.get(
                f"https://graph.nhaccuatui.com/api/v1/song/{key}",
                headers={
                    "User-Agent": headers.get("User-Agent", "Mozilla/5.0"),
                    "Accept": "application/json, text/plain, */*",
                    "Referer": "https://www.nhaccuatui.com/",
                },
                timeout=6,
            )
            if g_resp.status_code == 200 and g_resp.text:
                g_json = g_resp.json() or {}
                found_urls = []

                def _walk_graph(node, depth=0):
                    if depth > 8 or node is None:
                        return
                    if isinstance(node, dict):
                        su = _nct_extract_stream_url_from_item(node)
                        if su:
                            found_urls.append(su)
                        for v in node.values():
                            _walk_graph(v, depth + 1)
                    elif isinstance(node, list):
                        for item in node:
                            _walk_graph(item, depth + 1)

                _walk_graph(g_json)
                if found_urls:
                    return found_urls[0], "Graph API v1"
        except Exception:
            pass

    # Lớp 2: Trình phát XML HTML5 (/flash/xml?html5=true&key1={key})
    if key:
        try:
            xml_url = f"https://www.nhaccuatui.com/flash/xml?html5=true&key1={key}"
            x_resp = sess.get(xml_url, headers=headers, timeout=6)
            if x_resp.status_code == 200 and x_resp.text:
                loc_m = re.search(
                    r'<location>\s*(?:<!\[CDATA\[)?(https?://[^\]<\s]+)',
                    x_resp.text,
                    re.IGNORECASE,
                )
                if loc_m:
                    return loc_m.group(1).strip(), "XML HTML5"
                cdn_m = re.search(
                    r'https?://[^"\'\s<>\\]+nixcdn\.com/[^"\'\s<>\\]+\.(?:mp3|m4a)(?:\?[^"\'\s<>\\]*)?',
                    x_resp.text,
                    re.IGNORECASE,
                )
                if cdn_m:
                    return cdn_m.group(0).strip(), "XML HTML5 CDN"
        except Exception:
            pass

    # Lớp 3: Quét trực tiếp URL CDN nixcdn.com trong trang bài hát
    if song_url:
        try:
            page_resp = sess.get(song_url, headers=headers, timeout=6)
            if page_resp.status_code == 200 and page_resp.text:
                html_txt = page_resp.text
                unescaped = html_txt.replace('\\"', '"').replace("\\/", "/")
                cdn_m = re.search(
                    r'https?://[^"\'\s<>\\]+nixcdn\.com/[^"\'\s<>\\]+\.(?:mp3|m4a)(?:\?[^"\'\s<>\\]*)?',
                    unescaped,
                    re.IGNORECASE,
                )
                if cdn_m:
                    return cdn_m.group(0).strip(), "Trang bài hát (nixcdn.com)"

                stream_json_m = re.search(
                    r'"(?:streamUrl|stream_url|location|mp3)"\s*:\s*"(https?://[^"]+)"',
                    unescaped,
                    re.IGNORECASE,
                )
                if stream_json_m:
                    cand = stream_json_m.group(1).strip()
                    if ".mp3" in cand.lower() or ".m4a" in cand.lower() or "nixcdn" in cand.lower():
                        return cand, "Trang bài hát (JSON)"

                xml_m = re.search(r'player\.peConfig\.xmlURL\s*=\s*["\']([^"\']+)["\']', html_txt)
                if xml_m:
                    x_url = xml_m.group(1).strip()
                    x_resp = sess.get(x_url, headers=headers, timeout=6)
                    if x_resp.status_code == 200:
                        loc_m = re.search(r'<location>\s*(?:<!\[CDATA\[)?(https?://[^\]<\s]+)', x_resp.text)
                        if loc_m:
                            return loc_m.group(1).strip(), "Trang bài hát (xmlURL)"
        except Exception:
            pass

    return None, None


def resolve_nct_song_list(song_list, query, artist=""):
    """
    Trích xuất luồng âm thanh từ danh sách ứng viên Nhạc Của Tui:
      1) Dùng sẵn streamUrls từ JSON tìm kiếm nếu có
      2) Tự giải mã 3 lớp độc lập (Graph API /song/{key} -> XML HTML5 -> quét nixcdn.com)
      3) Fallback yt-dlp nếu cả 3 lớp đều không lấy được
    """
    if not song_list:
        return None

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Referer": "https://www.nhaccuatui.com/",
    }
    ydl_logger = _QuietYdlLogger()
    ydl_opts = {
        "format": "bestaudio/best",
        "noplaylist": True,
        "quiet": True,
        "no_warnings": True,
        "logger": ydl_logger,
        "http_headers": headers,
        "socket_timeout": 8,
    }

    for song in song_list[:4]:
        song_url = song.get("url")
        song_key = song.get("key") or _extract_nct_song_key(song_url)
        song_title = song.get("name") or query
        song_artist = song.get("artist") or artist or "NhacCuaTui"
        if not song_url and not song_key:
            continue

        print(f"[NCT] Kiểm tra bài hát: '{song_title}' - {song_artist}")
        stream_url = (song.get("stream_url") or "").strip() or None
        ext = "mp3"
        layer_used = "Search JSON"
        ydl_logger.last_error = ""

        # Tự giải mã 3 lớp độc lập trước khi dùng yt-dlp
        if not stream_url:
            stream_url, resolved_layer = _extract_nct_stream_3_layers(song_url, song_key, headers)
            if resolved_layer:
                layer_used = resolved_layer

        # Chỉ dùng yt-dlp làm lớp cuối nếu cả 3 lớp trên không có
        if not stream_url and YTDLP_AVAILABLE and song_url:
            try:
                with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                    info = ydl.extract_info(song_url, download=False)
                if isinstance(info, dict) and info.get("url"):
                    stream_url = info.get("url")
                    ext = (info.get("ext") or "mp3").lower()
                    layer_used = "yt-dlp"
            except Exception as e:
                ydl_logger.last_error = str(e)
                stream_url = None

        if stream_url:
            if ".m4a" in stream_url.lower():
                ext = "m4a"
            remember_stream_headers(stream_url, headers)
            print(f"[NCT] Lấy thành công stream ({ext}, lớp={layer_used}): '{song_title}'")
            return {
                "stream_url": stream_url,
                "song_name": song_title,
                "artist_name": song_artist,
                "ext": ext,
            }
        reason = _shorten_ytdlp_error(ydl_logger.last_error) if ydl_logger.last_error else "VIP hoặc không tìm thấy stream"
        print(f"[NCT] '{song_title}' không lấy được ({reason}), thử bài kế tiếp...")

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
                return {
                    "audio_url": stream_u,
                    "title": title,
                    "safe_title": sanitize_filename(title),
                    "artist": uploader,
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
                "config": get_public_server_config(),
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

        if path in ("/gemini_ask", "/ai_ask"):
            self.handle_gemini_ask(query)
            return

        self.send_error(404, "Endpoint not found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/gemini_ask", "/ai_ask"):
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(content_len, 65536))
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception as e:
                self.send_json({"success": False, "message": f"Invalid JSON: {e}"}, status_code=400)
                return
            query = urllib.parse.parse_qs(parsed.query)
            for key_name in ("q", "question", "provider", "model", "custom_url", "fallback"):
                if key_name in body and body[key_name] is not None:
                    mapped = "q" if key_name == "question" else key_name
                    query[mapped] = [str(body[key_name])]
            self.handle_gemini_ask(query)
            return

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
            self.send_json({"success": True, "message": "Đã xóa YouTube cookies.", "config": get_public_server_config()})
            return

        if "youtube_cookies" in data:
            ok, msg = save_youtube_cookies(str(data.get("youtube_cookies") or ""))
            print(f"[Cookies] {msg}")
            self.send_json({"success": ok, "message": msg, "config": get_public_server_config()}, status_code=(200 if ok else 400))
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

        # Cấu hình nguồn AI trả lời
        if "ai_provider" in data:
            SERVER_CONFIG["ai_provider"] = _normalize_ai_provider(data["ai_provider"])
        if "ai_fallback_order" in data:
            SERVER_CONFIG["ai_fallback_order"] = _parse_source_list(
                data["ai_fallback_order"], ALL_AI_PROVIDERS, ALL_AI_PROVIDERS
            )
        if "ai_disabled_providers" in data:
            SERVER_CONFIG["ai_disabled_providers"] = _parse_disabled_sources(
                data["ai_disabled_providers"], ALL_AI_PROVIDERS
            )
        if "ai_enable_fallback" in data:
            SERVER_CONFIG["ai_enable_fallback"] = bool(data["ai_enable_fallback"])
        if "ai_custom_url" in data:
            SERVER_CONFIG["ai_custom_url"] = str(data["ai_custom_url"] or "").strip().rstrip("/")
        if isinstance(data.get("ai_models"), dict):
            for k, v in data["ai_models"].items():
                if k in AI_PROVIDER_SPECS:
                    clean_m = str(v or "").strip()
                    SERVER_CONFIG["ai_models"][k] = clean_m or AI_PROVIDER_SPECS[k]["default_model"]
        if isinstance(data.get("ai_set_key"), dict):
            kp = str(data["ai_set_key"].get("provider") or "").strip().lower()
            kv = str(data["ai_set_key"].get("api_key") or "").strip()
            if kp in AI_PROVIDER_SPECS and kv:
                SERVER_CONFIG.setdefault("ai_keys", {})[kp] = kv
        if isinstance(data.get("ai_clear_key"), dict):
            kp = str(data["ai_clear_key"].get("provider") or "").strip().lower()
            if kp in SERVER_CONFIG.get("ai_keys", {}):
                SERVER_CONFIG["ai_keys"].pop(kp, None)

        save_server_config()
        print(
            f"[Config] Đã cập nhật: priority={SERVER_CONFIG['search_priority']}, "
            f"ai_provider={SERVER_CONFIG['ai_provider']}, ai_fallback={SERVER_CONFIG['ai_enable_fallback']}, "
            f"cache={SERVER_CONFIG['enable_cache']}, lyrics={SERVER_CONFIG['enable_lyrics']}"
        )
        self.send_json({"success": True, "config": get_public_server_config()})

    @staticmethod
    def _extract_http_error(err):
        if isinstance(err, urllib.error.HTTPError):
            detail = ""
            try:
                raw_err = err.read().decode("utf-8", errors="replace")
                parsed_err = json.loads(raw_err)
                msg = (parsed_err.get("error") or {}).get("message") or parsed_err.get("message")
                if msg:
                    detail = str(msg)
                else:
                    detail = raw_err[:200]
            except Exception:
                detail = str(err)
            return f"HTTP {err.code}: {detail}"
        return str(err)

    @staticmethod
    def _resolve_openai_chat_url(raw_url):
        u = str(raw_url or "").strip().rstrip("/")
        if not u:
            return ""
        if "/chat/completions" in u:
            return u
        return u + "/chat/completions"

    def _query_single_ai(self, provider, q, model_override="", custom_url_override=""):
        spec = AI_PROVIDER_SPECS.get(provider)
        if not spec:
            return None, f"Nguồn AI không hợp lệ: {provider}", ""

        api_key, _ = _resolve_ai_key(provider)
        model = (
            model_override.strip()
            or (SERVER_CONFIG.get("ai_models") or {}).get(provider, "").strip()
            or spec["default_model"]
        )

        if spec["requires_key"] and not api_key:
            return None, f"Chưa cấu hình {spec['env_var']} hoặc API Key cho {spec['label']}", model

        try:
            if provider == "gemini":
                candidate_models = [model]
                if model != spec["default_model"]:
                    candidate_models.append(spec["default_model"])

                last_gem_err = "Gemini không phản hồi"
                for idx_m, try_model in enumerate(candidate_models):
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{try_model}:generateContent?key={api_key}"
                    gen_cfg = {"temperature": 0.7, "maxOutputTokens": 1024}
                    if "gemini-3" in try_model or "gemini-4" in try_model:
                        gen_cfg["thinkingConfig"] = {"thinkingLevel": "MINIMAL"}
                    elif "gemini-2.5" in try_model:
                        gen_cfg["thinkingConfig"] = {"thinkingBudget": 0}
                    payload = {
                        "systemInstruction": {"parts": [{"text": AI_SYSTEM_PROMPT}]},
                        "contents": [{"parts": [{"text": q}]}],
                        "generationConfig": gen_cfg,
                    }
                    req_data = json.dumps(payload).encode("utf-8")
                    req = urllib.request.Request(
                        url,
                        data=req_data,
                        headers={"Content-Type": "application/json", "User-Agent": "XiaoZhi-AI-Server/2.0"},
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=15) as resp:
                            data = json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as he:
                        last_gem_err = self._extract_http_error(he)
                        if he.code == 404 and idx_m + 1 < len(candidate_models):
                            print(f"[AI Ask] Gemini model '{try_model}' trả 404 -> thử '{candidate_models[idx_m + 1]}'")
                            continue
                        return None, last_gem_err, try_model

                    parts = (((data.get("candidates") or [{}])[0]).get("content") or {}).get("parts") or []
                    text_chunks = [
                        p.get("text", "") for p in parts if isinstance(p, dict) and not p.get("thought") and p.get("text")
                    ]
                    answer = "".join(text_chunks).strip()
                    if not answer:
                        return None, "Gemini trả về nội dung rỗng", try_model
                    return answer, None, try_model
                return None, last_gem_err, model

            if provider == "pollinations" and not api_key:
                prompt = f"Trả lời ngắn gọn bằng tiếng Việt (2-5 câu): {q}"
                encoded = urllib.parse.quote(prompt, safe="")
                candidate_urls = [
                    f"https://gen.pollinations.ai/text/{encoded}?model={urllib.parse.quote(model or 'openai')}",
                    f"https://text.pollinations.ai/{encoded}?model={urllib.parse.quote(model or 'openai')}",
                ]
                last_err = None
                for purl in candidate_urls:
                    try:
                        req = urllib.request.Request(purl, headers={"User-Agent": "XiaoZhi-AI-Server/2.0"})
                        with urllib.request.urlopen(req, timeout=15) as resp:
                            txt = resp.read().decode("utf-8", errors="replace").strip()
                        if txt.startswith("{"):
                            try:
                                maybe_err = json.loads(txt)
                                if maybe_err.get("error"):
                                    last_err = str(maybe_err.get("error"))
                                    continue
                            except Exception:
                                pass
                        if txt:
                            return txt, None, model or "openai"
                    except Exception as pe:
                        last_err = self._extract_http_error(pe)
                return None, last_err or "Pollinations không phản hồi", model

            endpoint = (
                self._resolve_openai_chat_url(custom_url_override or SERVER_CONFIG.get("ai_custom_url", ""))
                if provider == "custom"
                else spec.get("endpoint", "")
            )
            if not endpoint:
                return None, "Chưa cấu hình Custom Endpoint URL", model

            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": AI_SYSTEM_PROMPT},
                    {"role": "user", "content": q},
                ],
                "temperature": 0.7,
                "max_tokens": 900,
            }
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "XiaoZhi-AI-Server/2.0",
            }
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            if "openrouter.ai" in endpoint:
                headers["X-Title"] = "XiaoZhi-ESP32"

            req = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            msg = (((data.get("choices") or [{}])[0]).get("message") or {})
            answer = str(msg.get("content") or "").strip()
            if not answer:
                return None, f"{spec['label']} trả về nội dung rỗng", model
            return answer, None, model
        except Exception as e:
            return None, self._extract_http_error(e), model

    def handle_gemini_ask(self, query):
        q = query.get("q", [""])[0].strip()
        if not q:
            self.send_json({"success": False, "message": "Missing question 'q'"}, 400)
            return

        req_provider = _normalize_ai_provider(query.get("provider", [""])[0] or SERVER_CONFIG.get("ai_provider", "auto"))
        req_model = query.get("model", [""])[0].strip()
        req_custom_url = query.get("custom_url", [""])[0].strip()
        fb_param = query.get("fallback", [""])[0].strip().lower()
        allow_fallback = (
            fb_param in ("1", "true", "yes")
            if fb_param
            else bool(SERVER_CONFIG.get("ai_enable_fallback", True))
        )

        order = _parse_source_list(SERVER_CONFIG.get("ai_fallback_order"), ALL_AI_PROVIDERS, ALL_AI_PROVIDERS)
        disabled = set(SERVER_CONFIG.get("ai_disabled_providers") or [])

        candidates = []
        if req_provider != "auto":
            candidates.append(req_provider)
            if allow_fallback:
                for p in order:
                    if p != req_provider and p not in disabled:
                        candidates.append(p)
        else:
            for p in order:
                if p not in disabled:
                    candidates.append(p)
            if not candidates:
                candidates = list(ALL_AI_PROVIDERS)

        print(f"\n[AI Ask] Câu hỏi: '{q}' | provider={req_provider} | ứng viên={candidates}")
        attempts = []
        for idx, prov in enumerate(candidates):
            model_arg = req_model if (idx == 0 and req_provider != "auto") else ""
            answer, err, used_model = self._query_single_ai(prov, q, model_arg, req_custom_url)
            spec = AI_PROVIDER_SPECS.get(prov, {})
            if answer:
                src_label = f"{spec.get('label', prov)} ({used_model})" if used_model else spec.get("label", prov)
                print(f"[AI Ask] Trả lời thành công từ {src_label}: '{answer[:80]}...'")
                self.send_json({
                    "success": True,
                    "answer": answer,
                    "provider": prov,
                    "model": used_model,
                    "source": src_label,
                    "attempts": attempts,
                })
                return
            attempts.append({"provider": prov, "error": err})
            print(f"[AI Ask] {prov} thất bại: {err}")

        summary = "; ".join(f"{a['provider']}: {a['error']}" for a in attempts[:4])
        self.send_json(
            {
                "success": False,
                "message": summary or "Không có nguồn AI nào khả dụng",
                "attempts": attempts,
            },
            500,
        )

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
                        })
                    if js_deriv:
                        proxy_audio_url = f"{base_url}/proxy_stream?url={urllib.parse.quote(js_deriv['audio_url'])}&title={urllib.parse.quote(js_deriv['safe_title'] or js_deriv['title'] or song)}&transcode=mp3"
                        deferred_payloads["jiosaavn"] = {
                            "audio_url": proxy_audio_url,
                            "song_name": js_deriv['title'] or song,
                            "artist_name": js_deriv['artist'] or artist or "JioSaavn",
                            "cache_key": js_deriv['safe_title'] or js_deriv['title'] or song,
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
        cfg_json = json.dumps(get_public_server_config(), ensure_ascii=False)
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
        input[type=text], input[type=password], select, textarea {{ padding: 10px; width: 68%; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: white; font-size: 14px; margin-bottom: 8px; font-family: inherit; }}
        textarea {{ width: 95%; font-family: monospace; font-size: 12px; resize: vertical; }}
        button {{ padding: 10px 18px; border-radius: 6px; border: none; background: #38bdf8; color: #000; font-weight: bold; cursor: pointer; }}
        button:hover {{ background: #7dd3fc; }}
        button.btn-secondary {{ background: #475569; color: #f8fafc; margin-left: 6px; }}
        button.btn-secondary:hover {{ background: #64748b; }}
        button.btn-danger {{ background: #ef4444; color: #fff; margin-left: 6px; }}
        button.btn-danger:hover {{ background: #dc2626; }}
        .order-list {{ list-style: none; padding: 0; margin: 8px 0 12px 0; max-width: 620px; }}
        .order-item {{ display: flex; align-items: center; justify-content: space-between; background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 8px 12px; margin-bottom: 6px; gap: 8px; }}
        .order-item.disabled {{ opacity: 0.55; }}
        .order-left {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
        .order-rank {{ display: inline-block; width: 22px; height: 22px; line-height: 22px; text-align: center; border-radius: 50%; background: #0284c7; color: #fff; font-size: 12px; font-weight: bold; }}
        .order-btns button {{ padding: 4px 10px; font-size: 12px; margin-left: 4px; background: #334155; color: #f8fafc; }}
        .order-btns button:hover:not(:disabled) {{ background: #475569; }}
        .order-btns button:disabled {{ opacity: 0.35; cursor: not-allowed; }}
        details {{ margin-top: 12px; background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 10px 12px; }}
        summary {{ cursor: pointer; font-weight: bold; color: #38bdf8; }}
        #testResult, #cfgStatus, #cookieStatus, #aiCfgStatus, #aiTestResult {{ margin-top: 10px; background: #1e293b; padding: 10px; border-radius: 6px; font-family: monospace; white-space: pre-wrap; }}
        a.ext-link {{ color: #7dd3fc; text-decoration: none; font-size: 12px; }}
        a.ext-link:hover {{ text-decoration: underline; }}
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
            <h3>🤖 Cấu hình Nguồn AI trả lời (Gemini &amp; các AI miễn phí dự phòng):</h3>
            <p style="font-size:13px;color:#cbd5e1;margin-top:0;">
                ESP32 có thể hỏi thẳng từ mạch hoặc gọi qua endpoint <code>/gemini_ask</code> (<code>/ai_ask</code>) trên server này.
                Khi triển khai trên <b>Render</b>, nên lưu API Key vào biến môi trường (VD: <code>GEMINI_API_KEY</code>, <code>GROQ_API_KEY</code>, <code>OPENROUTER_API_KEY</code>...) để không bị mất khi server khởi động lại.
            </p>
            <label>Nguồn AI ưu tiên:</label><br>
            <select id="aiProviderSelect" onchange="onDashboardAiProviderChange()">
                <option value="auto">Tự động theo thứ tự ưu tiên bên dưới (Auto Fallback)</option>
                <option value="gemini">Google Gemini (aistudio.google.com)</option>
                <option value="groq">Groq Cloud (console.groq.com)</option>
                <option value="openrouter">OpenRouter (:free models)</option>
                <option value="cerebras">Cerebras Cloud (~1M tokens/ngày)</option>
                <option value="mistral">Mistral AI (Free Mode)</option>
                <option value="sambanova">SambaNova Cloud (Free Tier)</option>
                <option value="nvidia">NVIDIA NIM (Free Credits)</option>
                <option value="pollinations">Pollinations AI (Miễn phí không cần Key)</option>
                <option value="custom">Custom OpenAI URL (Cloudflare / Ollama...)</option>
            </select><br>

            <label style="display:inline-flex;align-items:center;gap:8px;margin:4px 0 10px 0;cursor:pointer;">
                <input type="checkbox" id="aiFallbackCheck">
                <span>Tự động chuyển sang nguồn AI dự phòng nếu nguồn đang chọn lỗi / hết quota (401/429)</span>
            </label><br>

            <label>Thứ tự ưu tiên các nguồn AI (khi chạy Tự động hoặc Fallback):</label>
            <ul id="aiOrderList" class="order-list"></ul>

            <div style="background:#1e293b;border:1px solid #334155;border-radius:8px;padding:12px;margin:10px 0;">
                <div style="font-weight:bold;color:#38bdf8;margin-bottom:8px;">🔑 Cập nhật API Key &amp; Model cho từng nguồn:</div>
                <label>Chọn nguồn muốn chỉnh:</label><br>
                <select id="aiEditTarget" onchange="onAiEditTargetChange()"></select><br>
                <div id="aiTargetHint" style="font-size:12px;color:#94a3b8;margin-bottom:8px;"></div>
                <label>Chọn model gợi ý cho nguồn này:</label><br>
                <select id="aiModelSelect" onchange="onDashboardModelPresetChange()"></select><br>
                <label>Tên Model (chọn ở trên hoặc tự nhập tên model bất kỳ):</label><br>
                <input type="text" id="aiModelInput" placeholder="VD: gemini-3.5-flash-lite" oninput="syncDashboardModelPresetFromInput()"><br>
                <label>API Key mới (để trống nếu giữ nguyên key hiện tại hoặc đã cài Env Var):</label><br>
                <input type="password" id="aiKeyInput" placeholder="Dán API Key vào đây..."><br>
                <div id="aiCustomUrlBox" style="display:none;">
                    <label>Custom OpenAI Chat Completions URL:</label><br>
                    <input type="text" id="aiCustomUrlInput" placeholder="https://api.cloudflare.com/client/v4/accounts/.../ai/v1/chat/completions"><br>
                </div>
                <button type="button" onclick="saveAiConfig()">Lưu cấu hình AI</button>
                <button type="button" class="btn-danger" onclick="clearSelectedAiKey()">Xóa Key đang lưu</button>
                <div id="aiCfgStatus">Trạng thái cấu hình AI hiện tại: provider={SERVER_CONFIG.get('ai_provider')} | fallback={'BẬT' if SERVER_CONFIG.get('ai_enable_fallback') else 'TẮT'}</div>
            </div>

            <div style="margin-top:12px;">
                <label>💬 Kiểm tra nhanh API AI ngay trên Server:</label><br>
                <input type="text" id="aiTestPrompt" placeholder="Nhập câu hỏi test (VD: Thủ đô của Việt Nam là gì?)">
                <button type="button" onclick="testAiAsk()">Hỏi thử AI</button>
                <div id="aiTestResult">Bấm "Hỏi thử AI" để kiểm tra Gemini / Groq / OpenRouter / Pollinations...</div>
            </div>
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

        // ===== Multi-AI Config Logic =====
        const DEFAULT_AI_ORDER = ['gemini', 'groq', 'openrouter', 'cerebras', 'mistral', 'sambanova', 'nvidia', 'pollinations', 'custom'];
        let aiOrder = Array.isArray(initCfg.ai_fallback_order) && initCfg.ai_fallback_order.length
            ? [...initCfg.ai_fallback_order]
            : [...DEFAULT_AI_ORDER];
        DEFAULT_AI_ORDER.forEach(p => {{ if (!aiOrder.includes(p)) aiOrder.push(p); }});
        let aiDisabledSet = new Set(Array.isArray(initCfg.ai_disabled_providers) ? initCfg.ai_disabled_providers : []);
        let aiModels = Object.assign({{}}, initCfg.ai_models || {{}});
        let aiKeyStatus = Object.assign({{}}, initCfg.ai_key_status || {{}});

        document.getElementById('aiProviderSelect').value = initCfg.ai_provider || 'auto';
        document.getElementById('aiFallbackCheck').checked = (initCfg.ai_enable_fallback !== false);
        document.getElementById('aiCustomUrlInput').value = initCfg.ai_custom_url || '';

        const aiEditSel = document.getElementById('aiEditTarget');
        DEFAULT_AI_ORDER.forEach(p => {{
            const st = aiKeyStatus[p] || {{}};
            const opt = document.createElement('option');
            opt.value = p;
            opt.textContent = st.label || p;
            aiEditSel.appendChild(opt);
        }});

        function renderAiOrder() {{
            const ul = document.getElementById('aiOrderList');
            ul.innerHTML = '';
            aiOrder.forEach((prov, idx) => {{
                const st = aiKeyStatus[prov] || {{}};
                const isEnabled = !aiDisabledSet.has(prov);
                const badge = st.configured
                    ? `<span class="feature-tag tag-active">${{st.source === 'env' ? 'ENV' : 'KEY'}}: ${{st.hint}}</span>`
                    : (st.requires_key === false
                        ? `<span class="feature-tag tag-active">Không cần Key</span>`
                        : `<span class="feature-tag tag-inactive">Chưa có Key</span>`);
                const li = document.createElement('li');
                li.className = 'order-item' + (isEnabled ? '' : ' disabled');
                li.innerHTML = `
                    <div class="order-left">
                        <span class="order-rank">${{idx + 1}}</span>
                        <input type="checkbox" ${{isEnabled ? 'checked' : ''}} onchange="toggleAiProvider('${{prov}}', this.checked)">
                        <span><b>${{st.label || prov}}</b> ${{badge}}</span>
                    </div>
                    <div class="order-btns">
                        <button type="button" onclick="moveAiProvider(${{idx}}, -1)" ${{idx === 0 ? 'disabled' : ''}}>▲</button>
                        <button type="button" onclick="moveAiProvider(${{idx}}, 1)" ${{idx === aiOrder.length - 1 ? 'disabled' : ''}}>▼</button>
                    </div>
                `;
                ul.appendChild(li);
            }});
        }}

        function moveAiProvider(index, delta) {{
            const target = index + delta;
            if (target < 0 || target >= aiOrder.length) return;
            const tmp = aiOrder[index];
            aiOrder[index] = aiOrder[target];
            aiOrder[target] = tmp;
            renderAiOrder();
        }}

        function toggleAiProvider(prov, checked) {{
            if (checked) aiDisabledSet.delete(prov);
            else aiDisabledSet.add(prov);
            renderAiOrder();
        }}

        function onDashboardAiProviderChange() {{
            const p = document.getElementById('aiProviderSelect').value;
            if (p !== 'auto' && DEFAULT_AI_ORDER.includes(p)) {{
                document.getElementById('aiEditTarget').value = p;
                onAiEditTargetChange();
            }}
        }}

        function populateDashboardModelSelect(prov) {{
            const st = aiKeyStatus[prov] || {{}};
            const sel = document.getElementById('aiModelSelect');
            sel.innerHTML = '';
            const defModel = st.default_model || '';
            const models = Array.isArray(st.models) && st.models.length ? st.models : (defModel ? [defModel] : []);
            models.forEach((m, idx) => {{
                const opt = document.createElement('option');
                opt.value = m;
                opt.textContent = (idx === 0 || m === defModel) ? `${{m}} (Khuyên dùng)` : m;
                sel.appendChild(opt);
            }});
            const cust = document.createElement('option');
            cust.value = '__custom__';
            cust.textContent = '✏️ Tự nhập tên model khác...';
            sel.appendChild(cust);
            syncDashboardModelPresetFromInput();
        }}

        function onDashboardModelPresetChange() {{
            const val = document.getElementById('aiModelSelect').value;
            if (val !== '__custom__') {{
                document.getElementById('aiModelInput').value = val;
            }} else {{
                document.getElementById('aiModelInput').focus();
            }}
        }}

        function syncDashboardModelPresetFromInput() {{
            const cur = document.getElementById('aiModelInput').value.trim();
            const sel = document.getElementById('aiModelSelect');
            const opts = Array.from(sel.options).map(o => o.value);
            if (opts.includes(cur)) {{
                sel.value = cur;
            }} else {{
                sel.value = '__custom__';
            }}
        }}

        function onAiEditTargetChange() {{
            const prov = document.getElementById('aiEditTarget').value;
            const st = aiKeyStatus[prov] || {{}};
            document.getElementById('aiModelInput').value = aiModels[prov] || st.default_model || '';
            populateDashboardModelSelect(prov);
            document.getElementById('aiKeyInput').value = '';
            document.getElementById('aiCustomUrlBox').style.display = (prov === 'custom') ? 'block' : 'none';
            document.getElementById('aiTargetHint').innerHTML =
                `${{st.note || ''}} | Biến môi trường Render: <code>${{st.env_var || ''}}</code> | ` +
                `Trạng thái: <b>${{st.hint || 'Chưa cấu hình'}}</b> ` +
                (st.signup_url ? `| <a class="ext-link" href="${{st.signup_url}}" target="_blank" rel="noopener">Lấy Free Key ↗</a>` : '');
        }}

        function saveAiConfig() {{
            const targetProv = document.getElementById('aiEditTarget').value;
            const modelVal = document.getElementById('aiModelInput').value.trim();
            if (modelVal) aiModels[targetProv] = modelVal;

            const payload = {{
                ai_provider: document.getElementById('aiProviderSelect').value,
                ai_enable_fallback: document.getElementById('aiFallbackCheck').checked,
                ai_fallback_order: aiOrder,
                ai_disabled_providers: Array.from(aiDisabledSet),
                ai_models: aiModels,
                ai_custom_url: document.getElementById('aiCustomUrlInput').value.trim()
            }};
            const newKey = document.getElementById('aiKeyInput').value.trim();
            if (newKey) {{
                payload.ai_set_key = {{ provider: targetProv, api_key: newKey }};
            }}
            const statusEl = document.getElementById('aiCfgStatus');
            statusEl.innerText = 'Đang lưu cấu hình AI...';
            fetch('/config', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify(payload)
            }})
                .then(r => r.json())
                .then(data => {{
                    if (data.config && data.config.ai_key_status) {{
                        aiKeyStatus = data.config.ai_key_status;
                        aiModels = data.config.ai_models || aiModels;
                    }}
                    document.getElementById('aiKeyInput').value = '';
                    renderAiOrder();
                    onAiEditTargetChange();
                    statusEl.innerText = 'Đã lưu! Provider ưu tiên: ' + data.config.ai_provider + ' | Auto-Fallback: ' + (data.config.ai_enable_fallback ? 'BẬT' : 'TẮT');
                }})
                .catch(err => {{
                    statusEl.innerText = 'Lỗi lưu cấu hình AI: ' + err;
                }});
        }}

        function clearSelectedAiKey() {{
            const targetProv = document.getElementById('aiEditTarget').value;
            if (!confirm('Xóa API Key đang lưu trong file cấu hình cho ' + targetProv + '?')) return;
            const statusEl = document.getElementById('aiCfgStatus');
            fetch('/config', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ ai_clear_key: {{ provider: targetProv }} }})
            }})
                .then(r => r.json())
                .then(data => {{
                    if (data.config && data.config.ai_key_status) {{
                        aiKeyStatus = data.config.ai_key_status;
                    }}
                    renderAiOrder();
                    onAiEditTargetChange();
                    statusEl.innerText = 'Đã xóa key cấu hình cho ' + targetProv + ' (nếu có ENV trên Render thì ENV vẫn còn hiệu lực).';
                }})
                .catch(err => {{
                    statusEl.innerText = 'Lỗi xóa key: ' + err;
                }});
        }}

        function testAiAsk() {{
            const q = document.getElementById('aiTestPrompt').value.trim() || 'Thủ đô của Việt Nam là gì? Trả lời ngắn gọn.';
            const prov = document.getElementById('aiProviderSelect').value;
            const editTarget = document.getElementById('aiEditTarget').value;
            const editedModel = document.getElementById('aiModelInput').value.trim();
            const modelParam = (prov !== 'auto' && prov === editTarget && editedModel) ? ('&model=' + encodeURIComponent(editedModel)) : '';
            const fb = document.getElementById('aiFallbackCheck').checked ? '1' : '0';
            const resDiv = document.getElementById('aiTestResult');
            resDiv.innerText = 'Đang gửi câu hỏi tới ' + prov + (modelParam ? (' (' + editedModel + ')') : '') + '...';
            fetch('/ai_ask?q=' + encodeURIComponent(q) + '&provider=' + encodeURIComponent(prov) + modelParam + '&fallback=' + fb)
                .then(r => r.json())
                .then(data => {{
                    resDiv.innerText = JSON.stringify(data, null, 2);
                }})
                .catch(err => {{
                    resDiv.innerText = 'Lỗi kết nối: ' + err;
                }});
        }}

        renderAiOrder();
        onAiEditTargetChange();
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
    ai_ready = [p for p, st in get_ai_key_status().items() if st.get('configured') or not st.get('requires_key')]
    print(f"[*] AI Provider chính    : {SERVER_CONFIG.get('ai_provider')} (Fallback: {'BẬT' if SERVER_CONFIG.get('ai_enable_fallback') else 'TẮT'}, Sẵn sàng: {ai_ready})")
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