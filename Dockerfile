FROM python:3.12-slim

WORKDIR /app

# Cài FFmpeg hệ thống để transcode SoundCloud / YouTube -> MP3 128kbps
RUN apt-get update && \
    apt-get install -y --no-install-recommends ffmpeg ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Cài yt-dlp bản mới nhất + requests (không cần static-ffmpeg vì đã có ffmpeg apt)
RUN pip install --no-cache-dir --upgrade yt-dlp requests

COPY server.py ./
RUN mkdir -p /app/music /app/lyrics

# Mặc định tắt auto-cache trên cloud để không bao giờ tràn ổ đĩa
ENV PORT=5005 \
    ENABLE_MUSIC_CACHE=0 \
    MUSIC_SEARCH_PRIORITY=online_first \
    STREAM_PACE_KBPS=48 \
    PYTHONUNBUFFERED=1

EXPOSE 5005

CMD ["python", "-u", "server.py"]
