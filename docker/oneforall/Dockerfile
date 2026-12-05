# OneForAll sidecar：Python 3.8 + massdns，只在内网提供 /run 接口。
FROM python:3.8-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        git build-essential ca-certificates curl libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# massdns：Debian 没有官方包，源码编译（很快）
RUN git clone --depth 1 https://github.com/blechschmidt/massdns.git /tmp/massdns \
    && cd /tmp/massdns \
    && make -j"$(nproc)" \
    && cp bin/massdns /usr/local/bin/massdns \
    && rm -rf /tmp/massdns

# OneForAll：固定版本，避免上游改动把构建搞挂
RUN git clone --depth 1 https://github.com/shmilylty/OneForAll.git /opt/OneForAll
WORKDIR /opt/OneForAll
# 海外服务器访问国内站点慢：降低 HTTP 超时、关掉联网/版本检查，避免单站卡 90 秒
RUN sed -i \
        -e 's/^enable_check_network = True/enable_check_network = False/' \
        -e 's/^enable_check_version = True/enable_check_version = False/' \
        -e 's/^request_timeout_second = (13, 27)/request_timeout_second = (6, 12)/' \
        -e 's/^request_thread_count = None/request_thread_count = 100/' \
        -e 's/^use_china_nameservers = True/use_china_nameservers = False/' \
        config/setting.py
RUN pip install -r requirements.txt

# 侧车服务
COPY server.py /opt/oneforall_server.py
EXPOSE 8765
CMD ["python3", "/opt/oneforall_server.py"]
