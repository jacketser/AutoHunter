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
RUN pip install -r requirements.txt

# 侧车服务
COPY server.py /opt/oneforall_server.py
EXPOSE 8765
CMD ["python3", "/opt/oneforall_server.py"]
