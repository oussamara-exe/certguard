FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl default-jre-headless ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 certguard && useradd -u 10001 -g certguard -m certguard \
    && mkdir /data && chown certguard:certguard /data
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir '.[server]'
USER certguard
EXPOSE 8080
ENTRYPOINT ["certguard"]
CMD ["serve", "/config/config.toml", "--host", "0.0.0.0"]
