FROM python:3.12-alpine

# Run as a non-root user; syslog listens on unprivileged 5514 inside the
# container and Docker maps host 514 -> 5514.
RUN addgroup -S loghall && adduser -S loghall -G loghall \
 && mkdir /data && chown loghall:loghall /data

WORKDIR /opt/loghall
COPY app ./app

ENV DB_PATH=/data/syslog.db \
    SYSLOG_UDP_PORT=5514 \
    SYSLOG_TCP_PORT=5514 \
    HTTP_PORT=8080 \
    RETENTION_DAYS=30 \
    FTS_ENABLED=0 \
    PYTHONUNBUFFERED=1

USER loghall
VOLUME /data
EXPOSE 5514/udp 5514/tcp 8080/tcp

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('HTTP_PORT','8080')+'/api/health',timeout=2)" || exit 1

CMD ["python", "-m", "app"]
