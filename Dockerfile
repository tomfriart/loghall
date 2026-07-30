FROM python:3.12-slim

RUN addgroup --system loghall && adduser --system --ingroup loghall loghall \
 && mkdir /data && chown loghall:loghall /data

WORKDIR /opt/loghall
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

ENV DB_HOST=postgres \
    DB_PORT=5432 \
    DB_NAME=loghall \
    DB_USER=loghall \
    DB_PASSWORD=loghall \
    SYSLOG_UDP_PORT=5514 \
    SYSLOG_TCP_PORT=5514 \
    HTTP_PORT=8080 \
    RETENTION_DAYS=30 \
    PYTHONUNBUFFERED=1

USER loghall
VOLUME /data
EXPOSE 5514/udp 5514/tcp 8080/tcp

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('HTTP_PORT','8080')+'/api/health',timeout=2)" || exit 1

CMD ["python", "-m", "app"]
