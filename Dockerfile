# Mobius: one image, used for the all-in-one container and for each split service.
# Chromium is installed because Red proves XSS by running the payload in a real browser.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY mobius.py ./
COPY mobius ./mobius
COPY tools ./tools

ENV MOBIUS_BIND=0.0.0.0 \
    MOBIUS_LAB_BIND=0.0.0.0 \
    MOBIUS_DATA=/data \
    MOBIUS_BROWSER=/usr/bin/chromium \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 10001 mobius && mkdir /data && chown mobius /data
USER mobius
VOLUME /data
EXPOSE 8418 5514/udp

HEALTHCHECK --interval=5s --timeout=3s --retries=20 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('MOBIUS_PORT','8418')+'/api/v1/health',timeout=2)"

CMD ["python", "mobius.py", "serve"]
