FROM caddy:2-alpine AS proxy
FROM python:3.12-alpine
COPY --from=proxy /usr/bin/caddy /usr/bin/caddy
RUN pip install --no-cache-dir tzdata XlsxWriter==3.3.5 pyotp==2.9.0 'gunicorn>=23,<30'
COPY toren.py /app/toren.py
CMD ["python", "-u", "/app/toren.py"]
