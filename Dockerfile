FROM node:22-bookworm-slim AS ui
WORKDIR /web
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=1
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home -u 10001 bx && mkdir data models && chown bx:bx data models
COPY core/ core/
COPY eval/ eval/
COPY examples/ examples/
COPY service.py run.py train.py capture.py manage.py ./
COPY --from=ui /web/dist web/dist
USER bx
EXPOSE 8765
HEALTHCHECK --interval=20s --timeout=5s --start-period=30s CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8765/health',timeout=3)"
CMD ["python","run.py","--container"]
