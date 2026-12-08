# Multi-stage Dockerfile for single-URL Render deployment (React SPA + FastAPI)
FROM node:22-alpine AS frontend-build
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app/backend

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./
COPY --from=frontend-build /app/frontend/dist /app/frontend/dist

RUN addgroup --system trustvault \
    && adduser --system --ingroup trustvault trustvault \
    && mkdir -p /var/lib/trustvault/originals /var/lib/trustvault/previews /var/lib/trustvault/checkpoints \
    && chown -R trustvault:trustvault /app /var/lib/trustvault

USER trustvault

ENV FRONTEND_DIST_DIR=/app/frontend/dist
EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips ${FORWARDED_ALLOW_IPS:-127.0.0.1}"]
