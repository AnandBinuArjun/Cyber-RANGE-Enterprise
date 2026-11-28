FROM python:3.15-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN groupadd -r cyberrange && useradd -r -g cyberrange -d /app -s /sbin/nologin cyberrange

COPY requirements.lock.txt /app/requirements.lock.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.lock.txt

COPY alembic.ini /app/alembic.ini
COPY alembic /app/alembic
COPY cyberrange_api /app/cyberrange_api

USER cyberrange

EXPOSE 8000

CMD ["uvicorn", "cyberrange_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
