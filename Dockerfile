FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
    && groupadd --system msa && useradd --system --gid msa --home-dir /app msa
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=msa:msa . .
RUN mkdir -p /app/reports && chown msa:msa /app/reports
USER msa
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
