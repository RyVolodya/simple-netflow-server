FROM python:3.12-slim
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends snmp dnsmasq-base \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
ENTRYPOINT ["python", "-m", "app.dns_config"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
