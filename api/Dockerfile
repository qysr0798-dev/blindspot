FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY blindspot ./blindspot
COPY static ./static
ENV BLINDSPOT_DATA=/data PYTHONUNBUFFERED=1
RUN useradd -r -u 10001 bs && mkdir -p /data && chown bs /data
USER bs
EXPOSE 8000
CMD ["sh", "-c", "python -m blindspot.seed && uvicorn blindspot.main:app --host 0.0.0.0 --port 8000"]
