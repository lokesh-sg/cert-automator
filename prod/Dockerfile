FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies & security patches
RUN apt-get update && apt-get dist-upgrade -y && \
    apt-get install -y --no-install-recommends openssl curl ca-certificates && \
    apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

# Install python dependencies & upgrade build tools
COPY app/requirements.txt .
RUN pip install --no-cache-dir --upgrade "pip>=26.3.1" "setuptools>=84.2.1" "wheel>=0.48.0" && \
    pip install --no-cache-dir -r requirements.txt && \
    rm -rf /usr/local/lib/python3.13/site-packages/setuptools-70.3.0*.dist-info /usr/local/lib/python3.13/site-packages/setuptools-70.3.0*

# Copy application code
COPY app/ app/

# Create a non-root user and switch to it
RUN useradd -m -u 1000 appuser && \
    chown -R appuser:appuser /app
USER appuser

# Set entrypoint to run the Gunicorn WSGI server
# -w 1: Single worker to prevent duplicate schedulers
# --threads 4: Multi-threaded for concurrency
# -b 0.0.0.0:5050: Bind to port
CMD ["gunicorn", "-w", "1", "--threads", "4", "-b", "0.0.0.0:5050", "app.server:app"]
EXPOSE 5050
