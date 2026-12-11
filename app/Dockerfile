FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY assets/ ./assets/
# 実行ユーザーは root ではない。同梱の承認済みスクリプト（/app/assets）は root 所有で、実行ユーザーは書き換えられない
RUN useradd --system --uid 10186 --create-home --home-dir /home/labapp labapp \
    && mkdir -p /srv/lab-assets \
    && chown labapp:labapp /srv/lab-assets

USER labapp
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
