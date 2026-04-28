FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY README.md LICENSE pyproject.toml ./

EXPOSE 8000

CMD ["uvicorn", "pii_safe.main:app", "--host", "0.0.0.0", "--port", "8000"]
