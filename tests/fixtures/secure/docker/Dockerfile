FROM --platform=linux/amd64 python:3.12-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ENV API_TOKEN=${API_TOKEN}
WORKDIR /app
COPY . /app
USER 10001:10001
CMD ["python", "app.py"]
