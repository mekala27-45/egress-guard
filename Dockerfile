FROM python:3.12-slim

WORKDIR /app
COPY . .

EXPOSE 8088 8090
CMD ["python", "-m", "egress_guard.cli", "serve", "--proxy-port", "8088", "--ui-port", "8090"]
