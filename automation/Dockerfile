FROM python:3.13-alpine@sha256:f3ebba2ace255c93267a0278da88c7f1044432991abc4e6ad20d22e34dd0f8ee
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY opspilot_automation ./opspilot_automation
COPY tests ./tests
USER nobody
EXPOSE 8081
HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 CMD python -c "from urllib.request import urlopen; exit(0 if urlopen('http://127.0.0.1:8081/health',timeout=3).status==200 else 1)"
CMD ["python","-m","opspilot_automation.server"]
