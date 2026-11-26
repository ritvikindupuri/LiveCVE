# Deliberately old Python web app for the LiveCVE demo. Do not deploy.
FROM python:3.9-slim-bullseye
RUN pip install --no-cache-dir flask==2.0.1 werkzeug==2.0.1 jinja2==3.0.1 requests==2.25.1 urllib3==1.26.4 pyyaml==5.3.1 pillow==8.1.0 cryptography==3.3.2
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 8000
CMD ["python", "app.py"]
