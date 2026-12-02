FROM python:3.14-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements-test.txt .

RUN pip install --no-cache-dir -r requirements-test.txt

COPY hashcheck.py .
COPY server.py .
COPY templates/ ./templates
COPY tests/ ./tests/

RUN mkdir -p /app/tests/results

# Need two things
# 1. Run test suite
# go into bash docker container and run:
    #python tests/run_suite.py
# 2. Run web server
# go into bash docker container and run:
    #python server.py
EXPOSE 6767
# CMD ["python", "tests/run_suite.py"]
# CMD ["python", "server.py"]

CMD ["/bin/bash"]
