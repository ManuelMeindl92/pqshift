FROM python:3.12-slim
COPY . /src
RUN pip install --no-cache-dir /src && rm -rf /src
WORKDIR /scan
ENTRYPOINT ["pqshift"]
CMD ["scan", "."]
