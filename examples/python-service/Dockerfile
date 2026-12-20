FROM cgr.dev/chainguard/python@sha256:1dca1874f8172e0dcd241189a0677e59295b9615983dd29eed68a012d33d3613
WORKDIR /app
COPY app ./app
USER nonroot
ENTRYPOINT ["/usr/bin/python", "-c", "from app import weighted_average; print(weighted_average([10.0, 20.0], [1.0, 3.0]))"]
