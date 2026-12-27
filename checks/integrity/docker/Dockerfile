# Throwaway image for the installer tamper test. Runs with --network none: the
# only "internet" the installer sees is a local HTTPS mirror on 127.0.0.1.
FROM debian:bookworm-slim
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends curl ca-certificates openssl python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/sh tester
