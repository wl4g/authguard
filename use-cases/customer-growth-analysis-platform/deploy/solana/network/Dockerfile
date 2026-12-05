ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG DEBIAN_MIRROR=http://deb.debian.org
RUN sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Retries=3 update \
    && apt-get -o Acquire::Retries=3 install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*
COPY use-cases/customer-growth-analysis-platform/deploy/solana/network/entrypoint.sh /usr/local/bin/solana-network-init
ENTRYPOINT ["sh", "/usr/local/bin/solana-network-init"]
