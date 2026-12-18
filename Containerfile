FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    gdb \
    binutils \
    strace \
    python3 \
    procps \
    file \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY . /lab

RUN make all

CMD ["/bin/bash"]
