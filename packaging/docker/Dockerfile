# WatchZit server as a container image. It is built from the signed server
# package of a release (the same files as the appliance and the Linux
# packages), including the agent installers and the MaxZit Launcher the
# console offers:
#
#   docker build --build-arg VERSION=1.7.0 -t watchzit:1.7.0 .
#
# with watchzit-server_<VERSION>_amd64.deb in this folder. The image holds only
# the server (a static program), CA certificates and time zones - no shell
# or system tools - and runs as the unprivileged user 10001 (any other user
# works too, e.g. 568 on TrueNAS, when the data volume belongs to it).
#
# The program carries two permitted file capabilities, raised by itself at
# start: NET_RAW (ping and the network path) and NET_BIND_SERVICE (syslog on
# 514 and traps on 162). Without the effective bit, so the image also starts
# where a container gets fewer capabilities; then only what it was given
# works. The base images are pinned by digest; Dependabot proposes new ones.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS package
ARG VERSION
COPY watchzit-server_${VERSION}_amd64.deb /tmp/server.deb
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && dpkg-deb -x /tmp/server.deb /pkg \
 && setcap cap_net_raw,cap_net_bind_service=p /pkg/usr/bin/watchzit-server \
 && install -d -m 0700 -o 10001 -g 10001 /pkg/var/lib/watchzit

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
ARG VERSION
LABEL org.opencontainers.image.title="WatchZit" \
      org.opencontainers.image.description="WatchZit server: self-hosted network and device monitoring with live network maps, alerts and graphs" \
      org.opencontainers.image.source="https://github.com/Max-Zit/watchzit" \
      org.opencontainers.image.vendor="MaxZit" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=package /pkg/usr/bin/watchzit-server /usr/bin/watchzit-server
COPY --from=package /pkg/usr/share/watchzit/downloads /usr/share/watchzit/downloads
COPY --from=package /pkg/usr/share/doc/watchzit-server /usr/share/doc/watchzit-server
COPY SOURCE-CODE.txt /usr/share/doc/watchzit-server/SOURCE-CODE.txt
COPY --from=package --chown=10001:10001 /pkg/var/lib/watchzit /var/lib/watchzit
ENV WATCHZIT_CONTAINER=docker \
    WATCHZIT_DATA=/var/lib/watchzit \
    HOME=/var/lib/watchzit
USER 10001:10001
WORKDIR /var/lib/watchzit
VOLUME /var/lib/watchzit
# 8443: the console (web interface and API); 8444: the agent endpoint.
# UDP 514 syslog, 162 SNMP traps, 2055 NetFlow/IPFIX, 6343 sFlow (each only
# when switched on in the console).
EXPOSE 8443 8444 514/udp 162/udp 2055/udp 6343/udp
HEALTHCHECK --interval=30s --timeout=10s --start-period=90s \
  CMD ["/usr/bin/watchzit-server", "-healthcheck"]
ENTRYPOINT ["/usr/bin/watchzit-server"]
