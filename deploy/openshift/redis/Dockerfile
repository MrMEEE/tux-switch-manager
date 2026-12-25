FROM registry.access.redhat.com/ubi10/ubi:latest AS build
RUN dnf -y --setopt=install_weak_deps=False install gcc make tar gzip && dnf clean all
RUN curl -fsSL https://codeload.github.com/valkey-io/valkey/tar.gz/refs/tags/8.1.13 -o /tmp/valkey.tar.gz && \
    echo "a7209703940c745f2b687c41d6f0b902e07037da2ba32093e9c5f29fa1fb9ccc  /tmp/valkey.tar.gz" | sha256sum -c - && \
    mkdir /tmp/valkey && tar -xzf /tmp/valkey.tar.gz -C /tmp/valkey --strip-components=1 && \
    make -C /tmp/valkey -j2 MALLOC=libc BUILD_TLS=no

FROM registry.access.redhat.com/ubi10/ubi:latest
COPY --from=build /tmp/valkey/src/valkey-server /usr/local/bin/valkey-server
COPY --from=build /tmp/valkey/src/valkey-cli /usr/local/bin/valkey-cli
COPY --from=build /tmp/valkey/COPYING /usr/share/licenses/valkey/COPYING
LABEL io.openshift.s2i.scripts-url="image:///usr/libexec/s2i"
COPY assemble /usr/libexec/s2i/assemble
COPY entrypoint /usr/libexec/s2i/run
RUN mkdir -p /opt/app-root/src /var/lib/switch-manager-redis && \
    chgrp -R 0 /opt/app-root /var/lib/switch-manager-redis && \
    chmod -R g=u /opt/app-root /var/lib/switch-manager-redis && \
    chmod 755 /usr/libexec/s2i/assemble /usr/libexec/s2i/run
WORKDIR /opt/app-root/src
USER 1001
EXPOSE 6379
CMD ["/usr/libexec/s2i/run"]
