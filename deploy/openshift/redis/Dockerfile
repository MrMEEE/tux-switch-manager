FROM registry.access.redhat.com/ubi10/ubi:latest
RUN dnf -y --setopt=install_weak_deps=False install valkey && dnf clean all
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
