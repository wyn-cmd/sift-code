# The image disk_inspect runs by default. Debian ships no Sleuth Kit image, so
# "sift-code disk pull" builds this one: base by digest, packages from a dated
# archive snapshot so the same recipe yields the same tools.
FROM docker.io/library/debian:trixie-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
RUN rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list \
 && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261201T000000Z/ trixie main\n' > /etc/apt/sources.list.d/snapshot.list \
 && apt-get -o Acquire::Check-Valid-Until=false update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sleuthkit=4.12.1+dfsg-3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 tsk
USER tsk
