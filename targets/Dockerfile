# A disposable "server" for testing the playbooks: Ubuntu 24.04 with systemd and
# sshd, set up like a fresh cloud VM (default `ubuntu` user, passwordless sudo,
# SSH key login). Everything else is the playbooks' job.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    container=docker

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo python3 iproute2 ca-certificates \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Units that need real hardware or a console and only fail inside a container.
RUN systemctl mask \
      systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
      systemd-modules-load.service sys-kernel-config.mount sys-kernel-debug.mount \
      systemd-remount-fs.service getty.target console-getty.service

# The lab is privileged, so it shares the host's kernel settings. Stop systemd
# from touching kernel-wide state: systemd-binfmt clears every binfmt_misc entry
# when the container stops (on WSL that removes the entry that runs .exe files),
# and systemd-sysctl would apply this image's kernel.* settings to the host.
RUN systemctl mask \
      systemd-binfmt.service proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount \
      systemd-sysctl.service

# Cloud-image style default user: key login only, passwordless sudo.
RUN usermod -p '*' ubuntu \
 && echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-cloud-init-users \
 && chmod 0440 /etc/sudoers.d/90-cloud-init-users
COPY --chown=ubuntu:ubuntu --chmod=0600 dev_key.pub /home/ubuntu/.ssh/authorized_keys
RUN chmod 0700 /home/ubuntu/.ssh

STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
