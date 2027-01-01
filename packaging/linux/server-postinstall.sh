#!/bin/sh
set -e
if ! getent passwd watchzit >/dev/null; then
    useradd --system --home-dir /var/lib/watchzit --shell /usr/sbin/nologin watchzit 2>/dev/null \
      || useradd --system --home-dir /var/lib/watchzit --shell /sbin/nologin watchzit
fi
install -d -m 0700 -o watchzit -g watchzit /var/lib/watchzit
# Inside /var/lib/watchzit everything belongs to the console user, which may
# have put links there: root never writes, copies or changes modes through
# those paths. The directories and the agent installers are made as
# watchzit; chown -h repairs a directory root made once, never a link's
# target.
cd /
for d in downloads helper; do
    runuser -u watchzit -- mkdir -p /var/lib/watchzit/$d || true
    chown -h watchzit:watchzit /var/lib/watchzit/$d 2>/dev/null || true
    runuser -u watchzit -- chmod 0750 /var/lib/watchzit/$d || true
done
install -d -m 0700 -o root -g root /var/cache/watchzit
# The agent installers of this version, offered in the console right away.
if [ -d /usr/share/watchzit/downloads ]; then
    runuser -u watchzit -- sh -c 'cp -f /usr/share/watchzit/downloads/* /var/lib/watchzit/downloads/' 2>/dev/null || true
fi
chown root:watchzit /etc/watchzit/server.env
chmod 640 /etc/watchzit/server.env
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable watchzit-server.service >/dev/null 2>&1 || true
    systemctl enable --now watchzit-helper.path >/dev/null 2>&1 || true
    # An upgrade by hand (dpkg -i, rpm -U) runs the new version right away.
    systemctl try-restart watchzit-server.service >/dev/null 2>&1 || true
fi
if grep -q 'CHANGE_ME' /etc/watchzit/server.env; then
    echo "WatchZit server installed. Set WATCHZIT_DB in /etc/watchzit/server.env,"
    echo "then: systemctl start watchzit-server (or use install.sh, which does all of it)."
fi
# The appliance marker is /etc/watchzit/appliance (root only). Older
# appliances have it in the console's data directory, where the console
# user could have made it too: move it only when the appliance's installer
# left its root-owned first-start files (never installed by this package),
# and drop the old one everywhere.
root_file() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = 0 ]; }
if [ ! -e /etc/watchzit/appliance ] && [ -e /var/lib/watchzit/.appliance ] &&
    root_file /usr/local/sbin/watchzit-firstboot && root_file /etc/systemd/system/watchzit-firstboot.service; then
    install -m 0644 -o root -g root /dev/null /etc/watchzit/appliance
fi
rm -f /var/lib/watchzit/.appliance
# The WatchZit appliance (not other servers): the setup menu on its
# screen, the start-up script and hardened SSH.
if root_file /etc/watchzit/appliance; then
    a=/usr/share/watchzit/appliance
    install -m 0755 $a/watchzit-setup /usr/local/sbin/watchzit-setup
    install -m 0755 $a/watchzit-appliance-boot /usr/local/sbin/watchzit-appliance-boot
    install -m 0644 $a/watchzit-appliance-boot.service /etc/systemd/system/watchzit-appliance-boot.service
    install -m 0644 $a/watchzit-admin-password.service /etc/systemd/system/watchzit-admin-password.service
    install -m 0644 $a/watchzit-admin-password.path /etc/systemd/system/watchzit-admin-password.path
    install -m 0644 $a/watchzit-menu.sh /etc/profile.d/watchzit-menu.sh
    install -m 0440 $a/sudoers-watchzit-setup /etc/sudoers.d/watchzit-setup
    install -m 0644 $a/watchzit-icmp.service /etc/systemd/system/watchzit-icmp.service
    install -m 0644 $a/sysctl-watchzit.conf /etc/sysctl.d/60-watchzit.conf
    install -m 0644 $a/modprobe-watchzit.conf /etc/modprobe.d/60-watchzit.conf
    # PostgreSQL settings are not for everyone to read (Lynis DBS-1828).
    chmod o-rwx /etc/postgresql/*/main/*.conf 2>/dev/null || true
    sysctl -q -p /etc/sysctl.d/60-watchzit.conf 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable watchzit-appliance-boot.service >/dev/null 2>&1 || true
    systemctl enable --now watchzit-icmp.service >/dev/null 2>&1 || true
    # The administrator's first password is random per appliance, and SSH
    # takes a password for it only after it was changed (also on appliances
    # up to 1.10.x whose administrator never signed in: their published
    # first password is replaced right away and shown on the local screen).
    # Only once per appliance (neither marker yet): owed when wzadmin's
    # "last change" is 0 now (never signed in), else over for good, so a
    # later "passwd -e" by the administrator never starts it again. The
    # appliance's installer sets it afterwards on new installations.
    if [ ! -e /etc/watchzit/admin-first-password-pending ] && [ ! -e /etc/watchzit/admin-first-password-done ] &&
        getent passwd wzadmin >/dev/null 2>&1; then
        if [ "$(getent shadow wzadmin | cut -d: -f3)" = "0" ]; then
            install -m 0600 -o root -g root /dev/null /etc/watchzit/admin-first-password-pending || true
        else
            install -m 0600 -o root -g root /dev/null /etc/watchzit/admin-first-password-done || true
        fi
    fi
    systemctl enable watchzit-admin-password.service watchzit-admin-password.path >/dev/null 2>&1 || true
    if [ -d /run/systemd/system ]; then
        # --no-block: the unit is ordered before ssh and reloads it; waiting
        # for it here could deadlock an update the helper started.
        systemctl --no-block restart watchzit-admin-password.service watchzit-admin-password.path >/dev/null 2>&1 || true
    fi
    if [ -d /etc/ssh/sshd_config.d ]; then
        install -m 0644 $a/sshd-watchzit.conf /etc/ssh/sshd_config.d/50-watchzit.conf
        # Inside the installer (no host keys yet) sshd -t fails anyway: take
        # the file out only when it is what makes the check fail.
        if sshd -t 2>/dev/null; then
            systemctl --no-block reload ssh 2>/dev/null || true
        else
            mv /etc/ssh/sshd_config.d/50-watchzit.conf /etc/ssh/50-watchzit.conf.off
            if sshd -t 2>/dev/null; then
                rm -f /etc/ssh/50-watchzit.conf.off
            else
                mv /etc/ssh/50-watchzit.conf.off /etc/ssh/sshd_config.d/50-watchzit.conf
            fi
        fi
    fi
    [ -f /var/lib/watchzit/.appliance-ready ] && /usr/local/sbin/watchzit-appliance-boot issue >/dev/null 2>&1 || true
fi
