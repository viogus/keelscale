#!/bin/sh
# Remote rollback helper streamed by onboard-node.sh before any target mutation.
# Restores the pre-onboard keelscaled files/package/service state recorded in
# /var/run/keelscale-onboard.backup and the marker at
# /var/run/keelscale-onboard.rollback (when activation reached that point).
set -u

BK=/var/run/keelscale-onboard.backup
RB=/var/run/keelscale-onboard.rollback
SELF=/var/run/keelscale-onboard.restore.sh

if [ ! -d "$BK" ] || [ -L "$BK" ]; then
    exit 0
fi

BRANCH=""
INIT_KIND=""
TS_WAS_RUNNING=0
TS_WAS_ENABLED=0
TS_SVC=""
TS_EN_SVC=""
if [ -f "$RB" ] && [ ! -L "$RB" ]; then
    while IFS='=' read -r k v; do
        case "$k" in
            BRANCH) BRANCH="$v" ;;
            INIT_KIND) INIT_KIND="$v" ;;
            TS_WAS_RUNNING) TS_WAS_RUNNING="$v" ;;
            TS_WAS_ENABLED) TS_WAS_ENABLED="$v" ;;
            TS_SVC) TS_SVC="$v" ;;
            TS_EN_SVC) TS_EN_SVC="$v" ;;
        esac
    done < "$RB"
fi
if [ -z "$BRANCH" ]; then
    if [ -f "$BK/apk.present" ] || [ -f "$BK/apk.absent" ]; then
        BRANCH=apk
    fi
fi
if [ -z "$BRANCH" ]; then
    echo "ONBOARD_ROLLBACK_MARKER_MISSING: preserving $BK for manual recovery" >&2
    exit 1
fi

rc=0
incomplete=0
stop_failed=0

keelscaled_running() {
    if pgrep -u 0 -x keelscaled >/dev/null 2>&1; then
        return 0
    fi
    if [ -d /proc ]; then
        for p in $(pidof keelscaled 2>/dev/null || true); do
            [ -r "/proc/$p/status" ] || continue
            uid=""
            while read -r k v _rest; do
                if [ "$k" = "Uid:" ]; then uid="$v"; break; fi
            done < "/proc/$p/status" 2>/dev/null || true
            if [ "$uid" = "0" ]; then return 0; fi
        done
        return 1
    fi
    ps -ax -o pid=,user=,comm= 2>/dev/null | awk '$2=="root" && $3=="keelscaled"{found=1} END{exit found?0:1}'
}

# Always stop/remove any newly activated keelscaled service before restoring.
case "$INIT_KIND" in
    systemd)
        if [ -f /etc/systemd/system/keelscaled.service ]; then
            systemctl stop keelscaled.service 2>/dev/null || stop_failed=1
            systemctl disable keelscaled.service 2>/dev/null || rc=1
        fi
        ;;
    freebsd-rc)
        if { [ -x /usr/local/etc/rc.d/keelscaled ] || [ -x /etc/rc.d/keelscaled ]; } && \
           keelscaled_running; then
            service keelscaled onestop 2>/dev/null || stop_failed=1
        fi
        if command -v sysrc >/dev/null 2>&1; then
            if [ -f /conf/config.xml ] && [ -d /usr/local/etc/rc.syshook.d/start ]; then
                if [ -f /usr/local/etc/rc.conf.d/keelscaled ] && [ ! -L /usr/local/etc/rc.conf.d/keelscaled ]; then
                    sysrc -f /usr/local/etc/rc.conf.d/keelscaled keelscaled_enable="NO" >/dev/null 2>&1 || true
                fi
                rm -f /usr/local/etc/rc.syshook.d/start/90-keelscale 2>/dev/null || true
            else
                sysrc keelscaled_enable="NO" >/dev/null 2>&1 || true
            fi
        fi
        ;;
    openrc)
        if [ -x /etc/init.d/keelscaled ] && keelscaled_running; then
            rc-service keelscaled stop 2>/dev/null || stop_failed=1
        fi
        rc-update del keelscaled default 2>/dev/null || true
        ;;
    *)
        if [ -x /etc/init.d/keelscaled ] && keelscaled_running; then
            /etc/init.d/keelscaled stop 2>/dev/null || stop_failed=1
        fi
        if [ -x /etc/init.d/keelscaled ]; then
            /etc/init.d/keelscaled disable 2>/dev/null || true
        fi
        if [ -x /etc/init.d/keelscale ]; then
            /etc/init.d/keelscale stop 2>/dev/null || true
            /etc/init.d/keelscale disable 2>/dev/null || true
        fi
        ;;
esac

if [ "$stop_failed" = "1" ] || keelscaled_running; then
    echo "ONBOARD_ROLLBACK_ABORTED: keelscaled could not be stopped; refusing to overwrite files" >&2
    exit 1
fi

if [ "$BRANCH" = "apk" ]; then
    if [ -f "$BK/apk.absent" ] && [ ! -L "$BK/apk.absent" ]; then
        if apk info -e keelscale >/dev/null 2>&1; then
            apk del --no-network --no-scripts keelscale >/dev/null 2>&1 || rc=1
        fi
        if apk info -e keelscale >/dev/null 2>&1; then
            echo "ONBOARD_APK_DEL_FAILED" >&2
            rc=1
        fi
    elif [ -f "$BK/apk.present" ] && [ ! -L "$BK/apk.present" ]; then
        echo "ONBOARD_APK_DB_INCOMPLETE: previous keelscale package version cannot be reinstalled offline" >&2
        incomplete=1
    else
        rc=1
    fi
fi

restore_one() {
    name=$1
    dst=$2
    mode=$3
    src="$BK/$name"
    absent="$BK/$name.absent"
    if [ -f "$src" ] && [ ! -L "$src" ]; then
        dir=$(dirname "$dst")
        mkdir -p "$dir" 2>/dev/null || { rc=1; return; }
        if [ -L "$dst" ] || [ -d "$dst" ]; then rc=1; return; fi
        tmp=$(mktemp "$dir/.keelscale-rb.XXXXXX" 2>/dev/null || true)
        if [ -n "$tmp" ] && cp -fp "$src" "$tmp" && chmod "$mode" "$tmp" && mv -f "$tmp" "$dst" && cmp -s "$src" "$dst"; then
            :
        else
            [ -z "$tmp" ] || rm -f "$tmp"
            rc=1
        fi
    elif [ -f "$absent" ] && [ ! -L "$absent" ]; then
        rm -f "$dst" 2>/dev/null || rc=1
        if [ -e "$dst" ] || [ -L "$dst" ]; then rc=1; fi
    else
        rc=1
    fi
}

case "$INIT_KIND" in
    systemd)
        init_dst=/etc/systemd/system/keelscaled.service
        init_mode=0644
        ;;
    freebsd-rc)
        init_dst=/usr/local/etc/rc.d/keelscaled
        init_mode=0755
        ;;
    *)
        init_dst=/etc/init.d/keelscaled
        init_mode=0755
        ;;
esac
restore_one keelscaled /usr/local/bin/keelscaled 0755
restore_one init "$init_dst" "$init_mode"
restore_one switch /usr/local/sbin/keelscale-switch.sh 0755
if { [ -f "$BK/syshook" ] && [ ! -L "$BK/syshook" ]; } || { [ -f "$BK/syshook.absent" ] && [ ! -L "$BK/syshook.absent" ]; }; then
    restore_one syshook /usr/local/etc/rc.syshook.d/start/90-keelscale 0755
fi

if [ -f "$BK/keelscaled" ] && [ ! -L "$BK/keelscaled" ]; then
    ln -sf keelscaled /usr/local/bin/keel 2>/dev/null || rc=1
    if [ ! -e /usr/bin/keel ] && [ ! -L /usr/bin/keel ]; then
        mkdir -p /usr/bin 2>/dev/null || true
        ln -s ../local/bin/keelscaled /usr/bin/keel 2>/dev/null || rc=1
    fi
else
    rm -f /usr/local/bin/keel /usr/bin/keel 2>/dev/null || rc=1
fi

SVC_EN=$(cat "$BK/svc.enabled" 2>/dev/null || echo 0)
SVC_RUN=$(cat "$BK/svc.running" 2>/dev/null || echo 0)

if [ "$rc" = "0" ]; then
    case "$INIT_KIND" in
        systemd)
            systemctl daemon-reload >/dev/null 2>&1 || rc=1
            if [ "$SVC_EN" = "1" ] && [ -f /etc/systemd/system/keelscaled.service ]; then
                systemctl enable keelscaled.service >/dev/null 2>&1 || rc=1
            elif [ -f /etc/systemd/system/keelscaled.service ]; then
                systemctl disable keelscaled.service >/dev/null 2>&1 || true
            fi
            if [ "$SVC_RUN" = "1" ] && [ -x /usr/local/bin/keelscaled ]; then
                systemctl restart keelscaled.service >/dev/null 2>&1 || rc=1
            fi
            ;;
        freebsd-rc)
            if [ "$SVC_EN" = "1" ] && { [ -x /usr/local/etc/rc.d/keelscaled ] || [ -x /etc/rc.d/keelscaled ]; }; then
                if command -v sysrc >/dev/null 2>&1; then
                    if [ -f /conf/config.xml ] && [ -d /usr/local/etc/rc.syshook.d/start ]; then
                        sysrc -f /usr/local/etc/rc.conf.d/keelscaled keelscaled_enable="YES" >/dev/null 2>&1 || rc=1
                    else
                        sysrc keelscaled_enable="YES" >/dev/null 2>&1 || rc=1
                    fi
                fi
            fi
            if [ "$SVC_RUN" = "1" ] && { [ -x /usr/local/etc/rc.d/keelscaled ] || [ -x /etc/rc.d/keelscaled ]; }; then
                if [ -x /usr/local/etc/rc.d/keelscaled ]; then
                    if [ "$SVC_EN" = "1" ]; then /usr/local/etc/rc.d/keelscaled restart >/dev/null 2>&1 || rc=1; else /usr/local/etc/rc.d/keelscaled onestart >/dev/null 2>&1 || rc=1; fi
                elif [ "$SVC_EN" = "1" ]; then
                    /etc/rc.d/keelscaled restart >/dev/null 2>&1 || rc=1
                else
                    /etc/rc.d/keelscaled onestart >/dev/null 2>&1 || rc=1
                fi
            fi
            ;;
        openrc)
            if [ "$SVC_EN" = "1" ] && [ -x /etc/init.d/keelscaled ]; then
                rc-update add keelscaled default >/dev/null 2>&1 || rc=1
            elif [ -x /etc/init.d/keelscaled ]; then
                rc-update del keelscaled default >/dev/null 2>&1 || true
            fi
            if [ "$SVC_RUN" = "1" ] && [ -x /etc/init.d/keelscaled ]; then
                rc-service keelscaled start >/dev/null 2>&1 || rc=1
            fi
            ;;
        *)
            if [ "$SVC_EN" = "1" ] && [ -x /etc/init.d/keelscaled ]; then
                /etc/init.d/keelscaled enable >/dev/null 2>&1 || rc=1
            elif [ -x /etc/init.d/keelscaled ]; then
                /etc/init.d/keelscaled disable >/dev/null 2>&1 || true
            fi
            if [ "$SVC_RUN" = "1" ] && [ -x /etc/init.d/keelscaled ]; then
                /etc/init.d/keelscaled start >/dev/null 2>&1 || rc=1
            fi
            ;;
    esac
    if [ "$SVC_RUN" = "0" ] && keelscaled_running; then
        echo "ONBOARD_KEELSCALED_STILL_RUNNING" >&2
        rc=1
    fi
    if [ "$SVC_RUN" = "1" ] && ! keelscaled_running; then
        echo "ONBOARD_KEELSCALED_NOT_RESTARTED" >&2
        rc=1
    fi
fi

if [ -f "$RB" ] && [ ! -L "$RB" ]; then
  if keelscaled_running; then
    echo "ONBOARD_TAILSCALE_RESTORE_SKIPPED: keelscaled still running; not starting tailscale" >&2
  else
    case "$BRANCH" in
        apk)
            if [ -x /etc/init.d/tailscale ]; then
                if [ "$TS_WAS_ENABLED" = "1" ]; then /etc/init.d/tailscale enable >/dev/null 2>&1 || rc=1; fi
                if [ "$TS_WAS_RUNNING" = "1" ]; then /etc/init.d/tailscale start >/dev/null 2>&1 || rc=1; fi
            fi
            ;;
        bin)
            case "$INIT_KIND" in
                systemd)
                    if [ "$TS_WAS_ENABLED" = "1" ]; then systemctl enable tailscaled.service >/dev/null 2>&1 || rc=1; fi
                    if [ "$TS_WAS_RUNNING" = "1" ]; then systemctl start tailscaled.service >/dev/null 2>&1 || rc=1; fi
                    ;;
                freebsd-rc)
                    if command -v sysrc >/dev/null 2>&1; then
                        if [ "$TS_WAS_ENABLED" = "1" ]; then
                            if [ -f /conf/config.xml ] && [ -d /usr/local/etc/rc.syshook.d/start ]; then
                                sysrc -f /usr/local/etc/rc.conf.d/tailscaled tailscaled_enable="YES" >/dev/null 2>&1 || rc=1
                            else
                                sysrc tailscaled_enable="YES" >/dev/null 2>&1 || rc=1
                            fi
                        fi
                    fi
                    if [ "$TS_WAS_RUNNING" = "1" ]; then
                        if [ "$TS_WAS_ENABLED" = "1" ]; then
                            /usr/local/etc/rc.d/tailscaled restart 2>/dev/null || rc=1
                        else
                            /usr/local/etc/rc.d/tailscaled onerestart 2>/dev/null || /usr/local/etc/rc.d/tailscaled onestart 2>/dev/null || rc=1
                        fi
                    fi
                    ;;
                *)
                    if [ "$TS_WAS_ENABLED" = "1" ] && [ -n "$TS_EN_SVC" ]; then rc-update add "$TS_EN_SVC" default >/dev/null 2>&1 || rc=1; fi
                    if [ "$TS_WAS_RUNNING" = "1" ] && [ -n "$TS_SVC" ]; then rc-service "$TS_SVC" start >/dev/null 2>&1 || rc=1; fi
                    ;;
            esac
            ;;
        *)
            rc=1
            ;;
    esac
  fi
fi

if [ "$rc" = "0" ] && [ "$incomplete" = "0" ]; then
    if [ -d "$BK" ] && [ ! -L "$BK" ]; then rm -rf "$BK" || rc=1; fi
    rm -f "$RB" "$SELF" 2>/dev/null || true
    exit "$rc"
fi
echo "ONBOARD_ROLLBACK_INCOMPLETE" >&2
exit 1
