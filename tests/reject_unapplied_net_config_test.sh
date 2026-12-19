#!/bin/sh
# Network options that require a network namespace (or the parent-side
# user_net/interface setup phase) must not be silently ignored. Verify nsjail
# rejects them at argument parsing instead of running the sandbox without the
# requested network policy/configuration.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: requires root"
    exit 77
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-net-config.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

NO_NS="--disable_clone_newuser --disable_clone_newns --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup --disable_proc"
NO_NS_AND_NET="$NO_NS --disable_clone_newnet"

# Control: disabled namespaces still allow a simple jail to run.
if ! "$nsjail_bin" -q -Mo $NO_NS_AND_NET -- /bin/true; then
    echo "FAIL: control invocation with disabled namespaces failed" >&2
    exit 1
fi

expect_rejected() {
    name="$1"
    expected="$2"
    shift 2
    log="$T/$name.log"
    if "$nsjail_bin" -q "$@" >"$log" 2>&1; then
        echo "FAIL: $name was silently accepted" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq "$expected" "$log"; then
        echo "FAIL: $name did not report the expected diagnostic" >&2
        cat "$log" >&2
        exit 1
    fi
}

cat > "$T/traffic.cfg" <<'EOF'
mode: ONCE
traffic_rule {
    proto: TCP
    dport: 80
    action: DROP
}
EOF
expect_rejected traffic "traffic_rule requires CLONE_NEWNET" \
    --config "$T/traffic.cfg" $NO_NS_AND_NET -- /bin/true

cat > "$T/iface_own.cfg" <<'EOF'
mode: ONCE
iface_own: "lo"
EOF
expect_rejected iface_own "iface_own requires CLONE_NEWNET" \
    --config "$T/iface_own.cfg" $NO_NS_AND_NET -- /bin/true

cat > "$T/macvlan.cfg" <<'EOF'
mode: ONCE
macvlan_iface: "lo"
EOF
expect_rejected macvlan_iface "macvlan_iface requires CLONE_NEWNET" \
    --config "$T/macvlan.cfg" $NO_NS_AND_NET -- /bin/true

cat > "$T/execve_user_net.cfg" <<'EOF'
mode: EXECVE
user_net {}
EOF
expect_rejected execve_user_net "user_net is not supported in MODE_STANDALONE_EXECVE" \
    --config "$T/execve_user_net.cfg" $NO_NS -- /bin/true

echo "reject_unapplied_net_config_test: PASS"
