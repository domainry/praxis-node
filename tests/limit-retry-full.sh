#!/bin/sh
# Run the unprivileged Node test in a temporary, private 16 MiB Linux mount.
set -eu
test "$(id -u)" != 0
bin=$(realpath "${1:?Pass the Linux praxis-node test executable}")
test -x "$bin"
"$bin" --list | grep -Fxq 'state::tests::limit_journal_survives_process_exit_and_commit_before_unlink: test'
dir=$(mktemp -d)
trap 'rmdir "$dir"' EXIT
sudo -n unshare --mount --propagation private sh -ec '
    mount -t tmpfs -o "size=16M,mode=0700,uid=$1,gid=$2,nosuid,nodev,noexec" tmpfs "$3"
    export TMPDIR="$3" PRAXIS_TEST_LIMIT_TMPFS=yes
    umask 077
    exec setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs "$4" --exact state::tests::limit_journal_survives_process_exit_and_commit_before_unlink
' sh "$(id -u)" "$(id -g)" "$dir" "$bin"
