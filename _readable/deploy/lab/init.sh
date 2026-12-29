#!/bin/sh
# RU: Сборка вне трассировки отделяет загрузку модулей Go от соединений стенда.
# EN: Build outside the trace to separate Go module downloads from lab connections.
set -eu
[ "$(uname -s)" = Linux ] || { echo "Linux required" >&2; exit 2; }
cd "$(dirname "$0")/../.."
: "${FURWOLF_IPFS:?Set FURWOLF_IPFS to the absolute path of ipfs 0.43.2}"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
CGO_ENABLED=0 go test -c -o "$dir/lab" ./tests
case "${1:-run}" in
    run) "$dir/lab" -test.v -test.run '^TestKuboLab$' -test.timeout 120s ;;
    trace)
        # RU: Проверяем адреса IPv4 и IPv6 во всех дочерних процессах, включая неудачные попытки.
        # EN: Check IPv4 and IPv6 addresses across all children, including failed attempts.
        strace -f -s 128 -e trace=connect,bind,sendto,sendmsg,sendmmsg -o "$dir/net" \
            "$dir/lab" -test.v -test.run '^TestKuboLab$' -test.timeout 120s
        awk '/sa_family=AF_INET/ {
            count++
            gsub(/sin_addr=inet_addr\("127\.0\.0\.1"\)/, "loopback")
            if (/AF_INET6|sin_addr=/ || !/loopback/) { print; bad=1 }
        } END { print "IP calls:", count+0; exit (bad || !count) }' "$dir/net"
        ;;
    *) echo "usage: sh deploy/lab/init.sh [run|trace]" >&2; exit 2 ;;
esac
