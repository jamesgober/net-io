#!/usr/bin/env bash
# The G-11 cheap test on one Linux machine: every target forwards to the same
# nginx origin and meets the same closed-loop load from wrk, interleaved, each
# count and target once per repeat. Prints Markdown.
#
#   bash bench/g11/run.sh [seconds] [repeats] [connection counts...]
#
# Targets:
#   direct      wrk straight to the origin (a floor: no proxy at all)
#   nginx       nginx, 4 workers
#   cross       the prototype, 4 workers; upstreams on the least-loaded worker
#   own         the prototype, 4 workers; upstreams on the client's worker
#   reuseport   the prototype as 4 processes of 1 worker behind SO_REUSEPORT
#   serve-net   serve-net answering a fixed page itself (a floor: no upstream)
#
# With G11_SET=sum instead (the sum of the layers):
#   nginx       nginx, 4 workers, setting the six fields proxy-net's rewrite writes
#   own         as above
#   sum         own with http-net parsing both sides and proxy-net's route,
#               pick, and request and response rewrites
#   lean        sum with no allocation per request (see src/sum.rs)
#   *-chunked   the same proxies, with the origin's answer chunked
#   *-16k, *-64k  nginx, own, sum, lean with a 16 KiB or 64 KiB answer (a file)
# and after the rows: allocations per request (perf uprobes on libc's
# malloc, calloc and realloc) and a profile by function of sum and lean.
#
# Beside each row: context switches and system calls per request of the
# target's own processes, counted over the measured run. System calls come
# from `perf stat` when it works here; a separate `strace -c` pass at the
# end names them, with the calls that failed (EAGAIN).
set -uo pipefail
cd "$(dirname "$0")" || exit 2
SECS="${1:-10}"
REPEATS="${2:-3}"
shift 2 || true
COUNTS=("${@:-16 64 256}")
read -r -a COUNTS <<< "${COUNTS[*]}"
BIN="$PWD/target/release/g11-bench"
[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 2; }
command -v wrk >/dev/null || { echo "wrk is missing"; exit 2; }
command -v nginx >/dev/null || { echo "nginx is missing"; exit 2; }

ALL=()
cleanup() {
  for p in "${ALL[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
}
trap cleanup EXIT

wait_port() { # port: true once something accepts on it, within 20 s
  for _ in $(seq 1 200); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

mkdir -p /tmp/g11/origin /tmp/g11/proxy /tmp/g11/logs /tmp/g11/www
# The large answers the origin serves (origin.conf).
head -c 16384 /dev/zero | tr '\0' 'a' > /tmp/g11/www/16k
head -c 65536 /dev/zero | tr '\0' 'a' > /tmp/g11/www/64k
nginx -p /tmp/g11/origin -e /tmp/g11/origin/error.log -c "$PWD/origin.conf" & ALL+=($!)
wait_port 9000 || { echo "the origin did not start"; exit 2; }

SET="${G11_SET:-plain}"
declare -A PORT PIDS URLPATH
PORT[direct]=9000
PIDS[direct]=""

NGINX_CONF=nginx.conf
[ "$SET" = sum ] && NGINX_CONF=nginx-sum.conf
nginx -p /tmp/g11/proxy -e /tmp/g11/proxy/error.log -c "$PWD/$NGINX_CONF" & NGINX=$!
ALL+=("$NGINX")
PORT[nginx]=8081

if [ "$SET" = sum ]; then
"$BIN" proxy 127.0.0.1:8091 127.0.0.1:9000 4 own > /tmp/g11/logs/own.0 2>&1 & PIDS[own]=$!
ALL+=("${PIDS[own]}")
PORT[own]=8091
"$BIN" sum 127.0.0.1:8094 127.0.0.1:9000 4 > /tmp/g11/logs/sum.0 2>&1 & PIDS[sum]=$!
ALL+=("${PIDS[sum]}")
PORT[sum]=8094
"$BIN" lean 127.0.0.1:8095 127.0.0.1:9000 4 > /tmp/g11/logs/lean.0 2>&1 & PIDS[lean]=$!
ALL+=("${PIDS[lean]}")
PORT[lean]=8095
PORT[nginx-chunked]=8081
PORT[sum-chunked]=8094
PORT[lean-chunked]=8095
PIDS[sum-chunked]="${PIDS[sum]}"
PIDS[lean-chunked]="${PIDS[lean]}"
URLPATH[nginx-chunked]=/chunked
URLPATH[sum-chunked]=/chunked
URLPATH[lean-chunked]=/chunked
for size in 16k 64k; do
  for t in nginx own sum lean; do
    PORT[$t-$size]="${PORT[$t]}"
    URLPATH[$t-$size]="/$size"
  done
  PIDS[own-$size]="${PIDS[own]}"
  PIDS[sum-$size]="${PIDS[sum]}"
  PIDS[lean-$size]="${PIDS[lean]}"
done
STARTED=(nginx own sum lean)
LATER=(nginx-chunked sum-chunked lean-chunked nginx-16k own-16k sum-16k lean-16k nginx-64k own-64k sum-64k lean-64k)
else
"$BIN" proxy 127.0.0.1:8090 127.0.0.1:9000 4 cross > /tmp/g11/logs/cross.0 2>&1 & PIDS[cross]=$!
ALL+=("${PIDS[cross]}")
PORT[cross]=8090
"$BIN" proxy 127.0.0.1:8091 127.0.0.1:9000 4 own > /tmp/g11/logs/own.0 2>&1 & PIDS[own]=$!
ALL+=("${PIDS[own]}")
PORT[own]=8091
PIDS[reuseport]=""
for i in 0 1 2 3; do
  "$BIN" proxy 127.0.0.1:8092 127.0.0.1:9000 1 own reuse-port > "/tmp/g11/logs/reuseport.$i" 2>&1 &
  PIDS[reuseport]="${PIDS[reuseport]} $!"
  ALL+=($!)
done
PORT[reuseport]=8092
"$BIN" serve-net 127.0.0.1:8093 4 > /tmp/g11/logs/serve-net.0 2>&1 & PIDS[serve-net]=$!
ALL+=("${PIDS[serve-net]}")
PORT[serve-net]=8093
STARTED=(nginx cross own reuseport serve-net)
LATER=()
fi

TARGETS=(direct)
for t in "${STARTED[@]}"; do
  if wait_port "${PORT[$t]}"; then TARGETS+=("$t"); else echo "$t did not start"; fi
done
for t in "${LATER[@]}"; do
  if wait_port "${PORT[$t]}"; then TARGETS+=("$t"); fi
done
sleep 1
PIDS[nginx]="$NGINX $(pgrep -P "$NGINX" | tr '\n' ' ')"
PIDS[nginx-chunked]="${PIDS[nginx]}"
PIDS[nginx-16k]="${PIDS[nginx]}"
PIDS[nginx-64k]="${PIDS[nginx]}"
if [ "$SET" = sum ]; then
  echo "The origin's two answers, through nginx:"
  for p in / /chunked; do
    printf '%s: ' "$p"
    curl -s --max-time 3 -D - -o /dev/null "http://127.0.0.1:8081$p" | grep -i -E '^(content-length|transfer-encoding)' | tr -d '\r' | tr '\n' ' '
    echo
  done
  for port in 8094 8095; do
  echo "And through :$port:"
  for p in / /chunked; do
    printf '%s: ' "$p"
    curl -s --max-time 3 -D - -o /dev/null "http://127.0.0.1:$port$p" | tr -d '\r' | grep -v '^$' | tr '\n' '|'
    printf ' body "%s"' "$(curl -s --max-time 3 "http://127.0.0.1:$port$p")"
    echo
  done
  done
  echo
fi
PIDS[direct]="$(pgrep -f 'nginx.*origin.conf' | tr '\n' ' ')"

switches() { # pids: context switches of every thread, summed
  local sum=0 f
  for p in "$@"; do
    for f in /proc/"$p"/task/*/status; do
      [ -r "$f" ] || continue
      sum=$((sum + $(awk '/ctxt_switches/ {s += $2} END {print s + 0}' "$f")))
    done
  done
  echo "$sum"
}

PERF=""
if sudo -n perf stat -e raw_syscalls:sys_enter -x, -o /dev/null -- true 2>/dev/null; then
  PERF=yes
fi

accepted() { # target: connections accepted per process, from each log's last line
  local f out=""
  for f in /tmp/g11/logs/"$1".*; do
    [ -e "$f" ] || continue # nginx and the variants of a target write no log of their own
    out="$out $(grep -o 'accepted [0-9]*' "$f" | tail -1 | cut -d' ' -f2)"
  done
  echo "$out"
}

echo "Linux, $(nproc) CPUs, $(uname -r); ${SECS} s per row after a 2 s warm-up, ${REPEATS} repeats, interleaved."
echo "wrk 2 threads; origin nginx 2 workers; wrk, the target, and the origin share the machine."
echo "perf: ${PERF:-not available (no system call totals)}"
echo
echo "| repeat | conns | target | requests/s | % of nginx | p50 | p99 | errors | ctx switches / req | syscalls / req | accepted per process |"
echo "|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---|"
for r in $(seq 1 "$REPEATS"); do
  for c in "${COUNTS[@]}"; do
    declare -A RPS=()
    for t in "${TARGETS[@]}"; do
      port="${PORT[$t]}"
      # shellcheck disable=SC2086
      pids=(${PIDS[$t]})
      url="http://127.0.0.1:$port${URLPATH[$t]:-/}"
      wrk -t2 -c"$c" -d2s "$url" > /dev/null 2>&1
      before_acc="$(accepted "$t")"
      before=$(switches "${pids[@]}")
      perf_out=/tmp/g11/perf.txt
      rm -f "$perf_out"
      load=(wrk -t2 -c"$c" -d"${SECS}s" --latency "$url")
      if [ -n "$PERF" ] && [ "${#pids[@]}" -gt 0 ]; then
        # Counts the target's processes for exactly as long as wrk runs.
        out=$(sudo -n perf stat -e raw_syscalls:sys_enter -x, -o "$perf_out" \
          -p "$(echo "${pids[@]}" | tr ' ' ',')" -- "${load[@]}" 2>&1)
      else
        out=$("${load[@]}" 2>&1)
      fi
      after=$(switches "${pids[@]}")
      sleep 1.1
      after_acc="$(accepted "$t")"
      rps=$(echo "$out" | awk '/Requests\/sec/ {print $2}')
      total=$(echo "$out" | awk '/requests in/ {print $1}')
      p50=$(echo "$out" | awk '$1 == "50%" {print $2}')
      p99=$(echo "$out" | awk '$1 == "99%" {print $2}')
      errs=$(echo "$out" | awk '/Socket errors|Non-2xx/ {for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+,?$/) {gsub(",", "", $i); s += $i}} END {print s + 0}')
      RPS[$t]="${rps:-0}"
      sw="-"
      if [ "${#pids[@]}" -gt 0 ] && [ -n "$total" ] && [ "$total" -gt 0 ]; then
        sw=$(awk -v a="$after" -v b="$before" -v n="$total" 'BEGIN {printf "%.2f", (a - b) / n}')
      fi
      sc="-"
      if [ -s "$perf_out" ] && [ -n "$total" ] && [ "$total" -gt 0 ]; then
        calls=$(awk -F, '/raw_syscalls/ {print $1}' "$perf_out")
        [ -n "$calls" ] && sc=$(awk -v s="$calls" -v n="$total" 'BEGIN {printf "%.2f", s / n}')
      fi
      spread="-"
      if [ "$t" = reuseport ] || [ "$t" = cross ] || [ "$t" = own ] || [ "$t" = sum ] || [ "$t" = lean ]; then
        read -r -a b <<< "$before_acc"
        read -r -a a <<< "$after_acc"
        spread=""
        for i in "${!a[@]}"; do spread="$spread $(( ${a[$i]:-0} - ${b[$i]:-0} ))"; done
      fi
      pct="-"
      ref=nginx
      case "$t" in *-chunked) ref=nginx-chunked ;; *-16k) ref=nginx-16k ;; *-64k) ref=nginx-64k ;; esac
      if [ -n "${RPS[$ref]:-}" ] && [ "$t" != "$ref" ]; then
        pct=$(awk -v x="${rps:-0}" -v n="${RPS[$ref]}" 'BEGIN {if (n > 0) printf "%.0f%%", 100 * x / n}')
      fi
      echo "| $r | $c | $t | ${rps:-0} | $pct | ${p50:--} | ${p99:--} | $errs | $sw | $sc | ${spread# } |"
    done
  done
done

echo
echo "The direct row's counts are the origin's own processes; every other row counts the target only, not the origin or wrk."
echo
echo "## System calls by name (strace -c, 64 connections, 5 s; strace slows the target, so read these per request, not as speed)"
for t in "${TARGETS[@]}"; do
  [ "$t" = direct ] && continue
  case "$t" in *-chunked | *-16k | *-64k) continue ;; esac
  # shellcheck disable=SC2086
  pids=(${PIDS[$t]})
  args=()
  for p in "${pids[@]}"; do args+=(-p "$p"); done
  sudo -n strace -c -f -o "/tmp/g11/strace.$t" "${args[@]}" 2>/dev/null & ST=$!
  sleep 1
  out=$(wrk -t2 -c64 -d5s "http://127.0.0.1:${PORT[$t]}/" 2>&1)
  sudo -n kill -INT "$ST" 2>/dev/null
  sleep 1
  # strace runs as root: its pid is sudo's child.
  sudo -n pkill -INT -f "strace -c -f -o /tmp/g11/strace.$t" 2>/dev/null
  wait "$ST" 2>/dev/null
  total=$(echo "$out" | awk '/requests in/ {print $1}')
  echo
  echo "### $t: ${total:-0} requests"
  echo
  echo "| system call | calls / request | failed / request |"
  echo "|---|---:|---:|"
  if [ -s "/tmp/g11/strace.$t" ] && [ -n "$total" ] && [ "$total" -gt 0 ]; then
    awk -v n="$total" '
      $1 ~ /^[0-9.]+$/ && NF >= 5 {
        name = $NF; calls = $4; errs = (NF == 6) ? $5 : 0
        if (name == "total") next
        printf "| %s | %.3f | %.3f |\n", name, calls / n, errs / n
      }' "/tmp/g11/strace.$t" | sort -t'|' -k3 -rn | head -12
  else
    echo "| (strace gave nothing) | - | - |"
  fi
done

if [ "$SET" = sum ]; then
  echo
  echo "## Allocations per request (perf uprobes on libc malloc, calloc, realloc; 64 connections, 5 s; the probes slow the target, so read these per request, not as speed)"
  echo
  LIBC=$(ldd "$BIN" | awk '/libc\.so\.6/ {print $3}')
  sudo -n perf probe -q -x "$LIBC" --add malloc --add calloc --add realloc 2>/dev/null
  EVENTS=$(sudo -n perf probe -l 2>/dev/null | awk '{print $1}' | grep -E ':(malloc|calloc|realloc)$' | paste -sd, -)
  if [ -z "$EVENTS" ]; then
    echo "(uprobes not available here)"
  else
    echo "| target | requests | malloc / req | calloc / req | realloc / req | all / req |"
    echo "|---|---:|---:|---:|---:|---:|"
    for t in nginx own sum lean; do
      # shellcheck disable=SC2086
      pids=(${PIDS[$t]})
      plist=$(echo "${pids[@]}" | tr ' ' ',')
      rm -f /tmp/g11/allocs.txt
      out=$(sudo -n perf stat -e "$EVENTS" -x, -o /tmp/g11/allocs.txt -p "$plist" -- \
        wrk -t2 -c64 -d5s "http://127.0.0.1:${PORT[$t]}/" 2>&1)
      total=$(echo "$out" | awk '/requests in/ {print $1}')
      awk -F, -v n="${total:-0}" -v t="$t" '
        $3 ~ /:malloc$/ {m = $1} $3 ~ /:calloc$/ {c = $1} $3 ~ /:realloc$/ {r = $1}
        END {
          if (n > 0) printf "| %s | %d | %.2f | %.2f | %.2f | %.2f |\n", t, n, m / n, c / n, r / n, (m + c + r) / n
          else printf "| %s | 0 | - | - | - | - |\n", t
        }' /tmp/g11/allocs.txt
    done
  fi
  if [ -n "$EVENTS" ]; then
    for t in sum lean; do
      echo
      echo "## Who allocates in $t (perf record on the probes with call stacks, 64 connections, 4 s): the first frame outside the allocator and the standard library"
      echo
      # shellcheck disable=SC2086
      pids=(${PIDS[$t]})
      plist=$(echo "${pids[@]}" | tr ' ' ',')
      sudo -n perf record -q -e "$EVENTS" --call-graph dwarf,16384 -o "/tmp/g11/alloc.$t.data" -p "$plist" -- sleep 4 2>/dev/null &
      REC=$!
      out=$(wrk -t2 -c64 -d5s "http://127.0.0.1:${PORT[$t]}/" 2>&1)
      wait "$REC" 2>/dev/null
      sudo -n perf script -i "/tmp/g11/alloc.$t.data" -F event,ip,sym 2>/dev/null | awk '
        /^[ \t]*$/ { want = 0; next }
        !/^[ \t]+[0-9a-f]+ / { want = 1; samples++; next }
        want {
          sym = $0; sub(/^[ \t]*[0-9a-f]+ /, "", sym); sub(/\+0x[0-9a-f]+$/, "", sym); sub(/ \(.*\)$/, "", sym)
          if (sym ~ /^(malloc|realloc|calloc|_int_|__libc|__rust|__rdl|\[unknown\])/) next
          if (sym ~ /^<?(alloc|core|std)::/ || sym ~ /^<(alloc|core|std)::/) next
          if (sym ~ /^<[a-z_]+::/ && sym !~ /^<(g11_bench|http_net|proxy_net|parse_net|net_io|serve_net)/) next
          count[sym]++; want = 0
        }
        END { for (s in count) printf "%d\t%s\n", count[s], s; printf "%d\t(samples)\n", samples }' \
        | sort -rn | head -20 | awk -F'\t' 'BEGIN { print "| allocations in the sample | first frame outside the allocator |"; print "|---:|---|" } { printf "| %s | `%s` |\n", $1, $2 }'
    done
  fi
  sudo -n perf probe -q --del 'probe_libc:*' 2>/dev/null

  for t in sum lean; do
    echo
    echo "## Profile of $t by function (perf record, 64 connections, 5 s, all of the target's threads)"
    # shellcheck disable=SC2086
    pids=(${PIDS[$t]})
    plist=$(echo "${pids[@]}" | tr ' ' ',')
    sudo -n perf record -q -F 1999 -o "/tmp/g11/perf.$t.data" -p "$plist" -- sleep 5 2>/dev/null &
    REC=$!
    wrk -t2 -c64 -d6s "http://127.0.0.1:${PORT[$t]}/" > /dev/null 2>&1
    wait "$REC" 2>/dev/null
    echo
    echo "By object:"
    echo
    echo '```text'
    sudo -n perf report -i "/tmp/g11/perf.$t.data" --stdio --no-children --sort dso 2>/dev/null \
      | grep -v '^#' | grep -v '^$' | head -8
    echo '```'
    echo
    echo "By function (0.5% and up):"
    echo
    echo '```text'
    sudo -n perf report -i "/tmp/g11/perf.$t.data" --stdio --no-children --sort dso,symbol \
      --percent-limit 0.5 2>/dev/null | grep -v '^#' | grep -v '^$' | head -60
    echo '```'
  done
fi
