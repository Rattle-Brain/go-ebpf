#!/usr/bin/env bash
# run_bench.sh - compare the cost of seeing TLS plaintext with different tools.
#
#   ./bench/run_bench.sh [scenario...]
#
# Scenarios (default: all that are installed):
#   baseline       no tool at all
#   sslsniff       this project, HTTP decoding at -v 1, written to a file
#   sslsniff-raw   this project, -raw (no HTTP decoding)
#   sslsniff-batch this project, -v 1 with batched ring buffer wake-ups (-batch)
#   tshark         passive capture on lo + live decryption with SSLKEYLOGFILE
#   mitmproxy      mitmdump as an explicit HTTPS proxy (man in the middle)
#   bcc            another uprobe-based sniffer, if BCC_SSLSNIFF=/path/to/it
#
# A Go HTTPS server (crypto/tls, never hooked) answers GET /?n=SIZE. An
# OpenSSL client (bench/client/client.c) sends REQUESTS sequential requests
# over one keep-alive connection, REPS times per response SIZE. For each
# scenario the script records the client's throughput and latency, and the
# tool's start-up time, CPU time, peak memory and how many requests it saw.
#
# It also records the CPU time of the WHOLE machine (from /proc/stat) while
# the clients run. Subtracting the baseline gives the total extra CPU each
# approach costs per request, wherever it is spent: in the client (uprobe
# traps, BPF programs), in the tool's own process, or in the kernel (packet
# copies for tshark, the extra TLS hop for mitmproxy). This is the fairest
# single cost figure, since a tool that works on another core adds little
# latency to the client but still burns CPU.
#
# Tunables: REQUESTS (20000), REPS (5), SIZES ("64 16384"), DELAY (server
# think time per request, e.g. 1ms, to emulate a real backend; default 0).
#
# For the sslsniff scenarios the script also turns on kernel.bpf_stats_enabled
# and records, per BPF program, how many times it ran and its total run time,
# which separates the cost of the BPF code itself from the uprobe mechanism.
# Needs: go, gcc, OpenSSL headers, clang (for go generate), sudo for sslsniff.
# Optional: tshark (wireshark-cli), mitmproxy.
set -euo pipefail
cd "$(dirname "$0")"

REQUESTS=${REQUESTS:-20000}
REPS=${REPS:-5}
SIZES=${SIZES:-"64 16384"}
DELAY=${DELAY:-0s}
PORT=18443
PROXY_PORT=18080
SERVER_CPU=2 # cores the server and the client are pinned to, so that the
CLIENT_CPU=3 # tools run elsewhere and the numbers are less noisy

OUT="results/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT" bin
KEYLOG="$PWD/$OUT/keylog.txt"

log() { printf '\033[1m==> %s\033[0m\n' "$*" >&2; }

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
log "Building server, client and sslsniff"
go build -o bin/server ./server
gcc -O2 -Wall -o bin/client client/client.c -lssl -lcrypto
(cd .. && go generate ./... && go build -ldflags "-s -w" -o bench/bin/sslsniff ./cmd)

if [ $# -gt 0 ]; then
  SCENARIOS="$*"
else
  SCENARIOS="baseline sslsniff sslsniff-raw sslsniff-batch"
  command -v tshark >/dev/null && SCENARIOS+=" tshark"
  command -v mitmdump >/dev/null && SCENARIOS+=" mitmproxy"
  [ -n "${BCC_SSLSNIFF:-}" ] && SCENARIOS+=" bcc"
fi
log "Scenarios: $SCENARIOS"
case " $SCENARIOS " in *" sslsniff"* | *" tshark "* | *" bcc "*) sudo -v ;; esac

{
  echo "date:     $(date -Iseconds)"
  echo "kernel:   $(uname -r)"
  echo "cpu:      $(lscpu | sed -n 's/^Model name: *//p') ($(nproc) threads)"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
  echo "openssl:  $(openssl version)"
  echo "go:       $(go version)"
  command -v tshark >/dev/null && echo "tshark:   $(tshark --version | head -1)"
  command -v mitmdump >/dev/null && echo "mitmdump: $(mitmdump --version 2>/dev/null | head -1)"
  echo "requests=$REQUESTS reps=$REPS sizes=$SIZES delay=$DELAY"
} | tee "$OUT/env.txt" >&2

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
now() { date +%s.%N; }

# pids NAME... : pids of the processes with these exact names.
pids() { for n in "$@"; do pgrep -x "$n" || true; done; }

# sys_busy: busy CPU time of the whole machine so far, in seconds
# (user+nice+system+irq+softirq+steal from the first line of /proc/stat).
sys_busy() {
  awk -v h="$(getconf CLK_TCK)" '/^cpu /{printf "%.2f", ($2+$3+$4+$7+$8+$9)/h; exit}' /proc/stat
}

# cpu_seconds NAME... : user+system time of those processes, children included.
cpu_seconds() {
  local tick total=0 p
  tick=$(getconf CLK_TCK)
  for p in $(pids "$@"); do
    # Fields after the ")" of comm: utime=12 stime=13 cutime=14 cstime=15.
    total=$((total + $(sed 's/.*) //' "/proc/$p/stat" | awk '{print $12+$13+$14+$15}')))
  done
  awk -v t="$total" -v h="$tick" 'BEGIN{printf "%.2f", t/h}'
}

# peak_rss_mb NAME... : sum of VmHWM (peak resident memory) of those processes.
peak_rss_mb() {
  local kb=0 p v
  for p in $(pids "$@"); do
    v=$(awk '/^VmHWM/{print $2}' "/proc/$p/status" 2>/dev/null || echo 0)
    kb=$((kb + ${v:-0}))
  done
  awk -v k="$kb" 'BEGIN{printf "%.1f", k/1024}'
}

wait_for() { # <timeout s> <command...>: poll until the command succeeds
  local deadline
  deadline=$(awk -v n="$(now)" -v t="$1" 'BEGIN{print n+t}')
  shift
  until "$@" 2>/dev/null; do
    if awk -v n="$(now)" -v d="$deadline" 'BEGIN{exit !(n>d)}'; then return 1; fi
    sleep 0.05
  done
}

listening() { ss -ltn | grep -q "127.0.0.1:$1 "; }

run_clients() { # <scenario> [proxy args...]
  local s r
  for s in $SIZES; do
    for r in $(seq "$REPS"); do
      printf '%s %s ' "$1" "$r" >>"$OUT/client.txt"
      env ${CLIENT_ENV:-} taskset -c "$CLIENT_CPU" bin/client 127.0.0.1 "$PORT" "$REQUESTS" "$s" "${@:2}" \
        | tee -a "$OUT/client.txt" >&2
    done
  done
}

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
taskset -c "$SERVER_CPU" bin/server -addr "127.0.0.1:$PORT" -delay "$DELAY" 2>"$OUT/server.err" &
SERVER_PID=$!
TOOL_PID=""
cleanup() {
  [ -n "$TOOL_PID" ] && sudo kill -INT "$TOOL_PID" 2>/dev/null || true
  kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT
wait_for 5 listening "$PORT"

# Warm-up so that the first scenario does not pay for cold caches.
bin/client 127.0.0.1 "$PORT" 2000 64 >/dev/null

echo "scenario rep requests size total_s rps mean_us p50_us p99_us" >"$OUT/client.txt"
echo "scenario startup_s cpu_s peak_rss_mb captured expected sys_cpu_s" >"$OUT/tools.txt"
EXPECTED=$((REQUESTS * REPS * $(wc -w <<<"$SIZES")))

# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------
# Every tool scenario follows the same steps: start the tool, time how long
# it takes to be ready, take its CPU counter, run the clients, wait for it
# to drain, take the CPU counter and peak memory again, stop it, and count
# how many of the requests it reported.
measure() { # <scenario> <proc names> <ready cmd> <stop cmd> <count cmd> [proxy args...]
  local name=$1 procs=$2 ready=$3 stop=$4 count=$5 t0 startup cpu0 cpu1 rss captured
  shift 5
  t0=$(now)
  if ! wait_for 60 eval "$ready"; then
    log "$name did not become ready, see $OUT/$name.err"
    eval "$stop" || true
    return
  fi
  startup=$(awk -v a="$t0" -v b="$(now)" 'BEGIN{printf "%.3f", b-a}')
  sleep 1
  # shellcheck disable=SC2086
  cpu0=$(cpu_seconds $procs)
  sys0=$(sys_busy)
  run_clients "$name" "$@"
  sleep 2 # let the tool drain its backlog; counted in both CPU figures
  sys1=$(sys_busy)
  # shellcheck disable=SC2086
  cpu1=$(cpu_seconds $procs)
  # shellcheck disable=SC2086
  rss=$(peak_rss_mb $procs)
  eval "$stop"
  TOOL_PID=""
  captured=$(eval "$count")
  echo "$name $startup $(awk -v a="$cpu0" -v b="$cpu1" 'BEGIN{printf "%.2f", b-a}') $rss $captured $EXPECTED $(awk -v a="$sys0" -v b="$sys1" 'BEGIN{printf "%.2f", b-a}')" \
    | tee -a "$OUT/tools.txt" >&2
}

stop_root() { # <name>: SIGINT and wait, for tools started with sudo
  sudo pkill -INT -x "$1" || true
  wait_for 30 bash -c "! pgrep -x '$1' >/dev/null" || sudo pkill -KILL -x "$1" || true
}

for sc in $SCENARIOS; do
  log "Scenario: $sc"
  case $sc in
  baseline)
    sys0=$(sys_busy)
    run_clients baseline
    sleep 2 # same idle tail as the tool scenarios
    sys1=$(sys_busy)
    echo "baseline - - - - $EXPECTED $(awk -v a="$sys0" -v b="$sys1" 'BEGIN{printf "%.2f", b-a}')" \
      | tee -a "$OUT/tools.txt" >&2
    ;;

  sslsniff | sslsniff-raw | sslsniff-batch)
    mode="-v 1"
    [ "$sc" = sslsniff-raw ] && mode="-raw"
    [ "$sc" = sslsniff-batch ] && mode="-v 1 -batch 256"
    # bpf_stats makes the kernel time every BPF program run (it adds two clock
    # reads per run, a few tens of ns). bpftool then reports run_cnt and
    # run_time_ns per program; they are dumped right before stopping.
    stats_prev=$(sysctl -n kernel.bpf_stats_enabled)
    sudo sysctl -qw kernel.bpf_stats_enabled=1
    # shellcheck disable=SC2086
    sudo bin/sslsniff -libs openssl -no-color $mode >"$OUT/$sc.out" 2>"$OUT/$sc.err" &
    TOOL_PID=$!
    measure "$sc" sslsniff \
      "grep -q 'tracing TLS plaintext' '$OUT/$sc.err'" \
      "sudo bpftool prog show -j >'$OUT/$sc.progs.json'; stop_root sslsniff" \
      "grep -c 'GET /?n=' '$OUT/$sc.out' || true"
    sudo sysctl -qw kernel.bpf_stats_enabled="$stats_prev"
    grep -h 'dropped' "$OUT/$sc.err" >&2 || true
    ;;

  tshark)
    # Run as root: capturing needs dumpcap, which is usually restricted to the
    # wireshark group. The -d options tell it that this non-standard port
    # carries TLS, and that the decrypted TLS payload is HTTP.
    : >"$KEYLOG"
    sudo tshark -i lo -n -l -f "tcp port $PORT" -o "tls.keylog_file:$KEYLOG" \
      -d "tcp.port==$PORT,tls" -d "tls.port==$PORT,http" \
      -Y http.request -T fields -e http.request.uri >"$OUT/tshark.out" 2>"$OUT/tshark.err" &
    TOOL_PID=$!
    CLIENT_ENV="BENCH_KEYLOG=$KEYLOG" measure tshark "tshark dumpcap" \
      "grep -q 'Capturing on' '$OUT/tshark.err'" \
      "stop_root tshark" \
      "grep -c 'n=' '$OUT/tshark.out' || true"
    grep -h 'dropped' "$OUT/tshark.err" >&2 || true
    ;;

  mitmproxy)
    mitmdump --listen-host 127.0.0.1 --listen-port "$PROXY_PORT" --ssl-insecure \
      --set flow_detail=1 >"$OUT/mitmproxy.out" 2>"$OUT/mitmproxy.err" &
    TOOL_PID=$!
    measure mitmproxy mitmdump \
      "listening $PROXY_PORT" \
      "kill -INT $TOOL_PID; wait $TOOL_PID 2>/dev/null || true" \
      "grep -c 'GET .*n=' '$OUT/mitmproxy.out' || true" \
      127.0.0.1 "$PROXY_PORT"
    ;;

  bcc)
    sudo "$BCC_SSLSNIFF" >"$OUT/bcc.out" 2>"$OUT/bcc.err" &
    TOOL_PID=$!
    name=$(basename "$BCC_SSLSNIFF")
    measure bcc "$name python3 python" \
      "grep -q FUNC '$OUT/bcc.out'" \
      "stop_root '$name'; sudo pkill -INT -f '$BCC_SSLSNIFF' || true" \
      "grep -c 'GET /?n=' '$OUT/bcc.out' || true"
    ;;

  *) log "unknown scenario $sc" ;;
  esac
done

# ---------------------------------------------------------------------------
# Summary: median over the repetitions, overhead against the baseline.
# ---------------------------------------------------------------------------
python3 -I - "$OUT" <<'EOF' | tee "$OUT/summary.txt"
import sys, statistics as st, collections
out = sys.argv[1]
rows = [l.split() for l in open(f"{out}/client.txt").read().splitlines()[1:]]
by = collections.defaultdict(list)
for sc, rep, req, size, tot, rps, mean, p50, p99 in rows:
    by[(sc, int(size))].append((float(rps), float(mean), float(p50), float(p99)))
base = {size: st.median(r[1] for r in v) for (sc, size), v in by.items() if sc == "baseline"}
print(f"{'scenario':14} {'size':>6} {'req/s':>9} {'mean us':>9} {'p50 us':>8} {'p99 us':>9} {'overhead':>9}")
for (sc, size), v in by.items():
    rps, mean, p50, p99 = (st.median(x[i] for x in v) for i in range(4))
    ovh = f"{(mean / base[size] - 1) * 100:+.0f}%" if size in base else "-"
    print(f"{sc:14} {size:>6} {rps:>9.0f} {mean:>9.1f} {p50:>8.1f} {p99:>9.1f} {ovh:>9}")
print()
print(open(f"{out}/tools.txt").read(), end="")

# Whole-machine cost: extra CPU per offered request against the baseline, and
# per request the tool actually reported (a tool that drops data is cheap
# per offered request but not per captured one).
tools = {l.split()[0]: l.split() for l in open(f"{out}/tools.txt").read().splitlines()[1:]}
if "baseline" in tools:
    base_sys = float(tools["baseline"][6])
    print(f"\n{'scenario':14} {'captured':>9} {'extra CPU us/req':>17} {'CPU us/captured':>16}")
    for sc, t in tools.items():
        if sc == "baseline":
            continue
        captured, expected, sys_s = int(t[4]), int(t[5]), float(t[6])
        extra = (sys_s - base_sys) * 1e6
        per_req = extra / expected
        per_cap = extra / captured if captured else float("inf")
        print(f"{sc:14} {captured / expected:>8.1%} {per_req:>17.1f} {per_cap:>16.1f}")

# Per-program BPF cost, from kernel.bpf_stats_enabled.
import glob, json, os
for path in sorted(glob.glob(f"{out}/*.progs.json")):
    sc = os.path.basename(path).removesuffix(".progs.json")
    progs = [p for p in json.load(open(path))
             if p.get("name", "").startswith(("ssl_", "nspr_")) and p.get("run_cnt")]
    if not progs:
        continue
    print(f"\nBPF programs ({sc}):")
    print(f"  {'program':18} {'runs':>10} {'avg ns':>8}")
    for p in sorted(progs, key=lambda p: p["name"]):
        print(f"  {p['name']:18} {p['run_cnt']:>10} {p['run_time_ns'] / p['run_cnt']:>8.0f}")
EOF
log "Results in bench/$OUT"
