#!/usr/bin/env sh
set -eu
set -f
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

if [ "$(id -u)" -ne 0 ]; then
  echo "praxis-runtime-firewall must run as root" >&2
  exit 1
fi
if [ "$(uname -s)" != Linux ]; then
  echo "praxis-runtime-firewall only supports Linux Docker hosts" >&2
  exit 1
fi

nft_bin=
for candidate in /usr/sbin/nft /usr/bin/nft /sbin/nft; do
  if [ -x "$candidate" ]; then
    nft_bin=$candidate
    break
  fi
done
if [ -z "$nft_bin" ]; then
  echo "nft is required" >&2
  exit 1
fi

sha256_bin=
for candidate in /usr/bin/sha256sum /bin/sha256sum; do
  if [ -x "$candidate" ]; then
    sha256_bin=$candidate
    break
  fi
done
if [ -z "$sha256_bin" ]; then
  echo "sha256sum is required" >&2
  exit 1
fi

stat_bin=
for candidate in /usr/bin/stat /bin/stat; do
  if [ -x "$candidate" ]; then
    stat_bin=$candidate
    break
  fi
done
if [ -z "$stat_bin" ]; then
  echo "stat is required" >&2
  exit 1
fi

runtime_dir=/run/praxis-runtime-firewall
attestation_file=$runtime_dir/attestation.json
counter_state_file=$runtime_dir/denial-counters
umask 022
mkdir -p "$runtime_dir"
if [ -L "$runtime_dir" ] || [ ! -d "$runtime_dir" ]; then
  echo "Runtime firewall path must be a real directory" >&2
  exit 1
fi
if [ "$("$stat_bin" -c '%u:%g' "$runtime_dir")" != "0:0" ]; then
  echo "Runtime firewall directory must be owned by root" >&2
  exit 1
fi
chmod 0755 "$runtime_dir"
rules_file=$(mktemp "$runtime_dir/.rules.XXXXXX")
attestation_tmp=$(mktemp "$runtime_dir/.attestation.XXXXXX")
counter_state_tmp=$(mktemp "$runtime_dir/.denial-counters.XXXXXX")
trap 'rm -f "$rules_file" "$attestation_tmp" "$counter_state_tmp"' EXIT

maximum_counter=9007199254740991
host_input_denied_packets=0
cross_bridge_denied_packets=0
if [ -e "$counter_state_file" ]; then
  if [ -L "$counter_state_file" ] || [ ! -f "$counter_state_file" ]; then
    echo "Runtime firewall denial counter state must be a regular file" >&2
    exit 1
  fi
  if [ "$("$stat_bin" -c '%u:%g' "$counter_state_file")" != "0:0" ]; then
    echo "Runtime firewall denial counter state must be owned by root" >&2
    exit 1
  fi
  if [ "$("$stat_bin" -c '%a:%h' "$counter_state_file")" != "600:1" ]; then
    echo "Runtime firewall denial counter state must be private and have one hard link" >&2
    exit 1
  fi
  counter_values=$(awk '
    NR == 1 && NF == 2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
      print $1, $2
      valid = 1
    }
    END { if (NR != 1 || valid != 1) exit 1 }
  ' "$counter_state_file") || {
    echo "Runtime firewall denial counter state is invalid" >&2
    exit 1
  }
  set -- $counter_values
  host_input_denied_packets=$1
  cross_bridge_denied_packets=$2
fi
if [ "$host_input_denied_packets" -gt "$maximum_counter" ] \
  || [ "$cross_bridge_denied_packets" -gt "$maximum_counter" ]; then
  echo "Runtime firewall denial counter state exceeds its limit" >&2
  exit 1
fi

sum_chain_packets() {
  chain=$1
  chain_rules=$("$nft_bin" list chain inet praxis_runtime "$chain") || {
    echo "Runtime firewall denial counters are unavailable" >&2
    exit 1
  }
  printf '%s\n' "$chain_rules" | awk '
    $1 == "iifname" && length($2) == 17 && $2 ~ /^"prxrt-[0-9a-f]+"$/ {
      for (index = 1; index <= NF; index++) {
        if ($index == "packets" && $(index + 1) ~ /^[0-9]+$/) {
          total += $(index + 1)
        }
      }
    }
    END { printf "%.0f\n", total + 0 }
  '
}

add_counter() {
  total=$1
  delta=$2
  case "$delta" in
    ''|*[!0-9]*)
      echo "Runtime firewall denial counter is invalid" >&2
      exit 1
      ;;
  esac
  if [ "$delta" -gt "$maximum_counter" ]; then
    echo "Runtime firewall denial counter exceeds its limit" >&2
    exit 1
  fi
  remaining=$((maximum_counter - total))
  if [ "$delta" -gt "$remaining" ]; then
    printf '%s\n' "$maximum_counter"
  else
    printf '%s\n' $((total + delta))
  fi
}

bridges=
for interface_path in /sys/class/net/prxrt-*; do
  [ -e "$interface_path" ] || continue
  bridge=${interface_path##*/}
  case "$bridge" in
    prxrt-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *)
      echo "unexpected Praxis Runtime bridge name: $bridge" >&2
      exit 1
      ;;
  esac
  bridges="$bridges $bridge"
done

if "$nft_bin" list table inet praxis_runtime >/dev/null 2>&1; then
  host_input_delta=$(sum_chain_packets runtime_input)
  cross_bridge_delta=$(sum_chain_packets runtime_forward)
  host_input_denied_packets=$(add_counter "$host_input_denied_packets" "$host_input_delta")
  cross_bridge_denied_packets=$(add_counter \
    "$cross_bridge_denied_packets" "$cross_bridge_delta")
  echo 'delete table inet praxis_runtime' > "$rules_file"
else
  : > "$rules_file"
fi
{
  echo 'add table inet praxis_runtime'
  echo 'add chain inet praxis_runtime runtime_input { type filter hook input priority -1; policy accept; }'
  echo 'add chain inet praxis_runtime runtime_forward { type filter hook forward priority -1; policy accept; }'
  for bridge in $bridges; do
    echo "add rule inet praxis_runtime runtime_input iifname \"$bridge\" counter drop comment \"Praxis Runtime cannot reach the Docker host\""
    echo "add rule inet praxis_runtime runtime_forward iifname \"$bridge\" oifname != \"$bridge\" counter drop comment \"Praxis Runtime cannot leave its dedicated bridge\""
  done
} >> "$rules_file"

"$nft_bin" --check -f "$rules_file"
"$nft_bin" -f "$rules_file"
ruleset=$($nft_bin --json list table inet praxis_runtime)
ruleset_digest=$(printf '%s' "$ruleset" | "$sha256_bin" | awk '{print $1}')
issued_seconds=$(date +%s)
issued_millis=$((issued_seconds * 1000))
expires_millis=$(((issued_seconds + 60) * 1000))

printf '%s %s\n' "$host_input_denied_packets" "$cross_bridge_denied_packets" \
  > "$counter_state_tmp"
chmod 0600 "$counter_state_tmp"
mv -f "$counter_state_tmp" "$counter_state_file"

protected_json=
separator=
for bridge in $bridges; do
  protected_json="$protected_json$separator\"$bridge\""
  separator=,
done
printf '{"version":2,"enforced":true,"bridgeInterfacePrefix":"prxrt-","protectedBridges":[%s],"issuedAtUnixMillis":%s,"expiresAtUnixMillis":%s,"rulesetSha256":"sha256:%s","hostInputDeniedPackets":%s,"crossBridgeDeniedPackets":%s}\n' \
  "$protected_json" "$issued_millis" "$expires_millis" "$ruleset_digest" \
  "$host_input_denied_packets" "$cross_bridge_denied_packets" > "$attestation_tmp"
chmod 0644 "$attestation_tmp"
mv -f "$attestation_tmp" "$attestation_file"
