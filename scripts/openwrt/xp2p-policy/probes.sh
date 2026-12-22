#!/bin/sh
# Sourced by the policy runner. All requests use the modeled local SOCKS listener.
measure_transports() {
    printf '{}\n' > "$work/health.json"
    jq -c '.transports | to_entries[]' "$config" > "$work/transports"
    while IFS= read -r transport; do
        tag=$(printf '%s' "$transport" | jq -r '.value.tag')
        port=$(printf '%s' "$transport" | jq -r '.value.socks_port')
        timeout=$(printf '%s' "$transport" | jq -r '.value.timeout_seconds')
        quorum=$(printf '%s' "$transport" | jq -r '.value.required_successes')
        printf '%s' "$transport" | jq -c '.value.probes[]' > "$work/probes"
        successes=0
        printf '[]\n' > "$work/checks.json"
        while IFS= read -r probe; do
            url=$(printf '%s' "$probe" | jq -r '.url')
            if code=$(curl --noproxy '' --socks5-hostname "127.0.0.1:$port" \
                --connect-timeout "$timeout" --max-time "$timeout" --max-filesize 65536 \
                -sS -o "$work/body" -w '%{http_code}' "$url" 2>/dev/null); then rc=0; else rc=$?; fi
            ok=false
            expected_ip=$(printf '%s' "$probe" | jq -r '.expected_public_ip // empty')
            expected_status=$(printf '%s' "$probe" | jq -r '.expected_status // empty')
            if [ "$rc" = 0 ]; then
                if [ -n "$expected_ip" ]; then
                    body=$(tr -d '\r\n' < "$work/body")
                    case "$code" in 2??) [ "$body" != "$expected_ip" ] || ok=true ;; esac
                elif [ "$code" = "$expected_status" ]; then ok=true; fi
            fi
            [ "$ok" = false ] || successes=$((successes + 1))
            jq --argjson ok "$ok" --arg code "$code" --argjson rc "$rc" \
                '. + [{success: $ok, http_status: $code, curl_rc: $rc}]' "$work/checks.json" > "$work/next"
            mv "$work/next" "$work/checks.json"
        done < "$work/probes"
        healthy=false
        [ "$successes" -lt "$quorum" ] || healthy=true
        jq --arg tag "$tag" --argjson healthy "$healthy" --argjson successes "$successes" \
            --argjson quorum "$quorum" --slurpfile checks "$work/checks.json" \
            '. + {($tag): {healthy: $healthy, successes: $successes, quorum: $quorum, checks: $checks[0]}}' \
            "$work/health.json" > "$work/next"
        mv "$work/next" "$work/health.json"
    done < "$work/transports"
}
