#!/bin/sh
# Scoped fragment publication. XP2P >= 0.3.9 applies rule-only snippet changes
# at runtime (no Xray/TUN restart) and updates Live about 1-3 s later; the
# restart fallback stays for older clients and failed runtime applies.
live_matches() {
    jq -e --slurpfile expected "$routing" \
        '.routing.rules[-($expected[0].rules | length):] == $expected[0].rules' "$live" >/dev/null 2>&1
}

wait_live() {
    attempts=0
    until live_matches; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt "${POLICY_VERIFY_ATTEMPTS:-15}" ] || return 1
        sleep "${POLICY_VERIFY_DELAY:-1}"
    done
}

publish_policy_decisions() {
    jq --argjson plan "$(cat "$config")" --argjson decision "$(cat "$work/decision.json")" \
        -f "$lib/select.jq" "$routing" > "$work/candidate.json" || return 1
    jq -Sc . "$routing" > "$work/old.normalized"
    jq -Sc . "$work/candidate.json" > "$work/new.normalized"
    cmp -s "$work/old.normalized" "$work/new.normalized" && return 0
    cp "$routing" "$work/rollback.json"
    before=$(sha256sum "$routing" | awk '{print $1}')
    [ "$before" = "$routing_before" ] || return 1
    # Recheck at the commit boundary, after rendering and any slow probes.
    if [ -x "${underlay_guard:-/usr/libexec/openwrt-underlay-recovering}" ] &&
        "${underlay_guard:-/usr/libexec/openwrt-underlay-recovering}"; then return 2; fi
    "$publisher" publish-xray-config "$routing" "$work/candidate.json" || return 1
    published=$(sha256sum "$routing" | awk '{print $1}')
    if ! wait_live; then
        "$client_service" restart || true
        if ! wait_live; then
            # Never restore an old snapshot over an operator's concurrent update.
            if [ "$(sha256sum "$routing" | awk '{print $1}')" = "$published" ]; then
                "$publisher" publish-xray-config "$routing" "$work/rollback.json" || return 1
                "$client_service" restart || true
            fi
            return 1
        fi
    fi
    jq -r '.policies | to_entries[] | select(.value.active != .value.desired) |
           "policy=" + .key + " " + .value.active + " -> " + .value.desired' "$work/decision.json" |
        while IFS= read -r message; do logger -t xp2p-policy "$message"; done
}
