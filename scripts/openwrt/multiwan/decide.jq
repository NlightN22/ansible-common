# Pure bounded state machine; uptime avoids wall-clock/NTP jumps.
.plan as $p | .now as $now | .health as $h | .state as $old |
($old.active // "") as $active |
(reduce $p.wan_uplinks[] as $u ({};
  ($old.links[$u.id] // {failures:0,successes:0,healthy_since:0}) as $l |
  .[$u.id] = (if $h[$u.id].healthy then
    {failures:0,successes:($l.successes+1),healthy_since:(if $l.successes>0 then $l.healthy_since else $now end)}
    else {failures:($l.failures+1),successes:0,healthy_since:0} end))) as $links |
([$p.wan_uplinks[].id | select($links[.].successes >=
  (if $old.active == null then 1 else $p.restore_after_successes end))]) as $ready |
(if $active != "" and $links[$active].failures < $p.dead_after_failures then
  if $p.failback == "automatic" and ($ready|length)>0 and
    ($ready[0] != $active) and ($now - $links[$ready[0]].healthy_since >= $p.failback_hold_seconds) and
    ([$p.wan_uplinks[].id] | index($ready[0])) < ([$p.wan_uplinks[].id] | index($active))
  then $ready[0] else $active end
 else ($ready[0] // "") end) as $desired |
(if $desired != $active or ($active != "" and $links[$active].failures == 1)
 then $now + $p.transition_grace_seconds else ($old.grace_until // 0) end) as $grace |
{active:$desired,links:$links,grace_until:$grace,updated_uptime:$now,health:$h,
 changed:($desired != $active)}
