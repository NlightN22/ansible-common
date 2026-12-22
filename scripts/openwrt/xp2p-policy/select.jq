# Only exact rule tags owned by selected policies may change.
reduce $plan.policies[] as $policy (.;
  $decision.policies[$policy.id] as $choice |
  if $choice.error then . else
  [.rules[] | select(.ruleTag as $tag | $policy.rule_tags | index($tag))] as $owned |
  if ($owned | length) != ($policy.rule_tags | length)
     or ($owned | map(.ruleTag) | unique | length) != ($policy.rule_tags | length)
     or ($owned | map(.outboundTag) | unique) != [$choice.active]
     or ($policy.candidate_tags | index($choice.desired)) == null
  then error("Policy ownership or active candidate changed during failover")
  else .rules |= map(if (.ruleTag as $tag | $policy.rule_tags | index($tag))
                    then .outboundTag = $choice.desired else . end)
  end end)
