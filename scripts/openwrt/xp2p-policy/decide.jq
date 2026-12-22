# Input: {plan, state, health, active, tun_alive}. Output is a pure decision.
def healthy($tag; $health): $tag == "direct" or ($health[$tag].healthy // false);
def policy_step($policy; $old; $health; $active):
  ($policy.candidate_tags | index($active)) as $position |
  if $position == null then
    {active: $active, desired: $active, error: "Missing or invalid policy selection"}
  else
  (if $old.active == $active then $old else {} end) as $previous |
  ($policy.candidate_tags | map(select(healthy(.; $health))) | .[0]) as $best |
  {active: $active, desired: $active, failures: 0, recoveries: 0, recovery_tag: null} |
  if healthy($active; $health) then
    if ($policy.candidate_tags | index($best)) < $position then
      .recovery_tag = $best |
      .recoveries = (if $previous.recovery_tag == $best then ($previous.recoveries // 0) + 1 else 1 end) |
      if .recoveries >= $policy.restore_after_successes then .desired = $best | .recoveries = 0 else . end
    else . end
  else
    .failures = ($previous.failures // 0) + 1 |
    if .failures >= $policy.dead_after_failures then .desired = $best | .failures = 0 else . end
  end end;
. as $input |
{policies: {}, intercept: ($input.state.intercept // {enabled: false, failures: 0, recoveries: 0})} |
reduce $input.plan.policies[] as $policy (.;
  .policies[$policy.id] = policy_step($policy; $input.state.policies[$policy.id]; $input.health; $input.active[$policy.id])) |
($input.tun_alive and ([$input.health[] | .healthy] | any)
 and ([.policies[] | has("error") | not] | all)) as $alive |
.intercept.healthy = $alive |
if $alive then
  .intercept.failures = 0 | .intercept.recoveries = (.intercept.recoveries // 0) + 1 |
  if .intercept.recoveries >= $input.plan.restore_after_successes then
    .intercept.enabled = true | .intercept.recoveries = $input.plan.restore_after_successes
  else . end
else
  .intercept.recoveries = 0 | .intercept.failures = (.intercept.failures // 0) + 1 |
  if .intercept.failures >= $input.plan.dead_after_failures then
    .intercept.enabled = false | .intercept.failures = $input.plan.dead_after_failures
  else . end
end
