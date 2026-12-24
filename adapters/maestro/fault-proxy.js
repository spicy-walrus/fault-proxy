// zesty-fault-proxy for Maestro flows (runScript runs on the host, so it reaches the loopback control API).
// Env from the flow:  ACTION = arm | mark | wait | wait-flow | verify | disarm | disarm-all
//   arm:        RULE (JSON text, a rule from docs/spec/01-rules.md; give it an id) -> output.faultRuleId, set only
//               once the daemon accepted it (so cleanup never removes a rule this flow didn't arm)
//   mark:       a mark in the session's time -> output.faultMark; pass it as AFTER to a later wait-flow, so only
//               requests started after it count (a background request already in flight can't stand in)
//   wait:       MATCH (JSON text), COUNT (default 1), TIMEOUT_MS (default 30000) -> output.faultMatched
//               (a request arrived)
//   wait-flow:  RULE_ID and/or STATUS, OUTCOME, FLOW_PATH, METHOD, HOST, AFTER (a mark), SINCE (a flow id);
//               COUNT, TIMEOUT_MS -> output.faultFlows
//               (the fault was served by that rule, or the retry was forwarded: prefer it to `wait`)
//   verify:     fails the step if any expectation is unmet, or there is none -> output.faultUnchecked: what a pass
//               says nothing of, such as messages over a WebSocket (also in the log), or nothing
//   disarm:     every rule this flow armed, or only RULE_ID. A rule that somebody has armed since under
//               the same id stays (use it in onFlowComplete, so it runs even when the flow fails)
//   disarm-all: removes every rule in the session (only in a session this flow owns)
// Always: FAULT_PROXY_SECRET and SESSION. Pass the secret from the shell, never on the command line:
//   export MAESTRO_FAULT_PROXY_SECRET="$(cat ~/.config/fault-proxy/control-secret)"
// and in the flow: env: { FAULT_PROXY_SECRET: ${MAESTRO_FAULT_PROXY_SECRET}, SESSION: maestro }.
// Optional FAULT_PROXY_CONTROL (default 127.0.0.1:8790).
var control = typeof FAULT_PROXY_CONTROL !== 'undefined' ? FAULT_PROXY_CONTROL : '127.0.0.1:8790';
if (typeof FAULT_PROXY_SECRET === 'undefined' || !FAULT_PROXY_SECRET) throw new Error('zesty-fault-proxy: export MAESTRO_FAULT_PROXY_SECRET and pass it as FAULT_PROXY_SECRET');
if (typeof SESSION === 'undefined' || !SESSION || SESSION === 'default') throw new Error('zesty-fault-proxy: pass SESSION (a session this flow owns, never default)');
var base = 'http://' + control + '/v1/sessions/' + encodeURIComponent(SESSION);
var headers = { Authorization: 'Bearer ' + FAULT_PROXY_SECRET, 'Content-Type': 'application/json' };

function call(method, path, body, gone) {
  // Maestro's client refuses a POST without a body; the daemon ignores it where none is needed.
  if (body === undefined && method === 'POST') body = '{}';
  var res = http.request(base + path, { method: method, headers: headers, body: body });
  if (gone && res.status === 404) return {};
  if (!res.ok) throw new Error('zesty-fault-proxy ' + method + ' ' + path + ': ' + res.status + ' ' + res.body);
  return res.body ? json(res.body) : {};
}

// Optional inputs, '' when not given (Maestro defines only the env a step passes).
var ruleId = typeof RULE_ID !== 'undefined' ? String(RULE_ID) : '';
var status = typeof STATUS !== 'undefined' ? String(STATUS) : '';
var outcome = typeof OUTCOME !== 'undefined' ? String(OUTCOME) : '';
var flowPath = typeof FLOW_PATH !== 'undefined' ? String(FLOW_PATH) : '';
var method = typeof METHOD !== 'undefined' ? String(METHOD) : '';
var host = typeof HOST !== 'undefined' ? String(HOST) : '';
var after = typeof AFTER !== 'undefined' ? String(AFTER) : '';
var since = typeof SINCE !== 'undefined' ? String(SINCE) : '';
var count = typeof COUNT !== 'undefined' && COUNT !== '' ? Number(COUNT) : 1;
var timeout = typeof TIMEOUT_MS !== 'undefined' && TIMEOUT_MS !== '' ? Number(TIMEOUT_MS) : 30000;

if (ACTION === 'arm') {
  output.faultRuleId = undefined; // set only on success: a refused arm (the id already armed) owns nothing
  var made = call('POST', '/rules', RULE);
  output.faultRuleId = made.id;
  // As text, which every Maestro keeps from one script to the next: `id:number`, the number of this arming.
  output.faultRules = (output.faultRules ? output.faultRules + ' ' : '') + made.id + ':' + made.arm;
} else if (ACTION === 'mark') {
  output.faultMark = call('POST', '/mark').mark;
} else if (ACTION === 'wait') {
  output.faultMatched = call('POST', '/wait', '{"match":' + MATCH + ',"count":' + count + ',"timeout_ms":' + timeout + '}').matched;
} else if (ACTION === 'wait-flow') {
  var q = ['count=' + count, 'timeout_ms=' + timeout];
  if (ruleId) q.push('rule=' + encodeURIComponent(ruleId));
  if (status) q.push('status=' + encodeURIComponent(status));
  if (outcome) q.push('outcome=' + encodeURIComponent(outcome));
  if (flowPath) q.push('path=' + encodeURIComponent(flowPath));
  if (method) q.push('method=' + encodeURIComponent(method));
  if (host) q.push('host=' + encodeURIComponent(host));
  if (after) q.push('after=' + encodeURIComponent(after));
  if (since) q.push('since=' + encodeURIComponent(since));
  output.faultFlows = call('POST', '/flows/wait?' + q.join('&')).flows;
} else if (ACTION === 'verify') {
  var result = call('POST', '/verify');
  if (!result.expectations.length) throw new Error('zesty-fault-proxy: this session has no expectations, so nothing was checked');
  output.faultUnchecked = result.unchecked;
  if (result.unchecked && typeof console !== 'undefined') console.log('zesty-fault-proxy: ' + result.unchecked);
  if (!result.passed) throw new Error('zesty-fault-proxy expectations failed: ' + JSON.stringify(result.expectations));
} else if (ACTION === 'disarm') {
  // As the daemon checks ids: "." or ".." in a URL would be read as the rules list, or the session itself.
  if (ruleId && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(ruleId)) throw new Error('zesty-fault-proxy: ' + JSON.stringify(ruleId) + ' is not a rule id');
  var ours = false;
  (output.faultRules ? String(output.faultRules).split(' ') : []).forEach(function (rule) {
    var parts = rule.split(':');
    if (ruleId && parts[0] !== ruleId) return;
    ours = true;
    call('DELETE', '/rules/' + parts[0] + '?arm=' + parts[1], undefined, true); // gone already is as good
  });
  if (ruleId && !ours) call('DELETE', '/rules/' + ruleId);
} else if (ACTION === 'disarm-all') {
  call('DELETE', '/rules');
} else {
  throw new Error('zesty-fault-proxy: ACTION must be arm, mark, wait, wait-flow, verify, disarm or disarm-all');
}
