// fault-proxy for Maestro flows (runScript runs on the host, so it reaches the loopback control API).
// Env from the flow:  ACTION = arm | wait | wait-flow | verify | disarm | disarm-all
//   arm:        RULE (JSON text, a rule from docs/spec/01-rules.md; give it an id) -> output.faultRuleId
//   wait:       MATCH (JSON text), COUNT (default 1), TIMEOUT_MS (default 30000) -> output.faultMatched
//               (a request arrived)
//   wait-flow:  RULE_ID and/or STATUS, OUTCOME, FLOW_PATH; COUNT, TIMEOUT_MS -> output.faultFlows
//               (the fault was served by that rule, or the retry was forwarded: prefer it to `wait`)
//   verify:     fails the step if any expectation is unmet
//   disarm:     RULE_ID: removes that rule only (use it in onFlowComplete, so it runs even when the flow fails)
//   disarm-all: removes every rule in the session (only in a session this flow owns)
// Always: FAULT_PROXY_SECRET and SESSION. Pass the secret from the shell, never on the command line:
//   export MAESTRO_FAULT_PROXY_SECRET="$(cat ~/.config/fault-proxy/control-secret)"
// and in the flow: env: { FAULT_PROXY_SECRET: ${MAESTRO_FAULT_PROXY_SECRET}, SESSION: maestro }.
// Optional FAULT_PROXY_CONTROL (default 127.0.0.1:8790).
var control = typeof FAULT_PROXY_CONTROL !== 'undefined' ? FAULT_PROXY_CONTROL : '127.0.0.1:8790';
if (typeof FAULT_PROXY_SECRET === 'undefined' || !FAULT_PROXY_SECRET) throw new Error('fault-proxy: export MAESTRO_FAULT_PROXY_SECRET and pass it as FAULT_PROXY_SECRET');
if (typeof SESSION === 'undefined' || !SESSION) throw new Error('fault-proxy: pass SESSION (a session this flow owns, never default)');
var base = 'http://' + control + '/v1/sessions/' + encodeURIComponent(SESSION);
var headers = { Authorization: 'Bearer ' + FAULT_PROXY_SECRET, 'Content-Type': 'application/json' };

function call(method, path, body) {
  // Maestro's client refuses a POST without a body; the daemon ignores it where none is needed.
  if (body === undefined && method === 'POST') body = '{}';
  var res = http.request(base + path, { method: method, headers: headers, body: body });
  if (!res.ok) throw new Error('fault-proxy ' + method + ' ' + path + ': ' + res.status + ' ' + res.body);
  return res.body ? json(res.body) : {};
}

// Optional inputs, '' when not given (Maestro defines only the env a step passes).
var ruleId = typeof RULE_ID !== 'undefined' ? String(RULE_ID) : '';
var status = typeof STATUS !== 'undefined' ? String(STATUS) : '';
var outcome = typeof OUTCOME !== 'undefined' ? String(OUTCOME) : '';
var flowPath = typeof FLOW_PATH !== 'undefined' ? String(FLOW_PATH) : '';
var count = typeof COUNT !== 'undefined' && COUNT !== '' ? Number(COUNT) : 1;
var timeout = typeof TIMEOUT_MS !== 'undefined' && TIMEOUT_MS !== '' ? Number(TIMEOUT_MS) : 30000;

if (ACTION === 'arm') {
  output.faultRuleId = call('POST', '/rules', RULE).id;
} else if (ACTION === 'wait') {
  output.faultMatched = call('POST', '/wait', '{"match":' + MATCH + ',"count":' + count + ',"timeout_ms":' + timeout + '}').matched;
} else if (ACTION === 'wait-flow') {
  var q = ['count=' + count, 'timeout_ms=' + timeout];
  if (ruleId) q.push('rule=' + encodeURIComponent(ruleId));
  if (status) q.push('status=' + encodeURIComponent(status));
  if (outcome) q.push('outcome=' + encodeURIComponent(outcome));
  if (flowPath) q.push('path=' + encodeURIComponent(flowPath));
  output.faultFlows = call('POST', '/flows/wait?' + q.join('&')).flows;
} else if (ACTION === 'verify') {
  var result = call('POST', '/verify');
  if (!result.passed) throw new Error('fault-proxy expectations failed: ' + JSON.stringify(result.expectations));
} else if (ACTION === 'disarm') {
  if (!ruleId) throw new Error('fault-proxy: disarm needs RULE_ID');
  call('DELETE', '/rules/' + encodeURIComponent(ruleId));
} else if (ACTION === 'disarm-all') {
  call('DELETE', '/rules');
} else {
  throw new Error('fault-proxy: ACTION must be arm, wait, wait-flow, verify, disarm or disarm-all');
}
