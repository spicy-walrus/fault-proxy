// fault-proxy for Maestro flows (runScript runs on the host, so it reaches the loopback control API).
// Env from the flow:  ACTION = arm | wait | verify | disarm-all
//   arm:        RULE (JSON text, a rule from docs/spec/01-rules.md) -> output.faultRuleId
//   wait:       MATCH (JSON text), COUNT (default 1), TIMEOUT_MS (default 30000) -> output.faultMatched
//   verify:     fails the step if any expectation is unmet
//   disarm-all: removes every rule in the session
// Always: FAULT_PROXY_SECRET (maestro test -e FAULT_PROXY_SECRET=$(cat ~/.config/fault-proxy/control-secret)),
// optional SESSION (default "default") and FAULT_PROXY_CONTROL (default 127.0.0.1:8790).
var control = typeof FAULT_PROXY_CONTROL !== 'undefined' ? FAULT_PROXY_CONTROL : '127.0.0.1:8790';
var session = typeof SESSION !== 'undefined' ? SESSION : 'default';
if (typeof FAULT_PROXY_SECRET === 'undefined') throw new Error('fault-proxy: pass FAULT_PROXY_SECRET to the flow');
var base = 'http://' + control + '/v1/sessions/' + encodeURIComponent(session);
var headers = { Authorization: 'Bearer ' + FAULT_PROXY_SECRET, 'Content-Type': 'application/json' };

function call(method, path, body) {
  // Maestro's client refuses a POST without a body; the daemon ignores it where none is needed.
  if (body === undefined && method === 'POST') body = '{}';
  var res = http.request(base + path, { method: method, headers: headers, body: body });
  if (!res.ok) throw new Error('fault-proxy ' + method + ' ' + path + ': ' + res.status + ' ' + res.body);
  return res.body ? json(res.body) : {};
}

if (ACTION === 'arm') {
  output.faultRuleId = call('POST', '/rules', RULE).id;
} else if (ACTION === 'wait') {
  var count = typeof COUNT !== 'undefined' ? Number(COUNT) : 1;
  var timeout = typeof TIMEOUT_MS !== 'undefined' ? Number(TIMEOUT_MS) : 30000;
  var wait = '{"match":' + MATCH + ',"count":' + count + ',"timeout_ms":' + timeout + '}';
  output.faultMatched = call('POST', '/wait', wait).matched;
} else if (ACTION === 'verify') {
  var result = call('POST', '/verify');
  if (!result.passed) throw new Error('fault-proxy expectations failed: ' + JSON.stringify(result.expectations));
} else if (ACTION === 'disarm-all') {
  call('DELETE', '/rules');
} else {
  throw new Error('fault-proxy: ACTION must be arm, wait, verify or disarm-all');
}
