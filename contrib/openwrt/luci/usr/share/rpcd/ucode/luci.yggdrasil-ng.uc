'use strict';

import { access, popen, readfile, writefile, unlink } from 'fs';
import { connect } from 'ubus';

const BIN = '/usr/bin/yggdrasil';
const CONF = '/etc/yggdrasil/yggdrasil.toml';
const INIT = '/etc/init.d/yggdrasil';

function run_json(cmd) {
	const p = popen(cmd);
	if (!p) return null;
	const out = p.read('all');
	p.close();
	if (!out) return null;
	try {
		return json(out);
	} catch (e) {
		return null;
	}
}

function get_admin_endpoint() {
	const cfg = run_json(`${BIN} -c ${CONF} --config-to-json 2>/dev/null`);
	let ep = (cfg && type(cfg.admin_listen) == 'string') ? cfg.admin_listen : 'tcp://localhost:9001';
	if (!ep || ep == 'none') return null;
	ep = replace(ep, 'tcp://0.0.0.0:', 'tcp://127.0.0.1:');
	ep = replace(ep, 'tcp://[::]:', 'tcp://[::1]:');
	return replace(ep, /[^a-zA-Z0-9:\/.\[\]-]/g, '');
}

function ctl_call(ep, subcmd) {
	if (!ep) return null;
	const res = run_json(`${BIN} -e '${ep}' -j ${subcmd} 2>/dev/null`);
	if (res && res.status == 'success')
		return res.response;
	return null;
}

function is_running() {
	const ubus = connect();
	if (!ubus) return false;
	const svc = ubus.call('service', 'list', { name: 'yggdrasil' });
	if (svc && svc.yggdrasil && svc.yggdrasil.instances) {
		for (let k in svc.yggdrasil.instances) {
			if (svc.yggdrasil.instances[k].running)
				return true;
		}
	}
	return false;
}

const methods = {
	status: {
		call: function() {
			const running = is_running();
			const ep = get_admin_endpoint();
			let self_info = null, peers = [], sessions = [], tun = null;

			if (running && ep) {
				self_info = ctl_call(ep, 'getself');
				const pr = ctl_call(ep, 'getpeers');
				if (pr && pr.peers) peers = pr.peers;
				const sr = ctl_call(ep, 'getsessions');
				if (sr && sr.sessions) sessions = sr.sessions;
				tun = ctl_call(ep, 'gettun');
			}

			const vp = popen(`${BIN} -v 2>/dev/null`);
			const ver = vp ? trim(vp.read('all') || '') : '';
			if (vp) vp.close();

			return {
				running: running,
				version: ver,
				admin_listen: ep || '',
				self: self_info,
				peers: peers,
				sessions: sessions,
				tun: tun
			};
		}
	},

	get_debug: {
		call: function() {
			const ep = get_admin_endpoint();
			if (!ep) return { ok: false, error: 'admin_listen disabled' };
			const d = ctl_call(ep, 'getdebug');
			if (!d) return { ok: false, error: 'daemon unreachable' };
			return { ok: true, debug: d };
		}
	},

	get_logs: {
		args: { lines: 100 },
		call: function(req) {
			const ep = get_admin_endpoint();
			if (!ep) return { ok: false, error: 'admin_listen disabled' };
			let n = int(req.args?.lines || 100);
			if (n < 1 || n > 500) n = 100;
			const r = ctl_call(ep, `getlogs lines=${n}`);
			if (!r || !r.lines) return { ok: false, error: 'daemon unreachable' };
			return { ok: true, lines: r.lines };
		}
	},

	get_config: {
		call: function() {
			const cfg = run_json(`${BIN} -c ${CONF} --config-to-json 2>/dev/null`);
			const raw = readfile(CONF) || '';
			if (!cfg || cfg.ok === false) {
				return {
					ok: false,
					error: (cfg && cfg.error) ? cfg.error : 'failed to parse config',
					raw: raw
				};
			}
			return { ok: true, config: cfg, raw: raw };
		}
	},

	save_config: {
		args: { config: {} },
		call: function(req) {
			const cfg = req.args?.config;
			if (type(cfg) != 'object')
				return { ok: false, error: 'invalid config payload' };
			const tmp = '/tmp/yggdrasil-ng-cfg.json';
			writefile(tmp, sprintf('%J', cfg));
			const res = run_json(`${BIN} -c ${CONF} --apply-config-json ${tmp} 2>&1`);
			unlink(tmp);
			if (!res)
				return { ok: false, error: 'yggdrasil failed to apply config' };
			return res;
		}
	},

	save_raw: {
		args: { raw: '' },
		call: function(req) {
			const raw = req.args?.raw;
			if (type(raw) != 'string' || length(raw) == 0)
				return { ok: false, error: 'empty config' };
			const tmp = '/tmp/yggdrasil-ng-raw.toml';
			writefile(tmp, raw);
			const res = run_json(`${BIN} --validate-config ${tmp} 2>&1`);
			if (!res || !res.ok) {
				unlink(tmp);
				return { ok: false, error: (res && res.error) ? res.error : 'validation failed' };
			}
			system(['chmod', '600', tmp]);
			system(['mv', tmp, CONF]);
			return { ok: true };
		}
	},

	service_action: {
		args: { action: '' },
		call: function(req) {
			const act = req.args?.action;
			if (!(act in ['start', 'stop', 'restart', 'enable', 'disable']))
				return { ok: false, error: 'invalid action' };
			if (!access(INIT, 'x'))
				return { ok: false, error: 'init script missing' };
			const rc = system([INIT, act]);
			return { ok: rc == 0 };
		}
	},

	peer_action: {
		args: { action: '', uri: '' },
		call: function(req) {
			const act = req.args?.action;
			const uri = trim(req.args?.uri || '');
			if (!(act in ['addPeer', 'removePeer']) || !length(uri))
				return { ok: false, error: 'invalid arguments' };
			const ep = get_admin_endpoint();
			if (!ep) return { ok: false, error: 'admin_listen disabled' };
			const rc = system([BIN, '-e', ep, '-j', act, `uri=${uri}`]);
			return { ok: rc == 0 };
		}
	},

	update_now: {
		call: function() {
			const ep = get_admin_endpoint();
			if (!ep) return { ok: false, error: 'admin_listen disabled' };
			const p = popen(`${BIN} -e '${ep}' update 2>&1`);
			if (!p) return { ok: false, error: 'failed to run update' };
			const out = trim(p.read('all') || '');
			const rc = p.close();
			if (rc == 0)
				return { ok: true, message: out || 'Update check completed.' };
			return { ok: false, error: out || 'update failed' };
		}
	}
};

return { 'luci.yggdrasil-ng': methods };