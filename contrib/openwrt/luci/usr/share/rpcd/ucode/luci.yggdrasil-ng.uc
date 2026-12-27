'use strict';

import { access, popen, readfile, writefile, unlink } from 'fs';
import { connect } from 'ubus';

const BIN = '/usr/bin/yggdrasil';
const CONF = '/etc/yggdrasil/yggdrasil.toml';
const INIT = '/etc/init.d/yggdrasil';

let _cached_conf_raw = null;
let _cached_ep = false;
let _cached_ver = null;

function sh_quote(s) {
	return "'" + replace('' + s, /'/g, "'\\''") + "'";
}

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

function invalidate_cache() {
	_cached_conf_raw = null;
	_cached_ep = false;
}

function get_admin_endpoint() {
	const raw = readfile(CONF) || '';
	if (raw === _cached_conf_raw && _cached_ep !== false)
		return _cached_ep;
	const cfg = run_json(`${BIN} -c ${sh_quote(CONF)} --config-to-json 2>/dev/null`);
	let ep = (cfg && type(cfg.admin_listen) == 'string') ? cfg.admin_listen : 'tcp://localhost:9001';
	if (!ep || ep == 'none') {
		_cached_conf_raw = raw;
		_cached_ep = null;
		return null;
	}
	ep = replace(ep, 'tcp://0.0.0.0:', 'tcp://127.0.0.1:');
	ep = replace(ep, 'tcp://[::]:', 'tcp://[::1]:');
	ep = replace(ep, /[^a-zA-Z0-9:\/.\[\]-]/g, '');
	_cached_conf_raw = raw;
	_cached_ep = ep;
	return ep;
}

function get_version() {
	if (_cached_ver !== null)
		return _cached_ver;
	const vp = popen(`${BIN} -v 2>/dev/null`);
	const ver = vp ? trim(vp.read('all') || '') : '';
	if (vp) vp.close();
	if (ver) _cached_ver = ver;
	return ver;
}

function ctl_call_raw(ep, args_str) {
	if (!ep) return null;
	return run_json(`${BIN} -e ${sh_quote(ep)} -j ${args_str} 2>/dev/null`);
}

function ctl_call(ep, subcmd) {
	const res = ctl_call_raw(ep, subcmd);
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

function is_enabled() {
	if (!access(INIT, 'x'))
		return false;
	return system([INIT, 'enabled']) == 0;
}

const methods = {
	status: {
		call: function() {
			const running = is_running();
			const enabled = is_enabled();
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

			return {
				running: running,
				enabled: enabled,
				version: get_version(),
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

	get_dumplogs: {
		call: function() {
			const ep = get_admin_endpoint();
			if (!ep) return { ok: false, error: 'admin_listen disabled' };
			const d = ctl_call(ep, 'dumplogs');
			if (!d) return { ok: false, error: 'daemon unreachable' };
			return { ok: true, dumplogs: d };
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
			const cfg = run_json(`${BIN} -c ${sh_quote(CONF)} --config-to-json 2>/dev/null`);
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
			if (writefile(tmp, sprintf('%J', cfg)) === null)
				return { ok: false, error: 'failed to write temp file' };
			const res = run_json(`${BIN} -c ${sh_quote(CONF)} --apply-config-json ${sh_quote(tmp)} 2>&1`);
			unlink(tmp);
			if (!res)
				return { ok: false, error: 'yggdrasil failed to apply config' };
			if (res.ok)
				invalidate_cache();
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
			if (writefile(tmp, raw) === null)
				return { ok: false, error: 'failed to write temp file' };
			const res = run_json(`${BIN} --validate-config ${sh_quote(tmp)} 2>&1`);
			if (!res || !res.ok) {
				unlink(tmp);
				return { ok: false, error: (res && res.error) ? res.error : 'validation failed' };
			}
			if (access(CONF, 'r')) {
				if (system(['cp', '-p', CONF, `${CONF}.bak`]) != 0) {
					unlink(tmp);
					return { ok: false, error: 'failed to create backup' };
				}
			}
			if (system(['chmod', '600', tmp]) != 0) {
				unlink(tmp);
				return { ok: false, error: 'failed to set permissions' };
			}
			if (system(['mv', tmp, CONF]) != 0) {
				unlink(tmp);
				return { ok: false, error: 'failed to save config file' };
			}
			invalidate_cache();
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
			const p = popen(`${INIT} ${act} 2>&1`);
			if (!p) return { ok: false, error: 'failed to run init script' };
			const out = trim(p.read('all') || '');
			const rc = p.close();
			if (act == 'start' || act == 'restart')
				_cached_ver = null;
			if (rc == 0)
				return { ok: true };
			return { ok: false, error: out || 'service action failed' };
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
			const res = ctl_call_raw(ep, `${act} ${sh_quote('uri=' + uri)}`);
			if (res && res.status == 'success')
				return { ok: true };
			return {
				ok: false,
				error: (res && res.error) ? res.error : 'peer action failed'
			};
		}
	},

	update_now: {
		call: function() {
			const ep = get_admin_endpoint();
			if (!ep) return { ok: false, error: 'admin_listen disabled' };
			const p = popen(`${BIN} -e ${sh_quote(ep)} update 2>&1`);
			if (!p) return { ok: false, error: 'failed to run update' };
			const out = trim(p.read('all') || '');
			const rc = p.close();
			if (rc == 0) {
				_cached_ver = null;
				return { ok: true, message: out || 'Update check completed.' };
			}
			return { ok: false, error: out || 'update failed' };
		}
	}
};

return { 'luci.yggdrasil-ng': methods };