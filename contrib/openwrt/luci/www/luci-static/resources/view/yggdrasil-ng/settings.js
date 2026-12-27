'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require view.yggdrasil-ng.i18n as i18n';

var callGetConfig = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'get_config',
	expect: {}
});

var callSaveConfig = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'save_config',
	params: ['config'],
	expect: {}
});

var callSaveRaw = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'save_raw',
	params: ['raw'],
	expect: {}
});

function addFlag(sec, tab, optId, target, key, title, desc) {
	var o = sec.taboption(tab, form.Flag, optId, title, desc);
	o.enabled = '1';
	o.disabled = '0';
	o.default = '0';
	o.rmempty = false;
	o.cfgvalue = function() {
		var v = target[key];
		return (v === true || v === 'true' || v === '1' || v === 1) ? '1' : '0';
	};
	o.write = function(sid, value) {
		target[key] = (value === '1' || value === true || value === 'true' || value === 1);
	};
	o.remove = function() {
		target[key] = false;
	};
	return o;
}

function addText(sec, tab, optId, target, key, title, desc, opts) {
	opts = opts || {};
	var o = sec.taboption(tab, form.Value, optId, title, desc);
	o.optional = opts.optional !== false;
	o.rmempty = o.optional;
	if (opts.password) o.password = true;
	if (opts.datatype) o.datatype = opts.datatype;
	o.cfgvalue = function() {
		var v = target[key];
		return (v !== undefined && v !== null) ? String(v) : '';
	};
	o.write = function(sid, value) {
		target[key] = (value != null) ? String(value) : '';
	};
	o.remove = function() {
		target[key] = '';
	};
	return o;
}

function addInt(sec, tab, optId, target, key, title, desc, datatype) {
	var o = sec.taboption(tab, form.Value, optId, title, desc);
	o.datatype = datatype || 'uinteger';
	o.rmempty = false;
	o.cfgvalue = function() {
		var v = target[key];
		return (v !== undefined && v !== null) ? String(v) : '0';
	};
	o.write = function(sid, value) {
		var n = parseInt(value, 10);
		target[key] = isNaN(n) ? 0 : n;
	};
	return o;
}

function addList(sec, tab, optId, target, key, title, desc, datatype) {
	var o = sec.taboption(tab, form.DynamicList, optId, title, desc);
	if (datatype) o.datatype = datatype;
	o.optional = true;
	o.rmempty = true;
	o.cfgvalue = function() {
		var arr = target[key];
		return Array.isArray(arr) ? arr.map(String) : [];
	};
	o.write = function(sid, value) {
		if (Array.isArray(value))
			target[key] = value.map(String);
		else if (value != null && value !== '')
			target[key] = [String(value)];
		else
			target[key] = [];
	};
	o.remove = function() {
		target[key] = [];
	};
	return o;
}

function addPortList(sec, tab, optId, target, key, title, desc) {
	var o = sec.taboption(tab, form.DynamicList, optId, title, desc);
	o.datatype = 'port';
	o.optional = true;
	o.rmempty = true;
	o.cfgvalue = function() {
		var arr = target[key];
		return Array.isArray(arr) ? arr.map(String) : [];
	};
	o.write = function(sid, value) {
		var out = [];
		var list = Array.isArray(value) ? value : (value != null && value !== '' ? [value] : []);
		list.forEach(function(item) {
			var p = parseInt(item, 10);
			if (!isNaN(p) && p >= 1 && p <= 65535) out.push(p);
		});
		target[key] = out;
	};
	o.remove = function() {
		target[key] = [];
	};
	return o;
}

function addJson(sec, tab, optId, target, key, title, desc, fallback) {
	var isArr = Array.isArray(fallback);
	var o = sec.taboption(tab, form.TextValue, optId, title, desc);
	o.rows = 8;
	o.monospace = true;
	o.optional = true;
	o.rmempty = true;
	o.cfgvalue = function() {
		var v = target[key];
		return JSON.stringify(v != null ? v : fallback, null, 2);
	};
	o.validate = function(sid, value) {
		if (!value || !value.trim())
			return true;
		try {
			var parsed = JSON.parse(value);
			if (isArr && !Array.isArray(parsed))
				return i18n.tr('Expected JSON array');
			if (!isArr && (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)))
				return i18n.tr('Expected JSON object');
			return true;
		} catch (e) {
			return i18n.tr('Invalid JSON: ') + e.message;
		}
	};
	o.write = function(sid, value) {
		target[key] = (value && value.trim()) ? JSON.parse(value) : (isArr ? [] : {});
	};
	o.remove = function() {
		target[key] = isArr ? [] : {};
	};
	return o;
}

return view.extend({
	_map: null,
	_cfg: null,
	_rawState: null,
	_rawBox: null,

	load: function() {
		return Promise.all([
			i18n.load(),
			callGetConfig()
		]);
	},

	render: function(results) {
		var tr = i18n.tr.bind(i18n);
		var res = results[1] || {};

		if (!res.ok) {
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, tr('Yggdrasil NG Settings')),
				E('div', { 'class': 'alert-message warning' }, String(res.error || tr('Failed to load config'))),
				E('h3', {}, tr('Raw /etc/yggdrasil/yggdrasil.toml')),
				E('textarea', { 'id': 'ygg-raw-toml', 'style': 'width:100%;min-height:420px;font-family:monospace;' }, res.raw || ''),
				E('div', { 'class': 'right', 'style': 'margin-top:8px;' }, [
					E('button', {
						'class': 'btn cbi-button-save',
						'click': function() {
							var raw = document.getElementById('ygg-raw-toml').value;
							callSaveRaw(raw).then(function(r) {
								if (r && r.ok) {
									ui.addNotification(null, E('p', tr('Configuration saved.')), 'info');
									window.location.reload();
								} else {
									ui.addNotification(null, E('p', (r && r.error) || tr('Error saving configuration')), 'error');
								}
							});
						}
					}, tr('Save Raw TOML'))
				])
			]);
		}

		var cfg = res.config;
		cfg.firewall = cfg.firewall || {};
		cfg.node_info = cfg.node_info || {};
		this._cfg = cfg;
		var rawState = { raw: res.raw || '' };
		this._rawState = rawState;

		var m = new form.JSONMap(
			{ main: {} },
			tr('Yggdrasil NG Settings'),
			tr('Configuration changes are validated and hot-reloaded automatically.')
		);
		this._map = m;

		var s = m.section(form.NamedSection, 'main', 'main');
		s.anonymous = true;
		s.addremove = false;

		s.tab('general', tr('General'));
		s.tab('peers', tr('Peers & AutoPeers'));
		s.tab('firewall', tr('Firewall'));
		s.tab('jumper', tr('Jumper & Multicast'));
		s.tab('auto_update', tr('AutoUpdate'));
		if (cfg.tunnel_routing)
			s.tab('ckr', tr('CKR (Tunnel Routing)'));
		s.tab('raw', tr('Raw TOML'));

		// General
		addText(s, 'general', 'if_name', cfg, 'if_name', tr('Interface name'), tr('"auto" (ygg0) or "none" to disable TUN'), { optional: false });
		addInt(s, 'general', 'if_mtu', cfg, 'if_mtu', tr('Interface MTU'));
		addText(s, 'general', 'admin_listen', cfg, 'admin_listen', tr('Admin socket'));
		addList(s, 'general', 'listen', cfg, 'listen', tr('Listen addresses'));
		addInt(s, 'general', 'auto_reload_interval', cfg, 'auto_reload_interval', tr('Auto-reload interval (s)'), tr('0 = disable'));
		addInt(s, 'general', 'log_max_bytes', cfg, 'log_max_bytes', tr('Max log size (bytes)'), tr('0 = unlimited'));
		addText(s, 'general', 'group_password', cfg, 'group_password', tr('Group password'), tr('Private network password for encrypted sessions (empty = open mesh)'), { password: true });
		addFlag(s, 'general', 'node_info_privacy', cfg, 'node_info_privacy', tr('Hide node_info'));
		addList(s, 'general', 'allowed_public_keys', cfg, 'allowed_public_keys', tr('Allowed public keys'), tr('If non-empty, only these peer keys may connect'));
		var privOpt = addText(s, 'general', 'private_key', cfg, 'private_key', tr('Private key (hex)'), tr('Changing private key changes your Yggdrasil IPv6 address and restarts the node'), { password: true, optional: false });
		privOpt.validate = function(sid, value) {
			var v = (value || '').trim();
			if (!v) return tr('Private key cannot be empty');
			if (!/^[0-9a-fA-F]{128}$/.test(v)) return tr('Must be 128 hex characters');
			return true;
		};
		addJson(s, 'general', 'node_info', cfg, 'node_info', tr('Node info (JSON)'), '', {});

		// Peers & AutoPeers
		addList(s, 'peers', 'peers', cfg, 'peers', tr('Configured peers'));
		addFlag(s, 'peers', 'auto_peers', cfg, 'auto_peers', tr('Enable AutoPeers'), tr('Automatically disabled if group_password or allowed_public_keys is set'));
		addInt(s, 'peers', 'auto_peers_count', cfg, 'auto_peers_count', tr('Target global peers'));
		addText(s, 'peers', 'auto_peers_cache', cfg, 'auto_peers_cache', tr('AutoPeers cache path'), tr('Empty = automatic (/tmp/yggdrasil-peers.json on OpenWrt)'));
		addText(s, 'peers', 'auto_peers_debug_log', cfg, 'auto_peers_debug_log', tr('AutoPeers debug log path'), tr('Empty = disabled'));
		addFlag(s, 'peers', 'advertise_public_peer', cfg, 'advertise_public_peer', tr('Advertise as public peer (PEX)'), tr('Auto-disabled when node_info_privacy, group_password, or allowed_public_keys is set'));
		addList(s, 'peers', 'public_peer_uris', cfg, 'public_peer_uris', tr('Public peer URIs'), tr('Optional external URIs to advertise (empty = use public non-zero-port listen addresses)'));

		// Firewall
		addFlag(s, 'firewall', 'fw_enable', cfg.firewall, 'enable', tr('Enable built-in firewall'));
		addFlag(s, 'firewall', 'fw_allow_icmp_echo', cfg.firewall, 'allow_icmp_echo', tr('Allow ICMPv6 Echo (ping)'));
		addPortList(s, 'firewall', 'fw_open_tcp', cfg.firewall, 'open_tcp', tr('Open TCP ports'));
		addPortList(s, 'firewall', 'fw_open_udp', cfg.firewall, 'open_udp', tr('Open UDP ports'));
		addList(s, 'firewall', 'fw_open_all_for', cfg.firewall, 'open_all_for', tr('Trusted subnets (open_all_for)'));

		// Jumper & Multicast
		addFlag(s, 'jumper', 'jumper', cfg, 'jumper', tr('Enable Jumper (P2P NAT traversal)'), tr('Auto-disabled when node_info_privacy = true'));
		addList(s, 'jumper', 'jumper_stun_servers', cfg, 'jumper_stun_servers', tr('STUN servers'));
		addJson(s, 'jumper', 'multicast_interfaces', cfg, 'multicast_interfaces', tr('Multicast interfaces (JSON)'), '', []);

		// AutoUpdate
		addText(s, 'auto_update', 'auto_update', cfg, 'auto_update', tr('Check interval'), tr('e.g. 7d, 12h, 30m (empty or 0 = disabled)'));

		// CKR
		if (cfg.tunnel_routing) {
			addFlag(s, 'ckr', 'ckr_enable', cfg.tunnel_routing, 'enable', tr('Enable CKR'));
			addFlag(s, 'ckr', 'ckr_ygg_routing', cfg.tunnel_routing, 'yggdrasil_routing', tr('Route standard Yggdrasil (0200::/7)'));
			addFlag(s, 'ckr', 'ckr_install_routes', cfg.tunnel_routing, 'install_system_routes', tr('Install system routes'));
			addList(s, 'ckr', 'ckr_ip_addresses', cfg.tunnel_routing, 'ip_addresses', tr('TUN IP addresses'));
			addJson(s, 'ckr', 'ckr_remote_subnets', cfg.tunnel_routing, 'remote_subnets', tr('Remote subnets (JSON: pubkey -> [cidrs])'), '', {});
		}

		// Raw TOML
		var rawBox = s.taboption('raw', form.TextValue, '_raw_toml', tr('Raw /etc/yggdrasil/yggdrasil.toml'));
		rawBox.rows = 22;
		rawBox.monospace = true;
		rawBox.optional = true;
		rawBox.cfgvalue = function() { return rawState.raw; };
		rawBox.write = function(sid, val) { rawState.raw = val; };
		rawBox.remove = function() {};
		this._rawBox = rawBox;

		var saveRawBtn = s.taboption('raw', form.Button, '_save_raw', '');
		saveRawBtn.inputstyle = 'save';
		saveRawBtn.inputtitle = tr('Save Raw TOML');
		saveRawBtn.onclick = function() {
			var raw = rawBox.formvalue('main');
			if (raw == null) raw = rawState.raw;
			return callSaveRaw(raw).then(function(r) {
				if (r && r.ok) {
					ui.addNotification(null, E('p', tr('Configuration saved.')), 'info');
					window.location.reload();
				} else {
					ui.addNotification(null, E('p', (r && r.error) || tr('Error saving configuration')), 'error');
				}
			});
		};

		return m.render();
	},

	handleSave: function() {
		var tr = i18n.tr.bind(i18n);
		var self = this;
		return this._map.save().then(function() {
			return callSaveConfig(self._cfg).then(function(r) {
				if (r && r.ok) {
					ui.addNotification(null, E('p', tr('Configuration saved.')), 'info');
					return callGetConfig().then(function(fresh) {
						if (fresh && fresh.ok && fresh.raw != null) {
							self._rawState.raw = fresh.raw;
							var el = self._rawBox ? self._rawBox.getUIElement('main') : null;
							if (el) el.setValue(fresh.raw);
						}
					});
				} else {
					ui.addNotification(null, E('p', (r && r.error) || tr('Error saving configuration')), 'error');
				}
			});
		});
	},

	handleSaveApply: null,
	handleReset: function() {
		window.location.reload();
	}
});