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
				return 'Expected JSON array';
			if (!isArr && (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)))
				return 'Expected JSON object';
			return true;
		} catch (e) {
			return 'Invalid JSON: ' + e.message;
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
				E('div', { 'class': 'alert-message warning' }, String(res.error || 'Failed to load config')),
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
		cfg.auto_peers = cfg.auto_peers || {};
		cfg.auto_update = cfg.auto_update || {};
		cfg.bandwidth = cfg.bandwidth || {};
		cfg.firewall = cfg.firewall || {};
		cfg.jumper = cfg.jumper || {};
		cfg.pex = cfg.pex || {};
		this._cfg = cfg;
		var rawState = { raw: res.raw || '' };
		this._rawState = rawState;

		// Keep JSONMap storage separate so CBIJSONConfig metadata (.name/.type/etc.) never pollutes cfg
		var m = new form.JSONMap(
			{ main: {} },
			tr('Yggdrasil NG Settings'),
			tr('Configuration changes are validated and hot-reloaded automatically within ~2 seconds.')
		);
		this._map = m;

		var s = m.section(form.NamedSection, 'main', 'main');
		s.anonymous = true;
		s.addremove = false;

		s.tab('general', tr('General'));
		s.tab('peers', tr('Peers & AutoPeers'));
		s.tab('firewall', tr('Firewall'));
		s.tab('jumper', tr('Jumper & Multicast'));
		s.tab('pex', tr('PEX & Bandwidth'));
		s.tab('auto_update', tr('AutoUpdate'));
		if (cfg.tunnel_routing)
			s.tab('ckr', tr('CKR (Tunnel Routing)'));
		s.tab('raw', tr('Raw TOML'));

		// General
		addText(s, 'general', 'if_name', cfg, 'if_name', tr('Interface name'), tr('"auto" (ygg0) or "none" to disable TUN'), { optional: false });
		addInt(s, 'general', 'if_mtu', cfg, 'if_mtu', tr('Interface MTU'));
		addText(s, 'general', 'admin_listen', cfg, 'admin_listen', tr('Admin socket'));
		addList(s, 'general', 'listen', cfg, 'listen', tr('Listen addresses'));
		addText(s, 'general', 'group_password', cfg, 'group_password', tr('Group password'), tr('Private network password for encrypted sessions (empty = open mesh)'), { password: true });
		addFlag(s, 'general', 'node_info_privacy', cfg, 'node_info_privacy', tr('Hide node_info'));
		addList(s, 'general', 'allowed_public_keys', cfg, 'allowed_public_keys', tr('Allowed public keys'), tr('If non-empty, only these peer keys may connect'));
		addText(s, 'general', 'private_key', cfg, 'private_key', tr('Private key (hex)'), tr('Changing private key changes your Yggdrasil IPv6 address and restarts the node'), { password: true });

		// Peers & AutoPeers
		addList(s, 'peers', 'peers', cfg, 'peers', tr('Configured peers'));
		addFlag(s, 'peers', 'ap_enable', cfg.auto_peers, 'enable', tr('Enable AutoPeers'));
		addInt(s, 'peers', 'ap_target_peers', cfg.auto_peers, 'target_peers', tr('Target global peers'));
		addList(s, 'peers', 'ap_schemes', cfg.auto_peers, 'schemes', tr('Allowed schemes'));
		addList(s, 'peers', 'ap_sources', cfg.auto_peers, 'sources', tr('Peer sources (URLs)'));
		addInt(s, 'peers', 'ap_manual_cooldown_secs', cfg.auto_peers, 'manual_cooldown_secs', tr('Manual peer cooldown (s)'));

		// Firewall
		addFlag(s, 'firewall', 'fw_enable', cfg.firewall, 'enable', tr('Enable built-in firewall'));
		addFlag(s, 'firewall', 'fw_allow_icmp_echo', cfg.firewall, 'allow_icmp_echo', tr('Allow ICMPv6 Echo (ping)'));
		addPortList(s, 'firewall', 'fw_open_tcp', cfg.firewall, 'open_tcp', tr('Open TCP ports'));
		addPortList(s, 'firewall', 'fw_open_udp', cfg.firewall, 'open_udp', tr('Open UDP ports'));
		addList(s, 'firewall', 'fw_open_all_for', cfg.firewall, 'open_all_for', tr('Trusted subnets (open_all_for)'));

		// Jumper & Multicast
		addFlag(s, 'jumper', 'jmp_enable', cfg.jumper, 'enable', tr('Enable Jumper (P2P NAT traversal)'));
		addFlag(s, 'jumper', 'jmp_legacy_compat', cfg.jumper, 'legacy_compat', tr('Legacy compat (UDP:4701)'));
		addInt(s, 'jumper', 'jmp_listen_port', cfg.jumper, 'listen_port', tr('Legacy listen port'), '', 'port');
		addFlag(s, 'jumper', 'jmp_allow_ipv4', cfg.jumper, 'allow_ipv4', tr('Allow IPv4 traversal'));
		addFlag(s, 'jumper', 'jmp_allow_ipv6', cfg.jumper, 'allow_ipv6', tr('Allow IPv6 traversal'));
		addFlag(s, 'jumper', 'jmp_only_advertising', cfg.jumper, 'only_peers_advertising_jumper', tr('Only peers advertising jumper'));
		addFlag(s, 'jumper', 'jmp_avoid_redundant', cfg.jumper, 'avoid_redundant_peering', tr('Avoid redundant peering'));
		addInt(s, 'jumper', 'jmp_retry_cooldown', cfg.jumper, 'retry_cooldown_secs', tr('Retry cooldown (s)'));
		addList(s, 'jumper', 'jmp_stun_servers', cfg.jumper, 'stun_servers', tr('STUN servers'));
		addList(s, 'jumper', 'jmp_whitelist', cfg.jumper, 'whitelist', tr('Jumper whitelist'));
		addJson(s, 'jumper', 'multicast_interfaces', cfg, 'multicast_interfaces', tr('Multicast interfaces (JSON)'), '', []);

		// PEX & Bandwidth
		addFlag(s, 'pex', 'pex_enable', cfg.pex, 'enable', tr('Enable PEX/Gossip'));
		var advOpt = s.taboption('pex', form.ListValue, 'pex_advertise', tr('Advertise public endpoints'));
		advOpt.value('false', 'false');
		advOpt.value('true', 'true');
		advOpt.value('auto', 'auto');
		advOpt.cfgvalue = function() {
			if (cfg.pex.advertise === true) return 'true';
			if (cfg.pex.advertise === 'auto') return 'auto';
			return 'false';
		};
		advOpt.write = function(sid, val) {
			cfg.pex.advertise = (val === 'true') ? true : (val === 'auto' ? 'auto' : false);
		};
		addList(s, 'pex', 'pex_endpoints', cfg.pex, 'public_endpoints', tr('Public endpoints (URIs)'));
		addFlag(s, 'pex', 'pex_transit', cfg.pex, 'allow_relay_transit', tr('Allow multi-hop transit'));
		addFlag(s, 'pex', 'pex_transit_peers', cfg.pex, 'relay_transit_peers_only', tr('Restrict transit to peers only'));
		addInt(s, 'pex', 'pex_max_hops', cfg.pex, 'max_hops', tr('Max relay hops (1-3)'), null, 3);
		addFlag(s, 'pex', 'bw_enable', cfg.bandwidth, 'enable', tr('Enable bandwidth limits'));
		addText(s, 'pex', 'bw_total', cfg.bandwidth, 'total_mbps', tr('Total limit (Mbit/s, 0=off)'), null, { datatype: 'ufloat' });
		addText(s, 'pex', 'bw_transit', cfg.bandwidth, 'transit_mbps', tr('Transit limit (Mbit/s, 0=off)'), null, { datatype: 'ufloat' });
		addText(s, 'pex', 'bw_local', cfg.bandwidth, 'local_mbps', tr('Local limit (Mbit/s, 0=off)'), null, { datatype: 'ufloat' });

		// AutoUpdate
		addFlag(s, 'auto_update', 'au_enable', cfg.auto_update, 'enable', tr('Enable AutoUpdate'));
		var chOpt = s.taboption('auto_update', form.ListValue, 'au_channel', tr('Release channel'));
		chOpt.value('stable', 'stable');
		chOpt.value('prerelease', 'prerelease');
		chOpt.cfgvalue = function() { return cfg.auto_update.channel || 'stable'; };
		chOpt.write = function(sid, val) { cfg.auto_update.channel = val || 'stable'; };
		addText(s, 'auto_update', 'au_interval', cfg.auto_update, 'check_interval', tr('Check interval'), tr('e.g. 168h, 24h, 5m'), { optional: false });
		addList(s, 'auto_update', 'au_sources', cfg.auto_update, 'sources', tr('Update sources (URLs)'));
		addText(s, 'auto_update', 'au_pubkey', cfg.auto_update, 'public_key', tr('Public key override (hex)'), tr('Leave empty to use built-in release key'));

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


