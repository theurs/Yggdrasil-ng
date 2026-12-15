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

function addBoolFlag(sec, name, title, desc) {
	var o = sec.option(form.Flag, name, title, desc);
	o.enabled = true;
	o.disabled = false;
	o.rmempty = false;
	o.cfgvalue = function(sid) {
		var v = this.map.data.get(this.config, sid, this.option);
		return (v === true || v === '1' || v === 1);
	};
	o.write = function(sid, value) {
		this.map.data.set(this.config, sid, this.option, (value === true || value === '1' || value === 1));
	};
	return o;
}

function addIntValue(sec, name, title, desc, datatype) {
	var o = sec.option(form.Value, name, title, desc);
	o.datatype = datatype || 'uinteger';
	o.rmempty = false;
	o.cfgvalue = function(sid) {
		var v = this.map.data.get(this.config, sid, this.option);
		return (v !== undefined && v !== null) ? String(v) : '';
	};
	o.write = function(sid, value) {
		var n = parseInt(value, 10);
		this.map.data.set(this.config, sid, this.option, isNaN(n) ? 0 : n);
	};
	return o;
}

function addPortList(sec, name, title, desc) {
	var o = sec.option(form.DynamicList, name, title, desc);
	o.datatype = 'port';
	o.cfgvalue = function(sid) {
		var arr = this.map.data.get(this.config, sid, this.option) || [];
		return Array.isArray(arr) ? arr.map(String) : [];
	};
	o.write = function(sid, value) {
		var out = [];
		(Array.isArray(value) ? value : [value]).forEach(function(item) {
			var p = parseInt(item, 10);
			if (!isNaN(p) && p >= 1 && p <= 65535) out.push(p);
		});
		this.map.data.set(this.config, sid, this.option, out);
	};
	return o;
}

function addJsonValue(sec, name, title, desc) {
	var o = sec.option(form.TextValue, name, title, desc);
	o.rows = 6;
	o.monospace = true;
	o.cfgvalue = function(sid) {
		var v = this.map.data.get(this.config, sid, this.option);
		return JSON.stringify(v != null ? v : {}, null, 2);
	};
	o.validate = function(sid, value) {
		try {
			JSON.parse(value || '{}');
			return true;
		} catch (e) {
			return 'Invalid JSON: ' + e.message;
		}
	};
	o.write = function(sid, value) {
		this.map.data.set(this.config, sid, this.option, JSON.parse(value || '{}'));
	};
	return o;
}

return view.extend({
	_map: null,
	_cfg: null,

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
		this._cfg = cfg;

		var formData = {
			main: cfg,
			auto_peers: cfg.auto_peers || {},
			firewall: cfg.firewall || {},
			jumper: cfg.jumper || {},
			tunnel_routing: cfg.tunnel_routing || {},
			raw_holder: { raw: res.raw || '' }
		};

		var m = new form.JSONMap(
			formData,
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
		if (cfg.tunnel_routing)
			s.tab('ckr', tr('CKR (Tunnel Routing)'));
		s.tab('raw', tr('Raw TOML'));

		// General
		s.taboption('general', form.Value, 'if_name', tr('Interface name'), tr('"auto" (ygg0) or "none" to disable TUN'));
		addIntValue(s.taboption_ref ? s : s, 'if_mtu', tr('Interface MTU'));
		var oMtu = s.children.pop(); oMtu.tab = 'general'; s.tabs.general.children.push(oMtu);

		s.taboption('general', form.Value, 'admin_listen', tr('Admin socket'));
		s.taboption('general', form.DynamicList, 'listen', tr('Listen addresses'));
		var oGp = s.taboption('general', form.Value, 'group_password', tr('Group password'), tr('Private network password for encrypted sessions (empty = open mesh)'));
		oGp.password = true;

		var oPriv = addBoolFlag(s, 'node_info_privacy', tr('Hide node_info'));
		oPriv.tab = 'general'; s.children.pop(); s.tabs.general.children.push(oPriv);

		s.taboption('general', form.DynamicList, 'allowed_public_keys', tr('Allowed public keys'), tr('If non-empty, only these peer keys may connect'));
		var oPk = s.taboption('general', form.Value, 'private_key', tr('Private key (hex)'), tr('Changing private key changes your Yggdrasil IPv6 address and restarts the node'));
		oPk.password = true;

		// Peers & AutoPeers
		s.taboption('peers', form.DynamicList, 'peers', tr('Configured peers'));

		var sa = m.section(form.NamedSection, 'auto_peers', 'auto_peers', tr('AutoPeers'));
		sa.anonymous = true;
		addBoolFlag(sa, 'enable', tr('Enable AutoPeers'));
		addIntValue(sa, 'target_peers', tr('Target global peers'));
		sa.option(form.DynamicList, 'schemes', tr('Allowed schemes'));
		sa.option(form.DynamicList, 'sources', tr('Peer sources (URLs)'));
		addIntValue(sa, 'manual_cooldown_secs', tr('Manual peer cooldown (s)'));

		// Firewall
		var sf = m.section(form.NamedSection, 'firewall', 'firewall', tr('Firewall'));
		sf.anonymous = true;
		addBoolFlag(sf, 'enable', tr('Enable built-in firewall'));
		addBoolFlag(sf, 'allow_icmp_echo', tr('Allow ICMPv6 Echo (ping)'));
		addPortList(sf, 'open_tcp', tr('Open TCP ports'));
		addPortList(sf, 'open_udp', tr('Open UDP ports'));
		sf.option(form.DynamicList, 'open_all_for', tr('Trusted subnets (open_all_for)'));

		// Jumper & Multicast
		var sj = m.section(form.NamedSection, 'jumper', 'jumper', tr('Jumper'));
		sj.anonymous = true;
		addBoolFlag(sj, 'enable', tr('Enable Jumper (P2P NAT traversal)'));
		addBoolFlag(sj, 'legacy_compat', tr('Legacy compat (UDP:4701)'));
		addIntValue(sj, 'listen_port', tr('Legacy listen port'), '', 'port');
		addBoolFlag(sj, 'allow_ipv4', tr('Allow IPv4 traversal'));
		addBoolFlag(sj, 'allow_ipv6', tr('Allow IPv6 traversal'));
		addBoolFlag(sj, 'only_peers_advertising_jumper', tr('Only peers advertising jumper'));
		addBoolFlag(sj, 'avoid_redundant_peering', tr('Avoid redundant peering'));
		addIntValue(sj, 'retry_cooldown_secs', tr('Retry cooldown (s)'));
		sj.option(form.DynamicList, 'stun_servers', tr('STUN servers'));
		sj.option(form.DynamicList, 'whitelist', tr('Jumper whitelist'));

		var omc = addJsonValue(s, 'multicast_interfaces', tr('Multicast interfaces (JSON)'));
		omc.tab = 'jumper'; s.children.pop(); s.tabs.jumper.children.push(omc);

		// CKR
		if (cfg.tunnel_routing) {
			var sc = m.section(form.NamedSection, 'tunnel_routing', 'tunnel_routing', tr('CKR (Tunnel Routing)'));
			sc.anonymous = true;
			addBoolFlag(sc, 'enable', tr('Enable CKR'));
			addBoolFlag(sc, 'yggdrasil_routing', tr('Route standard Yggdrasil (0200::/7)'));
			addBoolFlag(sc, 'install_system_routes', tr('Install system routes'));
			sc.option(form.DynamicList, 'ip_addresses', tr('TUN IP addresses'));
			addJsonValue(sc, 'remote_subnets', tr('Remote subnets (JSON: pubkey -> [cidrs])'));
		}

		// Raw TOML helper in raw tab
		var rawBox = s.taboption('raw', form.TextValue, '_raw_toml_unused', tr('Raw /etc/yggdrasil/yggdrasil.toml'));
		rawBox.rows = 22;
		rawBox.monospace = true;
		rawBox.cfgvalue = function() { return formData.raw_holder.raw; };
		rawBox.write = function(sid, val) { formData.raw_holder.raw = val; };
		var saveRawBtn = s.taboption('raw', form.Button, '_save_raw', '');
		saveRawBtn.inputstyle = 'save';
		saveRawBtn.inputtitle = tr('Save Raw TOML');
		saveRawBtn.onclick = function() {
			var el = document.querySelector('textarea');
			var raw = el ? el.value : formData.raw_holder.raw;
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

