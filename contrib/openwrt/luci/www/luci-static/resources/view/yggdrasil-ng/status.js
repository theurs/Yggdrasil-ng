'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require view.yggdrasil-ng.i18n as i18n';

var callStatus = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'status',
	expect: {}
});

var callGetDebug = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'get_debug',
	expect: {}
});

var callGetDumpLogs = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'get_dumplogs',
	expect: {}
});

var callGetLogs = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'get_logs',
	params: ['lines'],
	expect: {}
});

var callService = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'service_action',
	params: ['action'],
	expect: {}
});

var callPeerAction = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'peer_action',
	params: ['action', 'uri'],
	expect: {}
});

var callUpdateNow = rpc.declare({
	object: 'luci.yggdrasil-ng',
	method: 'update_now',
	expect: {}
});

function fmtBytes(n) {
	n = Number(n || 0);
	var units = ['B', 'KB', 'MB', 'GB', 'TB'];
	var i = 0;
	while (n >= 1024 && i < units.length - 1) {
		n /= 1024;
		i++;
	}
	return i === 0 ? (n + ' B') : (n.toFixed(2) + ' ' + units[i]);
}

function fmtUptime(s) {
	s = Math.floor(Number(s || 0));
	var h = Math.floor(s / 3600);
	var m = Math.floor((s % 3600) / 60);
	var sec = s % 60;
	if (h > 0) return h + 'h ' + m + 'm ' + sec + 's';
	if (m > 0) return m + 'm ' + sec + 's';
	return sec + 's';
}

return view.extend({
	load: function() {
		return Promise.all([
			i18n.load(),
			callStatus()
		]);
	},

	render: function(results) {
		var tr = i18n.tr.bind(i18n);
		var data = results[1] || {};

		var infoNode = E('div', { 'class': 'cbi-section' });
		var peersNode = E('div', { 'class': 'cbi-section' });
		var sessionsNode = E('div', { 'class': 'cbi-section' });
		var peerInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': 'tls://host:port',
			'style': 'min-width:260px;margin-right:8px;'
		});

		var showRpcError = function(res, fallback) {
			var msg = (res && res.error) ? res.error : tr(fallback);
			ui.addNotification(null, E('p', {}, String(msg)), 'error');
		};

		var doService = function(act) {
			return callService(act).then(function(res) {
				if (!res || !res.ok)
					showRpcError(res, 'Action failed');
				return callStatus().then(updateUI);
			}).catch(function(err) {
				showRpcError({ error: err && err.message }, 'Action failed');
			});
		};

		var doUpdate = function() {
			ui.addNotification(null, E('p', tr('Checking for updates...')), 'info');
			return callUpdateNow().then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('pre', { 'style': 'white-space:pre-wrap;margin:0;' }, res.message || tr('Update check completed.')), 'info');
				} else {
					showRpcError(res, 'Update failed');
				}
				return callStatus().then(updateUI);
			}).catch(function() {
				ui.addNotification(null, E('p', {}, tr('Update request timed out (the daemon may still be downloading in the background).')), 'warning');
			});
		};

		var showDebug = function() {
			return callGetDebug().then(function(res) {
				var body = (res && res.ok)
					? E('pre', { 'style': 'max-height:60vh;overflow:auto;' }, JSON.stringify(res.debug, null, 2))
					: E('p', {}, (res && res.error) ? res.error : tr('Error'));
				ui.showModal(tr('Diagnostics'), [
					body,
					E('div', { 'class': 'right' }, [
						E('button', { 'class': 'btn', 'click': ui.hideModal }, tr('Close'))
					])
				]);
			}).catch(function(err) {
				showRpcError({ error: err && err.message }, 'Error');
			});
		};

		var showDumpLogs = function() {
			return callGetDumpLogs().then(function(res) {
				var jsonText = (res && res.ok)
					? JSON.stringify(res.dumplogs, null, 2)
					: '';
				var body = (res && res.ok)
					? E('pre', { 'style': 'max-height:60vh;overflow:auto;font-size:12px;' }, jsonText)
					: E('p', {}, (res && res.error) ? res.error : tr('Error'));
				var buttons = [];
				if (res && res.ok) {
					buttons.push(E('button', {
						'class': 'btn cbi-button-action',
						'style': 'margin-right:8px;',
						'click': function() {
							var blob = new Blob([jsonText], { type: 'application/json' });
							var url = URL.createObjectURL(blob);
							var a = document.createElement('a');
							a.href = url;
							a.download = 'yggdrasil-dumplogs.json';
							document.body.appendChild(a);
							a.click();
							document.body.removeChild(a);
							setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
						}
					}, tr('Download JSON')));
				}
				buttons.push(E('button', { 'class': 'btn', 'click': ui.hideModal }, tr('Close')));
				ui.showModal(tr('Dump Logs'), [
					body,
					E('div', { 'class': 'right' }, buttons)
				]);
			}).catch(function(err) {
				showRpcError({ error: err && err.message }, 'Error');
			});
		};

		var showLogs = function() {
			var pre = E('pre', { 'style': 'max-height:60vh;overflow:auto;font-size:12px;' }, '');
			var sel = E('select', { 'class': 'cbi-input-select', 'style': 'width:auto;margin-right:8px;' }, [
				E('option', { 'value': '50' }, '50'),
				E('option', { 'value': '100', 'selected': 'selected' }, '100'),
				E('option', { 'value': '250' }, '250'),
				E('option', { 'value': '500' }, '500')
			]);
			var loadLines = function() {
				var n = parseInt(sel.value, 10) || 100;
				return callGetLogs(n).then(function(res) {
					pre.textContent = (res && res.ok && Array.isArray(res.lines))
						? res.lines.join('\n')
						: ((res && res.error) ? res.error : tr('Error'));
				}).catch(function(err) {
					pre.textContent = (err && err.message) || tr('Error');
				});
			};
			sel.addEventListener('change', loadLines);
			loadLines().then(function() {
				ui.showModal(tr('Logs'), [
					E('div', { 'style': 'margin-bottom:8px;' }, [
						E('span', { 'style': 'margin-right:6px;' }, tr('Lines') + ':'),
						sel,
						E('button', { 'class': 'btn', 'click': loadLines }, tr('Refresh'))
					]),
					pre,
					E('div', { 'class': 'right' }, [
						E('button', { 'class': 'btn', 'click': ui.hideModal }, tr('Close'))
					])
				]);
			});
		};

		var updateUI = function(d) {
			var s = d.self || {};
			var t = d.tun || {};
			var badge = d.running
				? E('span', { 'class': 'label success' }, tr('Running'))
				: E('span', { 'class': 'label important' }, tr('Stopped'));
			var autostartBtn = d.enabled
				? E('button', { 'class': 'btn', 'click': function() { doService('disable'); } }, tr('Disable autostart'))
				: E('button', { 'class': 'btn', 'click': function() { doService('enable'); } }, tr('Enable autostart'));

			var rows = [
				[tr('Service'), E('span', {}, [
					badge, ' ',
					E('button', { 'class': 'btn cbi-button-apply', 'style': 'margin-left:10px;', 'click': function() { doService('start'); } }, tr('Start')), ' ',
					E('button', { 'class': 'btn cbi-button-reset', 'click': function() { doService('stop'); } }, tr('Stop')), ' ',
					E('button', { 'class': 'btn cbi-button-action', 'click': function() { doService('restart'); } }, tr('Restart')), ' ',
					autostartBtn, ' ',
					E('button', { 'class': 'btn', 'click': doUpdate }, tr('Update')), ' ',
					E('button', { 'class': 'btn', 'click': showLogs }, tr('Logs')), ' ',
					E('button', { 'class': 'btn', 'click': showDumpLogs }, tr('Dump Logs')), ' ',
					E('button', { 'class': 'btn', 'click': showDebug }, tr('Diagnostics'))
				])],
				[tr('Version'), d.version || '-'],
				[tr('IPv6 address'), E('code', {}, s.address || '-')],
				[tr('IPv6 subnet'), E('code', {}, s.subnet || '-')],
				[tr('Public key'), E('code', { 'style': 'word-break:break-all;' }, s.key || '-')],
				[tr('TUN interface'), t.enabled ? (t.name + ' (MTU ' + t.mtu + ')') : '-'],
				[tr('Coordinates'), JSON.stringify(s.coordinates || [])],
				[tr('Routing entries'), String(s.routing_entries != null ? s.routing_entries : '-')]
			];

			var tbl = E('table', { 'class': 'table' }, rows.map(function(r) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'style': 'width:25%;font-weight:bold;' }, r[0]),
					E('td', { 'class': 'td left' }, r[1])
				]);
			}));
			var header = [E('h3', {}, tr('Yggdrasil NG Status'))];
			if (d.running && !d.admin_listen) {
				header.push(E('div', { 'class': 'alert-message warning' }, tr('Admin socket is disabled (admin_listen = "none"). Live status and controls are unavailable.')));
			}
			header.push(tbl);
			L.dom.content(infoNode, header);

			var peers = d.peers || [];
			var peerRows = [E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, 'URI'),
				E('th', { 'class': 'th' }, tr('State')),
				E('th', { 'class': 'th' }, tr('Direction')),
				E('th', { 'class': 'th' }, tr('IPv6 address')),
				E('th', { 'class': 'th' }, tr('Latency')),
				E('th', { 'class': 'th' }, tr('Cost')),
				E('th', { 'class': 'th' }, tr('Uptime')),
				E('th', { 'class': 'th' }, tr('Traffic (RX / TX)')),
				E('th', { 'class': 'th' }, tr('Rate (RX / TX)')),
				E('th', { 'class': 'th' }, tr('Last Error')),
				E('th', { 'class': 'th' }, '')
			])];

			peers.forEach(function(p) {
				var lat = (p.latency && p.latency > 0) ? (p.latency.toFixed(1) + ' ms') : '-';
				var cost = (p.cost && p.cost > 0) ? String(p.cost) : '-';
				var rate = ((p.rx_rate || 0) > 0 || (p.tx_rate || 0) > 0)
					? (fmtBytes(p.rx_rate) + '/s / ' + fmtBytes(p.tx_rate) + '/s') : '-';
				peerRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'style': 'word-break:break-all;' }, p.uri),
					E('td', { 'class': 'td' }, p.up ? E('span', { 'class': 'label success' }, tr('Up')) : E('span', { 'class': 'label' }, tr('Down'))),
					E('td', { 'class': 'td' }, p.inbound ? tr('In') : tr('Out')),
					E('td', { 'class': 'td' }, E('code', {}, p.address || '-')),
					E('td', { 'class': 'td' }, lat),
					E('td', { 'class': 'td' }, cost),
					E('td', { 'class': 'td' }, p.up ? fmtUptime(p.uptime) : '-'),
					E('td', { 'class': 'td' }, fmtBytes(p.bytes_recvd) + ' / ' + fmtBytes(p.bytes_sent)),
					E('td', { 'class': 'td' }, rate),
					E('td', { 'class': 'td' }, p.last_error || '-'),
					E('td', { 'class': 'td' }, (!p.inbound) ? E('button', {
						'class': 'btn cbi-button-remove',
						'title': tr('Removes peer until reload/restart (auto peers may reconnect)'),
						'click': function() {
							callPeerAction('removePeer', p.uri).then(function(res) {
								if (!res || !res.ok)
									showRpcError(res, 'Action failed');
								return callStatus().then(updateUI);
							}).catch(function(err) {
								showRpcError({ error: err && err.message }, 'Action failed');
							});
						}
					}, tr('Remove')) : '')
				]));
			});

			L.dom.content(peersNode, [
				E('h3', {}, tr('Peers') + ' (' + peers.length + ')'),
				E('div', { 'style': 'margin-bottom:10px;' }, [
					peerInput,
					E('button', {
						'class': 'btn cbi-button-add',
						'click': function() {
							var uri = peerInput.value.trim();
							if (!uri) return;
							callPeerAction('addPeer', uri).then(function(res) {
								if (res && res.ok) {
									peerInput.value = '';
								} else {
									showRpcError(res, 'Action failed');
								}
								return callStatus().then(updateUI);
							}).catch(function(err) {
								showRpcError({ error: err && err.message }, 'Action failed');
							});
						}
					}, tr('Add'))
				]),
				peers.length ? E('table', { 'class': 'table' }, peerRows) : E('p', {}, tr('No peers connected.'))
			]);

			var sessions = d.sessions || [];
			var sessRows = [E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, tr('IPv6 address')),
				E('th', { 'class': 'th' }, tr('Public key')),
				E('th', { 'class': 'th' }, tr('Uptime')),
				E('th', { 'class': 'th' }, tr('Traffic (RX / TX)'))
			])];
			sessions.forEach(function(se) {
				sessRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('code', {}, se.address || '-')),
					E('td', { 'class': 'td', 'style': 'word-break:break-all;' }, E('code', {}, se.key || '-')),
					E('td', { 'class': 'td' }, fmtUptime(se.uptime)),
					E('td', { 'class': 'td' }, fmtBytes(se.bytes_recvd) + ' / ' + fmtBytes(se.bytes_sent))
				]));
			});
			L.dom.content(sessionsNode, [
				E('h3', {}, tr('Active Sessions') + ' (' + sessions.length + ')'),
				sessions.length ? E('table', { 'class': 'table' }, sessRows) : E('p', {}, tr('No active sessions.'))
			]);
		};

		updateUI(data);
		poll.add(function() {
			return callStatus().then(updateUI);
		}, 5);

		return E('div', { 'class': 'cbi-map' }, [infoNode, peersNode, sessionsNode]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});