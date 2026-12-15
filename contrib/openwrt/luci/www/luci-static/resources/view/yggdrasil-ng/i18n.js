'use strict';
'require baseclass';
'require request';

return baseclass.extend({
	_dict: null,

	load: function() {
		if (this._dict !== null)
			return Promise.resolve(this._dict);

		var envLang = (L.env && L.env.lang && L.env.lang !== 'auto')
			? L.env.lang
			: (document.documentElement.getAttribute('lang') || navigator.language || 'en');
		var raw = String(envLang).toLowerCase().replace('_', '-');
		if (raw === 'en' || raw === 'c') {
			this._dict = {};
			return Promise.resolve(this._dict);
		}

		return request.get(L.resource('view/yggdrasil-ng/translations.json'), { cache: true })
			.then(L.bind(function(res) {
				var all = {};
				try { all = res.json() || {}; } catch (e) {}
				var shortLang = raw.split('-')[0];
				this._dict = all[raw] || all[shortLang] || {};
				return this._dict;
			}, this))
			.catch(L.bind(function() {
				this._dict = {};
				return this._dict;
			}, this));
	},

	tr: function(key) {
		if (this._dict && Object.prototype.hasOwnProperty.call(this._dict, key))
			return this._dict[key];
		return _(key);
	}
});
