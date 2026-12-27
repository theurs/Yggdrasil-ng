'use strict';
'require baseclass';
'require request';

return baseclass.extend({
	_dict: {},

	load: function() {
		var self = this;
		var rawLang = (L.env && L.env.lang)
			|| (document.documentElement && document.documentElement.lang)
			|| (typeof navigator !== 'undefined' && navigator.language)
			|| 'en';
		var lang = String(rawLang).trim().toLowerCase().replace(/_/g, '-');
		if (lang === 'en' || lang.indexOf('en-') === 0) {
			self._dict = {};
			return Promise.resolve({});
		}
		var shortLang = lang.split('-')[0];
		var url = L.resource('view/yggdrasil-ng/translations.json');
		return request.get(url).then(function(res) {
			if (!res || !res.ok) return {};
			var data = res.json();
			var alias = (shortLang === 'zh' && lang !== 'zh-tw' && lang !== 'zh-hk') ? 'zh-cn'
				: (shortLang === 'pt' ? 'pt-br' : null);
			self._dict = (data && (data[lang] || data[shortLang] || (alias && data[alias]))) || {};
			return self._dict;
		}).catch(function() {
			self._dict = {};
			return {};
		});
	},

	tr: function(key) {
		return (this._dict && this._dict[key]) ? this._dict[key] : key;
	}
});