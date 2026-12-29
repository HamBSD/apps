/*
 * Copyright (c) 2026 Iain R. Learmonth <irl@hambsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* The map of aprsweb(8), which fetches the stations again every minute. */

(function () {
	'use strict';

	var REFRESH = 60;		/* seconds */
	var SYMBOLS = '/aprsweb/symbols/aprs-symbols-24-';
	var SYMBOL_SIZE = 24;		/* pixels */
	var SYMBOL_COLUMNS = 16;

	var div = document.getElementById('map');
	var timer;
	var updated = document.getElementById('updated');
	var note = document.getElementById('note');
	var map = L.map(div).setView([0, 0], 2);
	var markers = new Map();
	var icons = false;
	var fitted = false;

	L.tileLayer(div.dataset.tiles, {
		attribution: div.dataset.attribution,
		maxZoom: 19
	}).addTo(map);

	function sprite(sheet, chr) {
		var el = document.createElement('div');
		var n = chr.charCodeAt(0) - 33;

		el.className = 'symbol';
		if (n >= 0 && n < 94) {
			el.style.backgroundImage =
			    'url("' + SYMBOLS + sheet + '.png")';
			el.style.backgroundPosition =
			    -(n % SYMBOL_COLUMNS) * SYMBOL_SIZE + 'px ' +
			    -Math.floor(n / SYMBOL_COLUMNS) * SYMBOL_SIZE +
			    'px';
		}
		return el;
	}

	function icon(place) {
		var el = sprite(place.symbol[0] === '/' ? 0 : 1,
		    place.symbol[1]);

		if (/^[0-9A-Z]/.test(place.symbol))
			el.appendChild(sprite(2, place.symbol[0]));
		return L.divIcon({
			className: '',
			html: el,
			iconSize: [SYMBOL_SIZE, SYMBOL_SIZE]
		});
	}

	function marker(place, type) {
		var at = [place.lat, place.lon];

		if (icons && place.symbol.length === 2)
			return L.marker(at, { icon: icon(place) });
		return L.circleMarker(at, {
			className: type,
			radius: 6
		});
	}

	/* The text is from other stations, so it is never used as HTML. */
	function popup(place, type) {
		var el = document.createElement('div');

		function line(text) {
			var row = document.createElement('div');

			row.textContent = text;
			return el.appendChild(row);
		}

		if (type === 'own')
			line(place.name);
		else {
			var link = document.createElement('a');

			link.href = div.dataset.station + place.id;
			link.textContent = place.name;
			el.appendChild(link);
		}
		line('Symbol ' + place.symbol);
		if (place.text)
			line('C: ' + place.text).className = 'comment';
		if (place.status)
			line('S: ' + place.status).className = 'status';
		if (place.owner)
			line('Permanent object of ' + place.owner);
		if (type === 'own') {
			line('Sent by this station');
			if (place.gps !== null)
				line(place.gps ? 'GPS fix' : 'No GPS fix');
		} else {
			if (place.range !== null)
				line(place.range + ' from this station');
			line('Heard on ' + place.port + ' ' + place.heard +
			    ' ago');
		}
		return el;
	}

	function show(place, type, seen) {
		var key = [type, place.kind, place.name,
		    place.owner].join(' ');
		var look = place.symbol + icons;
		var old = markers.get(key);

		seen.add(key);
		if (old && old.look === look) {
			old.marker.setLatLng([place.lat, place.lon]);
			old.marker.setPopupContent(popup(place, type));
			return;
		}
		if (old)
			old.marker.remove();
		old = { look: look, marker: marker(place, type) };
		old.marker.bindPopup(popup(place, type));
		old.marker.bindTooltip(
		    document.createTextNode(place.name),
		    { permanent: true, direction: 'right', offset: [8, 0] });
		old.marker.addTo(map);
		markers.set(key, old);
	}

	function update(places) {
		var seen = new Set();

		places.stations.forEach(function (place) {
			show(place, place.rf ? 'rf' : 'internet', seen);
		});
		places.beacons.forEach(function (place) {
			show(place, 'own', seen);
		});
		markers.forEach(function (m, key) {
			if (!seen.has(key)) {
				m.marker.remove();
				markers.delete(key);
			}
		});
		if (!fitted && markers.size > 0) {
			map.fitBounds(L.latLngBounds(Array.from(
			    markers.values(), function (m) {
				return m.marker.getLatLng();
			})), { maxZoom: 12, padding: [30, 30] });
			fitted = true;
		}
	}

	/* Without loading the page again, which would move the map. */
	document.getElementById('refresh').addEventListener('click',
	    function (event) {
		event.preventDefault();
		refresh();
	});

	function refresh() {
		fetch(div.dataset.stations).then(function (reply) {
			if (!reply.ok)
				throw new Error(reply.status);
			return reply.json();
		}).then(function (places) {
			update(places);
			updated.textContent = places.updated;
			note.textContent = '';
		}).catch(function () {
			note.textContent = 'The stations cannot be updated. ' +
			    'Trying again in a minute.';
		}).then(function () {
			clearTimeout(timer);
			timer = setTimeout(refresh, REFRESH * 1000);
		});
	}

	function start(found) {
		icons = found;
		refresh();
	}

	var probe = new Image();
	probe.onload = function () { start(true); };
	probe.onerror = function () { start(false); };
	probe.src = SYMBOLS + '0.png';
})();
