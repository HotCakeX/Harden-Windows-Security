// MIT License
//
// Copyright (c) 2023-Present - Violet Hansen - (aka HotCakeX on GitHub) - Email Address: spynetgirl@outlook.com
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// See here for more information: https://github.com/HotCakeX/Harden-Windows-Security/blob/main/LICENSE
//

// Runs in the page and in each of its frames before their own scripts.
// For every player built on Media Source Extensions it notes which requests the data it hands to the browser's decoder
// came from, by following the buffers that the page's XMLHttpRequest and fetch responses return, directly or through
// their streams, blobs and copies. That shows the files a player streams in byte ranges and the segments it plays,
// even when the page loads no manifest. A byte range carried in the query string, such as bytestart and byteend,
// is taken out so the address names the whole file.
// It also recognizes playlists and manifests in those responses by their content rather than their address, and
// finds manifests embedded in the page's data, such as the MPD text that social networks send with each video.
// The original functions run unchanged and only their results are observed, so pages work as before.
// The Media Capture dialog registers it with AddScriptToExecuteOnDocumentCreatedAsync before the first page loads.

(() => {
	'use strict';
	const storeName = '__hssMediaCapture';
	if (Object.prototype.hasOwnProperty.call(window, storeName)) {
		return;
	}

	const maxTextLength = 8388608;
	const maxManifestLength = 4194304;
	const maxQueuedLength = 16777216;
	const maxPageTextLength = 33554432;
	const maxFound = 96;
	const maxPlayers = 64;
	const maxFilesPerBuffer = 16;
	const maxSegmentsPerBuffer = 4096;
	const maxFingerprints = 512;
	const maxRecentMedia = 96;
	const maxWalkNodes = 250000;
	const fingerprintLength = 32;

	const documentId = Math.random().toString(36).slice(2, 10);
	const found = [];
	const foundKeys = new Set();
	const players = [];
	const playerOfSource = new WeakMap();
	const playerOfUrl = new Map();
	const bufferOf = new WeakMap();
	const origins = new WeakMap();
	const fingerprints = new Map();
	const requestOf = new WeakMap();
	const listeningRequests = new WeakSet();
	const responseOf = new WeakMap();
	const streamOf = new WeakMap();
	const readerOf = new WeakMap();
	const blobOf = new WeakMap();
	const fileReaderOf = new WeakMap();
	const recentMedia = [];
	const scannedScripts = new WeakSet();
	let queuedLength = 0;
	let pageTextLength = 0;
	let nextPlayer = 0;

	const isWebUrl = (url) => typeof url === 'string' && /^https?:\/\//i.test(url);

	const absoluteUrl = (url) => {
		try {
			return new URL(String(url), location.href).href;
		} catch (error) {
			return '';
		}
	};

	const hashText = (text) => {
		let hash = 2166136261;
		const step = text.length > 1048576 ? Math.floor(text.length / 262144) : 1;
		for (let index = 0; index < text.length; index += step) {
			hash = Math.imul(hash ^ text.charCodeAt(index), 16777619);
		}
		return (hash >>> 0).toString(36);
	};

	const report = (format, url, text, embedded) => {
		if (found.length >= maxFound || url.length > 8192) {
			return;
		}

		const key = text.length === 0 ? format + '\n' + url : format + '\n' + text.length + ':' + hashText(text) + (embedded ? '' : '\n' + url);
		if (foundKeys.has(key) || queuedLength + text.length > maxQueuedLength) {
			return;
		}

		if (foundKeys.size >= 4096) {
			foundKeys.clear();
		}

		foundKeys.add(key);
		queuedLength += text.length;
		found.push({ f: format, u: url, t: text, e: embedded });
	};

	const reportLink = (value, base) => {
		const link = absoluteUrl(value.replace(/\\u([0-9a-fA-F]{4})/g, (match, code) => String.fromCharCode(parseInt(code, 16))).replace(/\\\//g, '/').replace(/&amp;/g, '&').replace(/\\+$/, ''));
		if (isWebUrl(link) && link !== base) {
			report('LINK', link, '', true);
		}
	};

	const manifestPathPattern = /\.(?:m3u8|mpd)$/i;
	const manifestNamePattern = /(?:^|[_.-])(?:hls|HLS|Hls|m3u8|M3U8|dash|DASH|Dash|mpd|MPD)(?:$|[_.A-Z0-9-])|[Mm]anifest/;

	const isManifestLink = (value) => {
		try {
			return manifestPathPattern.test(new URL(value).pathname);
		} catch (error) {
			return false;
		}
	};

	const inspectString = (name, value, base) => {
		if (value.length < 8 || value.length > maxManifestLength) {
			return;
		}

		let text = value;
		if (/^%3C/i.test(text)) {
			try {
				text = decodeURIComponent(text.replace(/\+/g, ' '));
			} catch (error) {
				return;
			}
		}

		const start = text.replace(/^[\uFEFF\s]+/, '');
		if (start.startsWith('#EXTM3U')) {
			report('HLS', base, text, true);
		} else if (start.charCodeAt(0) === 60 && /<MPD[\s>]/.test(start.slice(0, 4096))) {
			report('DASH', base, text, true);
		} else if (/^(?:https?:)?\/\//i.test(value) && value.length <= 8192) {
			const link = absoluteUrl(value);
			if (isWebUrl(link) && (isManifestLink(link) || manifestNamePattern.test(name))) {
				report('LINK', link, '', true);
			}
		}
	};

	const walk = (root, base) => {
		const stack = [['', root]];
		let visited = 0;
		while (stack.length > 0 && visited < maxWalkNodes) {
			const [name, value] = stack.pop();
			visited++;
			if (typeof value === 'string') {
				inspectString(name, value, base);
			} else if (Array.isArray(value)) {
				for (let index = value.length - 1; index >= 0; index--) {
					stack.push([name, value[index]]);
				}
			} else if (value !== null && typeof value === 'object') {
				for (const key of Object.keys(value)) {
					stack.push([key, value[key]]);
				}
			}
		}
	};

	const parseJson = (text) => {
		const values = [];
		const body = text.replace(/^\s*for\s*\(\s*;\s*;\s*\)\s*;/, '');
		try {
			values.push(JSON.parse(body));
			return values;
		} catch (error) {
		}

		for (const line of body.split('\n')) {
			const trimmed = line.trim();
			if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
				try {
					values.push(JSON.parse(trimmed));
				} catch (error) {
				}
			}
		}

		return values;
	};

	const findQuotedManifests = (text, base) => {
		const marker = /<MPD[\s>]|\\u003cMPD[\s>\\]|#EXTM3U/gi;
		let match;
		let count = 0;
		while ((match = marker.exec(text)) !== null && count < 32) {
			count++;
			let open = match.index - 1;
			while (open >= 0 && match.index - open < 256) {
				if (text.charCodeAt(open) === 34 && !isEscaped(text, open)) {
					break;
				}
				open--;
			}

			if (open < 0 || match.index - open >= 256) {
				continue;
			}

			let close = match.index;
			while (close < text.length && close - match.index < maxManifestLength) {
				close = text.indexOf('"', close);
				if (close < 0 || !isEscaped(text, close)) {
					break;
				}
				close++;
			}

			if (close < 0 || close >= text.length) {
				continue;
			}

			try {
				const value = JSON.parse(text.slice(open, close + 1));
				if (typeof value === 'string') {
					inspectString('', value, base);
				}
			} catch (error) {
			}

			marker.lastIndex = close + 1;
		}
	};

	const isEscaped = (text, index) => {
		let backslashes = 0;
		for (let position = index - 1; position >= 0 && text.charCodeAt(position) === 92; position--) {
			backslashes++;
		}
		return backslashes % 2 === 1;
	};

	const linkPattern = /https?:(?:\\?\/){2}[^\s"'<>()[\]{}|^`]+?\.(?:m3u8|mpd)(?![a-z0-9])(?:[?#][^\s"'<>()[\]{}|^`]*)?/gi;

	const findLinks = (text, base) => {
		let count = 0;
		for (const match of text.matchAll(linkPattern)) {
			if (++count > 48) {
				break;
			}
			reportLink(match[0], base);
		}
	};

	const sniffText = (text, url, isPageData) => {
		if (typeof text !== 'string' || text.length < 8 || text.length > maxTextLength) {
			return;
		}

		const head = text.slice(0, 4096).replace(/^[\uFEFF\s]+/, '');
		if (!isPageData && head.startsWith('#EXTM3U')) {
			report('HLS', url, text, false);
			return;
		}

		if (!isPageData && head.charCodeAt(0) === 60 && /<MPD[\s>]/.test(head)) {
			report('DASH', url, text, false);
			return;
		}

		const hasManifest = /MPD|#EXTM3U/.test(text);
		const hasLink = text.includes('.m3u8') || text.includes('.mpd');
		if (!hasManifest && !hasLink) {
			return;
		}

		if (/^(?:\s*for\s*\(\s*;\s*;\s*\)\s*;)?\s*[{[]/.test(head)) {
			const values = parseJson(text);
			if (values.length > 0) {
				for (const value of values) {
					walk(value, url);
				}
				return;
			}
		}

		if (hasManifest) {
			findQuotedManifests(text, url);
		}

		if (hasLink) {
			findLinks(text, url);
		}
	};

	const sniffBytes = (buffer, url) => {
		if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 8 || buffer.byteLength > maxManifestLength) {
			return;
		}

		const head = new Uint8Array(buffer, 0, Math.min(64, buffer.byteLength));
		let index = head[0] === 0xEF && head[1] === 0xBB && head[2] === 0xBF ? 3 : 0;
		while (index < head.length && (head[index] === 32 || head[index] === 9 || head[index] === 10 || head[index] === 13)) {
			index++;
		}

		if (head[index] === 35 || head[index] === 60) {
			try {
				sniffText(new TextDecoder().decode(buffer), url, false);
			} catch (error) {
			}
		}
	};

	const looksLikeMedia = (view) => {
		if (view.length < 12) {
			return false;
		}

		const type = String.fromCharCode(view[4], view[5], view[6], view[7]);
		return /^(?:ftyp|styp|moof|moov|sidx|mdat|free|emsg|prft)$/.test(type)
			|| (view[0] === 0x47 && (view.length < 189 || view[188] === 0x47))
			|| (view[0] === 0x1A && view[1] === 0x45 && view[2] === 0xDF && view[3] === 0xA3)
			|| (view[0] === 0x49 && view[1] === 0x44 && view[2] === 0x33)
			|| (view[0] === 0xFF && (view[1] & 0xF6) === 0xF0);
	};

	const splitQuery = (url) => {
		const hashIndex = url.indexOf('#');
		const base = hashIndex >= 0 ? url.slice(0, hashIndex) : url;
		const queryIndex = base.indexOf('?');
		if (queryIndex < 0) {
			return { path: base, parts: [] };
		}

		const parts = [];
		for (const part of base.slice(queryIndex + 1).split('&')) {
			const separator = part.indexOf('=');
			let name = separator >= 0 ? part.slice(0, separator) : part;
			try {
				name = decodeURIComponent(name.replace(/\+/g, ' '));
			} catch (error) {
			}
			parts.push({ raw: part, name: name, value: separator >= 0 ? part.slice(separator + 1) : '' });
		}

		return { path: base.slice(0, queryIndex), parts: parts };
	};

	const joinQuery = (query, removed) => {
		const kept = query.parts.filter((part) => part.raw.length > 0 && !removed.includes(part));
		return query.path + (kept.length > 0 ? '?' + kept.map((part) => part.raw).join('&') : '');
	};

	const fits = (first, last, length) => last >= first && (length < 0 || last - first + 1 === length || last - first === length);

	const describeSource = (url, range, length) => {
		if (/^\s*bytes\s*=\s*\d+\s*-/i.test(range)) {
			return { file: url, ranged: true };
		}

		const query = splitQuery(url);
		for (const part of query.parts) {
			const match = /^(\d+)-(\d+)$/.exec(part.value);
			if (match !== null && /range|bytes/i.test(part.name) && fits(Number(match[1]), Number(match[2]), length)) {
				return { file: joinQuery(query, [part]), ranged: true };
			}
		}

		let first = null;
		let last = null;
		for (const part of query.parts) {
			if (!/^\d{1,15}$/.test(part.value)) {
				continue;
			}

			if (first === null && /start|begin|from/i.test(part.name)) {
				first = part;
			} else if (last === null && /end|stop|to$/i.test(part.name)) {
				last = part;
			}
		}

		if (first !== null && last !== null && fits(Number(first.value), Number(last.value), length) && (length >= 0 || (/byte/i.test(first.name) && /byte/i.test(last.name)))) {
			return { file: joinQuery(query, [first, last]), ranged: true };
		}

		return { file: url, ranged: false };
	};

	const fingerprintOf = (view) => String.fromCharCode.apply(null, view.subarray(0, fingerprintLength));

	const remember = (view, origin) => {
		if (view.length < 16) {
			return;
		}

		const key = fingerprintOf(view);
		fingerprints.delete(key);
		fingerprints.set(key, origin);
		if (fingerprints.size > maxFingerprints) {
			fingerprints.delete(fingerprints.keys().next().value);
		}
	};

	const noteMedia = (file) => {
		const index = recentMedia.indexOf(file);
		if (index >= 0) {
			recentMedia.splice(index, 1);
		}

		recentMedia.push(file);
		if (recentMedia.length > maxRecentMedia) {
			recentMedia.shift();
		}
	};

	const tagBuffer = (buffer, url, range) => {
		if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 16 || !isWebUrl(url)) {
			return;
		}

		const origin = describeSource(url, range, buffer.byteLength);
		const view = new Uint8Array(buffer, 0, Math.min(fingerprintLength, buffer.byteLength));
		origins.set(buffer, origin);
		if (origin.ranged || looksLikeMedia(new Uint8Array(buffer, 0, Math.min(256, buffer.byteLength)))) {
			remember(view, origin);
			noteMedia(origin.file);
		}
	};

	const tagChunk = (chunk, state) => {
		if (!(chunk instanceof Uint8Array) || chunk.byteLength === 0) {
			return;
		}

		if (state.offset === 0) {
			state.media = state.origin.ranged || looksLikeMedia(chunk.subarray(0, 256));
			if (state.media) {
				noteMedia(state.origin.file);
			}
		}

		state.offset += chunk.byteLength;
		if (!state.media) {
			return;
		}

		if (chunk.byteOffset === 0 && chunk.byteLength === chunk.buffer.byteLength) {
			origins.set(chunk.buffer, state.origin);
		}

		remember(chunk, state.origin);
	};

	const textTypePattern = /json|text\/|javascript|xml|mpegurl/i;

	const collectText = (chunk, state) => {
		if (!(chunk instanceof Uint8Array)) {
			return;
		}

		if (state.textLength + chunk.byteLength > maxTextLength) {
			state.text = null;
			return;
		}

		state.text.push(chunk.slice());
		state.textLength += chunk.byteLength;
	};

	const sniffCollectedText = (state) => {
		const joined = new Uint8Array(state.textLength);
		let offset = 0;
		for (const part of state.text) {
			joined.set(part, offset);
			offset += part.byteLength;
		}

		state.text = null;
		sniffText(new TextDecoder().decode(joined), state.url, false);
	};

	const readRange = (headers) => {
		try {
			return headers ? headers.get('range') || '' : '';
		} catch (error) {
			return '';
		}
	};

	const playerFor = (mediaSource) => {
		let player = playerOfSource.get(mediaSource);
		if (player === undefined) {
			player = { id: documentId + ':' + (++nextPlayer), buffers: [], url: '' };
			playerOfSource.set(mediaSource, player);
			players.push(player);
			if (players.length > maxPlayers) {
				const removed = players.shift();
				if (removed.url.length > 0) {
					playerOfUrl.delete(removed.url);
				}
			}
		}

		return player;
	};

	const recordAppend = (record, data) => {
		let buffer = null;
		let offset = 0;
		if (data instanceof ArrayBuffer) {
			buffer = data;
		} else if (data && data.buffer instanceof ArrayBuffer) {
			buffer = data.buffer;
			offset = data.byteOffset;
		}

		if (buffer === null) {
			return;
		}

		const length = data.byteLength;
		record.appends++;
		record.bytes += length;

		let origin = origins.get(buffer);
		if (origin === undefined && length >= 16) {
			origin = fingerprints.get(fingerprintOf(new Uint8Array(buffer, offset, Math.min(fingerprintLength, length))));
		}

		if (origin === undefined) {
			record.unknown++;
			return;
		}

		record.known += length;
		if (origin.ranged) {
			let file = record.files.get(origin.file);
			if (file === undefined) {
				if (record.files.size >= maxFilesPerBuffer) {
					return;
				}

				file = { bytes: 0 };
				record.files.set(origin.file, file);
			}

			file.bytes += length;
			return;
		}

		if (!record.segments.has(origin.file) && record.segments.size < maxSegmentsPerBuffer) {
			record.segments.add(origin.file);
		}

		record.segmentBytes += length;
		const recentIndex = record.recent.indexOf(origin.file);
		if (recentIndex >= 0) {
			record.recent.splice(recentIndex, 1);
		}

		record.recent.push(origin.file);
		if (record.recent.length > 8) {
			record.recent.shift();
		}
	};

	const hook = (target, name, create) => {
		try {
			const original = target && target[name];
			if (typeof original === 'function') {
				target[name] = create(original);
			}
		} catch (error) {
		}
	};

	const hookGetter = (target, name, create) => {
		try {
			const descriptor = target && Object.getOwnPropertyDescriptor(target, name);
			if (descriptor && typeof descriptor.get === 'function' && descriptor.configurable) {
				Object.defineProperty(target, name, { configurable: true, enumerable: descriptor.enumerable, get: create(descriptor.get), set: descriptor.set });
			}
		} catch (error) {
		}
	};

	if (typeof XMLHttpRequest === 'function') {
		const xhr = XMLHttpRequest.prototype;

		const onLoad = function () {
			try {
				const state = requestOf.get(this);
				const url = this.responseURL || (state ? absoluteUrl(state.url) : '');
				const type = this.responseType;
				if (type === '' || type === 'text') {
					sniffText(this.responseText, url, false);
				} else if (type === 'json') {
					walk(this.response, url);
				} else if (type === 'arraybuffer') {
					sniffBytes(this.response, url);
				} else if (type === 'document' && this.responseXML && this.responseXML.documentElement && this.responseXML.documentElement.localName === 'MPD') {
					report('DASH', url, new XMLSerializer().serializeToString(this.responseXML), false);
				}
			} catch (error) {
			}
		};

		hook(xhr, 'open', (original) => function open(method, url) {
			try {
				requestOf.set(this, { url: String(url), range: '' });
			} catch (error) {
			}
			return original.apply(this, arguments);
		});

		hook(xhr, 'setRequestHeader', (original) => function setRequestHeader(name, value) {
			try {
				const state = requestOf.get(this);
				if (state && String(name).toLowerCase() === 'range') {
					state.range = String(value);
				}
			} catch (error) {
			}
			return original.apply(this, arguments);
		});

		hook(xhr, 'send', (original) => function send() {
			try {
				if (!listeningRequests.has(this)) {
					listeningRequests.add(this);
					this.addEventListener('load', onLoad);
				}
			} catch (error) {
			}
			return original.apply(this, arguments);
		});

		hookGetter(xhr, 'response', (original) => function () {
			const value = original.call(this);
			try {
				if (this.readyState === 4 && value !== null && typeof value === 'object') {
					const state = requestOf.get(this);
					const url = this.responseURL || (state ? absoluteUrl(state.url) : '');
					const range = state ? state.range : '';
					if (value instanceof ArrayBuffer && !origins.has(value)) {
						tagBuffer(value, url, range);
					} else if (typeof Blob === 'function' && value instanceof Blob && !blobOf.has(value)) {
						blobOf.set(value, { url: url, range: range });
					}
				}
			} catch (error) {
			}
			return value;
		});
	}

	if (typeof Blob === 'function') {
		hook(Blob.prototype, 'arrayBuffer', (original) => function arrayBuffer() {
			const result = original.apply(this, arguments);
			const state = blobOf.get(this);
			return state === undefined ? result : result.then((buffer) => {
				try {
					tagBuffer(buffer, state.url, state.range);
				} catch (error) {
				}
				return buffer;
			});
		});
	}

	if (typeof FileReader === 'function') {
		hook(FileReader.prototype, 'readAsArrayBuffer', (original) => function readAsArrayBuffer(blob) {
			try {
				const state = blobOf.get(blob);
				if (state) {
					fileReaderOf.set(this, state);
				}
			} catch (error) {
			}
			return original.apply(this, arguments);
		});

		hookGetter(FileReader.prototype, 'result', (original) => function () {
			const value = original.call(this);
			try {
				const state = fileReaderOf.get(this);
				if (state && value instanceof ArrayBuffer && !origins.has(value)) {
					tagBuffer(value, state.url, state.range);
				}
			} catch (error) {
			}
			return value;
		});
	}

	if (typeof fetch === 'function' && typeof Response === 'function') {
		hook(window, 'fetch', (original) => function fetch(input, init) {
			const result = original.apply(this, arguments);
			let range = '';
			try {
				range = readRange(init && init.headers ? new Headers(init.headers) : typeof Request === 'function' && input instanceof Request ? input.headers : null);
			} catch (error) {
			}

			return result.then((response) => {
				try {
					if (response instanceof Response) {
						responseOf.set(response, { url: response.url, range: range, type: response.headers.get('content-type') || '' });
					}
				} catch (error) {
				}
				return response;
			});
		});

		const responsePrototype = Response.prototype;

		hook(responsePrototype, 'clone', (original) => function clone() {
			const copy = original.apply(this, arguments);
			try {
				const state = responseOf.get(this);
				if (state) {
					responseOf.set(copy, state);
				}
			} catch (error) {
			}
			return copy;
		});

		hook(responsePrototype, 'arrayBuffer', (original) => function arrayBuffer() {
			const result = original.apply(this, arguments);
			const state = responseOf.get(this);
			return state === undefined ? result : result.then((buffer) => {
				try {
					tagBuffer(buffer, state.url, state.range);
					sniffBytes(buffer, state.url);
				} catch (error) {
				}
				return buffer;
			});
		});

		hook(responsePrototype, 'bytes', (original) => function bytes() {
			const result = original.apply(this, arguments);
			const state = responseOf.get(this);
			return state === undefined ? result : result.then((view) => {
				try {
					tagBuffer(view.buffer, state.url, state.range);
					sniffBytes(view.buffer, state.url);
				} catch (error) {
				}
				return view;
			});
		});

		hook(responsePrototype, 'blob', (original) => function blob() {
			const result = original.apply(this, arguments);
			const state = responseOf.get(this);
			return state === undefined ? result : result.then((value) => {
				try {
					if (value instanceof Blob) {
						blobOf.set(value, state);
					}
				} catch (error) {
				}
				return value;
			});
		});

		hook(responsePrototype, 'text', (original) => function text() {
			const result = original.apply(this, arguments);
			const state = responseOf.get(this);
			return state === undefined ? result : result.then((value) => {
				try {
					sniffText(value, state.url, false);
				} catch (error) {
				}
				return value;
			});
		});

		hook(responsePrototype, 'json', (original) => function json() {
			const result = original.apply(this, arguments);
			const state = responseOf.get(this);
			return state === undefined ? result : result.then((value) => {
				try {
					walk(value, state.url);
				} catch (error) {
				}
				return value;
			});
		});

		hookGetter(responsePrototype, 'body', (original) => function () {
			const stream = original.call(this);
			try {
				const state = responseOf.get(this);
				if (stream && state && isWebUrl(state.url) && !streamOf.has(stream)) {
					streamOf.set(stream, state);
				}
			} catch (error) {
			}
			return stream;
		});

		if (typeof ReadableStream === 'function' && typeof ReadableStreamDefaultReader === 'function') {
			hook(ReadableStream.prototype, 'getReader', (original) => function getReader() {
				const reader = original.apply(this, arguments);
				try {
					const state = streamOf.get(this);
					if (state && reader instanceof ReadableStreamDefaultReader) {
						const isText = textTypePattern.test(state.type || '');
						readerOf.set(reader, { origin: describeSource(state.url, state.range, -1), url: state.url, offset: 0, media: false, text: isText ? [] : null, textLength: 0 });
					}
				} catch (error) {
				}
				return reader;
			});

			hook(ReadableStreamDefaultReader.prototype, 'read', (original) => function read() {
				const result = original.apply(this, arguments);
				const state = readerOf.get(this);
				return state === undefined ? result : result.then((chunk) => {
					try {
						if (chunk && !chunk.done) {
							tagChunk(chunk.value, state);
							if (state.text !== null) {
								collectText(chunk.value, state);
							}
						} else if (chunk && chunk.done && state.text !== null) {
							sniffCollectedText(state);
						}
					} catch (error) {
					}
					return chunk;
				});
			});
		}
	}

	if (typeof MediaSource === 'function' && typeof SourceBuffer === 'function') {
		hook(MediaSource.prototype, 'addSourceBuffer', (original) => function addSourceBuffer(type) {
			const sourceBuffer = original.apply(this, arguments);
			try {
				const record = { type: String(type), appends: 0, bytes: 0, known: 0, unknown: 0, segmentBytes: 0, files: new Map(), segments: new Set(), recent: [] };
				playerFor(this).buffers.push(record);
				bufferOf.set(sourceBuffer, record);
			} catch (error) {
			}
			return sourceBuffer;
		});

		hook(SourceBuffer.prototype, 'appendBuffer', (original) => function appendBuffer(data) {
			try {
				const record = bufferOf.get(this);
				if (record) {
					recordAppend(record, data);
				}
			} catch (error) {
			}
			return original.apply(this, arguments);
		});

		hook(SourceBuffer.prototype, 'changeType', (original) => function changeType(type) {
			try {
				const record = bufferOf.get(this);
				if (record) {
					record.type = String(type);
				}
			} catch (error) {
			}
			return original.apply(this, arguments);
		});

		hook(URL, 'createObjectURL', (original) => function createObjectURL(object) {
			const url = original.apply(this, arguments);
			try {
				if (object instanceof MediaSource) {
					const player = playerFor(object);
					player.url = String(url);
					playerOfUrl.set(player.url, player);
				}
			} catch (error) {
			}
			return url;
		});
	}

	const api = Object.freeze({
		take: (maxLength) => {
			const taken = [];
			let length = 0;
			while (found.length > 0 && (taken.length === 0 || length + found[0].t.length <= maxLength)) {
				const entry = found.shift();
				length += entry.t.length;
				queuedLength -= entry.t.length;
				taken.push(entry);
			}
			return taken;
		},
		playerOf: (url) => {
			const player = playerOfUrl.get(url);
			return player === undefined ? '' : player.id;
		},
		players: () => players.filter((player) => player.buffers.length > 0).map((player) => ({
			id: player.id,
			buffers: player.buffers.map((record) => ({
				type: record.type,
				appends: record.appends,
				bytes: record.bytes,
				known: record.known,
				unknown: record.unknown,
				segmentBytes: record.segmentBytes,
				segments: record.segments.size,
				files: Array.from(record.files.entries()).sort((first, second) => second[1].bytes - first[1].bytes).slice(0, 8).map((entry) => ({ u: entry[0], b: entry[1].bytes })),
				recent: record.recent.slice()
			}))
		})),
		media: () => recentMedia.slice(),
		scanDocument: () => {
			if (typeof document === 'undefined' || !document.scripts) {
				return;
			}

			for (const script of Array.from(document.scripts)) {
				if (scannedScripts.has(script)) {
					continue;
				}

				scannedScripts.add(script);
				if (script.src) {
					continue;
				}

				const text = script.textContent || '';
				if (text.length < 32 || pageTextLength + text.length > maxPageTextLength) {
					continue;
				}

				pageTextLength += text.length;
				try {
					sniffText(text, location.href, true);
				} catch (error) {
				}
			}
		}
	});

	try {
		Object.defineProperty(window, storeName, { value: api });
	} catch (error) {
	}
})();
