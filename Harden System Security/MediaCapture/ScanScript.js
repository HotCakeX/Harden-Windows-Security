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

// Runs in the page and in each of its frames. Lists the video elements, including those inside open shadow roots
// where web component players keep them, with their sources and playback state, and collects what the capture
// script found since the last scan.
// For links no element has loaded, it reads only the metadata through a detached video element to learn the
// resolution and duration. The browser sends that request with the page's cookies and Referer, so it works
// wherever the page's own requests do.
// It also reports the stream playlists and manifests the document fetched, from the browser's resource timing list,
// because the requests of players in frames from other sites don't always reach the network events.
// The file is one function expression. On every scan the dialog calls it as "(script)(probeUrls, maxFoundLength)":
// the links to probe for their resolution and duration, and the most manifest text to return in one scan.

(probeUrls, maxFoundLength) => {
	const limit = 64;
	const capture = window.__hssMediaCapture;
	const probes = window.__hssMediaCaptureProbes || (window.__hssMediaCaptureProbes = new Map());
	for (const url of probeUrls) {
		if (probes.size >= limit || probes.has(url)) {
			continue;
		}
		const entry = { url: url, w: 0, h: 0, d: 0, done: false };
		probes.set(url, entry);
		const probe = document.createElement('video');
		probe.muted = true;
		probe.preload = 'metadata';
		probe.addEventListener('loadedmetadata', () => {
			entry.w = probe.videoWidth;
			entry.h = probe.videoHeight;
			entry.d = Number.isFinite(probe.duration) ? probe.duration : 0;
			entry.done = true;
			probe.removeAttribute('src');
			probe.load();
		}, { once: true });
		probe.addEventListener('error', () => { entry.done = true; }, { once: true });
		probe.src = url;
	}
	if (capture) {
		try {
			capture.scanDocument();
		} catch (error) {
		}
	}
	const elements = [];
	const collect = (root) => {
		for (const element of root.querySelectorAll('*')) {
			if (element.localName === 'video') {
				elements.push(element);
			}
			if (element.shadowRoot) {
				collect(element.shadowRoot);
			}
		}
	};
	collect(document);
	const videos = elements.slice(0, limit).map((video) => {
		const src = video.currentSrc || video.src || '';
		return {
			src: src,
			w: video.videoWidth,
			h: video.videoHeight,
			d: Number.isFinite(video.duration) ? video.duration : 0,
			playing: !video.paused && !video.ended && video.readyState > 2,
			played: video.played.length > 0,
			live: video.duration === Infinity,
			keys: video.mediaKeys !== null && video.mediaKeys !== undefined,
			player: capture && src.startsWith('blob:') ? capture.playerOf(src) : '',
			sources: Array.from(video.querySelectorAll('source')).slice(0, limit).map((source) => ({
				src: source.src || '',
				type: source.type || '',
				label: source.getAttribute('label') || source.getAttribute('size') || source.getAttribute('res') || source.getAttribute('data-res') || source.getAttribute('data-quality') || source.getAttribute('title') || ''
			}))
		};
	});
	const finished = [];
	for (const entry of probes.values()) {
		if (entry.done) {
			finished.push({ url: entry.url, w: entry.w, h: entry.h, d: entry.d });
		}
	}
	const manifests = [];
	for (const entry of performance.getEntriesByType('resource')) {
		if (manifests.length >= 16) {
			break;
		}
		const name = entry.name || '';
		const path = name.split(/[?#]/, 1)[0].toLowerCase();
		if (path.endsWith('.m3u8') || path.endsWith('.mpd')) {
			manifests.push(name);
		}
	}
	let found = [];
	let players = [];
	let media = [];
	if (capture) {
		try {
			found = capture.take(maxFoundLength);
			players = capture.players();
			media = capture.media();
		} catch (error) {
		}
	}
	return { page: location.href, videos: videos, probes: finished, manifests: manifests, found: found, players: players, media: media };
}
