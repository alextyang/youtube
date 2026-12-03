// Test for Issue #4383: emit an "init_completed" event when the plugin is done initializing

const fs = require('fs');
const path = require('path');
const vm = require('vm');

describe('init_completed event', () => {
	let context;
	let order;
	let completed;

	function sendFromExtension(message) {
		const provider = { textContent: JSON.stringify(message) };
		context.document.querySelector = (selector) => (selector === '#it-messages-from-extension' ? provider : null);
		context.document.dispatchEvent(new context.CustomEvent('it-message-from-extension'));
	}

	beforeEach(() => {
		const document = new EventTarget();

		document.documentElement = { appendChild: () => {} };
		document.createElement = () => ({ style: {} });
		document.querySelector = () => null;

		context = vm.createContext({
			document,
			CustomEvent,
			console,
			window: {MediaSource: {isTypeSupported: () => true}},
			HTMLMediaElement: class {
				canPlayType() { return 'probably'; }
			},
			localStorage: {removeItem: function (key) { delete this[key]; }},
			Object,
			JSON,
		});

		const corePath = path.join(__dirname, '../../js&css/web-accessible/core.js');

		vm.runInContext(fs.readFileSync(corePath, 'utf8'), context);

		order = [];
		completed = jest.fn(() => order.push('init_completed'));

		context.ImprovedTube.init = jest.fn(() => order.push('init'));
		context.ImprovedTube.blocklistInit = jest.fn(() => order.push('blocklistInit'));
		context.document.addEventListener('init_completed', completed);
	});

	test('is not emitted before the extension storage is loaded', () => {
		expect(completed).not.toHaveBeenCalled();
	});

	test('is emitted once after init() and blocklistInit() have run', () => {
		sendFromExtension({ action: 'storage-loaded', storage: {} });

		expect(context.ImprovedTube.init).toHaveBeenCalledTimes(1);
		expect(context.ImprovedTube.blocklistInit).toHaveBeenCalledTimes(1);
		expect(completed).toHaveBeenCalledTimes(1);
		expect(order).toEqual(['init', 'blocklistInit', 'init_completed']);
	});

	test('hydrates the H.264 preset without separate codec flags', () => {
		const mediaSource = context.window.MediaSource;
		const media = new context.HTMLMediaElement();
		const av1 = 'video/mp4; codecs="av01.0.05M.08"';
		const h264 = 'video/mp4; codecs="avc1.640028"';

		expect(mediaSource.isTypeSupported(av1)).toBe(true);
		expect(media.canPlayType(av1)).toBe('probably');

		sendFromExtension({action: 'storage-loaded', storage: {player_h264: true, block_h264: true, block_opus: true}});
		expect(context.localStorage['it-codec']).toBe('vp9|vp09|av01|opus');
		expect(mediaSource.isTypeSupported(av1)).toBeFalsy();
		expect(media.canPlayType(av1)).toBe('');
		expect(mediaSource.isTypeSupported(h264)).toBe(true);
		expect(media.canPlayType(h264)).toBe('probably');

		sendFromExtension({action: 'storage-changed', key: 'player_h264', camelizedKey: 'playerH264', value: false});
		expect(context.localStorage['it-codec']).toBe('avc1|opus');
		expect(mediaSource.isTypeSupported(av1)).toBe(true);
		expect(media.canPlayType(av1)).toBe('probably');
	});

	test('is not emitted for other messages', () => {
		sendFromExtension({ action: 'storage-changed', key: 'some_key', camelizedKey: 'someKey', value: true });

		expect(completed).not.toHaveBeenCalled();
	});
});
