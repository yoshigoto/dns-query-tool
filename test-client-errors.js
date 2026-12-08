const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

async function runClient(script, status) {
    const element = () => ({
        value: '', checked: false, children: [],
        addEventListener() {},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        querySelectorAll() { return []; }
    });
    const elements = new Map();
    const getElementById = id => {
        if (!elements.has(id)) elements.set(id, element());
        return elements.get(id);
    };
    const controls = new Map();
    getElementById('search').elements = {
        namedItem(name) {
            if (!controls.has(name)) controls.set(name, element());
            return controls.get(name);
        }
    };
    const location = new URL('http://localhost/dns-query-tool/?name=example.com');
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, script), 'utf8'), {
        document: { baseURI: location.href, getElementById, createElement: element },
        URL, URLSearchParams, AbortController, location,
        RadioNodeList: class {},
        history: { pushState() {}, replaceState() {} },
        window: { addEventListener() {} },
        DigCommand: {
            formatDigCommand: () => 'dig example.com',
            parseDigCommand: () => ({ command: 'dig example.com', tokens: [], params: new URLSearchParams('name=example.com') })
        },
        fetch: async () => ({ ok: false, status, text: async () => '<html>proxy error</html>' })
    });
    await new Promise(resolve => setImmediate(resolve));
    return getElementById('results').children[0].children[0].textContent;
}

for (const script of ['dns-query-tool-client.js', 'dig-client.js']) {
    for (const [status, message] of [
        [429, /リクエストが多すぎます/],
        [503, /サーバーが混み合っています/],
        [504, /HTTP 504/]
    ]) {
        test(`${script}: HTTP ${status}を画面に表示する`, async () => {
            const text = await runClient(script, status);
            assert.match(text, message);
            assert.doesNotMatch(text, /proxy error/);
        });
    }
}
