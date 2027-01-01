// Opens a published .NET WebAssembly application in a headless browser, prints its output, and exits with its exit code.
// The application has to write "Exit code: <number>" to the console when it ends.
// Usage: node run.mjs <published wwwroot> [argument for the application]
// CHROME can hold the path of another browser that is based on Chromium.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve, sep } from 'node:path';

const minutes = 15;
const root = resolve(process.argv[2] ?? '');
const argument = process.argv[3] ?? '';
const types = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.wasm': 'application/wasm' };
const browser = [
    process.env.CHROME,
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
].find(path => path && existsSync(path));
if (!browser || !existsSync(join(root, 'index.html'))) {
    console.error(browser ? `${root} contains no index.html.` : 'No browser found. Set CHROME to its path.');
    process.exit(2);
}

// Runs in the page before the application, and sends the console to this process in the right order.
const hook = `<script>(() => {
    let queue = Promise.resolve();
    const send = text => queue = queue.then(() => fetch('/console', { method: 'POST', body: text }));
    for (const level of ['log', 'info', 'warn', 'error']) {
        console[level] = (...values) => send(values.join(' '));
    }
    addEventListener('error', event => send('Exit code: 1\\n' + event.message));
    addEventListener('unhandledrejection', event => send('Exit code: 1\\n' + (event.reason?.stack ?? event.reason)));
})();</script>`;

const profile = mkdtempSync(join(tmpdir(), 'lucinda-browser-'));
let chrome;
const finish = code => {
    clearTimeout(timeout);
    chrome?.on('exit', () => {
        try {
            rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
        } catch {
            // Another process of the browser may still use the directory. It is only a temporary one.
        }

        process.exit(code);
    });
    chrome?.kill();
};
const timeout = setTimeout(() => {
    console.error(`The application did not finish within ${minutes} minutes.`);
    finish(3);
}, minutes * 60 * 1000);

const server = createServer(async (request, response) => {
    if (request.method === 'POST') {
        let text = '';
        for await (const chunk of request.setEncoding('utf8')) {
            text += chunk;
        }

        response.end();
        console.log(text);
        const exit = /^Exit code: (-?\d+)/.exec(text);
        if (exit) {
            finish(exit[1] === '0' ? 0 : 1);
        }

        return;
    }

    const path = normalize(join(root, decodeURIComponent(new URL(request.url, 'http://localhost').pathname)));
    try {
        if (!path.startsWith(root + sep)) {
            throw new Error('Outside of the application.');
        }

        const file = path.endsWith(sep) ? join(path, 'index.html') : path;
        let content = await readFile(file);
        if (extname(file) === '.html') {
            content = content.toString().replace('<head>', `<head>${hook}`);
        }

        response.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' }).end(content);
    } catch {
        response.writeHead(404).end();
    }
});

server.listen(0, '127.0.0.1', () => {
    const url = `http://127.0.0.1:${server.address().port}/?arg=${encodeURIComponent(argument)}`;
    chrome = spawn(browser, ['--headless=new', '--no-sandbox', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, url], { stdio: 'ignore' });
    chrome.on('error', error => {
        console.error(error.message);
        process.exit(2);
    });
});
